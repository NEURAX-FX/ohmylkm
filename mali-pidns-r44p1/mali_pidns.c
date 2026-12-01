// SPDX-License-Identifier: GPL-2.0-only
/*
 * MT6989 Mali r44p1 PID namespace workaround and optional KCPU dump guard.
 * Probe validated callsites/entry only; never write driver text directly.
 */
#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/byteorder.h>
#include <asm/ptrace.h>

#include "pidns_logic.h"
#include "dump_guard_logic.h"

#if !defined(CONFIG_ARM64) || !defined(CONFIG_KPROBES) || !defined(CONFIG_KALLSYMS)
#error "mali_pidns requires ARM64, KPROBES and KALLSYMS"
#endif
#if KERNEL_VERSION(6, 1, 115) != LINUX_VERSION_CODE
#error "Audit this workaround before using it on a different kernel version"
#endif

#define INIT_SYMBOL "kbase_context_common_init"
#define DUMP_SYMBOL "kbasep_csf_sync_kcpu_dump_locked"
#define MAX_INIT_BYTES (16 * 1024)

/* Use the actual /proc/kallsyms module suffix; empty means built-in. */
static char *driver = "mali_kbase_mt6989_r44";
module_param(driver, charp, 0400);
MODULE_PARM_DESC(driver, "GPU module name; empty for a built-in driver");

/* No live enable/disable knob: unload and reload deliberately. */
static bool apply;
module_param(apply, bool, 0400);
MODULE_PARM_DESC(apply, "0: observe only (default), 1: correct the TGID argument");

static bool dump_guard;
module_param(dump_guard, bool, 0400);
MODULE_PARM_DESC(dump_guard, "1: skip NULL-file KCPU dump at validated function entry");

static struct kprobe dump_probe;
static bool dump_registered;
static atomic64_t dump_hits = ATOMIC64_INIT(0);
static atomic64_t dump_skipped = ATOMIC64_INIT(0);
static atomic64_t dump_conflicts = ATOMIC64_INIT(0);
static atomic64_t dump_invalid = ATOMIC64_INIT(0);

static struct kprobe callsite_probe;
static atomic64_t hits = ATOMIC64_INIT(0);
static atomic64_t namespace_hits = ATOMIC64_INIT(0);
static atomic64_t rewritten = ATOMIC64_INIT(0);
static atomic64_t mismatches = ATOMIC64_INIT(0);
static atomic64_t conflicts = ATOMIC64_INIT(0);

static int counter_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "%lld\n",
			 (long long)atomic64_read((atomic64_t *)kp->arg));
}

static const struct kernel_param_ops counter_ops = {
	.get = counter_get,
};
module_param_cb(hits, &counter_ops, &hits, 0444);
module_param_cb(namespace_hits, &counter_ops, &namespace_hits, 0444);
module_param_cb(rewritten, &counter_ops, &rewritten, 0444);
module_param_cb(mismatches, &counter_ops, &mismatches, 0444);
module_param_cb(conflicts, &counter_ops, &conflicts, 0444);
module_param_cb(dump_hits, &counter_ops, &dump_hits, 0444);
module_param_cb(dump_skipped, &counter_ops, &dump_skipped, 0444);
module_param_cb(dump_conflicts, &counter_ops, &dump_conflicts, 0444);
module_param_cb(dump_invalid, &counter_ops, &dump_invalid, 0444);

static int locally_enabled_get(char *buf, const struct kernel_param *kp)
{
	(void)kp;
	return scnprintf(buf, PAGE_SIZE, "%u\n",
			 !(READ_ONCE(callsite_probe.flags) &
			   (KPROBE_FLAG_DISABLED | KPROBE_FLAG_GONE)));
}

static int missed_get(char *buf, const struct kernel_param *kp)
{
	(void)kp;
	return scnprintf(buf, PAGE_SIZE, "%lu\n",
			 READ_ONCE(callsite_probe.nmissed));
}

static const struct kernel_param_ops locally_enabled_ops = { .get = locally_enabled_get };
static const struct kernel_param_ops missed_ops = { .get = missed_get };
module_param_cb(locally_enabled, &locally_enabled_ops, NULL, 0444);
module_param_cb(nmissed, &missed_ops, NULL, 0444);

static int dump_enabled_get(char *buf, const struct kernel_param *kp)
{
	(void)kp;
	return scnprintf(buf, PAGE_SIZE, "%u\n", READ_ONCE(dump_registered) &&
			 !(READ_ONCE(dump_probe.flags) &
			   (KPROBE_FLAG_DISABLED | KPROBE_FLAG_GONE)));
}

static int dump_missed_get(char *buf, const struct kernel_param *kp)
{
	(void)kp;
	return scnprintf(buf, PAGE_SIZE, "%lu\n", READ_ONCE(dump_probe.nmissed));
}

static const struct kernel_param_ops dump_enabled_ops = { .get = dump_enabled_get };
static const struct kernel_param_ops dump_missed_ops = { .get = dump_missed_get };
module_param_cb(dump_locally_enabled, &dump_enabled_ops, NULL, 0444);
module_param_cb(dump_nmissed, &dump_missed_ops, NULL, 0444);

static int dump_guard_pre(struct kprobe *p, struct pt_regs *regs)
{
	atomic64_inc(&dump_hits);
	if (READ_ONCE(p->list.next) != &p->list) {
		atomic64_inc(&dump_conflicts);
		return 0;
	}
	if (!dump_guard || regs->regs[1])
		return 0;
	if (!mali_dump_guard_redirect(regs->regs[1], dump_guard, true,
				      (unsigned long)p->addr, regs->regs[30],
				      &regs->regs[0], &regs->pc)) {
		atomic64_inc(&dump_invalid);
		return 0;
	}
	/* Entry PAC/SCS and stack setup have NOT executed. SP/X18/FP/LR stay intact. */
	atomic64_inc(&dump_skipped);
	return 1;
}

NOKPROBE_SYMBOL(dump_guard_pre);

static int context_pid_pre(struct kprobe *p, struct pt_regs *regs)
{
	int global_tgid, virtual_tgid;
	u32 argument, replacement;

	atomic64_inc(&hits);
	/* Aggregated probes share a mutable register frame: do not participate. */
	if (unlikely(READ_ONCE(p->list.next) != &p->list)) {
		atomic64_inc(&conflicts);
		return 0;
	}
	/* Exported helper avoids depending on private task_struct offsets. */
	global_tgid = __task_pid_nr_ns(current, PIDTYPE_TGID, &init_pid_ns);
	virtual_tgid = __task_pid_nr_ns(current, PIDTYPE_TGID, NULL);
	argument = (u32)regs->regs[0];
	if (unlikely(global_tgid <= 0 || virtual_tgid <= 0 ||
		     argument != (u32)global_tgid)) {
		atomic64_inc(&mismatches);
		return 0;
	}
	if (global_tgid != virtual_tgid)
		atomic64_inc(&namespace_hits);
	replacement = mali_pid_argument(argument, global_tgid, virtual_tgid, apply);
	if (replacement != argument) {
		regs->regs[0] = replacement;
		atomic64_inc(&rewritten);
	}
	/* Kprobes simulates the original BL; original PID reference handling runs. */
	return 0;
}

NOKPROBE_SYMBOL(context_pid_pre);

static int read_insn(unsigned long address, u32 *insn)
{
	__le32 value;
	int ret;

	ret = copy_from_kernel_nofault(&value, (const void *)address, sizeof(value));
	if (!ret)
		*insn = le32_to_cpu(value);
	return ret;
}

/* Caller holds RCU while inspecting GPU module text and kallsyms. */
static int symbol_extent(unsigned long address, const char *name,
			 const char *owner, unsigned long *size)
{
	char text[KSYM_SYMBOL_LEN];
	char expected[MODULE_NAME_LEN + 4];
	char *plus, *slash, *end;
	unsigned long offset;

	sprint_symbol(text, address);
	plus = strchr(text, '+');
	if (!plus)
		return -ENOENT;
	*plus++ = '\0';
	if (strcmp(text, name))
		return -EINVAL;
	slash = strchr(plus, '/');
	if (!slash)
		return -EINVAL;
	*slash++ = '\0';
	if (kstrtoul(plus, 0, &offset) || offset)
		return -EINVAL;
	end = strchr(slash, ' ');
	if (end)
		*end++ = '\0';
	if (kstrtoul(slash, 0, size) || !*size)
		return -EINVAL;
	if (owner[0]) {
		snprintf(expected, sizeof(expected), "[%s]", owner);
		if (!end || strcmp(end, expected))
			return -EINVAL;
	} else if (end) {
		return -EINVAL;
	}
	return 0;
}

static bool calls_find_get_pid(unsigned long pc, u32 insn,
			       unsigned long find_address)
{
	mali_u64 target, resolved;
	u32 adrp, add, br;

	if (!mali_decode_bl(insn, pc, &target))
		return false;
	if (target == find_address)
		return true;
	if (read_insn(target, &adrp) || read_insn(target + 4, &add) ||
	    read_insn(target + 8, &br))
		return false;
	return mali_decode_plt(adrp, add, br, target, &resolved) &&
		resolved == find_address;
}

static int __init enable_exclusive_probe(struct kprobe *probe)
{
	int ret;

	if (READ_ONCE(probe->list.next) != &probe->list)
		return -EBUSY;
	ret = enable_kprobe(probe);
	if (ret)
		return ret;
	if (kprobe_disabled(probe))
		return -EAGAIN;
	if (READ_ONCE(probe->list.next) != &probe->list)
		return -EBUSY;
	return 0;
}

static int __init register_dump_guard(void)
{
	char qualified[MODULE_NAME_LEN + sizeof(DUMP_SYMBOL) + 1];
	unsigned long size;
	u32 next;
	int ret;

	if (IS_ENABLED(CONFIG_ARM64_BTI_KERNEL))
		return -EOPNOTSUPP;
	if (driver[0])
		snprintf(qualified, sizeof(qualified), "%s:%s", driver, DUMP_SYMBOL);
	else
		strscpy(qualified, DUMP_SYMBOL, sizeof(qualified));
	dump_probe.symbol_name = qualified;
	dump_probe.flags = KPROBE_FLAG_DISABLED;
	dump_probe.pre_handler = dump_guard_pre;
	ret = register_kprobe(&dump_probe);
	if (ret)
		return ret;
	WRITE_ONCE(dump_registered, true);

	rcu_read_lock();
	ret = symbol_extent((unsigned long)dump_probe.addr, DUMP_SYMBOL, driver, &size);
	if (!ret && (size < 8 || size > MAX_INIT_BYTES || size % 4 ||
		     !(dump_probe.flags & KPROBE_FLAG_ON_FUNC_ENTRY)))
		ret = -EOPNOTSUPP;
	if (!ret)
		ret = read_insn((unsigned long)dump_probe.addr + 4, &next);
	if (!ret && !mali_dump_entry_supported(dump_probe.opcode, next))
		ret = -EOPNOTSUPP;
	if (!ret && kprobe_gone(&dump_probe))
		ret = -ESTALE;
	rcu_read_unlock();
	dump_probe.symbol_name = NULL;
	if (!ret)
		ret = enable_exclusive_probe(&dump_probe);
	if (ret) {
		unregister_kprobe(&dump_probe);
		WRITE_ONCE(dump_registered, false);
		return ret;
	}
	pr_info("mali_pidns: %s entry validated, NULL-file dump guard enabled\n", qualified);
	return 0;
}

static void unregister_dump_guard(void)
{
	if (READ_ONCE(dump_registered)) {
		unregister_kprobe(&dump_probe);
		WRITE_ONCE(dump_registered, false);
	}
}

static int __init mali_pidns_init(void)
{
	struct kprobe locator = { .flags = KPROBE_FLAG_DISABLED };
	struct kprobe find = {
		.symbol_name = "find_get_pid",
		.flags = KPROBE_FLAG_DISABLED,
	};
	char qualified[MODULE_NAME_LEN + sizeof(INIT_SYMBOL) + 1];
	unsigned long start, size, find_size, offset, call_offset = 0;
	unsigned int matches = 0;
	u32 insn, call_insn = 0;
	int ret;

	if (!driver || strlen(driver) >= MODULE_NAME_LEN || strchr(driver, ':'))
		return -EINVAL;
	if (driver[0])
		snprintf(qualified, sizeof(qualified), "%s:%s", driver, INIT_SYMBOL);
	else
		strscpy(qualified, INIT_SYMBOL, sizeof(qualified));
	locator.symbol_name = qualified;
	ret = register_kprobe(&find);
	if (ret)
		return ret;
	ret = register_kprobe(&locator);
	if (ret)
		goto unregister_find;

	/* Prevent module memory reclamation during the bounded scan. */
	rcu_read_lock();
	start = (unsigned long)locator.addr;
	ret = symbol_extent(start, INIT_SYMBOL, driver, &size);
	if (ret || size > MAX_INIT_BYTES || size % 4) {
		ret = ret ? ret : -EOPNOTSUPP;
		goto unlock;
	}
	ret = symbol_extent((unsigned long)find.addr, "find_get_pid", "", &find_size);
	if (ret)
		goto unlock;
	for (offset = 0; offset < size; offset += 4) {
		ret = read_insn(start + offset, &insn);
		if (ret)
			goto unlock;
		if (calls_find_get_pid(start + offset, insn, (unsigned long)find.addr)) {
			matches++;
			call_offset = offset;
			call_insn = insn;
		}
	}
	if (matches != 1) {
		pr_err("mali_pidns: expected one find_get_pid BL, found %u; refusing\n",
		       matches);
		ret = -EOPNOTSUPP;
	}
unlock:
	rcu_read_unlock();
	if (ret)
		goto unregister_locator;

	callsite_probe.symbol_name = qualified;
	callsite_probe.offset = call_offset;
	callsite_probe.pre_handler = context_pid_pre;
	callsite_probe.flags = KPROBE_FLAG_DISABLED;
	ret = register_kprobe(&callsite_probe);
	if (ret)
		goto unregister_locator;
	/* Detect unload/reload or another probe changing the candidate instruction. */
	if ((unsigned long)callsite_probe.addr != start + call_offset ||
	    callsite_probe.opcode != call_insn || kprobe_gone(&locator)) {
		ret = -ESTALE;
		goto unregister_callsite;
	}
	/* symbol_name must outlive this init frame, even after registration. */
	callsite_probe.symbol_name = NULL;
	if (dump_guard) {
		ret = register_dump_guard();
		if (ret)
			goto unregister_callsite;
	}
	ret = enable_exclusive_probe(&callsite_probe);
	if (ret)
		goto unregister_callsite;
	unregister_kprobe(&locator);
	unregister_kprobe(&find);
	pr_info("mali_pidns: %s+0x%lx validated, mode=%s\n",
		qualified, call_offset, apply ? "apply" : "observe");
	return 0;

unregister_callsite:
	unregister_dump_guard();
	unregister_kprobe(&callsite_probe);
unregister_locator:
	unregister_kprobe(&locator);
unregister_find:
	unregister_kprobe(&find);
	pr_err("mali_pidns: registration/validation failed: %d\n", ret);
	return ret;
}

static void __exit mali_pidns_exit(void)
{
	unregister_kprobe(&callsite_probe);
	unregister_dump_guard();
	pr_info("mali_pidns: removed, hits=%lld rewritten=%lld mismatches=%lld\n",
		(long long)atomic64_read(&hits), (long long)atomic64_read(&rewritten),
		(long long)atomic64_read(&mismatches));
	pr_info("mali_pidns: dump guard removed, hits=%lld skipped=%lld conflicts=%lld invalid=%lld\n",
		(long long)atomic64_read(&dump_hits), (long long)atomic64_read(&dump_skipped),
		(long long)atomic64_read(&dump_conflicts), (long long)atomic64_read(&dump_invalid));
}

module_init(mali_pidns_init);
module_exit(mali_pidns_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("MT6989 Mali r44p1 PID namespace fix and optional KCPU dump guard");
MODULE_VERSION("1.1");
