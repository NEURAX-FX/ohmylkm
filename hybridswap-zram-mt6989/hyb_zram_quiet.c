// SPDX-License-Identifier: GPL-2.0-only
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/atomic.h>
#include <linux/init.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/byteorder.h>
#include <asm/ptrace.h>

#include "log_filter.h"

#if !defined(CONFIG_ARM64) || !defined(CONFIG_KPROBES) || \
    !defined(CONFIG_KALLSYMS) || !defined(CONFIG_PRINTK) || \
    !defined(CONFIG_MODULE_UNLOAD)
#error "Requires arm64, Kprobes, kallsyms, printk and module unload"
#endif
#if LINUX_VERSION_CODE != KERNEL_VERSION(6, 1, 115) || defined(CONFIG_ARM64_BTI_KERNEL)
#error "Entry probes are audited for arm64 Linux 6.1.115 without kernel BTI"
#endif

static atomic64_t overrides = ATOMIC64_INIT(0);
static atomic64_t dropped = ATOMIC64_INIT(0);
static atomic64_t redirect_failures = ATOMIC64_INIT(0);

static __always_inline bool unshared(const struct kprobe *p)
{
	return READ_ONCE(p->list.next) == &p->list;
}

static __always_inline bool active(const struct kprobe *p)
{
	return unshared(p) && !(READ_ONCE(p->flags) &
		(KPROBE_FLAG_DISABLED | KPROBE_FLAG_GONE |
		 KPROBE_FLAG_FTRACE | KPROBE_FLAG_OPTIMIZED));
}

static __always_inline bool return_at_entry(struct kprobe *p, struct pt_regs *regs,
					   unsigned long result)
{
	unsigned long lr = procedure_link_pointer(regs);

	if (unlikely(!active(p) || instruction_pointer(regs) != (unsigned long)p->addr ||
		     (long)lr >= 0 || (lr & 3) || lr == (unsigned long)p->addr)) {
		atomic64_inc(&redirect_failures);
		return false;
	}

	/* No callee instruction, including PAC, SCS or stack setup, has run. */
	regs_set_return_value(regs, result);
	instruction_pointer_set(regs, lr);
	return true;
}

static int loglevel_pre(struct kprobe *p, struct pt_regs *regs)
{
	if (!return_at_entry(p, regs, (u32)-1))
		return 0;
	atomic64_inc(&overrides);
	return 1;
}
NOKPROBE_SYMBOL(loglevel_pre);

static int printk_pre(struct kprobe *p, struct pt_regs *regs)
{
	const char *tag = (long)regs->regs[1] < 0 ? (const char *)regs->regs[1] : NULL;

	if ((long)regs->regs[0] >= 0 ||
	    !hyb_printk_matches((const char *)regs->regs[0], tag) ||
	    !return_at_entry(p, regs, 0))
		return 0;
	atomic64_inc(&dropped);
	return 1;
}
NOKPROBE_SYMBOL(printk_pre);

static struct kprobe loglevel_probe = {
	.symbol_name = "hybridswap_loglevel",
	.flags = KPROBE_FLAG_DISABLED,
	.pre_handler = loglevel_pre,
};

static struct kprobe printk_probe = {
	.symbol_name = "_printk",
	.flags = KPROBE_FLAG_DISABLED,
	.pre_handler = printk_pre,
};

static int counter_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "%lld\n",
			 (long long)atomic64_read(kp->arg));
}

static int missed_get(char *buf, const struct kernel_param *kp)
{
	const struct kprobe *p = kp->arg;

	return scnprintf(buf, PAGE_SIZE, "%lu\n", READ_ONCE(p->nmissed));
}

/* Kprobes disables and marks a probe GONE when its module text is unloaded. */
static int loglevel_active_get(char *buf, const struct kernel_param *kp)
{
	(void)kp;
	return scnprintf(buf, PAGE_SIZE, "%u\n", !kprobe_disabled(&loglevel_probe));
}

static int printk_active_get(char *buf, const struct kernel_param *kp)
{
	(void)kp;
	return scnprintf(buf, PAGE_SIZE, "%u\n", !kprobe_disabled(&printk_probe));
}

static const struct kernel_param_ops counter_ops = { .get = counter_get };
static const struct kernel_param_ops missed_ops = { .get = missed_get };
static const struct kernel_param_ops loglevel_active_ops = { .get = loglevel_active_get };
static const struct kernel_param_ops printk_active_ops = { .get = printk_active_get };
module_param_cb(overrides, &counter_ops, &overrides, 0444);
module_param_cb(dropped, &counter_ops, &dropped, 0444);
module_param_cb(redirect_failures, &counter_ops, &redirect_failures, 0444);
module_param_cb(loglevel_missed, &missed_ops, &loglevel_probe, 0444);
module_param_cb(printk_missed, &missed_ops, &printk_probe, 0444);
module_param_cb(loglevel_active, &loglevel_active_ops, NULL, 0444);
module_param_cb(printk_active, &printk_active_ops, NULL, 0444);

static bool __init get_level_is_leaf(const struct kprobe *p)
{
	__le32 tail[2];
	u32 load, base = p->opcode & 31;

	/* ADRP Xn; LDR W0, [Xn, #imm]; RET. Reject an unknown getter body. */
	if ((p->opcode & 0x9f000000U) != 0x90000000U || base == 31 ||
	    copy_from_kernel_nofault(tail, p->addr + 1, sizeof(tail)))
		return false;
	load = le32_to_cpu(tail[0]);
	return (load & 0xffc003ffU) == (0xb9400000U | (base << 5)) &&
	       le32_to_cpu(tail[1]) == 0xd65f03c0U;
}

/* Kallsyms renders "symbol" for vmlinux and "symbol [owner]" for module text. */
static bool __init named_as(const char *name, const char *symbol, bool allow_module)
{
	size_t len = strlen(symbol);

	if (strncmp(name, symbol, len))
		return false;
	if (!name[len])
		return true;
	return allow_module && name[len] == ' ' && name[len + 1] == '[';
}

static int __init prepare_entry(struct kprobe *p, bool allow_module)
{
	char name[KSYM_SYMBOL_LEN] = "";
	const char *why;
	u32 flags = 0;
	int ret = register_kprobe(p);

	if (ret) {
		why = "registration";
		goto failed;
	}
	if (!unshared(p)) {
		ret = -EBUSY;
		why = "shared probe";
		goto unregister;
	}

	flags = READ_ONCE(p->flags);
	sprint_symbol_no_offset(name, (unsigned long)p->addr);
	if (!(flags & KPROBE_FLAG_ON_FUNC_ENTRY)) {
		ret = -EOPNOTSUPP;
		why = "not at function entry";
		goto unregister;
	}
	if (flags & (KPROBE_FLAG_FTRACE | KPROBE_FLAG_OPTIMIZED | KPROBE_FLAG_GONE)) {
		ret = -EOPNOTSUPP;
		why = "ftrace, optimized or gone";
		goto unregister;
	}
	if (!named_as(name, p->symbol_name, allow_module)) {
		ret = -EOPNOTSUPP;
		why = "unexpected symbol owner";
		goto unregister;
	}
	if (p == &loglevel_probe ? !get_level_is_leaf(p) :
	    (p->opcode != 0xd503233fU && p->opcode != 0xf800865eU)) {
		/* The getter must be a leaf load; _printk must start at PAC or SCS push. */
		ret = -EOPNOTSUPP;
		why = "unexpected entry instructions";
		goto unregister;
	}
	return 0;

unregister:
	unregister_kprobe(p);
failed:
	pr_err("%s: rejected (%s): symbol=%s flags=%#x opcode=%#x err=%d\n",
	       p->symbol_name, why, name, flags, p->opcode, ret);
	return ret;
}

static int __init arm_entry(struct kprobe *p)
{
	int ret = unshared(p) ? enable_kprobe(p) : -EBUSY;

	/* enable_kprobe() can return 0 while Kprobes is globally disarmed. */
	if (!ret && !active(p))
		ret = -EAGAIN;
	if (ret)
		pr_err("%s: entry hook not armed (%d)\n", p->symbol_name, ret);
	return ret;
}

static int __init hyb_zram_quiet_init(void)
{
	int ret = prepare_entry(&loglevel_probe, true);

	if (ret)
		return ret;
	ret = prepare_entry(&printk_probe, false);
	if (ret)
		goto unregister_level;
	ret = arm_entry(&printk_probe);
	if (!ret)
		ret = arm_entry(&loglevel_probe);
	if (ret)
		goto unregister_both;

	pr_info("loglevel override at %pS and pre-ring filter armed\n",
		(void *)loglevel_probe.addr);
	return 0;

unregister_both:
	unregister_kprobe(&printk_probe);
unregister_level:
	unregister_kprobe(&loglevel_probe);
	return ret;
}

static void __exit hyb_zram_quiet_exit(void)
{
	unregister_kprobe(&loglevel_probe);
	unregister_kprobe(&printk_probe);
}

module_init(hyb_zram_quiet_init);
module_exit(hyb_zram_quiet_exit);
MODULE_DESCRIPTION("MT6989 built-in Hybridswap loglevel override and tagged printk filter");
MODULE_LICENSE("GPL");
