// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../dump_guard_logic.h"

struct registers {
	mali_u64 x[31];
	mali_u64 sp, pc;
};

static void test_return(bool enabled, bool exclusive, mali_u64 file,
			mali_u64 pc, mali_u64 lr, bool skip)
{
	const mali_u64 entry = 0xffffffef51489c5cULL;
	struct registers regs = { .sp = 0xffffffc00f45bb40ULL, .pc = pc };
	struct registers expected;
	unsigned int i;

	for (i = 0; i < 31; i++)
		regs.x[i] = 0x11110000 + i;
	regs.x[1] = file;
	regs.x[30] = lr;
	expected = regs;
	if (skip) {
		expected.x[0] = 0;
		expected.pc = lr;
	}
	assert(mali_dump_guard_redirect(file, enabled, exclusive, entry, lr,
					&regs.x[0], &regs.pc) == skip);
	/* SP, SCS X18, FP X29, LR X30 and all unrelated registers stay intact. */
	assert(!memcmp(&regs, &expected, sizeof(regs)));
}

static void test_entry(void)
{
	assert(mali_dump_entry_supported(0xd503233f, 0xd10683ff));
	assert(mali_dump_entry_supported(0xd503233f, 0xa9bf7bfd));
	assert(mali_dump_entry_supported(0xf800865e, 0xa9bf7bfd));
	assert(!mali_dump_entry_supported(0xd503245f, 0xd10683ff));
	assert(!mali_dump_entry_supported(0xd503201f, 0xd10683ff));
	assert(!mali_dump_entry_supported(0xd10683ff, 0xd503233f));
	assert(!mali_dump_entry_supported(0xd503233f, 0xd10003ff));
	assert(!mali_dump_entry_supported(0xd503233f, 0xd10023ff));
	assert(!mali_dump_entry_supported(0xd503233f, 0xa9807bfd));
	assert(!mali_dump_entry_supported(0xd503233f, 0xa9ff7bfd));
	assert(!mali_dump_entry_supported(0xd503233f, 0xd65f03c0));
}

int main(void)
{
	const mali_u64 entry = 0xffffffef51489c5cULL;
	const mali_u64 caller = 0xffffffef51483648ULL;

	test_entry();
	test_return(true, true, 0, entry, caller, true);
	test_return(true, true, 0xffffffc00f400000ULL, entry, caller, false);
	test_return(false, true, 0, entry, caller, false);
	test_return(true, false, 0, entry, caller, false);
	test_return(true, true, 0, entry + 4, caller, false);
	test_return(true, true, 0, entry, 0, false);
	test_return(true, true, 0, entry, entry, false);
	test_return(true, true, 0, entry, caller + 1, false);
	test_return(true, true, 0, entry, 0x1000, false);
	puts("PASS: validated PAC/SCS entry; NULL-file return; preserved registers and debugfs");
	return 0;
}
