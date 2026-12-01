// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include "../pidns_logic.h"

static uint32_t bl(uint64_t pc, uint64_t target)
{
	return 0x94000000U | (((target - pc) >> 2) & 0x03ffffffU);
}

static void test_branch(void)
{
	uint64_t target = 0;

	assert(mali_decode_bl(bl(0x1000, 0x2000), 0x1000, &target));
	assert(target == 0x2000);
	assert(mali_decode_bl(bl(0x2000, 0x1000), 0x2000, &target));
	assert(target == 0x1000);
	assert(mali_decode_bl(0x95ffffff, 0x10000000, &target));
	assert(target == 0x17fffffc);
	assert(mali_decode_bl(0x96000000, 0x10000000, &target));
	assert(target == 0x08000000);
	assert(!mali_decode_bl(0x14000001, 0x1000, &target));
	assert(!mali_decode_bl(0xd63f0200, 0x1000, &target));
}

static void test_plt(void)
{
	uint64_t target = 0;

	/* ADRP x16, pc page; ADD x16, x16, #0xabc; BR x16. */
	assert(mali_decode_plt(0x90000010, 0x912af210, 0xd61f0200,
			       0x12345000, &target));
	assert(target == 0x12345abc);
	/* ADRP x16, pc page - 4K. */
	assert(mali_decode_plt(0xf0fffff0, 0x91000210, 0xd61f0200,
			       0x12345000, &target));
	assert(target == 0x12344000);
	assert(!mali_decode_plt(0x90000011, 0x912af210, 0xd61f0200,
				0x12345000, &target));
	assert(!mali_decode_plt(0x90000010, 0x912af211, 0xd61f0200,
				0x12345000, &target));
	assert(!mali_decode_plt(0x90000010, 0x916af210, 0xd61f0200,
				0x12345000, &target));
	assert(!mali_decode_plt(0x90000010, 0x912af210, 0xd63f0200,
				0x12345000, &target));
}

static void test_pid_transform(void)
{
	/* Only the argument changes; the stored global identity is not touched. */
	assert(mali_pid_argument(42000, 42000, 1, 1) == 1);
	assert(mali_pid_argument(42000, 42000, 37, 1) == 37);
	assert(mali_pid_argument(42000, 42000, 42000, 1) == 42000);
	assert(mali_pid_argument(42001, 42000, 37, 1) == 42001);
	assert(mali_pid_argument(42000, 42000, 37, 0) == 42000);
	assert(mali_pid_argument(42000, 42000, 0, 1) == 42000);
	assert(mali_pid_argument(42000, -1, 1, 1) == 42000);
	/* A non-leader TID must not be accepted in place of the process TGID. */
	assert(mali_pid_argument(42001, 42000, 1, 1) == 42001);
}

int main(void)
{
	test_branch();
	test_plt();
	test_pid_transform();
	puts("PASS: BL boundaries, strict PLT decoding, TGID transform and dry-run");
	return 0;
}
