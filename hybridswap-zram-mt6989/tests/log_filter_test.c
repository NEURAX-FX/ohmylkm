// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Model a nofault read where bytes beyond each operand are inaccessible. */
static const char *operands[2];
static size_t lengths[2];

static long copy_from_kernel_nofault(void *dst, const void *src, size_t size)
{
	uintptr_t addr = (uintptr_t)src;

	for (unsigned int i = 0; i < 2; ++i) {
		uintptr_t start = (uintptr_t)operands[i];

		if (addr >= start && addr - start < lengths[i] &&
		    size <= lengths[i] - (addr - start)) {
			memcpy(dst, src, size);
			return 0;
		}
	}
	return -1;
}

#include "../log_filter.h"

static void test(const char *fmt, const char *tag, bool drop)
{
	operands[0] = fmt;
	operands[1] = tag;
	lengths[0] = fmt ? strlen(fmt) + 1 : 0;
	lengths[1] = tag ? strlen(tag) + 1 : 0;
	assert(hyb_printk_matches(fmt, tag) == drop);
}

int main(void)
{
	const char *hybp = "\0016%s %5d %5d %c %-16s: %s:%d wakeup\n";

	test("\0016[HYB_ZRAM]: Can't change algorithm for initialized device\n", NULL, true);
	test("\0013[HYB_ZRAM]Compression failed\n", NULL, true);
	test("\001c\0016HYB_ZRAM swapd wakeup\n", NULL, true);
	test("HYB_ZRAM", NULL, true);
	test(hybp, "HYB_ZRAM", true);

	test(hybp, "HYB_ZRAM_EXTRA", false);
	test(hybp, "HYB", false);
	test(hybp, NULL, false);
	test("\0016%s ready\n", "HYB_ZRAM", false);
	test("\0013zram: referenced [HYB_ZRAM]\n", NULL, false);
	test("[HYB_ZRAM_EXTRA]", NULL, false);
	test("HYB_ZRAMmer", NULL, false);
	test("[HYB_", NULL, false);
	test("\001x[HYB_ZRAM]", NULL, false);
	test("\001", NULL, false);
	test("", NULL, false);
	test(NULL, NULL, false);

	puts("PASS: Hybridswap pre-ring match, unrelated messages and bounded reads");
	return 0;
}
