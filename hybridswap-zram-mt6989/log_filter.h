/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HYB_ZRAM_LOG_FILTER_H
#define HYB_ZRAM_LOG_FILTER_H

#ifdef __KERNEL__
#include <linux/string.h>
#include <linux/uaccess.h>
#else
#include <stdbool.h>
#include <string.h>
#endif

#define HYB_TAG "HYB_ZRAM"
#define HYB_BRACKET_TAG "[" HYB_TAG "]"
#define HYB_FORMAT "%s %5d %5d %c %-16s: %s:%d "

/* Read only the prefix needed for the candidate, never format varargs. */
static inline bool hyb_printk_matches(const char *fmt, const char *tag)
{
	char buf[sizeof(HYB_FORMAT) - 1];
	const char *prefix;
	size_t len;
	unsigned int prefixes = 0;
	bool bare;

	if (!fmt)
		return false;
	for (;;) {
		if (copy_from_kernel_nofault(buf, fmt, 2))
			return false;
		if (buf[0] != '\001')
			break;
		if (prefixes++ == 4 || (buf[1] != 'c' && (buf[1] < '0' || buf[1] > '7')))
			return false;
		fmt += 2;
	}

	if (buf[0] == '[' && buf[1] == 'H') {
		prefix = HYB_BRACKET_TAG;
		len = sizeof(HYB_BRACKET_TAG) - 1;
	} else if (buf[0] == 'H' && buf[1] == 'Y') {
		prefix = HYB_TAG;
		len = sizeof(HYB_TAG) - 1;
	} else if (buf[0] == '%' && buf[1] == 's') {
		prefix = HYB_FORMAT;
		len = sizeof(HYB_FORMAT) - 1;
	} else {
		return false;
	}

	bare = buf[0] == 'H';
	if (copy_from_kernel_nofault(buf + 2, fmt + 2, len - 2 + bare) ||
	    memcmp(buf + 2, prefix + 2, len - 2))
		return false;
	if (bare)
		return !buf[len] || buf[len] == ' ' || buf[len] == ':' ||
		       buf[len] == '\t' || buf[len] == '\n';
	if (buf[0] == '%')
		return tag && !copy_from_kernel_nofault(buf, tag, sizeof(HYB_TAG)) &&
		       !memcmp(buf, HYB_TAG, sizeof(HYB_TAG));
	return true;
}

#endif /* HYB_ZRAM_LOG_FILTER_H */
