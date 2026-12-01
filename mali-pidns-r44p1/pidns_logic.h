/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MALI_PIDNS_LOGIC_H
#define MALI_PIDNS_LOGIC_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef u32 mali_u32;
typedef u64 mali_u64;
typedef s64 mali_s64;
#else
#include <stdbool.h>
#include <stdint.h>
typedef uint32_t mali_u32;
typedef uint64_t mali_u64;
typedef int64_t mali_s64;
#endif

static inline mali_s64 mali_sign_extend(mali_u64 value, unsigned int bits)
{
	mali_u64 sign = (mali_u64)1 << (bits - 1);

	return (mali_s64)(value & (sign - 1)) - (mali_s64)(value & sign);
}

static inline bool mali_decode_bl(mali_u32 insn, mali_u64 pc,
				  mali_u64 *target)
{
	if ((insn & 0xfc000000U) != 0x94000000U)
		return false;
	*target = pc + mali_sign_extend(insn & 0x03ffffffU, 26) * 4;
	return true;
}

/* Only the exact Linux 6.1 arm64 module PLT sequence is accepted. */
static inline bool mali_decode_plt(mali_u32 adrp, mali_u32 add, mali_u32 br,
				   mali_u64 pc, mali_u64 *target)
{
	mali_u64 imm;

	if ((adrp & 0x9f00001fU) != 0x90000010U ||
	    (add & 0xffc003ffU) != 0x91000210U || br != 0xd61f0200U)
		return false;
	imm = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7ffffU) << 2);
	*target = (pc & ~(mali_u64)0xfff) +
		mali_sign_extend(imm, 21) * 4096 + ((add >> 10) & 0xfff);
	return true;
}

static inline mali_u32 mali_pid_argument(mali_u32 argument, int global_tgid,
					 int virtual_tgid, bool apply)
{
	if (!apply || global_tgid <= 0 || virtual_tgid <= 0 ||
	    argument != (mali_u32)global_tgid)
		return argument;
	return (mali_u32)virtual_tgid;
}

#endif /* MALI_PIDNS_LOGIC_H */
