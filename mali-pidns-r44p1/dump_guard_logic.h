/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MALI_DUMP_GUARD_LOGIC_H
#define MALI_DUMP_GUARD_LOGIC_H

#include "pidns_logic.h"

static inline bool mali_dump_entry_supported(mali_u32 first, mali_u32 next)
{
	mali_u32 imm;

	/* At offset zero, before PAC signing or a dynamic-SCS push executes. */
	if (first != 0xd503233fU && first != 0xf800865eU)
		return false;
	/* SUB SP, SP, #positive aligned imm12 (no shifted immediate). */
	if ((next & 0xffc003ffU) == 0xd10003ffU) {
		imm = (next >> 10) & 0xfff;
		return imm && !(imm & 15);
	}
	/* STP X29, X30, [SP, #negative aligned imm7*8]! */
	if ((next & 0xffc07fffU) == 0xa9807bfdU) {
		imm = (next >> 15) & 0x7f;
		return (imm & 0x40) && !(imm & 1);
	}
	return false;
}

static inline bool mali_dump_guard_redirect(mali_u64 file, bool enabled,
					    bool exclusive, mali_u64 entry,
					    mali_u64 lr, mali_u64 *result,
					    mali_u64 *pc)
{
	if (!enabled || file || !exclusive || *pc != entry || lr == entry ||
	    (lr >> 56) != 0xff || (lr & 3))
		return false;
	*result = 0;
	*pc = lr;
	return true;
}

#endif /* MALI_DUMP_GUARD_LOGIC_H */
