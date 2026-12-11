/*
 * CDDL HEADER START
 *
 * The contents of this file are subject to the terms of the
 * Common Development and Distribution License, Version 1.0 only
 * (the "License").  You may not use this file except in compliance
 * with the License.
 *
 * You can obtain a copy of the license at usr/src/OPENSOLARIS.LICENSE
 * or http://www.opensolaris.org/os/licensing.
 * See the License for the specific language governing permissions
 * and limitations under the License.
 *
 * When distributing Covered Code, include this CDDL HEADER in each
 * file and include the License file at usr/src/OPENSOLARIS.LICENSE.
 * If applicable, add the following below this CDDL HEADER, with the
 * fields enclosed by brackets "[]" replaced with your own identifying
 * information: Portions Copyright [yyyy] [name of copyright owner]
 *
 * CDDL HEADER END
 */
/*
 * Copyright 2004 Sun Microsystems, Inc.  All rights reserved.
 * Use is subject to license terms.
 */
/*
 * Copyright 2007 Sun Microsystems, Inc.  All rights reserved.
 * Use is subject to license terms.
 */
/*
 * Copyright 2019 Joyent, Inc.
 * Copyright 2026 Michael van der Westhuizen
 */

/*
 * dtrace assembly helpers for aarch64.
 *
 * Some of this is from FreeBSD: sys/cddl/dev/dtrace/aarch64/dtrace_asm.S.
 */

#include <sys/asm_linkage.h>
#include "assym.h"

	/*
	 * greg_t
	 * dtrace_getfp(void)
	 */
	ENTRY_NP(dtrace_getfp)
	mov	x0, x29
	ret
	SET_SIZE(dtrace_getfp)

	/*
	 * uint32_t
	 * dtrace_cas32(uint32_t *, uint32_t, uint32_t)
	 */
	ENTRY(dtrace_cas32)
1:	ldxr	w3, [x0]	/* load target */
	cmp	w3, w1		/* check if *target == cmp */
	bne	2f		/* no, return */
	stxr	w12, w2, [x0]	/* store new to target */
	cbnz	w12, 1b		/* try again if store did not succeed */
2:	mov	w0, w3		/* return the value loaded from target */
	ret
	SET_SIZE(dtrace_cas32)

	/*
	 * void *
	 * dtrace_casptr(void **, void *, void *)
	 */
	ENTRY(dtrace_casptr)
1:	ldxr	x3, [x0]	/* load target */
	cmp	x3, x1		/* check if *target == cmp */
	bne	2f		/* no, return */
	stxr	w12, x2, [x0]	/* store new to target */
	cbnz	w12, 1b		/* try again if store did not succeed */
2:	mov	x0, x3		/* return the value loaded from target */
	ret
	SET_SIZE(dtrace_casptr)

	/*
	 * uintptr_t
	 * dtrace_caller(int)
	 */
	ENTRY(dtrace_caller)
	mov	x0, #-1
	ret
	SET_SIZE(dtrace_caller)

	/*
	 * void
	 * dtrace_copy(uintptr_t, uintptr_t, size_t)
	 *
	 * We have one copy function for both directions (copyin, copyout).
	 * Copy direction is differentiated based on bit 55 (robust in the
	 * face of TBI and PAC), which is used to select the "normal read,
	 * unprivileged write" vs. "unprivileged read, normal write" loop.
	 */
	ENTRY(dtrace_copy)
	cbz	x2, 2f
	tbnz	x0, #55, 1f
0:	ldtrb	w3, [x0]
	add	x0, x0, #1
	strb	w3, [x1], #1
	subs	x2, x2, #1
	bne	0b
	ret
1:	ldrb	w3, [x0], #1
	sttrb	w3, [x1]
	add	x1, x1, #1
	subs	x2, x2, #1
	bne	1b
2:	ret
	SET_SIZE(dtrace_copy)

	/*
	 * void
	 * dtrace_copystr(uintptr_t, uintptr_t, size_t, volatile uint16_t *)
	 *
	 * As dtrace_copy, with NUL termination and a flags check.  The
	 * CPU_DTRACE_BADADDR flag is tested every 4K by remaining count.
	 */
	ENTRY(dtrace_copystr)
	cbz	x2, 4f
	tbnz	x0, #55, 2f
0:	ldtrb	w4, [x0]
	add	x0, x0, #1
	strb	w4, [x1], #1
	subs	x2, x2, #1
	cbz	w4, 4f
	tst	x2, #0xfff
	bne	1f
	ldrh	w5, [x3]
	tst	w5, #CPU_DTRACE_BADADDR
	bne	4f
1:	cbnz	x2, 0b
	ret
2:	ldrb	w4, [x0], #1
	sttrb	w4, [x1]
	add	x1, x1, #1
	subs	x2, x2, #1
	cbz	w4, 4f
	tst	x2, #0xfff
	bne	3f
	ldrh	w5, [x3]
	tst	w5, #CPU_DTRACE_BADADDR
	bne	4f
3:	cbnz	x2, 2b
4:	ret
	SET_SIZE(dtrace_copystr)

	/*
	 * uint32_t
	 * dtrace_fulword(uintptr_t)
	 */
	ENTRY(dtrace_fulword)
	ldtr	x0, [x0]
	ret
	SET_SIZE(dtrace_fulword)

	/*
	 * uint8_t
	 * dtrace_fuword8_nocheck(void *)
	 */
	ENTRY(dtrace_fuword8_nocheck)
	ldtrb	w0, [x0]
	ret
	SET_SIZE(dtrace_fuword8_nocheck)

	/*
	 * uint16_t
	 * dtrace_fuword16_nocheck(void *)
	 */
	ENTRY(dtrace_fuword16_nocheck)
	ldtrh	w0, [x0]
	ret
	SET_SIZE(dtrace_fuword16_nocheck)

	/*
	 * uint32_t
	 * dtrace_fuword32_nocheck(void *)
	 */
	ENTRY(dtrace_fuword32_nocheck)
	ldtr	w0, [x0]
	ret
	SET_SIZE(dtrace_fuword32_nocheck)

	/*
	 * uint64_t
	 * dtrace_fuword64_nocheck(void *)
	 */
	ENTRY(dtrace_fuword64_nocheck)
	ldtr	x0, [x0]
	ret
	SET_SIZE(dtrace_fuword64_nocheck)

	/*
	 * void
	 * dtrace_probe_error(dtrace_state_t *, dtrace_epid_t, int,
	 *     int, int, uintptr_t)
	 *
	 * Shift the six arguments up one register to make room for
	 * dtrace_probeid_error in x0, then tail-call dtrace_probe.
	 * The last argument, illval, lands in x6, where
	 * dtrace_probe's arg5 parameter receives it as the ERROR
	 * probe's fifth script argument.
	 */
	ENTRY(dtrace_probe_error)
	mov	x6, x5
	mov	x5, x4
	mov	x4, x3
	mov	x3, x2
	mov	x2, x1
	mov	x1, x0
	ldr	x0, .Ldtrace_probeid_error
	ldr	x0, [x0]
	b	dtrace_probe
	SET_SIZE(dtrace_probe_error)

	/*
	 * Literal pool for error strings.
	 */
	.balign 8
.Ldtrace_probeid_error:
	.xword	dtrace_probeid_error
