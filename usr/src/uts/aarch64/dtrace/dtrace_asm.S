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
 */
/*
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
	 * uint64_t
	 * dtrace_getvmreg(uint_t, volatile uint16_t *)
	 *
	 * Implemented in C in dtrace_isa.c (Step 3), like SPARC;
	 * this stub panics until then.
	 */
	ENTRY_NP(dtrace_getvmreg)
	ldr	x0, .Ldtrace_getvmreg_msg
	bl	panic
	SET_SIZE(dtrace_getvmreg)

	/*
	 * uint32_t
	 * dtrace_cas32(uint32_t *, uint32_t, uint32_t)
	 */
	ENTRY(dtrace_cas32)
1:	ldxr	w3, [x0]	/* Load target */
	cmp	w3, w1		/* Check if *target == cmp */
	bne	2f		/* No, return */
	stxr	w12, w2, [x0]	/* Store new to target */
	cbnz	w12, 1b		/* Try again if store did not succeed */
2:	mov	w0, w3		/* Return the value loaded from target */
	ret
	SET_SIZE(dtrace_cas32)

	/*
	 * void *
	 * dtrace_casptr(void **, void *, void *)
	 */
	ENTRY(dtrace_casptr)
1:	ldxr	x3, [x0]	/* Load target */
	cmp	x3, x1		/* Check if *target == cmp */
	bne	2f		/* No, return */
	stxr	w12, x2, [x0]	/* Store new to target */
	cbnz	w12, 1b		/* Try again if store did not succeed */
2:	mov	x0, x3		/* Return the value loaded from target */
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
	 * One function, both directions: copyin calls it as
	 * dtrace_copy(uaddr, kaddr, size), copyout as
	 * dtrace_copy(kaddr, uaddr, size). Dispatch once on bit
	 * 63 of the source: set means a kernel source, so the
	 * copyout loop (plain load, STTRB store); clear means a
	 * user source, so the copyin loop (LDTRB load, plain
	 * store). LDTRB cannot read a kernel address and STTRB
	 * cannot write one, so one unconditional loop would be
	 * wrong for one direction.
	 */
	ENTRY(dtrace_copy)
	cbz	x2, 2f
	tbnz	x0, #63, 1f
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
	 * As dtrace_copy, with NUL termination and a flags check:
	 * the CPU_DTRACE_BADADDR flag is tested every 4K by
	 * remaining count, as on x86.
	 */
	ENTRY(dtrace_copystr)
	cbz	x2, 4f
	tbnz	x0, #63, 2f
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
	 * Shift the six arguments to x1-x6 and call dtrace_probe
	 * with dtrace_probeid_error in x0. The seventh value,
	 * illval, goes in x6: on x86 it is passed on the stack
	 * because x86 has only six argument registers, and
	 * dtrace_probe takes six arguments, so it is not consumed
	 * either way; x6 is where the seventh argument lives on
	 * aarch64. No stack use; sp stays 16-byte aligned.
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

	.data
.dtrace_getvmreg_msg:
	.asciz	"dtrace_getvmreg: not implemented"

	.text
	/*
	 * Literal pool. The getvmreg message lives in .data and
	 * dtrace_probeid_error lives in genunix, both possibly
	 * more than 4GB from .text, beyond adrp's reach, so they
	 * are loaded from here instead. The pointers are filled
	 * in by ABS64 relocations, which have no range limit.
	 */
	.balign 8
.Ldtrace_getvmreg_msg:
	.xword	.dtrace_getvmreg_msg
.Ldtrace_probeid_error:
	.xword	dtrace_probeid_error
