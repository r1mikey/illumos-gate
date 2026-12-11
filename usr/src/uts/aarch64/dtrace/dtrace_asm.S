/*
 * This file and its contents are supplied under the terms of the
 * Common Development and Distribution License ("CDDL"), version 1.0.
 * You may only use this file in accordance with the terms of version
 * 1.0 of the CDDL.
 *
 * A full copy of the text of the CDDL should have accompanied this
 * source.  A copy of the CDDL is also available via the Internet at
 * http://www.illumos.org/license/CDDL.
 */

/*
 * Copyright 2026 Michael van der Westhuizen
 */

/*
 * DTrace assembly helpers for aarch64: faulting user-memory access,
 * atomic compare-and-swap, and probe-error handling. These are
 * temporary stubs that panic; the real implementations replace them.
 */

#include <sys/asm_linkage.h>
#include "assym.h"

	/*
	 * greg_t
	 * dtrace_getfp(void)
	 */
	ENTRY_NP(dtrace_getfp)
	ldr	x0, .Ldtrace_getfp_msg
	bl	panic
	SET_SIZE(dtrace_getfp)

	/*
	 * uint64_t
	 * dtrace_getvmreg(uint_t, volatile uint16_t *)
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
	ldr	x0, .Ldtrace_cas32_msg
	bl	panic
	SET_SIZE(dtrace_cas32)

	/*
	 * void *
	 * dtrace_casptr(void **, void *, void *)
	 */
	ENTRY(dtrace_casptr)
	ldr	x0, .Ldtrace_casptr_msg
	bl	panic
	SET_SIZE(dtrace_casptr)

	/*
	 * uintptr_t
	 * dtrace_caller(void)
	 */
	ENTRY(dtrace_caller)
	ldr	x0, .Ldtrace_caller_msg
	bl	panic
	SET_SIZE(dtrace_caller)

	/*
	 * void
	 * dtrace_copy(uintptr_t, uintptr_t, size_t)
	 */
	ENTRY(dtrace_copy)
	ldr	x0, .Ldtrace_copy_msg
	bl	panic
	SET_SIZE(dtrace_copy)

	/*
	 * void
	 * dtrace_copystr(uintptr_t, uintptr_t, size_t, volatile uint16_t *)
	 */
	ENTRY(dtrace_copystr)
	ldr	x0, .Ldtrace_copystr_msg
	bl	panic
	SET_SIZE(dtrace_copystr)

	/*
	 * uint32_t
	 * dtrace_fulword(uintptr_t)
	 */
	ENTRY(dtrace_fulword)
	ldr	x0, .Ldtrace_fulword_msg
	bl	panic
	SET_SIZE(dtrace_fulword)

	/*
	 * uint8_t
	 * dtrace_fuword8_nocheck(void *)
	 */
	ENTRY(dtrace_fuword8_nocheck)
	ldr	x0, .Ldtrace_fuword8_nocheck_msg
	bl	panic
	SET_SIZE(dtrace_fuword8_nocheck)

	/*
	 * uint16_t
	 * dtrace_fuword16_nocheck(void *)
	 */
	ENTRY(dtrace_fuword16_nocheck)
	ldr	x0, .Ldtrace_fuword16_nocheck_msg
	bl	panic
	SET_SIZE(dtrace_fuword16_nocheck)

	/*
	 * uint32_t
	 * dtrace_fuword32_nocheck(void *)
	 */
	ENTRY(dtrace_fuword32_nocheck)
	ldr	x0, .Ldtrace_fuword32_nocheck_msg
	bl	panic
	SET_SIZE(dtrace_fuword32_nocheck)

	/*
	 * uint64_t
	 * dtrace_fuword64_nocheck(void *)
	 */
	ENTRY(dtrace_fuword64_nocheck)
	ldr	x0, .Ldtrace_fuword64_nocheck_msg
	bl	panic
	SET_SIZE(dtrace_fuword64_nocheck)

	/*
	 * void
	 * dtrace_probe_error(void)
	 */
	ENTRY(dtrace_probe_error)
	ldr	x0, .Ldtrace_probe_error_msg
	bl	panic
	SET_SIZE(dtrace_probe_error)

	.data
.dtrace_getfp_msg:
	.asciz	"dtrace_getfp: not implemented"
.dtrace_getvmreg_msg:
	.asciz	"dtrace_getvmreg: not implemented"
.dtrace_cas32_msg:
	.asciz	"dtrace_cas32: not implemented"
.dtrace_casptr_msg:
	.asciz	"dtrace_casptr: not implemented"
.dtrace_caller_msg:
	.asciz	"dtrace_caller: not implemented"
.dtrace_copy_msg:
	.asciz	"dtrace_copy: not implemented"
.dtrace_copystr_msg:
	.asciz	"dtrace_copystr: not implemented"
.dtrace_fulword_msg:
	.asciz	"dtrace_fulword: not implemented"
.dtrace_fuword8_nocheck_msg:
	.asciz	"dtrace_fuword8_nocheck: not implemented"
.dtrace_fuword16_nocheck_msg:
	.asciz	"dtrace_fuword16_nocheck: not implemented"
.dtrace_fuword32_nocheck_msg:
	.asciz	"dtrace_fuword32_nocheck: not implemented"
.dtrace_fuword64_nocheck_msg:
	.asciz	"dtrace_fuword64_nocheck: not implemented"
.dtrace_probe_error_msg:
	.asciz	"dtrace_probe_error: not implemented"

	.text
	/*
	 * Literal pool for the stub messages. The strings live in .data,
	 * which may load more than 4GB from .text, beyond adrp's reach,
	 * so the stubs load the address from here instead. The pointers
	 * are filled in by ABS64 relocations, which have no range limit.
	 */
	.balign 8
.Ldtrace_getfp_msg:
	.xword	.dtrace_getfp_msg
.Ldtrace_getvmreg_msg:
	.xword	.dtrace_getvmreg_msg
.Ldtrace_cas32_msg:
	.xword	.dtrace_cas32_msg
.Ldtrace_casptr_msg:
	.xword	.dtrace_casptr_msg
.Ldtrace_caller_msg:
	.xword	.dtrace_caller_msg
.Ldtrace_copy_msg:
	.xword	.dtrace_copy_msg
.Ldtrace_copystr_msg:
	.xword	.dtrace_copystr_msg
.Ldtrace_fulword_msg:
	.xword	.dtrace_fulword_msg
.Ldtrace_fuword8_nocheck_msg:
	.xword	.dtrace_fuword8_nocheck_msg
.Ldtrace_fuword16_nocheck_msg:
	.xword	.dtrace_fuword16_nocheck_msg
.Ldtrace_fuword32_nocheck_msg:
	.xword	.dtrace_fuword32_nocheck_msg
.Ldtrace_fuword64_nocheck_msg:
	.xword	.dtrace_fuword64_nocheck_msg
.Ldtrace_probe_error_msg:
	.xword	.dtrace_probe_error_msg
