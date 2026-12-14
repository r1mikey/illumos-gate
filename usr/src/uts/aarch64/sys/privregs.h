/*
 * CDDL HEADER START
 *
 * The contents of this file are subject to the terms of the
 * Common Development and Distribution License (the "License").
 * You may not use this file except in compliance with the License.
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
 * Copyright 2017 Hayashi Naoyuki
 * Copyright 2026 Michael van der Westhuizen
 */

#ifndef _SYS_PRIVREGS_H
#define	_SYS_PRIVREGS_H

#include <sys/controlregs.h>
#include <sys/kdi_regs.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The gap size at trap time to allow FBT a save area for sub and stp-based
 * prologues.
 *
 * FreeBSD uses 128 (via a different technique).  Analysis of the proto area
 * yields the following coverage table based on compiled module analysis:
 *
 * +------+---------+----------+---------+
 * |  gap | covered | coverage | skipped |
 * +------+---------+----------+---------+
 * |   64 |   35560 |   58.1%  |   25622 |
 * |  128 |   52559 |   85.9%  |    8623 |
 * |  192 |   57619 |   94.2%  |    3563 |
 * |  256 |   59188 |   96.7%  |    1994 |
 * |  320 |   59887 |   97.9%  |    1295 |
 * |  384 |   60381 |   98.7%  |     801 |
 * |  448 |   60724 |   99.3%  |     458 |
 * |  512 |   60892 |   99.5%  |     290 |
 * | 1024 |   60998 |   99.7%  |     184 |
 * +------+---------+----------+---------+
 *
 * Adjusting this number upwards yields more traceable functions at the cost
 * of stack space for trap frame storage padding.
 */
#define	FBT_GAP	128

/*
 * This file describes the cpu's privileged register set, and
 * how the machine state is saved on the stack when a trap occurs.
 */

#ifndef _ASM

/*
 * This is NOT the structure to use for general purpose debugging;
 * see /proc for that.  This is NOT the structure to use to decode
 * the ucontext or grovel about in a core file; see <sys/regset.h>.
 *
 * This structure has repercussions in other parts of the system.  Note
 * especially that the KDI register sets must remain compatible with this
 * definition.
 */
struct regs {
	/*
	 * Extra frame for debuggers to follow through high level interrupts
	 * and system traps.  Set them to 0 to terminate stacktrace.
	 */
	greg_t	r_savfp;
	greg_t	r_savpc;

	greg_t	r_x0;
#define	r_r0	r_x0
	greg_t	r_x1;
#define	r_r1	r_x1
	greg_t	r_x2;
	greg_t	r_x3;
	greg_t	r_x4;
	greg_t	r_x5;
	greg_t	r_x6;
	greg_t	r_x7;
	greg_t	r_x8;
	greg_t	r_x9;
	greg_t	r_x10;
	greg_t	r_x11;
	greg_t	r_x12;
	greg_t	r_x13;
	greg_t	r_x14;
	greg_t	r_x15;
	greg_t	r_x16;
	greg_t	r_x17;
	greg_t	r_x18;
	greg_t	r_x19;
	greg_t	r_x20;
	greg_t	r_x21;
	greg_t	r_x22;
	greg_t	r_x23;
	greg_t	r_x24;
	greg_t	r_x25;
	greg_t	r_x26;
	greg_t	r_x27;
	greg_t	r_x28;
#define	r_fp	r_x29
	greg_t	r_x29;
#define	r_lr	r_x30
	greg_t	r_x30;
	greg_t	r_sp;
	greg_t	r_pc;
	greg_t	r_spsr;

	/*
	 * The following are not required for correctness in save/restore, but
	 * are essential for debugging
	 */
	greg_t r_tp;
	greg_t r_esr;
	greg_t r_far;
	greg_t r_trapno;
};

#ifdef _KERNEL
#define	lwptoregs(lwp)	((struct regs *)((lwp)->lwp_regs))
#define	USERMODE(spsr)	(((spsr) & PSR_M_MASK) == PSR_M_EL0t)

#endif /* _KERNEL */

#else	/* !_ASM */

#if defined(_MACHDEP)

#define	__SAVE_REGS_EL0				\
	sub	sp, sp, #REG_FRAME;		\
	stp	x0, x1, [sp, #REGOFF_X0];	\
	stp	x2, x3, [sp, #REGOFF_X2];	\
	stp	x4, x5, [sp, #REGOFF_X4];	\
	stp	x6, x7, [sp, #REGOFF_X6];	\
	stp	x8, x9, [sp, #REGOFF_X8];	\
	stp	x10, x11, [sp, #REGOFF_X10];	\
	stp	x12, x13, [sp, #REGOFF_X12];	\
	stp	x14, x15, [sp, #REGOFF_X14];	\
	stp	x16, x17, [sp, #REGOFF_X16];	\
	stp	x18, x19, [sp, #REGOFF_X18];	\
	stp	x20, x21, [sp, #REGOFF_X20];	\
	stp	x22, x23, [sp, #REGOFF_X22];	\
	stp	x24, x25, [sp, #REGOFF_X24];	\
	stp	x26, x27, [sp, #REGOFF_X26];	\
	stp	x28, x29, [sp, #REGOFF_X28];	\
	mrs	x16, sp_el0;			\
	stp	x30, x16, [sp, #REGOFF_X30];	\
	mrs	x17, elr_el1;			\
	mrs	x18, spsr_el1;			\
	stp	x17, x18, [sp, #REGOFF_PC];	\
	stp	fp, x17, [sp, #REGOFF_SAVFP];

#define	__SAVE_REGS_EL1				\
	sub	sp, sp, #(REG_FRAME + FBT_GAP);	\
	stp	x0, x1, [sp, #REGOFF_X0];	\
	stp	x2, x3, [sp, #REGOFF_X2];	\
	stp	x4, x5, [sp, #REGOFF_X4];	\
	stp	x6, x7, [sp, #REGOFF_X6];	\
	stp	x8, x9, [sp, #REGOFF_X8];	\
	stp	x10, x11, [sp, #REGOFF_X10];	\
	stp	x12, x13, [sp, #REGOFF_X12];	\
	stp	x14, x15, [sp, #REGOFF_X14];	\
	stp	x16, x17, [sp, #REGOFF_X16];	\
	stp	x18, x19, [sp, #REGOFF_X18];	\
	stp	x20, x21, [sp, #REGOFF_X20];	\
	stp	x22, x23, [sp, #REGOFF_X22];	\
	stp	x24, x25, [sp, #REGOFF_X24];	\
	stp	x26, x27, [sp, #REGOFF_X26];	\
	stp	x28, x29, [sp, #REGOFF_X28];	\
	add	x16, sp, #(REG_FRAME + FBT_GAP);\
	stp	x30, x16, [sp, #REGOFF_X30];	\
	mrs	x17, elr_el1;			\
	mrs	x18, spsr_el1;			\
	stp	x17, x18, [sp, #REGOFF_PC];	\
	stp	fp, x17, [sp, #REGOFF_SAVFP];	\
	mrs	x17, tpidr_el1;			\
	mrs	x18, esr_el1;			\
	stp	x17, x18, [sp, #REGOFF_TP];	\
	mrs	x17, far_el1;			\
	lsr	w18, w18, #ESR_EC_SHIFT;	\
	stp	x17, x18, [sp, #REGOFF_FAR];

#define	__SAVE_FRAME		\
	mrs	x17, elr_el1;	\
	stp	fp, x17, [sp, #REGOFF_SAVFP];

#define	__TERMINATE_FRAME	\
	stp	xzr, xzr, [sp, #REGOFF_SAVFP];

#define	__RESTORE_REGS_EL0			\
	ldp	x17, x18, [sp, #REGOFF_PC];	\
	msr	elr_el1, x17;			\
	msr	spsr_el1, x18;			\
	ldp	x30, x16, [sp, #REGOFF_X30];	\
	msr	sp_el0, x16;			\
	ldp	x0, x1, [sp, #REGOFF_X0];	\
	ldp	x2, x3, [sp, #REGOFF_X2];	\
	ldp	x4, x5, [sp, #REGOFF_X4];	\
	ldp	x6, x7, [sp, #REGOFF_X6];	\
	ldp	x8, x9, [sp, #REGOFF_X8];	\
	ldp	x10, x11, [sp, #REGOFF_X10];	\
	ldp	x12, x13, [sp, #REGOFF_X12];	\
	ldp	x14, x15, [sp, #REGOFF_X14];	\
	ldp	x16, x17, [sp, #REGOFF_X16];	\
	ldp	x18, x19, [sp, #REGOFF_X18];	\
	ldp	x20, x21, [sp, #REGOFF_X20];	\
	ldp	x22, x23, [sp, #REGOFF_X22];	\
	ldp	x24, x25, [sp, #REGOFF_X24];	\
	ldp	x26, x27, [sp, #REGOFF_X26];	\
	ldp	x28, x29, [sp, #REGOFF_X28];	\
	add	sp, sp, #REG_FRAME

#define	__RESTORE_REGS_EL1			\
	ldp	x17, x18, [sp, #REGOFF_PC];	\
	msr	elr_el1, x17;			\
	msr	spsr_el1, x18;			\
	ldp	x30, xzr, [sp, #REGOFF_X30];	\
	ldp	x0, x1, [sp, #REGOFF_X0];	\
	ldp	x2, x3, [sp, #REGOFF_X2];	\
	ldp	x4, x5, [sp, #REGOFF_X4];	\
	ldp	x6, x7, [sp, #REGOFF_X6];	\
	ldp	x8, x9, [sp, #REGOFF_X8];	\
	ldp	x10, x11, [sp, #REGOFF_X10];	\
	ldp	x12, x13, [sp, #REGOFF_X12];	\
	ldp	x14, x15, [sp, #REGOFF_X14];	\
	ldp	x18, x19, [sp, #REGOFF_X18];	\
	ldp	x20, x21, [sp, #REGOFF_X20];	\
	ldp	x22, x23, [sp, #REGOFF_X22];	\
	ldp	x24, x25, [sp, #REGOFF_X24];	\
	ldp	x26, x27, [sp, #REGOFF_X26];	\
	ldp	x28, x29, [sp, #REGOFF_X28];	\
	mov	x16, sp;			\
	ldr	x17, [sp, #REGOFF_SP];		\
	mov	sp, x17;			\
	ldp	x16, x17, [x16, #REGOFF_X16]

/*
 * dtrace trap pre-dispatch - shared by EL0 and EL1 sync handlers.
 *
 * This code is the core dtrace trap handling glue.  It executes when a
 * synchronous exception arrives, after the trap frame has been saved, and
 * decides whether to do dtrace processing, how to do that processing, or
 * whether to call the C trap handler.
 *
 * The outer conditions are driven by looking at the exception class in the
 * syndrome register.
 *
 * If this is a software breakpoint:
 *   If it came from user mode:
 *     A user breakpoint is never a dtrace probe, so hand off to the normal
 *     C trap handler, which will go on to deliver a SIGTRAP.
 *   Else if the breakpoint number is not the dtrace probe number:
 *     It belongs to somebody else (maybe the kernel debugger), hand it to
 *     the normal C trap handler.
 *   Else:
 *     This is a dtrace probe hit.  Call the dtrace invalid-op handler.
 *     If it says "return":
 *       Resume execution at the saved link register (as if the probed
 *       function had returned).
 *     Else if it says "skip":
 *       Resume execution at the instruction after the breakpoint.
 *     Else:
 *       It was not ours after all.  Hand it to the normal C trap handler.
 * Else (this is some other fault):
 *   If dtrace is not currently doing a no-fault access:
 *     This has nothing to do with dtrace, hand it to the normal C trap
 *     handler.
 *   Else if the fault came from user mode:
 *     The flags must be corrupt, as dtrace no-fault accesses only happen
 *     in the kernel.  Panic.
 *   Else if this is a data abort or an instruction abort:
 *     dtrace touched a bad address.  Record the faulting address, mark the
 *     access as failed and resume execution at the next instruction.  If
 *     the faulting address was invalid, record it as -1.
 *   Else if this is an illegal state or a trapped system register access:
 *     dtrace executed something it should not have.  Mark the access
 *     as failed with an illegal-operation error and resume at the next
 *     instruction.
 *   Else:
 *     A fault happened that a probe should not be able to induce.  Something
 *     is very wrong, so panic.
 *
 * Resuming after a handled dtrace trap restores the saved registers and
 * returns directly, bypassing the normal return-to-user path.  This means
 * that a trace trap is not a preemption point.
 *
 * Prior to the C trap handler being called, its arguments are reloaded
 * from the saved frame, ensuring that pre-dispatch cannot corrupt them.
 */
#define	DTRACE_PRE_DISPATCH(el1)				\
	/* EC from ESR */					\
	mrs	x9, esr_el1;					\
	lsr	w10, w9, #ESR_EC_SHIFT;				\
	and	w11, w9, #ESR_ISS_MASK;				\
								\
	cmp	w10, #T_SOFTWARE_BREAKPOINT;			\
	b.eq	1f;						\
								\
	/* Fault path: NOFAULT check first, then EC */		\
	mrs	x12, tpidr_el1;					\
	ldr	x12, [x12, #T_CPU];				\
	ldr	w13, [x12, #CPU_ID];				\
	ldr	x14, = cpu_core;				\
	mov	x15, #CPU_CORE_SIZE;				\
	mul	x13, x13, x15;					\
	add	x14, x14, x13;					\
	ldrh	w15, [x14, #CPUC_DTRACE_FLAGS];			\
	tst	w15, #CPU_DTRACE_NOFAULT;			\
	b.eq	9f;						\
								\
	/* NOFAULT set: must be a kernel trap */		\
	ldr	x16, [sp, #REGOFF_SPSR];			\
	and	x16, x16, #PSR_M_MASK;				\
	cbz	x16, .Ldtrace_badflags;				\
								\
	cmp	w10, #T_NV2_DATA_ABORT;				\
	b.eq	2f;						\
	cmp	w10, #T_INSTRUCTION_ABORT_EL;			\
	b.eq	2f;						\
	cmp	w10, #T_ILLEGAL_STATE;				\
	b.eq	3f;						\
	cmp	w10, #T_SYSTEM_REGISTER;			\
	b.eq	3f;						\
	/* Anything else under NOFAULT: panic */		\
	b	.Ldtrace_badtrap;				\
								\
2:	/* data / instruction abort -> BADADDR */		\
	/* FNV is ISS bit 10 for both; if set, FAR is */	\
	/* not valid and illval is -1 */			\
	tst	w11, #(1 << 10);				\
	b.ne	10f;						\
	ldr	x16, [sp, #REGOFF_FAR];				\
	b	11f;						\
10:	mov	x16, #-1;					\
11:	/* set CPU_DTRACE_BADADDR in cpu_core flags */		\
	ldrh	w17, [x14, #CPUC_DTRACE_FLAGS];			\
	orr	w17, w17, #CPU_DTRACE_BADADDR;			\
	strh	w17, [x14, #CPUC_DTRACE_FLAGS];			\
	str	x16, [x14, #CPUC_DTRACE_ILLVAL];		\
	/* advance pc to the next instruction */		\
	ldr	x16, [sp, #REGOFF_PC];				\
	add	x16, x16, #4;					\
	str	x16, [sp, #REGOFF_PC];				\
	b	8f;						\
								\
3:	/* illegal state / system register -> ILLOP */		\
	ldrh	w17, [x14, #CPUC_DTRACE_FLAGS];			\
	orr	w17, w17, #CPU_DTRACE_ILLOP;			\
	strh	w17, [x14, #CPUC_DTRACE_FLAGS];			\
	ldr	x16, [sp, #REGOFF_PC];				\
	add	x16, x16, #4;					\
	str	x16, [sp, #REGOFF_PC];				\
	b	8f;						\
								\
1:	/* BRK path, no NOFAULT check */			\
	/* kernel only: BRK from EL0 falls through to C trap */	\
	ldr	x16, [sp, #REGOFF_SPSR];			\
	and	x16, x16, #PSR_M_MASK;				\
	cbz	x16, 9f;					\
	/* ISS is the BRK immediate, 0x11 is a probe */		\
	/* comment field is ISS[15:0] */			\
	and	w12, w11, #ISS_BREAKPOINT_COMMENT_MASK;		\
	cmp	w12, #0x11;					\
	b.ne	9f;						\
	/* dtrace BRK -> invop - EL1-only */			\
	.if el1;						\
	ldr	x0, [sp, #REGOFF_PC];				\
	mov	x1, sp;						\
	ldr	x2, [sp, #REGOFF_X0];				\
	mov	x29, sp;					\
	bl	dtrace_invop;					\
ALTENTRY(dtrace_invop_callsite)					\
	cmp	w0, #DTRACE_INVOP_RET;				\
	b.eq	4f;						\
	cmp	w0, #DTRACE_INVOP_NOP;				\
	b.eq	5f;						\
	/* 0 or any other code falls through to C trap */	\
	b	9f;						\
	.endif;							\
								\
4:	/* RET: r_pc <- saved r_x30 */				\
	ldr	x16, [sp, #REGOFF_X30];				\
	str	x16, [sp, #REGOFF_PC];				\
	b	8f;						\
								\
5:	/* NOP: r_pc <- r_pc + 4 */				\
	ldr	x16, [sp, #REGOFF_PC];				\
	add	x16, x16, #4;					\
	str	x16, [sp, #REGOFF_PC];				\
	b	8f;						\
								\
8:	/* handled: get back to the probed function */		\
	__RESTORE_REGS_EL1;					\
	eret;							\
								\
9:	/* fall through to C trap */				\
	ldr	w0, [sp, #REGOFF_TRAPNO];			\
	ldr	x1, [sp, #REGOFF_ESR];				\
	ldr	x2, [sp, #REGOFF_FAR];				\
	mov	x3, sp;						\
	mov	x29, sp;					\
	bl	trap

#endif	/* _MACHDEP */

#endif	/* !_ASM */

#ifdef __cplusplus
}
#endif

#endif	/* _SYS_PRIVREGS_H */
