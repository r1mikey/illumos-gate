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
 * Copyright 2007 Sun Microsystems, Inc.  All rights reserved.
 * Use is subject to license terms.
 */

/*
 * Copyright (c) 2013, 2014 by Delphix. All rights reserved.
 * Copyright (c) 2017 Joyent, Inc.
 * Copyright 2026 Michael van der Westhuizen
 */

#include <sys/dtrace_impl.h>
#include <sys/stack.h>
#include <sys/frame.h>
#include <sys/cmn_err.h>
#include <sys/privregs.h>
#include <sys/sysmacros.h>
#include <sys/ucontext.h>
#include <sys/byteorder.h>
#include <sys/controlregs.h>
#include <vm/as.h>
#include <vm/hat.h>

extern uintptr_t kernelbase;

int	dtrace_ustackdepth_max = 2048;

void
dtrace_getpcstack(pc_t *pcstack, int pcstack_limit, int aframes,
    uint32_t *intrpc)
{
	struct frame *fp = (struct frame *)dtrace_getfp();
	struct frame *nextfp, *minfp, *stacktop;
	int depth = 0;
	int on_intr, last = 0;
	uintptr_t pc;
	uintptr_t caller = CPU->cpu_dtrace_caller;

	if ((on_intr = CPU_ON_INTR(CPU)) != 0) {
		stacktop = (struct frame *)(CPU->cpu_intr_stack + SA(MINFRAME));
	} else {
		stacktop = (struct frame *)curthread->t_stk;
	}

	minfp = fp;

	aframes++;

	if (intrpc != NULL && depth < pcstack_limit) {
		pcstack[depth++] = (pc_t)intrpc;
	}

	while (depth < pcstack_limit) {
		nextfp = (struct frame *)fp->fr_savfp;
		pc = fp->fr_savpc;

		if (nextfp <= minfp || nextfp >= stacktop) {
			if (on_intr) {
				/*
				 * Hop from interrupt stack to thread stack.
				 */
				stacktop = (struct frame *)curthread->t_stk;
				minfp = (struct frame *)curthread->t_stkbase;
				on_intr = 0;
				continue;
			}

			/*
			 * This is the last frame we can process.
			 */
			last = 1;
		}

		if (aframes > 0) {
			if (--aframes == 0 && caller != 0) {
				/*
				 * We've just run out of artificial frames
				 * and we have a valid caller.
				 */
				ASSERT(depth < pcstack_limit);
				pcstack[depth++] = (pc_t)caller;
				caller = 0;
			}
		} else {
			if (depth < pcstack_limit) {
				pcstack[depth++] = (pc_t)pc;
			}
		}

		if (last) {
			while (depth < pcstack_limit) {
				pcstack[depth++] = 0;
			}

			return;
		}

		fp = nextfp;
		minfp = fp;
	}
}

static int
dtrace_getustack_common(uint64_t *pcstack, int pcstack_limit, uintptr_t pc,
    uintptr_t sp)
{
	klwp_t *lwp = ttolwp(curthread);
	uintptr_t oldcontext = lwp->lwp_oldcontext;
	uintptr_t oldsp;
	volatile uint16_t *flags =
	    (volatile uint16_t *)&cpu_core[CPU->cpu_id].cpuc_dtrace_flags;
	int ret = 0;

	ASSERT(pcstack == NULL || pcstack_limit > 0);
	ASSERT(dtrace_ustackdepth_max > 0);

	while (pc != 0) {
		struct frame *fr;
		uintptr_t savpc;
		uintptr_t savfp;

		/*
		 * We limit the number of times we can go around this
		 * loop to account for a circular stack.
		 */
		if (ret++ >= dtrace_ustackdepth_max) {
			*flags |= CPU_DTRACE_BADSTACK;
			cpu_core[CPU->cpu_id].cpuc_dtrace_illval = sp;
			break;
		}

		if (pcstack != NULL) {
			*pcstack++ = (uint64_t)pc;
			pcstack_limit--;

			if (pcstack_limit <= 0) {
				break;
			}
		}

		if (sp == 0) {
			break;
		}

		oldsp = sp;

		/*
		 * Read the frame at sp. If its saved pc is -1, this is
		 * the sigacthandler frame: the signal information is in
		 * the fake frame its saved fp points to, and the walk
		 * continues from the registers in the ucontext (see
		 * sendsig()). A normal frame never has a saved pc of
		 * -1; only the signal handler is entered with lr set
		 * to -1, which its prologue saves as the frame's pc.
		 */
		fr = (struct frame *)sp;
		savpc = dtrace_fulword(&fr->fr_savpc);
		savfp = dtrace_fulword(&fr->fr_savfp);

		if (savpc == (uintptr_t)-1) {
			ucontext_t *ucp;
			greg_t *gregs;

			if (oldcontext == 0) {
				*flags |= CPU_DTRACE_BADSTACK;
				cpu_core[CPU->cpu_id].cpuc_dtrace_illval = sp;
				break;
			}

			ucp = (ucontext_t *)oldcontext;
			gregs = ucp->uc_mcontext.gregs;

			sp = dtrace_fulword(&gregs[REG_FP]);
			pc = dtrace_fulword(&gregs[REG_PC]);

			oldcontext = dtrace_fulword(&ucp->uc_link);
		} else {
			pc = savpc;
			sp = savfp;
		}

		if (sp == oldsp) {
			*flags |= CPU_DTRACE_BADSTACK;
			cpu_core[CPU->cpu_id].cpuc_dtrace_illval = sp;
			break;
		}

		/*
		 * XXXARM: This is from x86, and exists to deal with broken
		 * Java stacks there - do we even need this (assuming we port
		 * Java).
		 */
		if (*flags & CPU_DTRACE_FAULT) {
			*flags &= ~CPU_DTRACE_FAULT;
			break;
		}
	}

	return (ret);
}

void
dtrace_getupcstack(uint64_t *pcstack, int pcstack_limit)
{
	klwp_t *lwp = ttolwp(curthread);
	proc_t *p = curproc;
	struct regs *rp;
	uintptr_t pc, sp;
	int n;

	ASSERT(DTRACE_CPUFLAG_ISSET(CPU_DTRACE_NOFAULT));

	if (DTRACE_CPUFLAG_ISSET(CPU_DTRACE_FAULT)) {
		return;
	}

	if (pcstack_limit <= 0) {
		return;
	}

	/*
	 * If there's no user context we still need to zero the stack.
	 */
	if (lwp == NULL || p == NULL || (rp = lwp->lwp_regs) == NULL) {
		goto zero;
	}

	*pcstack++ = (uint64_t)p->p_pid;
	pcstack_limit--;

	if (pcstack_limit <= 0) {
		return;
	}

	pc = rp->r_pc;
	sp = rp->r_fp;

	if (DTRACE_CPUFLAG_ISSET(CPU_DTRACE_ENTRY)) {
		/*
		 * Syscall entry probe. The user pc is in the libc
		 * stub, which has not built a frame, and the saved
		 * frame pointer still points at the caller's frame.
		 *
		 * Emit the stub pc as the top of stack, then continue
		 * the walk from the caller, whose return address is
		 * in the saved link register.
		 */
		*pcstack++ = (uint64_t)pc;
		pcstack_limit--;

		if (pcstack_limit <= 0) {
			return;
		}

		pc = rp->r_x30;
	}

	n = dtrace_getustack_common(pcstack, pcstack_limit, pc, sp);
	ASSERT(n >= 0);
	ASSERT(n <= pcstack_limit);

	pcstack += n;
	pcstack_limit -= n;

zero:
	while (pcstack_limit-- > 0) {
		*pcstack++ = 0;
	}
}

int
dtrace_getustackdepth(void)
{
	klwp_t *lwp = ttolwp(curthread);
	proc_t *p = curproc;
	struct regs *rp;
	uintptr_t pc, sp;
	int n = 0;

	if (lwp == NULL || p == NULL || (rp = lwp->lwp_regs) == NULL) {
		return (0);
	}

	if (DTRACE_CPUFLAG_ISSET(CPU_DTRACE_FAULT)) {
		return (-1);
	}

	pc = rp->r_pc;
	sp = rp->r_fp;

	if (DTRACE_CPUFLAG_ISSET(CPU_DTRACE_ENTRY)) {
		n++;
		pc = rp->r_x30;
	}

	n += dtrace_getustack_common(NULL, 0, pc, sp);
	return (n);
}

void
dtrace_getufpstack(uint64_t *pcstack, uint64_t *fpstack, int pcstack_limit)
{
	klwp_t *lwp = ttolwp(curthread);
	proc_t *p = curproc;
	struct regs *rp;
	uintptr_t pc, sp, oldcontext;
	volatile uint16_t *flags =
	    (volatile uint16_t *)&cpu_core[CPU->cpu_id].cpuc_dtrace_flags;

	if (*flags & CPU_DTRACE_FAULT) {
		return;
	}

	if (pcstack_limit <= 0) {
		return;
	}

	/*
	 * If there's no user context we still need to zero the stack.
	 */
	if (lwp == NULL || p == NULL || (rp = lwp->lwp_regs) == NULL) {
		goto zero;
	}

	*pcstack++ = (uint64_t)p->p_pid;
	pcstack_limit--;

	if (pcstack_limit <= 0) {
		return;
	}

	pc = rp->r_pc;
	sp = rp->r_fp;
	oldcontext = lwp->lwp_oldcontext;

	if (DTRACE_CPUFLAG_ISSET(CPU_DTRACE_ENTRY)) {
		*pcstack++ = (uint64_t)pc;
		*fpstack++ = 0;
		pcstack_limit--;

		if (pcstack_limit <= 0) {
			return;
		}

		pc = rp->r_x30;
	}

	while (pc != 0) {
		struct frame *fr;
		uintptr_t savpc;
		uintptr_t savfp;

		*pcstack++ = (uint64_t)pc;
		*fpstack++ = sp;
		pcstack_limit--;

		if (pcstack_limit <= 0) {
			break;
		}

		if (sp == 0) {
			break;
		}

		/*
		 * As in dtrace_getustack_common: a saved pc of -1 marks
		 * the sigacthandler frame, and the walk continues from
		 * the registers in the ucontext (see sendsig()).
		 */
		fr = (struct frame *)sp;
		savpc = dtrace_fulword(&fr->fr_savpc);
		savfp = dtrace_fulword(&fr->fr_savfp);

		if (savpc == (uintptr_t)-1) {
			ucontext_t *ucp;
			greg_t *gregs;

			if (oldcontext == 0) {
				*flags |= CPU_DTRACE_BADSTACK;
				cpu_core[CPU->cpu_id].cpuc_dtrace_illval = sp;
				break;
			}

			ucp = (ucontext_t *)oldcontext;
			gregs = ucp->uc_mcontext.gregs;

			sp = dtrace_fulword(&gregs[REG_FP]);
			pc = dtrace_fulword(&gregs[REG_PC]);

			oldcontext = dtrace_fulword(&ucp->uc_link);
		} else {
			pc = savpc;
			sp = savfp;
		}

		/*
		 * XXXARM: This is from x86, and exists to deal with broken
		 * Java stacks there - do we even need this (assuming we port
		 * Java).
		 */
		if (*flags & CPU_DTRACE_FAULT) {
			*flags &= ~CPU_DTRACE_FAULT;
			break;
		}
	}

zero:
	while (pcstack_limit-- > 0) {
		*pcstack++ = 0;
	}
}

uint64_t
dtrace_getarg(int arg, int aframes)
{
	uintptr_t val;
	struct frame *fp = (struct frame *)dtrace_getfp();
	uintptr_t *stack;
	int i;
	static const int inreg = 7;

	for (i = 1; i <= aframes; i++) {
		fp = (struct frame *)(fp->fr_savfp);

		if (fp->fr_savpc == (pc_t)dtrace_invop_callsite) {
			/*
			 * We came through a trap to get into
			 * dtrace_probe. The trap entry saved the
			 * interrupted registers in a struct regs, and
			 * the sync handler set the frame pointer to
			 * that struct regs before calling trap, so
			 * trap's saved frame pointer is the struct
			 * regs. If the argument that we're seeking is
			 * passed in registers, we can just load it
			 * directly.  If it is passed on the stack, we'll
			 * pull the true stack pointer out of the saved
			 * registers.
			 */
			struct regs *rp = (struct regs *)fp->fr_savfp;

			if (arg <= inreg) {
				stack = (uintptr_t *)&rp->r_x0;
			} else {
				stack = (uintptr_t *)(rp->r_sp);
				arg -= (inreg + 1);
			}

			goto load;
		}

	}

	/*
	 * We know that we did not come through a trap to get into
	 * dtrace_probe - the provider simply called dtrace_probe
	 * directly.  As this is the case, we need to shift the argument
	 * that we're looking for.  The probe ID is the first argument to
	 * dtrace_probe, so the argument n will actually be found where
	 * one would expect to find argument (n + 1).
	 */
	arg++;

	if (arg <= inreg) {
		/*
		 * This shouldn't happen.  If the argument is passed in a
		 * register then it should have been, well, passed in a
		 * register...
		 */
		DTRACE_CPUFLAG_SET(CPU_DTRACE_ILLOP);
		return (0);
	}

	arg -= (inreg + 1);
	stack = (uintptr_t *)&fp[1];

load:
	DTRACE_CPUFLAG_SET(CPU_DTRACE_NOFAULT);
	val = stack[arg];
	DTRACE_CPUFLAG_CLEAR(CPU_DTRACE_NOFAULT);

	return (val);
}

int
dtrace_getstackdepth(int aframes)
{
	struct frame *fp = (struct frame *)dtrace_getfp();
	struct frame *nextfp, *minfp, *stacktop;
	int depth = 0;
	int on_intr;

	if ((on_intr = CPU_ON_INTR(CPU)) != 0) {
		stacktop = (struct frame *)(CPU->cpu_intr_stack + SA(MINFRAME));
	} else {
		stacktop = (struct frame *)curthread->t_stk;
	}

	minfp = fp;

	aframes++;

	for (;;) {
		depth++;

		nextfp = (struct frame *)fp->fr_savfp;

		if (nextfp <= minfp || nextfp >= stacktop) {
			if (on_intr) {
				/*
				 * Hop from interrupt stack to thread stack.
				 */
				stacktop = (struct frame *)curthread->t_stk;
				minfp = (struct frame *)curthread->t_stkbase;
				on_intr = 0;
				continue;
			}
			break;
		}

		fp = nextfp;
		minfp = fp;
	}

	if (depth <= aframes) {
		return (0);
	}

	return (depth - aframes);
}

ulong_t
dtrace_getreg(struct regs *rp, uint_t reg)
{
	switch (reg) {
	case REG_X0:
		return (rp->r_x0);
	case REG_X1:
		return (rp->r_x1);
	case REG_X2:
		return (rp->r_x2);
	case REG_X3:
		return (rp->r_x3);
	case REG_X4:
		return (rp->r_x4);
	case REG_X5:
		return (rp->r_x5);
	case REG_X6:
		return (rp->r_x6);
	case REG_X7:
		return (rp->r_x7);
	case REG_X8:
		return (rp->r_x8);
	case REG_X9:
		return (rp->r_x9);
	case REG_X10:
		return (rp->r_x10);
	case REG_X11:
		return (rp->r_x11);
	case REG_X12:
		return (rp->r_x12);
	case REG_X13:
		return (rp->r_x13);
	case REG_X14:
		return (rp->r_x14);
	case REG_X15:
		return (rp->r_x15);
	case REG_X16:
		return (rp->r_x16);
	case REG_X17:
		return (rp->r_x17);
	case REG_X18:
		return (rp->r_x18);
	case REG_X19:
		return (rp->r_x19);
	case REG_X20:
		return (rp->r_x20);
	case REG_X21:
		return (rp->r_x21);
	case REG_X22:
		return (rp->r_x22);
	case REG_X23:
		return (rp->r_x23);
	case REG_X24:
		return (rp->r_x24);
	case REG_X25:
		return (rp->r_x25);
	case REG_X26:
		return (rp->r_x26);
	case REG_X27:
		return (rp->r_x27);
	case REG_X28:
		return (rp->r_x28);
	case REG_X29:
		return (rp->r_x29);
	case REG_X30:
		return (rp->r_x30);
	case REG_SP:
		return (rp->r_sp);
	case REG_PC:
		return (rp->r_pc);
	case REG_SPSR:
		return (rp->r_spsr);
	case REG_TP:
		return (rp->r_tp);
	default:
		DTRACE_CPUFLAG_SET(CPU_DTRACE_ILLOP);
		return (0);
	}
}

void
dtrace_setreg(struct regs *rp, uint_t reg, ulong_t val)
{
	switch (reg) {
	case REG_X0:
		rp->r_x0 = val;
		break;
	case REG_X1:
		rp->r_x1 = val;
		break;
	case REG_X2:
		rp->r_x2 = val;
		break;
	case REG_X3:
		rp->r_x3 = val;
		break;
	case REG_X4:
		rp->r_x4 = val;
		break;
	case REG_X5:
		rp->r_x5 = val;
		break;
	case REG_X6:
		rp->r_x6 = val;
		break;
	case REG_X7:
		rp->r_x7 = val;
		break;
	case REG_X8:
		rp->r_x8 = val;
		break;
	case REG_X9:
		rp->r_x9 = val;
		break;
	case REG_X10:
		rp->r_x10 = val;
		break;
	case REG_X11:
		rp->r_x11 = val;
		break;
	case REG_X12:
		rp->r_x12 = val;
		break;
	case REG_X13:
		rp->r_x13 = val;
		break;
	case REG_X14:
		rp->r_x14 = val;
		break;
	case REG_X15:
		rp->r_x15 = val;
		break;
	case REG_X16:
		rp->r_x16 = val;
		break;
	case REG_X17:
		rp->r_x17 = val;
		break;
	case REG_X18:
		rp->r_x18 = val;
		break;
	case REG_X19:
		rp->r_x19 = val;
		break;
	case REG_X20:
		rp->r_x20 = val;
		break;
	case REG_X21:
		rp->r_x21 = val;
		break;
	case REG_X22:
		rp->r_x22 = val;
		break;
	case REG_X23:
		rp->r_x23 = val;
		break;
	case REG_X24:
		rp->r_x24 = val;
		break;
	case REG_X25:
		rp->r_x25 = val;
		break;
	case REG_X26:
		rp->r_x26 = val;
		break;
	case REG_X27:
		rp->r_x27 = val;
		break;
	case REG_X28:
		rp->r_x28 = val;
		break;
	case REG_X29:
		rp->r_x29 = val;
		break;
	case REG_X30:
		rp->r_x30 = val;
		break;
	case REG_SP:
		rp->r_sp = val;
		break;
	default:
		DTRACE_CPUFLAG_SET(CPU_DTRACE_ILLOP);
		return;
	}
}

uint64_t
dtrace_getvmreg(uint_t ndx __unused, volatile uint16_t *flags)
{
	*flags |= CPU_DTRACE_ILLOP;

	return (0);
}

/*
 * TBI allows user-supplied data in the top byte of an address, while PAC
 * uses the remaining bits, other than bit 55 - this is why bit 55 is used
 * to differentiate a user address space from a kernel address space below.
 *
 * Note that we don't check the _end_ of the copy - the copy loop and related
 * fault handler take care of that.
 *
 * XXXARM: We use the literal 48 to extract the actual address for user limits
 * checks, since _userlimit is currently incorrectly defined.  When arm64-gate
 * PR #323 lands we should be able to correct this to mask with:
 * uintptr_t addr = uaddr & (_userlimit - 1);
 */
static int
dtrace_uaddrcheck(uintptr_t uaddr, size_t size)
{
	uintptr_t addr = uaddr & ((1ull << 48) - 1);

	return ((uaddr & (1ull << 55)) == 0 && addr < _userlimit &&
	    addr + size >= addr);
}

static int
dtrace_copycheck(uintptr_t uaddr, uintptr_t kaddr, size_t size)
{
	ASSERT(kaddr >= kernelbase && kaddr + size >= kaddr);

	if (!dtrace_uaddrcheck(uaddr, size)) {
		DTRACE_CPUFLAG_SET(CPU_DTRACE_BADADDR);
		cpu_core[CPU->cpu_id].cpuc_dtrace_illval = uaddr;
		return (0);
	}

	return (1);
}

void
dtrace_copyin(uintptr_t uaddr, uintptr_t kaddr, size_t size,
    volatile uint16_t *flags __unused)
{
	if (dtrace_copycheck(uaddr, kaddr, size)) {
		dtrace_copy(uaddr, kaddr, size);
	}
}

void
dtrace_copyout(uintptr_t kaddr, uintptr_t uaddr, size_t size,
    volatile uint16_t *flags __unused)
{
	if (dtrace_copycheck(uaddr, kaddr, size)) {
		dtrace_copy(kaddr, uaddr, size);
	}
}

void
dtrace_copyinstr(uintptr_t uaddr, uintptr_t kaddr, size_t size,
    volatile uint16_t *flags)
{
	if (dtrace_copycheck(uaddr, kaddr, size)) {
		dtrace_copystr(uaddr, kaddr, size, flags);
	}
}

void
dtrace_copyoutstr(uintptr_t kaddr, uintptr_t uaddr, size_t size,
    volatile uint16_t *flags)
{
	if (dtrace_copycheck(uaddr, kaddr, size)) {
		dtrace_copystr(kaddr, uaddr, size, flags);
	}
}

uint8_t
dtrace_fuword8(void *uaddr)
{
	extern uint8_t dtrace_fuword8_nocheck(void *);

	if (!dtrace_uaddrcheck((uintptr_t)uaddr, sizeof (uint8_t))) {
		DTRACE_CPUFLAG_SET(CPU_DTRACE_BADADDR);
		cpu_core[CPU->cpu_id].cpuc_dtrace_illval = (uintptr_t)uaddr;
		return (0);
	}

	return (dtrace_fuword8_nocheck(uaddr));
}

uint16_t
dtrace_fuword16(void *uaddr)
{
	extern uint16_t dtrace_fuword16_nocheck(void *);

	if (!dtrace_uaddrcheck((uintptr_t)uaddr, sizeof (uint16_t))) {
		DTRACE_CPUFLAG_SET(CPU_DTRACE_BADADDR);
		cpu_core[CPU->cpu_id].cpuc_dtrace_illval = (uintptr_t)uaddr;
		return (0);
	}

	return (dtrace_fuword16_nocheck(uaddr));
}

uint32_t
dtrace_fuword32(void *uaddr)
{
	extern uint32_t dtrace_fuword32_nocheck(void *);

	if (!dtrace_uaddrcheck((uintptr_t)uaddr, sizeof (uint32_t))) {
		DTRACE_CPUFLAG_SET(CPU_DTRACE_BADADDR);
		cpu_core[CPU->cpu_id].cpuc_dtrace_illval = (uintptr_t)uaddr;
		return (0);
	}

	return (dtrace_fuword32_nocheck(uaddr));
}

uint64_t
dtrace_fuword64(void *uaddr)
{
	extern uint64_t dtrace_fuword64_nocheck(void *);

	if (!dtrace_uaddrcheck((uintptr_t)uaddr, sizeof (uint64_t))) {
		DTRACE_CPUFLAG_SET(CPU_DTRACE_BADADDR);
		cpu_core[CPU->cpu_id].cpuc_dtrace_illval = (uintptr_t)uaddr;
		return (0);
	}

	return (dtrace_fuword64_nocheck(uaddr));
}

/*
 * Resolve the segkpm writable alias of a patchpoint.
 */
uint32_t *
dtrace_text_alias(uintptr_t addr, pfn_t *pfnp)
{
	pfn_t pfn = hat_getpfnum(kas.a_hat, (caddr_t)addr);
	caddr_t alias;

	if (pfn == PFN_INVALID) {
		panic("dtrace: no mapping for patchpoint %p", (void *)addr);
	}

	alias = dtrace_kpm_mapin_pfn(pfn);
	*pfnp = pfn;
	return ((uint32_t *)(alias + (addr & MMU_PAGEOFFSET)));
}

void
dtrace_text_release(pfn_t pfn)
{
	dtrace_kpm_mapout_pfn(pfn);
}
