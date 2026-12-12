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
 * Copyright 2009 Sun Microsystems, Inc.  All rights reserved.
 * Use is subject to license terms.
 *
 * Portions Copyright 2006-2008 John Birrell jb@freebsd.org
 * Portions Copyright 2013 Justin Hibbits jhibbits@freebsd.org
 * Portions Copyright 2013 Howard Su howardsu@freebsd.org
 * Portions Copyright 2015 Ruslan Bukin <br@bsdpad.com>
 *
 * Copyright 2006 Sun Microsystems, Inc.  All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright 2026 Michael van der Westhuizen
 */

/*
 * Function Boundary Tracing (FBT) provider for aarch64.
 *
 * The provider structure, symbol walk, enable/disable/suspend/resume,
 * argument descriptions and driver boilerplate are from illumos's
 * intel fbt.c. The aarch64 prologue and return scan, the breakpoint
 * emulation and the patching primitive are from FreeBSD's aarch64
 * fbt_isa.c and dtrace_subr.c, adapted to illumos's trap and invop
 * interface: the emulation runs inside fbt_invop, and the only
 * return codes the trap handler understands are DTRACE_INVOP_RET
 * and DTRACE_INVOP_NOP.
 */

#include <sys/modctl.h>
#include <sys/dtrace.h>
#include <sys/dtrace_impl.h>
#include <sys/kobj.h>
#include <sys/stat.h>
#include <sys/ddi.h>
#include <sys/sunddi.h>
#include <sys/conf.h>
#include <sys/ctf_api.h>
#include <sys/byteorder.h>
#include <sys/controlregs.h>
#include <sys/privregs.h>
#include <sys/sysmacros.h>
#include <sys/cmn_err.h>
#include <sys/kmem.h>
#include <vm/as.h>
#include <vm/hat.h>

#define	FBT_INSN_SIZE		4

#define	FBT_PATCHVAL		0xd4200220 /* BRK #0x11 */

#define	FBT_BTI_MASK		0xffffff3f
#define	FBT_BTI_INSTR		0xd503241f

#define	FBT_NOP_INSTR		0xd503201f

#define	FBT_RET_INSTR		0xd65f03c0

#define	FBT_B_MASK		0xff000000
#define	FBT_B_INSTR		0x14000000
#define	FBT_B_DATA_MASK		0x03ffffff /* 26-bit immediate */

#define	FBT_SUB_MASK		0xffc00000
#define	FBT_SUB_INSTR		0xd1000000
#define	FBT_SUB_RD_SHIFT	0
#define	FBT_SUB_RN_SHIFT	5
#define	FBT_SUB_R_MASK		0x1f
#define	FBT_SUB_IMM_SHIFT	10
#define	FBT_SUB_IMM_MASK	0xfff
#define	FBT_SUB_SHIFT_BIT	(1 << 22) /* LSL #12 */

#define	FBT_LDP_STP_MASK	0xffc00000
#define	FBT_STP_64		0xa9800000
#define	FBT_LDP_64		0xa8c00000
#define	FBT_LDP_STP_PREIND	(1 << 24)
#define	FBT_ARG1_SHIFT		0
#define	FBT_ARG1_MASK		0x1f
#define	FBT_ARG2_SHIFT		10
#define	FBT_ARG2_MASK		0x1f
#define	FBT_ADDR_SHIFT		5
#define	FBT_ADDR_MASK		0x1f
#define	FBT_OFFSET_SHIFT	15
#define	FBT_OFFSET_SIZE		7
#define	FBT_OFFSET_MASK		((1 << FBT_OFFSET_SIZE) - 1)

#define	FBT_ENTRY	"entry"
#define	FBT_RETURN	"return"
#define	FBT_ADDR2NDX(addr)	((((uintptr_t)(addr)) >> 4) & fbt_probetab_mask)
#define	FBT_PROBETAB_SIZE	0x8000		/* 32k entries -- 128K total */

typedef struct fbt_probe {
	struct fbt_probe *fbtp_hashnext;
	uint32_t	*fbtp_patchpoint;
	int8_t		fbtp_rval;
	uint32_t	fbtp_patchval;
	uint32_t	fbtp_savedval;
	uintptr_t	fbtp_roffset;
	dtrace_id_t	fbtp_id;
	char		*fbtp_name;
	struct modctl	*fbtp_ctl;
	int		fbtp_loadcnt;
	int		fbtp_symndx;
	struct fbt_probe *fbtp_next;
} fbt_probe_t;

static dev_info_t		*fbt_devi;
static dtrace_provider_id_t	fbt_id;
static fbt_probe_t		**fbt_probetab;
static int			fbt_probetab_size;
static int			fbt_probetab_mask;
static int			fbt_verbose = 0;

/*
 * Read a general register by number from the saved registers.
 * Register 31 is XZR, which reads as 0. The x0-x30 fields are
 * consecutive in struct regs, so they are read as an array.
 */
static uint64_t
fbt_getreg(struct regs *rp, uint_t reg)
{
	if (reg < 31) {
		return (((greg_t *)&rp->r_x0)[reg]);
	}
	return (0);
}

/*
 * Write a general register by number in the saved registers.
 * Register 31 is XZR, so a write to it is discarded.
 */
static void
fbt_setreg(struct regs *rp, uint_t reg, uint64_t val)
{
	if (reg < 31) {
		((greg_t *)&rp->r_x0)[reg] = val;
	}
}

/*
 * Emulate the instruction that was replaced by the breakpoint, by
 * updating the saved registers. The trap handler only understands
 * two return codes: DTRACE_INVOP_RET, which sets pc to x30, and
 * DTRACE_INVOP_NOP, which advances pc by 4. So every instruction
 * other than RET is emulated here, and the pc is left for the trap
 * handler to advance - except for a branch, where the pc is set
 * to four bytes before the target so the trap handler's advance
 * lands on the target. The return code itself comes from
 * fbtp_rval, set at provide time from the same instruction.
 */
static void
fbt_emulate(struct regs *rp, uint32_t insn, uintptr_t patchpoint)
{
	if ((insn & FBT_LDP_STP_MASK) == FBT_STP_64) {
		uint_t arg1 = (insn >> FBT_ARG1_SHIFT) & FBT_ARG1_MASK;
		uint_t arg2 = (insn >> FBT_ARG2_SHIFT) & FBT_ARG2_MASK;
		int offs = (insn >> FBT_OFFSET_SHIFT) & FBT_OFFSET_MASK;
		uint64_t val1, val2;
		uint64_t *sp;

		/*
		 * The scan only patches pre-indexed STP, so the
		 * offset is applied to SP before the store. The
		 * offset is a signed 7-bit value in 8-byte units.
		 */
		if (offs & (1 << (FBT_OFFSET_SIZE - 1))) {
			offs -= (1 << FBT_OFFSET_SIZE);
		}
		val1 = fbt_getreg(rp, arg1);
		val2 = fbt_getreg(rp, arg2);
		rp->r_sp += offs * 8;
		sp = (uint64_t *)rp->r_sp;
		sp[0] = val1;
		sp[1] = val2;
		return;
	}

	if ((insn & FBT_LDP_STP_MASK) == FBT_LDP_64) {
		uint_t arg1 = (insn >> FBT_ARG1_SHIFT) & FBT_ARG1_MASK;
		uint_t arg2 = (insn >> FBT_ARG2_SHIFT) & FBT_ARG2_MASK;
		int offs = (insn >> FBT_OFFSET_SHIFT) & FBT_OFFSET_MASK;
		uint64_t *sp = (uint64_t *)rp->r_sp;
		uint64_t val1, val2;

		/*
		 * Post-indexed: load first, then adjust SP. The
		 * offset is a signed 7-bit value in 8-byte units.
		 */
		val1 = sp[0];
		val2 = sp[1];
		fbt_setreg(rp, arg1, val1);
		fbt_setreg(rp, arg2, val2);
		if (offs & (1 << (FBT_OFFSET_SIZE - 1))) {
			offs -= (1 << FBT_OFFSET_SIZE);
		}
		rp->r_sp += offs * 8;
		return;
	}

	if ((insn & FBT_SUB_MASK) == FBT_SUB_INSTR) {
		uint32_t imm = (insn >> FBT_SUB_IMM_SHIFT) & FBT_SUB_IMM_MASK;

		if (insn & FBT_SUB_SHIFT_BIT) {
			imm <<= 12;
		}
		rp->r_sp -= imm;
		return;
	}

	if (insn == FBT_NOP_INSTR) {
		return;
	}

	if ((insn & FBT_B_MASK) == FBT_B_INSTR) {
		int32_t offs = (int32_t)(insn & FBT_B_DATA_MASK);
		int64_t delta;

		/* Sign-extend the 26-bit immediate. */
		if ((offs & 0x02000000) != 0) {
			offs |= (int32_t)~0x03ffffff;
		}
		delta = (int64_t)offs * FBT_INSN_SIZE;
		rp->r_pc = (uintptr_t)((int64_t)patchpoint + delta -
		    FBT_INSN_SIZE);
		return;
	}

	if (insn == FBT_RET_INSTR) {
		return;
	}

	/*
	 * The scan only patches the six instructions above, so
	 * reaching here means the scan and the emulation disagree.
	 */
	panic("fbt: cannot emulate instruction 0x%x at %p",
	    insn, (void *)patchpoint);
	/*NOTREACHED*/
}

static int
fbt_invop(uintptr_t addr, uintptr_t *stack, uintptr_t rval)
{
	struct regs *rp = (struct regs *)stack;
	fbt_probe_t *fbt = fbt_probetab[FBT_ADDR2NDX(addr)];

	for (; fbt != NULL; fbt = fbt->fbtp_hashnext) {
		if ((uintptr_t)fbt->fbtp_patchpoint != addr) {
			continue;
		}

		/*
		 * The caller is the return address in x30; getpcstack
		 * inserts it when the artificial frames run out.
		 */
		CPU->cpu_dtrace_caller = rp->r_x30;

		if (fbt->fbtp_roffset == 0) {
			/*
			 * Entry probe: the first five arguments are
			 * in x0-x4.
			 */
			dtrace_probe(fbt->fbtp_id, rp->r_x0, rp->r_x1,
			    rp->r_x2, rp->r_x3, rp->r_x4);
		} else {
			/*
			 * Return probe: arg0 is the return offset,
			 * arg1 is the return value in x0.
			 */
			dtrace_probe(fbt->fbtp_id, fbt->fbtp_roffset, rval,
			    0, 0, 0);
		}

		CPU->cpu_dtrace_caller = 0;

		fbt_emulate(rp, fbt->fbtp_savedval, addr);

		return (fbt->fbtp_rval);
	}

	return (0);
}

/*
 * Functions that must not be instrumented, by exact name. These
 * are the low-level lock primitives, the interrupt-priority
 * functions, the timer interrupt handlers and the trap handler.
 * The list is by exact name, not by prefix: a prefix match on
 * "spl" would also catch "split", "splice" and so on.
 *
 * This might be a bit conservative...
 */
static const char *fbt_excluded_names[] = {
	/* Low-level lock primitives. */
	"lock_try",
	"lock_spin_try",
	"ulock_try",
	"lock_clear",
	"ulock_clear",
	"lock_set",
	"lock_init",
	"lock_set_spl",
	"lock_clear_splx",
	"mutex_vector_enter",
	"mutex_vector_tryenter",
	"mutex_vector_exit",
	"lock_set_spin",
	"lock_set_spl_spin",
	"default_lock_backoff",
	"default_lock_delay",
	"lockstat_wrapper",
	"lockstat_wrapper_arg0",
	"lockstat_hotpatch_probe",
	/* Interrupt priority. */
	"do_splx",
	"splx",
	"splr",
	"splhigh",
	"splhi",
	"spl6",
	"spl0",
	"splzs",
	"spl7",
	"spl8",
	"spl_xcall",
	/* Interrupt handlers. */
	"do_interrupt",
	/* Timer interrupt handlers. */
	"cbe_fire",
	"cbe_fire_ipi",
	"cbe_softclock",
	"cbe_low_level",
	/* Trap and fault handlers. */
	"trap",
	"pagefault",
	"xc_common",
	"xc_sync",
	"from_current_el_irq_handler",
	"from_current_el_sync_handler",
	NULL
};

static boolean_t
fbt_excluded(const char *name)
{
	int i;

	for (i = 0; fbt_excluded_names[i] != NULL; i++) {
		if (strcmp(name, fbt_excluded_names[i]) == 0) {
			return (B_TRUE);
		}
	}

	return (B_FALSE);
}

/*ARGSUSED*/
static void
fbt_provide_module(void *arg, struct modctl *ctl)
{
	struct module *mp = ctl->mod_mp;
	char *str = mp->strings;
	int nsyms = mp->nsyms;
	Shdr *symhdr = mp->symhdr;
	char *modname = ctl->mod_modname;
	char *name;
	fbt_probe_t *fbt, *retfbt;
	uintptr_t vec_start = 0, vec_end = 0;
	size_t symsize;
	int i;

	/*
	 * Employees of dtrace and their families are ineligible.  Void
	 * where prohibited.
	 */
	if (strcmp(modname, "dtrace") == 0) {
		return;
	}

	if (ctl->mod_requisites != NULL) {
		struct modctl_list *list;

		list = (struct modctl_list *)ctl->mod_requisites;

		for (; list != NULL; list = list->modl_next) {
			if (strcmp(list->modl_modp->mod_modname,
			    "dtrace") == 0) {
				return;
			}
		}
	}

	/*
	 * KMDB is ineligible for instrumentation -- it may execute in
	 * any context, including probe context.
	 */
	if (strcmp(modname, "kmdbmod") == 0) {
		return;
	}

	if (str == NULL || symhdr == NULL || symhdr->sh_addr == 0) {
		/*
		 * If this module doesn't (yet) have its string or symbol
		 * table allocated, clear out.
		 */
		return;
	}

	symsize = symhdr->sh_entsize;

	if (mp->fbt_nentries) {
		/*
		 * This module has some FBT entries allocated; we're afraid
		 * to screw with it.
		 */
		return;
	}

	/*
	 * Find the exception vector table. It is a single large
	 * function (exception_vector) with a nested function per
	 * entry; any symbol in its address range is a trap entry
	 * point and must not be instrumented. The table is in
	 * unix, so other modules simply find nothing here.
	 */
	for (i = 1; i < nsyms; i++) {
		Sym *sym = (Sym *)(symhdr->sh_addr + i * symsize);

		if (ELF_ST_TYPE(sym->st_info) != STT_FUNC) {
			continue;
		}
		if (strcmp(str + sym->st_name, "exception_vector") == 0) {
			vec_start = sym->st_value;
			vec_end = sym->st_value + sym->st_size;
			break;
		}
	}

	for (i = 1; i < nsyms; i++) {
		uint32_t *instr, *limit;
		Sym *sym = (Sym *)(symhdr->sh_addr + i * symsize);

		if (ELF_ST_TYPE(sym->st_info) != STT_FUNC) {
			continue;
		}

		/*
		 * Weak symbols are not candidates.  This could be made to
		 * work (where weak functions and their underlying function
		 * appear as two disjoint probes), but it's not simple.
		 */
		if (ELF_ST_BIND(sym->st_info) == STB_WEAK) {
			continue;
		}

		name = str + sym->st_name;

		if (strstr(name, "dtrace_") == name &&
		    strstr(name, "dtrace_safe_") != name) {
			/*
			 * Anything beginning with "dtrace_" may be called
			 * from probe context unless it explitly indicates
			 * that it won't be called from probe context by
			 * using the prefix "dtrace_safe_".
			 */
			continue;
		}

		if (strstr(name, "kdi_") == name ||
		    strstr(name, "_kdi_") != NULL) {
			/*
			 * Any function name beginning with "kdi_" or
			 * containing the string "_kdi_" is a part of the
			 * kernel debugger interface and may be called in
			 * arbitrary context -- including probe context.
			 */
			continue;
		}

		/*
		 * Due to 4524008, _init and _fini may have a bloated st_size.
		 * While this bug was fixed quite some time ago, old drivers
		 * may be lurking.  We need to develop a better solution to
		 * this problem, such that correct _init and _fini functions
		 * (the vast majority) may be correctly traced.  One solution
		 * may be to scan through the entire symbol table to see if
		 * any symbol overlaps with _init.  If none does, set a bit in
		 * the module structure that this module has correct _init and
		 * _fini sizes.  This will cause some pain the first time a
		 * module is scanned, but at least it would be O(N) instead of
		 * O(N log N)...
		 */
		if (strcmp(name, "_init") == 0) {
			continue;
		}

		if (strcmp(name, "_fini") == 0) {
			continue;
		}

		/*
		 * The ARM-specific exclusions: low-level lock
		 * primitives, interrupt-priority functions, timer
		 * interrupt handlers and the trap handler.
		 */
		if (fbt_excluded(name)) {
			continue;
		}

		/*
		 * Exception vectors and trap entry points, by
		 * address range. The nested per-entry handlers
		 * live inside exception_vector.
		 */
		if (vec_start != 0 && sym->st_value >= vec_start &&
		    sym->st_value < vec_end) {
			continue;
		}

		/*
		 * In order to be eligible, the function must begin with
		 * one of:
		 *
		 *	BTI c/j/jc (skipped; written as if BTI is real today)
		 *	STP x29, x30, [sp, #-16]!
		 *	SUB sp, sp, #imm
		 *	NOP (hand-written asm functions)
		 *
		 * The compiler may split the prologue, so the scan
		 * looks for the first STP or SUB rather than insisting
		 * it is the very first instruction.
		 */
		instr = (uint32_t *)sym->st_value;
		limit = (uint32_t *)(sym->st_value + sym->st_size);

		/*
		 * Ignore any BTI instruction at the start of the
		 * function. It must stay there for any indirect
		 * branches calling the function on Armv8.5+.
		 */
		if (instr < limit &&
		    (LE_32(*instr) & FBT_BTI_MASK) == FBT_BTI_INSTR) {
			instr++;
		}

		/*
		 * If the first instruction is a NOP it is a specially
		 * marked asm function. Only a NOP first is supported,
		 * as it is not a normal part of the function prologue.
		 */
		if (instr < limit && LE_32(*instr) == FBT_NOP_INSTR) {
			goto found;
		}

		/* Look for STP (pre-indexed) or SUB. */
		for (; instr < limit; instr++) {
			uint32_t insn = LE_32(*instr);
			uint_t rd, rn, base;

			/*
			 * Functions start with "STP xt1, xt2, [sp, #imm]!"
			 * or "SUB sp, sp, #imm". Only a pre-indexed STP
			 * with SP as the base is the frame setup; any
			 * other STP is past the prologue.
			 */
			base = (insn >> FBT_ADDR_SHIFT) & FBT_ADDR_MASK;
			if ((insn & FBT_LDP_STP_MASK) == FBT_STP_64 &&
			    (insn & FBT_LDP_STP_PREIND) != 0 &&
			    base == 31) {
				int offs;

				/*
				 * The emulated STP stores below the interrupted
				 * SP, into the gap left by __SAVE_REGS_EL1.  If
				 * the frame is larger than the gap the store
				 * would land in the trap frame, in which case
				 * we would corrupt the frame.  Since we don't
				 * want to do that, we skip the function.
				 */
				offs = (insn >> FBT_OFFSET_SHIFT) &
				    FBT_OFFSET_MASK;
				if (offs & (1 << (FBT_OFFSET_SIZE - 1))) {
					offs -= (1 << FBT_OFFSET_SIZE);
				}
				if (-offs * 8 > FBT_GAP) {
					instr = limit;
				}
				break;
			}
			rd = (insn >> FBT_SUB_RD_SHIFT) & FBT_SUB_R_MASK;
			rn = (insn >> FBT_SUB_RN_SHIFT) & FBT_SUB_R_MASK;
			if ((insn & FBT_SUB_MASK) == FBT_SUB_INSTR &&
			    rd == 31 && rn == 31) {
				break;
			}
		}
found:
		if (instr >= limit) {
			/*
			 * We either don't save the frame pointer in this
			 * function, or we ran into some disassembly
			 * screw-up.  Either way, we bail.
			 */
			continue;
		}

		fbt = kmem_zalloc(sizeof (fbt_probe_t), KM_SLEEP);
		fbt->fbtp_name = name;
		fbt->fbtp_id = dtrace_probe_create(fbt_id, modname,
		    name, FBT_ENTRY, 4, fbt);
		fbt->fbtp_patchpoint = instr;
		fbt->fbtp_ctl = ctl;
		fbt->fbtp_loadcnt = ctl->mod_loadcnt;
		fbt->fbtp_rval = DTRACE_INVOP_NOP;
		fbt->fbtp_savedval = LE_32(*instr);
		fbt->fbtp_patchval = FBT_PATCHVAL;

		fbt->fbtp_hashnext = fbt_probetab[FBT_ADDR2NDX(instr)];
		fbt->fbtp_symndx = i;
		fbt_probetab[FBT_ADDR2NDX(instr)] = fbt;

		mp->fbt_nentries++;

		retfbt = NULL;
again:
		for (; instr < limit; instr++) {
			uint32_t insn = LE_32(*instr);
			uint32_t *target;
			uint32_t *start;

			if (insn == FBT_RET_INSTR) {
				break;
			}
			if ((insn & FBT_B_MASK) == FBT_B_INSTR) {
				int32_t offs =
				    (int32_t)(insn & FBT_B_DATA_MASK);

				/* Sign-extend the 26-bit immediate. */
				if ((offs & 0x02000000) != 0) {
					offs |= (int32_t)~0x03ffffff;
				}
				target = instr + offs;
				start = (uint32_t *)sym->st_value;
				if (target >= limit || target < start) {
					break;
				}
			}
		}

		if (instr >= limit) {
			continue;
		}

		/*
		 * We have a winner!
		 */
		fbt = kmem_zalloc(sizeof (fbt_probe_t), KM_SLEEP);
		fbt->fbtp_name = name;

		if (retfbt == NULL) {
			fbt->fbtp_id = dtrace_probe_create(fbt_id, modname,
			    name, FBT_RETURN, 4, fbt);
		} else {
			retfbt->fbtp_next = fbt;
			fbt->fbtp_id = retfbt->fbtp_id;
		}

		retfbt = fbt;
		fbt->fbtp_patchpoint = instr;
		fbt->fbtp_ctl = ctl;
		fbt->fbtp_loadcnt = ctl->mod_loadcnt;

		fbt->fbtp_roffset = (uintptr_t)instr - sym->st_value;

		fbt->fbtp_savedval = LE_32(*instr);
		fbt->fbtp_patchval = FBT_PATCHVAL;
		if (LE_32(*instr) == FBT_RET_INSTR) {
			fbt->fbtp_rval = DTRACE_INVOP_RET;
		} else {
			fbt->fbtp_rval = DTRACE_INVOP_NOP;
		}
		fbt->fbtp_hashnext = fbt_probetab[FBT_ADDR2NDX(instr)];
		fbt->fbtp_symndx = i;
		fbt_probetab[FBT_ADDR2NDX(instr)] = fbt;

		mp->fbt_nentries++;

		instr++;
		goto again;
	}
}

/*ARGSUSED*/
static void
fbt_destroy(void *arg, dtrace_id_t id, void *parg)
{
	fbt_probe_t *fbt = parg, *next, *hash, *last;
	struct modctl *ctl = fbt->fbtp_ctl;
	int ndx;

	do {
		if (ctl != NULL && ctl->mod_loadcnt == fbt->fbtp_loadcnt) {
			if ((ctl->mod_loadcnt == fbt->fbtp_loadcnt &&
			    ctl->mod_loaded)) {
				((struct module *)
				    (ctl->mod_mp))->fbt_nentries--;
			}
		}

		/*
		 * Now we need to remove this probe from the fbt_probetab.
		 */
		ndx = FBT_ADDR2NDX(fbt->fbtp_patchpoint);
		last = NULL;
		hash = fbt_probetab[ndx];

		while (hash != fbt) {
			ASSERT(hash != NULL);
			last = hash;
			hash = hash->fbtp_hashnext;
		}

		if (last != NULL) {
			last->fbtp_hashnext = fbt->fbtp_hashnext;
		} else {
			fbt_probetab[ndx] = fbt->fbtp_hashnext;
		}

		next = fbt->fbtp_next;
		kmem_free(fbt, sizeof (fbt_probe_t));

		fbt = next;
	} while (fbt != NULL);
}

/*
 * Arguments for the cross-CPU cache sync rendezvous.
 */
typedef struct fbt_xcall_args {
	uintptr_t fxa_minaddr;
	uintptr_t fxa_maxaddr;
} fbt_xcall_args_t;

/*
 * Cross-CPU cache sync: invalidate the I-cache lines covering the
 * patched range, then flush the pipeline. Runs on every CPU via
 * dtrace_xcall.
 */
static void
fbt_xcall_sync(void *arg)
{
	fbt_xcall_args_t *args = arg;
	uintptr_t addr;
	uintptr_t ilinesize = CTR_IMINLINE_SIZE(read_ctr_el0());

	for (addr = P2ALIGN(args->fxa_minaddr, ilinesize);
	    addr < args->fxa_maxaddr + FBT_INSN_SIZE;
	    addr += ilinesize) {
		invalidate_instruction_cache(addr);
	}
	dsb(ish);
	isb();
}

/*
 * Sync the patched range on this CPU: clean the data cache to the
 * point of unification, then invalidate the instruction cache, so
 * this CPU fetches the new instruction.
 */
static void
fbt_sync_range(uintptr_t minaddr, uintptr_t maxaddr)
{
	uintptr_t addr;
	uint64_t ctr = read_ctr_el0();
	uintptr_t dlinesize = CTR_DMINLINE_SIZE(ctr);
	uintptr_t ilinesize = CTR_IMINLINE_SIZE(ctr);

	for (addr = P2ALIGN(minaddr, dlinesize);
	    addr < maxaddr + FBT_INSN_SIZE; addr += dlinesize) {
		clean_data_cache_pou(addr);
	}
	dsb(ish);
	for (addr = P2ALIGN(minaddr, ilinesize);
	    addr < maxaddr + FBT_INSN_SIZE; addr += ilinesize) {
		invalidate_instruction_cache(addr);
	}
	dsb(ish);
	isb();
}

/*
 * Patch (enable) or unpatch (disable) a chain of probes, all
 * sharing one probe id, with the per-probe instruction: the
 * breakpoint on enable, the saved instruction on disable. The
 * text mapping is read-only, so the write goes through the segkpm
 * writable alias for the patchpoint's page. The 32-bit store is
 * single-copy atomic, so a CPU fetching the patchpoint sees
 * either the old instruction or the complete new one, never a
 * torn mix; the worst case is a missed probe, not corruption.
 * One cross-CPU rendezvous is done per batch, never per probe.
 */
static void
fbt_patch(fbt_probe_t *fbt, boolean_t enable)
{
	fbt_xcall_args_t args;
	uintptr_t minaddr = (uintptr_t)-1, maxaddr = 0;
	fbt_probe_t *p;

	for (p = fbt; p != NULL; p = p->fbtp_next) {
		uintptr_t patchpoint = (uintptr_t)p->fbtp_patchpoint;
		uint32_t instr = enable ? p->fbtp_patchval :
		    p->fbtp_savedval;
		pfn_t pfn = hat_getpfnum(kas.a_hat, (caddr_t)patchpoint);
		caddr_t alias;
		uint32_t *wp;

		if (pfn == PFN_INVALID) {
			panic("fbt: no mapping for patchpoint %p",
			    (void *)patchpoint);
		}
		alias = hat_kpm_mapin_pfn(pfn);
		wp = (uint32_t *)(alias +
		    (patchpoint & MMU_PAGEOFFSET));
		*wp = LE_32(instr);
		hat_kpm_mapout_pfn(pfn);

		minaddr = MIN(minaddr, patchpoint);
		maxaddr = MAX(maxaddr, patchpoint);
	}

	fbt_sync_range(minaddr, maxaddr);

	/*
	 * Rendezvous every CPU so they all invalidate the patched
	 * lines and flush their pipelines. IC IVAU is done
	 * explicitly on every CPU rather than relying on broadcast:
	 * whether IC IVAU broadcasts on Neoverse N1 was unverified
	 * against the TRM before FEAT_LSMAOC. If broadcast is ever
	 * proven, this rendezvous could be reduced to just the ISB.
	 */
	args.fxa_minaddr = minaddr;
	args.fxa_maxaddr = maxaddr;
	dtrace_xcall(DTRACE_CPUALL, fbt_xcall_sync, &args);
}

/*ARGSUSED*/
static int
fbt_enable(void *arg, dtrace_id_t id, void *parg)
{
	fbt_probe_t *fbt = parg;
	struct modctl *ctl = fbt->fbtp_ctl;

	ctl->mod_nenabled++;

	if (!ctl->mod_loaded) {
		if (fbt_verbose) {
			cmn_err(CE_NOTE, "fbt is failing for probe %s "
			    "(module %s unloaded)",
			    fbt->fbtp_name, ctl->mod_modname);
		}

		return (0);
	}

	/*
	 * Now check that our modctl has the expected load count.  If it
	 * doesn't, this module must have been unloaded and reloaded -- and
	 * we're not going to touch it.
	 */
	if (ctl->mod_loadcnt != fbt->fbtp_loadcnt) {
		if (fbt_verbose) {
			cmn_err(CE_NOTE, "fbt is failing for probe %s "
			    "(module %s reloaded)",
			    fbt->fbtp_name, ctl->mod_modname);
		}

		return (0);
	}

	fbt_patch(fbt, B_TRUE);

	return (0);
}

/*ARGSUSED*/
static void
fbt_disable(void *arg, dtrace_id_t id, void *parg)
{
	fbt_probe_t *fbt = parg;
	struct modctl *ctl = fbt->fbtp_ctl;

	ASSERT(ctl->mod_nenabled > 0);
	ctl->mod_nenabled--;

	if (!ctl->mod_loaded || (ctl->mod_loadcnt != fbt->fbtp_loadcnt)) {
		return;
	}

	fbt_patch(fbt, B_FALSE);
}

/*ARGSUSED*/
static void
fbt_suspend(void *arg, dtrace_id_t id, void *parg)
{
	fbt_probe_t *fbt = parg;
	struct modctl *ctl = fbt->fbtp_ctl;

	ASSERT(ctl->mod_nenabled > 0);

	if (!ctl->mod_loaded || (ctl->mod_loadcnt != fbt->fbtp_loadcnt)) {
		return;
	}

	fbt_patch(fbt, B_FALSE);
}

/*ARGSUSED*/
static void
fbt_resume(void *arg, dtrace_id_t id, void *parg)
{
	fbt_probe_t *fbt = parg;
	struct modctl *ctl = fbt->fbtp_ctl;

	ASSERT(ctl->mod_nenabled > 0);

	if (!ctl->mod_loaded || (ctl->mod_loadcnt != fbt->fbtp_loadcnt)) {
		return;
	}

	fbt_patch(fbt, B_TRUE);
}

/*ARGSUSED*/
static void
fbt_getargdesc(void *arg, dtrace_id_t id, void *parg, dtrace_argdesc_t *desc)
{
	fbt_probe_t *fbt = parg;
	struct modctl *ctl = fbt->fbtp_ctl;
	struct module *mp = ctl->mod_mp;
	ctf_file_t *fp = NULL, *pfp;
	ctf_funcinfo_t f;
	int error;
	ctf_id_t argv[32], type;
	int argc = sizeof (argv) / sizeof (ctf_id_t);
	const char *parent;

	if (!ctl->mod_loaded || (ctl->mod_loadcnt != fbt->fbtp_loadcnt)) {
		goto err;
	}

	if (fbt->fbtp_roffset != 0 && desc->dtargd_ndx == 0) {
		(void) strcpy(desc->dtargd_native, "int");
		return;
	}

	if ((fp = ctf_modopen(mp, &error)) == NULL) {
		/*
		 * We have no CTF information for this module -- and therefore
		 * no args[] information.
		 */
		goto err;
	}

	/*
	 * If we have a parent container, we must manually import it.
	 */
	if ((parent = ctf_parent_name(fp)) != NULL) {
		struct modctl *mp = &modules;
		struct modctl *mod = NULL;

		/*
		 * We must iterate over all modules to find the module that
		 * is our parent.
		 */
		do {
			if (strcmp(mp->mod_modname, parent) == 0) {
				mod = mp;
				break;
			}
		} while ((mp = mp->mod_next) != &modules);

		if (mod == NULL) {
			goto err;
		}

		if ((pfp = ctf_modopen(mod->mod_mp, &error)) == NULL) {
			goto err;
		}

		if (ctf_import(fp, pfp) != 0) {
			ctf_close(pfp);
			goto err;
		}

		ctf_close(pfp);
	}

	if (ctf_func_info(fp, fbt->fbtp_symndx, &f) == CTF_ERR) {
		goto err;
	}

	if (fbt->fbtp_roffset != 0) {
		if (desc->dtargd_ndx > 1) {
			goto err;
		}

		ASSERT(desc->dtargd_ndx == 1);
		type = f.ctc_return;
	} else {
		if (desc->dtargd_ndx + 1 > f.ctc_argc) {
			goto err;
		}

		if (ctf_func_args(fp, fbt->fbtp_symndx, argc,
		    argv) == CTF_ERR) {
			goto err;
		}

		type = argv[desc->dtargd_ndx];
	}

	if (ctf_type_name(fp, type, desc->dtargd_native,
	    DTRACE_ARGTYPELEN) != NULL) {
		ctf_close(fp);
		return;
	}
err:
	if (fp != NULL) {
		ctf_close(fp);
	}

	desc->dtargd_ndx = DTRACE_ARGNONE;
}

static dtrace_pattr_t fbt_attr = {
{ DTRACE_STABILITY_EVOLVING, DTRACE_STABILITY_EVOLVING, DTRACE_CLASS_ISA },
{ DTRACE_STABILITY_PRIVATE, DTRACE_STABILITY_PRIVATE, DTRACE_CLASS_UNKNOWN },
{ DTRACE_STABILITY_PRIVATE, DTRACE_STABILITY_PRIVATE, DTRACE_CLASS_UNKNOWN },
{ DTRACE_STABILITY_EVOLVING, DTRACE_STABILITY_EVOLVING, DTRACE_CLASS_ISA },
{ DTRACE_STABILITY_PRIVATE, DTRACE_STABILITY_PRIVATE, DTRACE_CLASS_ISA },
};

static dtrace_pops_t fbt_pops = {
	NULL,
	fbt_provide_module,
	fbt_enable,
	fbt_disable,
	fbt_suspend,
	fbt_resume,
	fbt_getargdesc,
	NULL,
	NULL,
	fbt_destroy
};

static void
fbt_cleanup(dev_info_t *devi)
{
	dtrace_invop_remove(fbt_invop);
	ddi_remove_minor_node(devi, NULL);
	kmem_free(fbt_probetab, fbt_probetab_size * sizeof (fbt_probe_t *));
	fbt_probetab = NULL;
	fbt_probetab_mask = 0;
}

static int
fbt_attach(dev_info_t *devi, ddi_attach_cmd_t cmd)
{
	switch (cmd) {
	case DDI_ATTACH:
		break;
	case DDI_RESUME:
		return (DDI_SUCCESS);
	default:
		return (DDI_FAILURE);
	}

	if (fbt_probetab_size == 0) {
		fbt_probetab_size = FBT_PROBETAB_SIZE;
	}

	fbt_probetab_mask = fbt_probetab_size - 1;
	fbt_probetab =
	    kmem_zalloc(fbt_probetab_size * sizeof (fbt_probe_t *), KM_SLEEP);

	dtrace_invop_add(fbt_invop);

	if (ddi_create_minor_node(devi, "fbt", S_IFCHR, 0,
	    DDI_PSEUDO, 0) == DDI_FAILURE ||
	    dtrace_register("fbt", &fbt_attr, DTRACE_PRIV_KERNEL, NULL,
	    &fbt_pops, NULL, &fbt_id) != 0) {
		fbt_cleanup(devi);
		return (DDI_FAILURE);
	}

	ddi_report_dev(devi);
	fbt_devi = devi;

	return (DDI_SUCCESS);
}

static int
fbt_detach(dev_info_t *devi, ddi_detach_cmd_t cmd)
{
	switch (cmd) {
	case DDI_DETACH:
		break;
	case DDI_SUSPEND:
		return (DDI_SUCCESS);
	default:
		return (DDI_FAILURE);
	}

	if (dtrace_unregister(fbt_id) != 0) {
		return (DDI_FAILURE);
	}

	fbt_cleanup(devi);

	return (DDI_SUCCESS);
}

/*ARGSUSED*/
static int
fbt_info(dev_info_t *dip, ddi_info_cmd_t infocmd, void *arg, void **result)
{
	int error;

	switch (infocmd) {
	case DDI_INFO_DEVT2DEVINFO:
		*result = (void *)fbt_devi;
		error = DDI_SUCCESS;
		break;
	case DDI_INFO_DEVT2INSTANCE:
		*result = (void *)0;
		error = DDI_SUCCESS;
		break;
	default:
		error = DDI_FAILURE;
	}
	return (error);
}

/*ARGSUSED*/
static int
fbt_open(dev_t *devp, int flag, int otyp, cred_t *cred_p)
{
	return (0);
}

static struct cb_ops fbt_cb_ops = {
	fbt_open,		/* open */
	nodev,			/* close */
	nulldev,		/* strategy */
	nulldev,		/* print */
	nodev,			/* dump */
	nodev,			/* read */
	nodev,			/* write */
	nodev,			/* ioctl */
	nodev,			/* devmap */
	nodev,			/* mmap */
	nodev,			/* segmap */
	nochpoll,		/* poll */
	ddi_prop_op,		/* cb_prop_op */
	0,			/* streamtab  */
	D_NEW | D_MP		/* Driver compatibility flag */
};

static struct dev_ops fbt_ops = {
	DEVO_REV,		/* devo_rev */
	0,			/* refcnt */
	fbt_info,		/* get_dev_info */
	nulldev,		/* identify */
	nulldev,		/* probe */
	fbt_attach,		/* attach */
	fbt_detach,		/* detach */
	nodev,			/* reset */
	&fbt_cb_ops,		/* driver operations */
	NULL,			/* bus operations */
	nodev,			/* dev power */
	ddi_quiesce_not_needed,		/* quiesce */
};

/*
 * Module linkage information for the kernel.
 */
static struct modldrv modldrv = {
	&mod_driverops,		/* module type (this is a pseudo driver) */
	"Function Boundary Tracing",	/* name of module */
	&fbt_ops,		/* driver ops */
};

static struct modlinkage modlinkage = {
	MODREV_1,
	(void *)&modldrv,
	NULL
};

int
_init(void)
{
	return (mod_install(&modlinkage));
}

int
_info(struct modinfo *modinfop)
{
	return (mod_info(&modlinkage, modinfop));
}

int
_fini(void)
{
	return (mod_remove(&modlinkage));
}
