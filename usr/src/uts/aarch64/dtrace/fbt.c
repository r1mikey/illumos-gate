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

#include <sys/stdbool.h>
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
#include <sys/privregs.h>
#include <sys/cmn_err.h>
#include <sys/kmem.h>

#define	FBT_INSN_SIZE		4

#define	FBT_PATCHVAL		0xd4200220 /* BRK #0x11 */

#define	FBT_BTI_MASK		0xffffff3f
#define	FBT_BTI_INSTR		0xd503241f

#define	FBT_PACIASP_INSTR	0xd503233f
#define	FBT_PACIBSP_INSTR	0xd503237f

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

#define	FBT_STP_MASK		0xffc00000
#define	FBT_STP_64		0xa9000000 /* signed offset */
#define	FBT_STP_PRE_64		0xa9800000 /* pre-indexed */

#define	FBT_ADD_MASK		0xff800000
#define	FBT_ADD_INSTR		0x91000000
#define	FBT_ADD_RD_SHIFT	0
#define	FBT_ADD_RN_SHIFT	5
#define	FBT_ADD_R_MASK		0x1f
#define	FBT_ADD_IMM_SHIFT	10
#define	FBT_ADD_IMM_MASK	0xfff
#define	FBT_ADD_SHIFT_BIT	(1 << 22) /* LSL #12 */
#define	FBT_ARG1_SHIFT		0
#define	FBT_ARG1_MASK		0x1f
#define	FBT_ARG2_SHIFT		10
#define	FBT_ARG2_MASK		0x1f
#define	FBT_ADDR_SHIFT		5
#define	FBT_ADDR_MASK		0x1f
#define	FBT_OFFSET_SHIFT	15
#define	FBT_OFFSET_SIZE		7
#define	FBT_OFFSET_MASK		((1 << FBT_OFFSET_SIZE) - 1)

#define	FBT_ENTRY		"entry"
#define	FBT_RETURN		"return"
#define	FBT_ADDR2NDX(addr)	((((uintptr_t)(addr)) >> 4) & fbt_probetab_mask)
#define	FBT_PROBETAB_SIZE	0x8000		/* 32k entries - 128K total */

typedef struct fbt_probe {
	struct fbt_probe *fbtp_hashnext;
	uint32_t	*fbtp_patchpoint;
	uint32_t	*fbtp_alias;
	pfn_t		fbtp_pfn;
	int8_t		fbtp_rval;
	uint32_t	fbtp_patchval;
	uint32_t	fbtp_savedval;
	uintptr_t	fbtp_roffset;
	uint32_t	fbtp_framesize;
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
 * Functions excluded from FBT probe creation, grouped by module.
 *
 * There are two such tables:
 * - a compiled-in table for functions known to cause tracing problems (most
 *   commonly on high core count systems).
 * - A table parsed at attach-time from the 'fbt_exclude_list' variable,
 *   patchable via /etc/system and used for troubleshooting.
 *
 * The patchable variable should be set in /etc/system as follows:
 *
 * 	set fbt:fbt_exclude_list="unix:spl0,do_splx;genunix:foo"
 *
 * Modules are separated by semicolons, function names within a module by
 * commas.  Excluding a function excludes both entry and return probes.
 */
typedef struct fbt_exclude {
	const char		*fe_module;
	const char *const	*fe_names;
	size_t			fe_nnames;
} fbt_exclude_t;

static const char *const fbt_exclude_unix[] = {
	/*
	 * xc_serv spin-waits for cross-call messages through xc_get, which
	 * calls xc_extract.  This bogs down large systems, and also affects
	 * probe teardown rendezvous.
	 */
	"xc_extract",
	"xc_get",
	/*
	 * The mutex slow path fires far too often on large systems.
	 */
	"mutex_vector_enter",
	"mutex_vector_exit",
	"mutex_vector_tryenter",
	/*
	 * spl functions are incredibly hot and can bog down large systems.
	 */
	"spl0",
	"spl6",
	"spl7",
	"spl8",
	"splhi",
	"splhigh",
	"splx",
	"splzs",
	"splr",
	"spl_xcall",
	"do_splx",
	/*
	 * syspic_intr_exit is very hot, include syspic_intr_enter to match.
	 */
	"syspic_intr_enter",
	"syspic_intr_exit",
	/*
	 * The architected timer is very hot.
	 */
	"arch_timer_count",
	"read_cntvct",
	"read_cntpct",
	/*
	 * page_nextn is very hot.
	 */
	"page_nextn",
	/*
	 * tenmicrosec is unreachable after boot, but probing it mysteriously
	 * overloads many-core systems.
	 */
	"tenmicrosec",
	NULL
};

static const fbt_exclude_t fbt_exclude_builtin[] = {
	{ "unix", fbt_exclude_unix,
	    sizeof (fbt_exclude_unix) / sizeof (fbt_exclude_unix[0]) - 1 },
	{ NULL, NULL, 0 }
};

char				*fbt_exclude_list = NULL;

/*
 * The parsed table and its backing allocations.  The size fields
 * are the exact kmem_alloc() sizes, kept so cleanup can free each
 * allocation without recounting or deriving sizes from the
 * tokenised buffer.
 */
static struct {
	fbt_exclude_t		*fep_entries;
	size_t			fep_nentries;
	size_t			fep_entries_size;
	char			**fep_names;
	size_t			fep_nnames;
	size_t			fep_names_size;
	char			*fep_buf;
	size_t			fep_buf_size;
} fbt_exclude_parsed;

static bool
fbt_excluded_in(const fbt_exclude_t *entries, const char *modname,
    const char *name)
{
	size_t i, j;

	if (entries == NULL) {
		return (false);
	}

	for (i = 0; entries[i].fe_module != NULL; i++) {
		if (strcmp(entries[i].fe_module, modname) != 0) {
			continue;
		}

		for (j = 0; j < entries[i].fe_nnames; j++) {
			if (strcmp(entries[i].fe_names[j], name) == 0) {
				return (true);
			}
		}
	}

	return (false);
}

static bool
fbt_excluded(const char *modname, const char *name)
{
	return (fbt_excluded_in(fbt_exclude_builtin, modname, name) ||
	    fbt_excluded_in(fbt_exclude_parsed.fep_entries, modname, name));
}

static void
fbt_exclude_parse(void)
{
	char *p, *module;
	size_t nmodules = 1, nnames = 1;

	if (fbt_exclude_list == NULL || fbt_exclude_list[0] == '\0') {
		return;
	}

	for (p = fbt_exclude_list; *p != '\0'; p++) {
		if (*p == ';') {
			nmodules++;
			nnames++;
		} else if (*p == ',') {
			nnames++;
		}
	}

	fbt_exclude_parsed.fep_buf_size = strlen(fbt_exclude_list) + 1;
	fbt_exclude_parsed.fep_buf =
	    kmem_alloc(fbt_exclude_parsed.fep_buf_size, KM_SLEEP);
	(void) strcpy(fbt_exclude_parsed.fep_buf, fbt_exclude_list);

	fbt_exclude_parsed.fep_entries_size =
	    (nmodules + 1) * sizeof (fbt_exclude_t);
	fbt_exclude_parsed.fep_entries =
	    kmem_zalloc(fbt_exclude_parsed.fep_entries_size, KM_SLEEP);

	/* One NULL terminator per module, on top of the names. */
	fbt_exclude_parsed.fep_names_size =
	    (nnames + nmodules) * sizeof (char *);
	fbt_exclude_parsed.fep_names =
	    kmem_zalloc(fbt_exclude_parsed.fep_names_size, KM_SLEEP);

	module = fbt_exclude_parsed.fep_buf;
	while (module != NULL) {
		fbt_exclude_t *entry;
		char *colon, *semi, *token, *next;

		semi = strchr(module, ';');
		next = (semi == NULL) ? NULL : semi + 1;
		if (semi != NULL) {
			*semi = '\0';
		}

		colon = strchr(module, ':');
		if (colon == NULL || colon == module) {
			cmn_err(CE_WARN, "fbt: ignoring malformed "
			    "fbt_exclude_list entry \"%s\"", module);
			module = next;
			continue;
		}

		*colon = '\0';

		if (strpbrk(module, " \t") != NULL) {
			cmn_err(CE_WARN, "fbt: ignoring fbt_exclude_list "
			    "entry with whitespace in module name \"%s\"",
			    module);
			module = next;
			continue;
		}

		entry = &fbt_exclude_parsed.fep_entries[
		    fbt_exclude_parsed.fep_nentries++];
		entry->fe_module = module;
		entry->fe_names = (const char *const *)
		    &fbt_exclude_parsed.fep_names[
		    fbt_exclude_parsed.fep_nnames];

		token = colon + 1;
		while (token != NULL) {
			char *comma = strchr(token, ',');

			if (comma != NULL) {
				*comma = '\0';
			}

			if (token[0] == '\0' ||
			    strpbrk(token, " \t") != NULL) {
				cmn_err(CE_WARN, "fbt: ignoring malformed "
				    "fbt_exclude_list name \"%s\" for "
				    "module \"%s\"", token, module);
			} else {
				fbt_exclude_parsed.fep_names[
				    fbt_exclude_parsed.fep_nnames++] = token;
				entry->fe_nnames++;
			}

			token = (comma == NULL) ? NULL : comma + 1;
		}

		/* NULL-terminate this module's names. */
		fbt_exclude_parsed.fep_nnames++;

		module = next;
	}
}

static void
fbt_exclude_free(void)
{
	if (fbt_exclude_parsed.fep_entries != NULL) {
		kmem_free(fbt_exclude_parsed.fep_entries,
		    fbt_exclude_parsed.fep_entries_size);
	}

	if (fbt_exclude_parsed.fep_names != NULL) {
		kmem_free(fbt_exclude_parsed.fep_names,
		    fbt_exclude_parsed.fep_names_size);
	}

	if (fbt_exclude_parsed.fep_buf != NULL) {
		kmem_free(fbt_exclude_parsed.fep_buf,
		    fbt_exclude_parsed.fep_buf_size);
	}

	bzero(&fbt_exclude_parsed, sizeof (fbt_exclude_parsed));
}

/*
 * Emulate the instruction that was replaced by the breakpoint, by updating the
 * saved registers.
 *
 * The trap handler only understands two return codes: DTRACE_INVOP_RET, which
 * sets pc to x30, and DTRACE_INVOP_NOP, which advances pc by 4.  The return
 * code comes from fbtp_rval, which is set at provide time and returned by
 * fbt_invop.
 */
static void
fbt_emulate(struct regs *rp, uint32_t insn, uintptr_t patchpoint)
{
	if ((insn & FBT_ADD_MASK) == FBT_ADD_INSTR) {
		uint32_t imm = (insn >> FBT_ADD_IMM_SHIFT) & FBT_ADD_IMM_MASK;

		if (insn & FBT_ADD_SHIFT_BIT) {
			imm <<= 12;
		}

		/*
		 * The scan only patches the x29-setting instruction
		 * after the frame is reserved and the frame record
		 * stored: add x29, sp, #off, with mov x29, sp as
		 * the off == 0 encoding.  Emulation is just setting
		 * the frame pointer; nothing is stored from trap
		 * context and SP does not move.
		 */
		rp->r_x29 = rp->r_sp + imm;
		return;
	}

	if ((insn & FBT_B_MASK) == FBT_B_INSTR) {
		int32_t offs = (int32_t)(insn & FBT_B_DATA_MASK);
		int64_t delta;

		/* Sign-extend the 26-bit immediate */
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
	 * The scan only patches the three instructions above, so reaching here
	 * means the scan and the emulation disagree.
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
			 * Entry probe: the first six arguments are
			 * in x0-x5.  x29 and x30 still hold the
			 * caller's values: the frame record is stored,
			 * but the patched instruction that sets x29
			 * has not run yet, so the caller is x30 and
			 * the frame chain starts at the caller's x29.
			 * The probe sits after the frame is
			 * reserved, so present the caller's
			 * SP while the probe runs: stack arguments are
			 * above the reserved frame, and dtrace_getarg()
			 * finds them from the saved SP.
			 */
			rp->r_sp += fbt->fbtp_framesize;
			dtrace_probe(fbt->fbtp_id, rp->r_x0, rp->r_x1,
			    rp->r_x2, rp->r_x3, rp->r_x4, rp->r_x5);
			rp->r_sp -= fbt->fbtp_framesize;
		} else {
			/*
			 * Return probe: arg0 is the return offset,
			 * arg1 is the return value in x0.
			 */
			dtrace_probe(fbt->fbtp_id, fbt->fbtp_roffset, rval,
			    0, 0, 0, 0);
		}

		CPU->cpu_dtrace_caller = 0;
		fbt_emulate(rp, fbt->fbtp_savedval, addr);
		return (fbt->fbtp_rval);
	}

	return (0);
}

static void
fbt_provide_module(void *arg __unused, struct modctl *ctl)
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
	 * KMDB is ineligible for instrumentation - it may execute in any
	 * context, including probe context.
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
		uint32_t framesize;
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
			 * arbitrary context - including probe context.
			 */
			continue;
		}

		if (fbt_excluded(modname, name)) {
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
		 *
		 * XXXARM: we don't really still need this, do we?
		 */
		if (strcmp(name, "_init") == 0) {
			continue;
		}

		if (strcmp(name, "_fini") == 0) {
			continue;
		}

		/*
		 * Exception vectors and trap entry points, by address range.
		 *
		 * The nested per-entry handlers live inside exception_vector.
		 */
		if (vec_start != 0 && sym->st_value >= vec_start &&
		    sym->st_value < vec_end) {
			continue;
		}

		/*
		 * In order to be eligible, the function must begin with
		 * one of the standard frame setups, after any BTI and
		 * PAC instructions:
		 *
		 *	stp	x29, x30, [sp, #-imm]!
		 *	mov	x29, sp
		 *
		 *	sub	sp, sp, #imm
		 *	stp	x29, x30, [sp, #off]
		 *	add	x29, sp, #off
		 *
		 * The patchpoint is the x29-setting instruction.  By
		 * then the function has reserved its stack and stored
		 * the frame record, so emulating it only sets the
		 * frame pointer: nothing is stored from trap context,
		 * SP does not move, and no stack gap is needed at
		 * trap time whatever the frame size.  Anything else
		 * is not probed: no NOP marker for asm functions, and
		 * no frame setup after other instructions.
		 *
		 * Survey of the proto area (494 files, 77696
		 * functions): 59398 stp/mov, 16490 sub/stp/add, the
		 * third instruction was always the add.  Coverage
		 * 97.7%, against 85.9% for the old gap-limited scan.
		 */
		instr = (uint32_t *)sym->st_value;
		limit = (uint32_t *)(sym->st_value + sym->st_size);

		/*
		 * Ignore any BTI and PAC instructions at the start of
		 * the function.  They must stay there for indirect
		 * branches and return-address signing on Armv8.3+.
		 */
		if (instr < limit &&
		    (LE_32(*instr) & FBT_BTI_MASK) == FBT_BTI_INSTR) {
			instr++;
		}

		if (instr < limit &&
		    (LE_32(*instr) == FBT_PACIASP_INSTR ||
		    LE_32(*instr) == FBT_PACIBSP_INSTR)) {
			instr++;
		}

		framesize = 0;

		if (instr + 1 < limit &&
		    (LE_32(*instr) & FBT_STP_MASK) == FBT_STP_PRE_64) {
			uint32_t stp = LE_32(*instr);
			uint32_t add = LE_32(*(instr + 1));
			uint_t base, arg1, arg2, rd, rn;
			int offs;
			uint32_t imm;

			base = (stp >> FBT_ADDR_SHIFT) & FBT_ADDR_MASK;
			arg1 = (stp >> FBT_ARG1_SHIFT) & FBT_ARG1_MASK;
			arg2 = (stp >> FBT_ARG2_SHIFT) & FBT_ARG2_MASK;
			offs = (stp >> FBT_OFFSET_SHIFT) & FBT_OFFSET_MASK;
			rd = (add >> FBT_ADD_RD_SHIFT) & FBT_ADD_R_MASK;
			rn = (add >> FBT_ADD_RN_SHIFT) & FBT_ADD_R_MASK;
			imm = (add >> FBT_ADD_IMM_SHIFT) & FBT_ADD_IMM_MASK;

			if (offs & (1 << (FBT_OFFSET_SIZE - 1))) {
				offs -= (1 << FBT_OFFSET_SIZE);
			}

			if (add & FBT_ADD_SHIFT_BIT) {
				imm <<= 12;
			}

			if (base == 31 && arg1 == 29 && arg2 == 30 &&
			    offs < 0 &&
			    (add & FBT_ADD_MASK) == FBT_ADD_INSTR &&
			    rd == 29 && rn == 31 && imm == 0) {
				framesize = (uint32_t)(-offs * 8);

				if (framesize < 16 ||
				    (framesize & 0xf) != 0) {
					instr = limit;
				} else {
					instr++;
				}
			} else {
				instr = limit;
			}
		} else if (instr + 2 < limit) {
			uint32_t sub = LE_32(*instr);
			uint32_t stp = LE_32(*(instr + 1));
			uint32_t add = LE_32(*(instr + 2));
			uint_t rd, rn, base, arg1, arg2, ard, arn;
			int offs;
			uint32_t imm;

			rd = (sub >> FBT_SUB_RD_SHIFT) & FBT_SUB_R_MASK;
			rn = (sub >> FBT_SUB_RN_SHIFT) & FBT_SUB_R_MASK;
			base = (stp >> FBT_ADDR_SHIFT) & FBT_ADDR_MASK;
			arg1 = (stp >> FBT_ARG1_SHIFT) & FBT_ARG1_MASK;
			arg2 = (stp >> FBT_ARG2_SHIFT) & FBT_ARG2_MASK;
			offs = (stp >> FBT_OFFSET_SHIFT) & FBT_OFFSET_MASK;
			ard = (add >> FBT_ADD_RD_SHIFT) & FBT_ADD_R_MASK;
			arn = (add >> FBT_ADD_RN_SHIFT) & FBT_ADD_R_MASK;
			imm = (add >> FBT_ADD_IMM_SHIFT) & FBT_ADD_IMM_MASK;

			if (offs & (1 << (FBT_OFFSET_SIZE - 1))) {
				offs -= (1 << FBT_OFFSET_SIZE);
			}

			if (add & FBT_ADD_SHIFT_BIT) {
				imm <<= 12;
			}

			if ((sub & FBT_SUB_MASK) == FBT_SUB_INSTR &&
			    rd == 31 && rn == 31 &&
			    (stp & FBT_STP_MASK) == FBT_STP_64 &&
			    base == 31 && arg1 == 29 && arg2 == 30 &&
			    offs >= 0 &&
			    (add & FBT_ADD_MASK) == FBT_ADD_INSTR &&
			    ard == 29 && arn == 31 &&
			    imm == (uint32_t)(offs * 8)) {
				framesize = (sub >> FBT_SUB_IMM_SHIFT) &
				    FBT_SUB_IMM_MASK;

				if (sub & FBT_SUB_SHIFT_BIT) {
					framesize <<= 12;
				}

				/*
				 * The frame record must lie inside the
				 * reserved frame, and the reservation
				 * must keep SP 16-byte aligned.
				 */
				if (framesize < 16 ||
				    (framesize & 0xf) != 0 ||
				    (uint32_t)(offs * 8 + 16) > framesize) {
					instr = limit;
				} else {
					instr += 2;
				}
			} else {
				instr = limit;
			}
		} else {
			instr = limit;
		}
		if (instr >= limit) {
			/*
			 * Not a standard frame setup; do not
			 * probe it.
			 */
			continue;
		}

		fbt = kmem_zalloc(sizeof (fbt_probe_t), KM_SLEEP);
		fbt->fbtp_name = name;
		fbt->fbtp_id = dtrace_probe_create(fbt_id, modname,
		    name, FBT_ENTRY, 3, fbt);
		fbt->fbtp_patchpoint = instr;
		fbt->fbtp_alias = dtrace_text_alias((uintptr_t)instr,
		    &fbt->fbtp_pfn);
		fbt->fbtp_ctl = ctl;
		fbt->fbtp_loadcnt = ctl->mod_loadcnt;
		fbt->fbtp_rval = DTRACE_INVOP_NOP;
		fbt->fbtp_framesize = framesize;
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
			    name, FBT_RETURN, 3, fbt);
		} else {
			retfbt->fbtp_next = fbt;
			fbt->fbtp_id = retfbt->fbtp_id;
		}

		retfbt = fbt;
		fbt->fbtp_patchpoint = instr;
		fbt->fbtp_alias = dtrace_text_alias((uintptr_t)instr,
		    &fbt->fbtp_pfn);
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

static void
fbt_destroy(void *arg __unused, dtrace_id_t id __unused, void *parg)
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
		dtrace_text_release(fbt->fbtp_pfn);
		kmem_free(fbt, sizeof (fbt_probe_t));

		fbt = next;
	} while (fbt != NULL);
}

/*
 * Patch (enable) or unpatch (disable) a chain of probes.
 */
static void
fbt_patch(fbt_probe_t *fbt, boolean_t enable)
{
	fbt_probe_t *p;

	for (p = fbt; p != NULL; p = p->fbtp_next) {
		uint32_t instr = enable ? p->fbtp_patchval : p->fbtp_savedval;

		dtrace_patch_text((uintptr_t)p->fbtp_patchpoint, p->fbtp_alias,
		    instr);
	}
}

static int
fbt_enable(void *arg __unused, dtrace_id_t id __unused, void *parg)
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
	 * doesn't, this module must have been unloaded and reloaded - and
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

static void
fbt_disable(void *arg __unused, dtrace_id_t id __unused, void *parg)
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

static void
fbt_suspend(void *arg __unused, dtrace_id_t id __unused, void *parg)
{
	fbt_probe_t *fbt = parg;
	struct modctl *ctl = fbt->fbtp_ctl;

	ASSERT(ctl->mod_nenabled > 0);

	if (!ctl->mod_loaded || (ctl->mod_loadcnt != fbt->fbtp_loadcnt)) {
		return;
	}

	fbt_patch(fbt, B_FALSE);
}

static void
fbt_resume(void *arg __unused, dtrace_id_t id __unused, void *parg)
{
	fbt_probe_t *fbt = parg;
	struct modctl *ctl = fbt->fbtp_ctl;

	ASSERT(ctl->mod_nenabled > 0);

	if (!ctl->mod_loaded || (ctl->mod_loadcnt != fbt->fbtp_loadcnt)) {
		return;
	}

	fbt_patch(fbt, B_TRUE);
}

static void
fbt_getargdesc(void *arg __unused, dtrace_id_t id __unused,
    void *parg, dtrace_argdesc_t *desc)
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
		 * We have no CTF information for this module, and therefore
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
	{
		DTRACE_STABILITY_EVOLVING,
		DTRACE_STABILITY_EVOLVING,
		DTRACE_CLASS_ISA
	},
	{
		DTRACE_STABILITY_PRIVATE,
		DTRACE_STABILITY_PRIVATE,
		DTRACE_CLASS_UNKNOWN
	},
	{
		DTRACE_STABILITY_PRIVATE,
		DTRACE_STABILITY_PRIVATE,
		DTRACE_CLASS_UNKNOWN
	},
	{
		DTRACE_STABILITY_EVOLVING,
		DTRACE_STABILITY_EVOLVING,
		DTRACE_CLASS_ISA
	},
	{
		DTRACE_STABILITY_PRIVATE,
		DTRACE_STABILITY_PRIVATE,
		DTRACE_CLASS_ISA
	},
};

static dtrace_pops_t fbt_pops = {
	.dtps_provide		= NULL,
	.dtps_provide_module	= fbt_provide_module,
	.dtps_enable		= fbt_enable,
	.dtps_disable		= fbt_disable,
	.dtps_suspend		= fbt_suspend,
	.dtps_resume		= fbt_resume,
	.dtps_getargdesc	= fbt_getargdesc,
	.dtps_getargval		= NULL,
	.dtps_mode		= NULL,
	.dtps_destroy		= fbt_destroy
};

static void
fbt_cleanup(dev_info_t *devi)
{
	dtrace_invop_remove(fbt_invop);
	ddi_remove_minor_node(devi, NULL);
	kmem_free(fbt_probetab, fbt_probetab_size * sizeof (fbt_probe_t *));
	fbt_probetab = NULL;
	fbt_probetab_mask = 0;
	fbt_exclude_free();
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

	fbt_exclude_parse();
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

static int
fbt_info(dev_info_t *dip __unused, ddi_info_cmd_t infocmd,
    void *arg __unused, void **result)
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

static int
fbt_open(dev_t *devp __unused, int flag __unused,
    int otyp __unused, cred_t *cred_p __unused)
{
	return (0);
}

static struct cb_ops fbt_cb_ops = {
	.cb_open	= fbt_open,
	.cb_close	= nodev,
	.cb_strategy	= nulldev,
	.cb_print	= nulldev,
	.cb_dump	= nodev,
	.cb_read	= nodev,
	.cb_write	= nodev,
	.cb_ioctl	= nodev,
	.cb_devmap	= nodev,
	.cb_mmap	= nodev,
	.cb_segmap	= nodev,
	.cb_chpoll	= nochpoll,
	.cb_prop_op	= ddi_prop_op,
	.cb_str		= NULL,
	.cb_flag	= D_NEW | D_MP,
	.cb_rev		= CB_REV,
	.cb_aread	= nodev,
	.cb_awrite	= nodev
};

static struct dev_ops fbt_ops = {
	.devo_rev	= DEVO_REV,
	.devo_refcnt	= 0,
	.devo_getinfo	= fbt_info,
	.devo_identify	= nulldev,
	.devo_probe	= nulldev,
	.devo_attach	= fbt_attach,
	.devo_detach	= fbt_detach,
	.devo_reset	= nodev,
	.devo_cb_ops	= &fbt_cb_ops,
	.devo_bus_ops	= NULL,
	.devo_power	= nodev,
	.devo_quiesce	= ddi_quiesce_not_needed
};

/*
 * Module linkage information for the kernel.
 */
static struct modldrv modldrv = {
	.drv_modops	= &mod_driverops,
	.drv_linkinfo	= "Function Boundary Tracing",
	.drv_dev_ops	= &fbt_ops
};

static struct modlinkage modlinkage = {
	.ml_rev		= MODREV_1,
	.ml_linkage	= { &modldrv, NULL }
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
