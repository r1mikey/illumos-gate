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
 * dtrace ISA support for aarch64
 *
 * These are temporary stubs that panic.
 */

#include <sys/dtrace_impl.h>
#include <sys/cmn_err.h>
#include <sys/privregs.h>

void
dtrace_getpcstack(pc_t *pcstack, int pcstack_limit, int aframes,
    uint32_t *intrpc)
{
	panic("dtrace_getpcstack: not implemented");
}

void
dtrace_getupcstack(uint64_t *pcstack, int pcstack_limit)
{
	panic("dtrace_getupcstack: not implemented");
}

int
dtrace_getustackdepth(void)
{
	panic("dtrace_getustackdepth: not implemented");
}

void
dtrace_getufpstack(uint64_t *pcstack, uint64_t *fpstack, int pcstack_limit)
{
	panic("dtrace_getufpstack: not implemented");
}

uint64_t
dtrace_getarg(int arg, int aframes)
{
	panic("dtrace_getarg: not implemented");
}

int
dtrace_getstackdepth(int aframes)
{
	panic("dtrace_getstackdepth: not implemented");
}

ulong_t
dtrace_getreg(struct regs *rp, uint_t reg)
{
	panic("dtrace_getreg: not implemented");
}

void
dtrace_setreg(struct regs *rp, uint_t reg, ulong_t val)
{
	panic("dtrace_setreg: not implemented");
}

void
dtrace_copyin(uintptr_t uaddr, uintptr_t kaddr, size_t size,
    volatile uint16_t *flags)
{
	panic("dtrace_copyin: not implemented");
}

void
dtrace_copyout(uintptr_t kaddr, uintptr_t uaddr, size_t size,
    volatile uint16_t *flags)
{
	panic("dtrace_copyout: not implemented");
}

void
dtrace_copyinstr(uintptr_t uaddr, uintptr_t kaddr, size_t size,
    volatile uint16_t *flags)
{
	panic("dtrace_copyinstr: not implemented");
}

void
dtrace_copyoutstr(uintptr_t kaddr, uintptr_t uaddr, size_t size,
    volatile uint16_t *flags)
{
	panic("dtrace_copyoutstr: not implemented");
}

uint8_t
dtrace_fuword8(void *uaddr)
{
	panic("dtrace_fuword8: not implemented");
}

uint16_t
dtrace_fuword16(void *uaddr)
{
	panic("dtrace_fuword16: not implemented");
}

uint32_t
dtrace_fuword32(void *uaddr)
{
	panic("dtrace_fuword32: not implemented");
}

uint64_t
dtrace_fuword64(void *uaddr)
{
	panic("dtrace_fuword64: not implemented");
}
