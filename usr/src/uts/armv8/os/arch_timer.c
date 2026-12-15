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
 * Copyright 2023 Brian McKenzie
 * Copyright 2024 Michael van der Westhuizen
 */

/*
 * Generic timer interface.
 */

#include <sys/types.h>
#include <sys/cmn_err.h>
#include <sys/controlregs.h>
#include <sys/arch_timer.h>

/* Generic timer control bits */
#define	CNT_CTL_ENABLE	(1u << 0)
#define	CNT_CTL_IMASK	(1u << 1)
#define	CNT_CTL_ISTATUS	(1u << 2)

struct arch_timer_ops {
	void (*write_cnt_cval)(uint64_t);
	uint64_t (*read_cnt_ctl)(void);
	void (*write_cnt_ctl)(uint64_t);
	uint64_t (*read_cnt_ct)(void);
};

static struct arch_timer_ops timer_ops[] = {
	[TMR_PHYS] = {
		.write_cnt_cval = write_cntp_cval,
		.read_cnt_ctl = read_cntp_ctl,
		.write_cnt_ctl = write_cntp_ctl,
		.read_cnt_ct = read_cntpct,
	},
	[TMR_VIRT] = {
		.write_cnt_cval = write_cntv_cval,
		.read_cnt_ctl = read_cntv_ctl,
		.write_cnt_ctl = write_cntv_ctl,
		.read_cnt_ct = read_cntvct,
	},
};

static struct arch_timer_ops *ops;

static uint64_t timer_freq = 0;

/* Timer type for probe-safe functions */
static arch_timer_t arch_timer_type = TMR_VIRT;

void
arch_timer_mask_irq(void)
{
	uint64_t ctl;

	ctl = ops->read_cnt_ctl();
	ctl |= CNT_CTL_IMASK;
	ops->write_cnt_ctl(ctl);
}

void
arch_timer_unmask_irq(void)
{
	uint64_t ctl;

	ctl = ops->read_cnt_ctl();
	ctl &= ~CNT_CTL_IMASK;
	ops->write_cnt_ctl(ctl);
}

void
arch_timer_enable(void)
{
	uint64_t ctl;

	ctl = ops->read_cnt_ctl();
	ctl |= CNT_CTL_ENABLE;
	ops->write_cnt_ctl(ctl);
}

void
arch_timer_disable(void)
{
	uint64_t ctl;

	ctl = ops->read_cnt_ctl();
	ctl &= ~CNT_CTL_ENABLE;
	ops->write_cnt_ctl(ctl);
}

void
arch_timer_set_cval(uint64_t cval)
{
	ops->write_cnt_cval(cval);
}

uint64_t
arch_timer_freq(void)
{
	if (timer_freq)
		return (timer_freq);

	if ((timer_freq = read_cntfrq()) > 0)
		return (timer_freq);

	/* If we got here then we don't have a frequency at all. */
	cmn_err(CE_PANIC, "arch_timer_freq: missing frequency");

	/* NOTREACHED */
	return (0);
}

uint64_t
arch_timer_count(void)
{
	return (ops->read_cnt_ct());
}

/*
 * Probe-safe counter reads.
 *
 * Unlike normal counter reads, we do not do an instruction barrier here.  This
 * is intentional, as dtrace traps are synchronisation points, thanks to the
 * SCTLR_ELx.EIS bit being set on every CPU.  If we kept the ISB this would be
 * three instruction sync barriers per tracepoint, which causes significant
 * overhead when tracing many-core systems.
 */
uint64_t
dtrace_arch_timer_count(void)
{
	uint64_t ct;

	if (arch_timer_type == TMR_PHYS) {
		__asm__ __volatile__(
		    "mrs %0, cntpct_el0;"
		    : "=r" (ct)
		    : /* no input */
		    : "memory");
	} else {
		__asm__ __volatile__(
		    "mrs %0, cntvct_el0;"
		    : "=r" (ct)
		    : /* no input */
		    : "memory");
	}

	return (ct);
}

uint64_t
dtrace_arch_timer_freq(void)
{
	uint64_t freq;

	if (timer_freq) {
		return (timer_freq);
	}

	__asm__ __volatile__("mrs %0, cntfrq_el0" : "=r" (freq) :: "memory");
	if (freq > 0) {
		timer_freq = freq;
		return (freq);
	}

	/*
	 * Yes, panic can be traced.  No, this can never be reached due to
	 * dboot making this assertion before unix even starts and mlsetup
	 * configuring the timer frequency via arch_timer_set_fw_freq well
	 * before dtrace could possibly run.
	 */
	panic("dtrace_arch_timer_freq: missing frequency");
	/* NOTREACHED */
	return (0);
}

void
arch_timer_set_fw_freq(uint64_t freq)
{
	timer_freq = freq;
}

void
arch_timer_select(arch_timer_t type)
{
	ops = &timer_ops[type];
	arch_timer_type = type;
}

void
arch_timer_udelay(uint32_t us)
{
	int32_t delay;
	uint32_t first, last;
	uint32_t ticks_per_usec = (arch_timer_freq() / 1000000) + 1;

	first = arch_timer_count();
	delay = us * ticks_per_usec;

	while (delay > 0) {
		last = arch_timer_count();
		delay -= (last - first);
		first = last;
	}
}
