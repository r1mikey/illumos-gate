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
 */
/*
 * Copyright 2017 Hayashi Naoyuki
 * Copyright 2026 Michael van der Westhuizen
 */

#include <sys/asm_linkage.h>
#include "assym.h"

	/*
	 * dtrace_icookie_t
	 * dtrace_interrupt_disable(void)
	 */
	ENTRY(dtrace_interrupt_disable)
	mrs	x0, daif
	and	x0, x0,  #DAIF_IRQ
	msr	daifset, #DAIF_SETCLEAR_IRQ
	ret
	SET_SIZE(dtrace_interrupt_disable)

	/*
	 * void
	 * dtrace_interrupt_enable(dtrace_icookie_t cookie)
	 */
	ENTRY(dtrace_interrupt_enable)
	ands	x0, x0, #DAIF_IRQ
	b.ne	0f
	msr	daifclr, #DAIF_SETCLEAR_IRQ
0:	ret
	SET_SIZE(dtrace_interrupt_enable)

	/*
	 * void
	 * dtrace_membar_consumer(void)
	 */
	ENTRY(dtrace_membar_consumer)
	dmb	ishld
	ret
	SET_SIZE(dtrace_membar_consumer)

	/*
	 * void
	 * dtrace_membar_producer(void)
	 */
	ENTRY(dtrace_membar_producer)
	dmb	ishst
	ret
	SET_SIZE(dtrace_membar_producer)
