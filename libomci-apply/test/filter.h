/* SPDX-License-Identifier: LGPL-2.1-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef LIBOMCI_APPLY_TEST_FILTER_H
#define LIBOMCI_APPLY_TEST_FILTER_H

#include <string.h>

#include "libomci-apply/apply.h"

/**
 * t_filter - a filter that matches every frame and passes it
 * @filter: the filter, overwritten
 * @prio: its priority
 */
static inline void t_filter(struct oa_filter *filter, uint16_t prio)
{
	memset(filter, 0, sizeof(*filter));
	filter->dir = OA_EGRESS;
	filter->prio = prio;
	filter->handle = 1;
	filter->priority = -1;
	filter->match.vlans = -1;
	filter->match.tagged = -1;
	filter->match.outer_vid = -1;
	filter->match.outer_pbit = -1;
	filter->match.inner_vid = -1;
	filter->match.inner_pbit = -1;
	filter->match.dscp = -1;
	filter->match.icmp_type = -1;
}

#endif
