/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: observed state
 *
 * Lookups on what the dumps of libomci-apply reported. Nothing here talks
 * to the kernel.
 */
#ifndef OMCID_OBSERVE_H
#define OMCID_OBSERVE_H

#include <stdbool.h>

#include <libomci-apply/apply.h>

#include "apply/tcrules.h"
#include "model/model.h"

const struct oa_link *rtnl_link_find(const struct oa_links *links,
				     const char *name);
void rtnl_link_forget(struct oa_links *links, const struct oa_link *entry);
bool tc_sched_matches(const struct oa_qdisc_seen *qdisc,
		      const struct model_sched *sched);

#endif
