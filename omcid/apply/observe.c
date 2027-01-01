// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <string.h>

#include "apply/observe.h"

/**
 * rtnl_link_find - a device of a dump by name
 * @links: the dump
 * @name: the device name
 *
 * Return: the device, or NULL.
 */
const struct oa_link *rtnl_link_find(const struct oa_links *links,
				     const char *name)
{
	unsigned int i;

	for (i = 0; i < links->n; i++) {
		if (!strcmp(links->l[i].name, name))
			return &links->l[i];
	}
	return NULL;
}

/**
 * rtnl_link_forget - drop a deleted device from a dump
 * @links: the dump
 * @entry: the device, an entry of @links
 *
 * The entries after @entry move down by one, so a caller walking the dump
 * must walk it backwards.
 */
void rtnl_link_forget(struct oa_links *links, const struct oa_link *entry)
{
	unsigned int i = entry - links->l;

	if (i >= links->n)
		return;
	memmove(&links->l[i], &links->l[i + 1],
		(links->n - i - 1) * sizeof(links->l[0]));
	links->n--;
}

/**
 * tc_sched_matches - whether a dumped qdisc is the scheduler wanted
 * @qdisc: the qdisc the dump reported
 * @sched: the scheduler
 *
 * Return: true when it is an ets with the same bands, quanta (see
 * tcrules_ets()) and priomap.
 */
bool tc_sched_matches(const struct oa_qdisc_seen *qdisc,
		      const struct model_sched *sched)
{
	uint8_t priomap[16];
	unsigned int i;

	if (!qdisc->ets || qdisc->nbands != MODEL_QUEUES ||
	    qdisc->nstrict != sched->nstrict)
		return false;
	for (i = sched->nstrict; i < MODEL_QUEUES; i++) {
		if (qdisc->quanta[i] !=
		    (uint32_t)sched->quanta[i] * TC_ETS_QUANTUM_PER_WEIGHT)
			return false;
	}
	tcrules_priomap(sched, priomap);
	return !memcmp(priomap, qdisc->priomap, sizeof(priomap));
}
