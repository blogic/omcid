// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "apply/apply.h"
#include "log.h"
#include "omcid.h"

static_assert(MODEL_TCONT_MAX <= OA_QDISC_SEEN_MAX,
	      "the tc dump must report the qdisc of every T-CONT index");

enum tcont_place {
	TCONT_PLACE_OWN_HOLDER,
	TCONT_PLACE_HOLDER,
	TCONT_PLACE_OWN,
	TCONT_PLACE_FREE,
	TCONT_PLACES,
};

static struct tc_filters no_filters;
static struct tc_filters lock_filters;

/**
 * observed_tcont - note a T-CONT of the dump
 * @arg: the observed state
 * @tcont: the T-CONT
 *
 * A T-CONT without an alloc-id is noted with alloc-id 0xffff. The dump
 * keeps the first MODEL_TCONT_MAX T-CONTs.
 */
static void observed_tcont(void *arg, const struct pon_tcont *tcont)
{
	struct observed *observed = arg;

	if (observed->n_tconts >= MODEL_TCONT_MAX)
		return;
	observed->tconts[observed->n_tconts].index = tcont->index;
	observed->tconts[observed->n_tconts].alloc_id =
		tcont->alloc_id_set ? tcont->alloc_id : 0xffff;
	observed->n_tconts++;
}

/**
 * observed_gem - note a GEM port of the dump
 * @arg: the observed state
 * @pg: the GEM port
 *
 * An absent key ring or queue is noted as 0. The dump keeps the first
 * MODEL_GEM_MAX GEM ports.
 */
static void observed_gem(void *arg, const struct pon_gem *pg)
{
	struct observed *observed = arg;
	struct model_gem *gem;

	if (observed->n_gems >= MODEL_GEM_MAX)
		return;
	gem = &observed->gems[observed->n_gems++];
	gem->gem_id = pg->id;
	gem->dir = pg->dir;
	gem->tcont_index = pg->tcont_index;
	gem->key_ring = pg->key_ring < 0 ? 0 : pg->key_ring;
	gem->hwq = pg->queue < 0 ? 0 : pg->queue;
	gem->no_offload = pg->no_offload > 0;
	gem->push = (struct model_push){
		.set = pg->push_set,
		.tpid = pg->push_tpid,
		.vid = pg->push_vid,
		.pbit = pg->push_pbit,
	};
	gem->flow_vid = pg->flow_vid;
	gem->state = GEM_STATE_LIVE;
}

/**
 * observed_map - note a mapper rule of the dump
 * @arg: the observed state
 * @pm: the mapper rule
 *
 * The dump keeps the first MODEL_MAPPER_RULES_MAX mapper rules.
 */
static void observed_map(void *arg, const struct pon_gem_map *pm)
{
	struct observed *observed = arg;

	if (observed->n_maps >= MODEL_MAPPER_RULES_MAX)
		return;
	observed->maps[observed->n_maps++] = *pm;
}

/**
 * gem_map_request - create or delete a mapper rule
 * @onu: the daemon
 * @set: true to create the rule, false to delete it
 * @map: the rule
 *
 * Return: 0, or a negative errno.
 */
static int gem_map_request(struct omcid *onu, bool set,
			   const struct pon_gem_map *map)
{
	struct pon_gem_map pm = *map;

	pm.dev_id = onu->pon.caps.dev_id;
	return set ? pon_gem_map_new(&onu->pon.lib, &pm) :
		     pon_gem_map_del(&onu->pon.lib, &pm);
}

/**
 * map_same - whether two mapper rules are the same rule
 * @one: a rule
 * @other: another rule
 *
 * Return: true when the mapper, the P-bit and the GEM port are equal.
 */
static bool map_same(const struct pon_gem_map *one,
		     const struct pon_gem_map *other)
{
	return one->ifindex == other->ifindex && one->pbit == other->pbit &&
	       one->gem_id == other->gem_id;
}

/**
 * maps_drop_ifindex - drop the rules of one mapper from a set
 * @maps: the set
 * @count: the number of entries of @maps
 * @ifindex: the gem-mapper network device
 *
 * Return: the number of entries left.
 */
static unsigned int maps_drop_ifindex(struct pon_gem_map *maps,
				      unsigned int count, uint32_t ifindex)
{
	unsigned int i = 0;

	while (i < count) {
		if (maps[i].ifindex == ifindex)
			maps[i] = maps[--count];
		else
			i++;
	}
	return count;
}

/**
 * text_hash - fold a text into a hash
 * @hash: the hash so far
 * @text: the text
 *
 * Return: the FNV-1a hash of @text continued from @hash.
 */
static uint32_t text_hash(uint32_t hash, const char *text)
{
	while (*text)
		hash = (hash ^ (uint8_t)*text++) * APPLY_HASH_PRIME;
	return hash;
}

/**
 * fail_text - count a failed operation and log it
 * @onu: the daemon
 * @what: the operation
 * @why: the reason
 *
 * The failure goes to the log at warning level, or at debug level while
 * the same failures repeat at the longest retry delay.
 */
static void fail_text(struct omcid *onu, const char *what, const char *why)
{
	struct apply *apply = &onu->apply;

	apply->stats.failures++;
	snprintf(apply->last_error, APPLY_ERR_MAX, "%s: %s", what, why);
	apply->run_hash = text_hash(apply->run_hash, apply->last_error);
	if (apply->quiet)
		LOG_D("apply: %s", apply->last_error);
	else
		LOG_W("apply: %s", apply->last_error);
}

/**
 * repeats_count - note the failures of a run that will be retried
 * @apply: the reconciler
 *
 * The same failures APPLY_RETRY_LOUD times in a row at the longest retry
 * delay turn the log of the failures down to debug level, until they
 * change or a run succeeds.
 */
static void repeats_count(struct apply *apply)
{
	bool same = apply->run_hash == apply->last_run_hash;

	if (apply->retry_ms < APPLY_RETRY_MAX_MS || !same) {
		apply->repeats = 0;
		apply->quiet = false;
	} else if (++apply->repeats == APPLY_RETRY_LOUD) {
		apply->quiet = true;
		LOG_W("apply: the failures repeat, logged at debug level now");
	}
	apply->last_run_hash = apply->run_hash;
}

/**
 * fail - count a failed request of the pon family and log it
 * @onu: the daemon
 * @what: the operation
 */
static void fail(struct omcid *onu, const char *what)
{
	fail_text(onu, what, pon_error(&onu->pon.lib));
}

/**
 * fail_tc - count a failed route netlink request and log it
 * @onu: the daemon
 * @what: the operation
 */
static void fail_tc(struct omcid *onu, const char *what)
{
	fail_text(onu, what, pon_nl_error(&onu->rtnl));
}

/**
 * plan_has - whether the plan holds filters for a network device
 * @plan: the plan
 * @name: the name of the device
 *
 * Return: true when @plan names @name.
 */
static bool plan_has(const struct tc_plan *plan, const char *name)
{
	unsigned int i;

	for (i = 0; i < plan->n; i++) {
		if (!strcmp(plan->dev[i]->name, name))
			return true;
	}
	return false;
}

static bool link_is_gem(const struct oa_link *link)
{
	return !strcmp(link->kind, "gem") || !strcmp(link->kind, "gem-mapper");
}

/**
 * link_wanted - whether the link dump keeps a link
 * @link: the link
 * @priv: the daemon
 *
 * Return: true for a GEM or gem-mapper network device, a subscriber port
 * of the profile or another device the plan holds filters for, such as the
 * bridge device of an IP host.
 */
static bool link_wanted(const struct oa_link *link, void *priv)
{
	const struct omcid *onu = priv;
	unsigned int i;

	if (link_is_gem(link))
		return true;
	for (i = 0; i < onu->cfg.n_uni; i++) {
		if (!strcmp(onu->cfg.uni[i].device, link->name))
			return true;
	}
	return plan_has(&onu->apply.plan, link->name);
}

/**
 * observe - read back what the kernel holds
 * @onu: the daemon
 *
 * Each failed dump counts as one failure with its own text in the
 * last_error of the reconciler.
 *
 * Return: 0, or the negative errno of the first dump that failed.
 */
static int observe(struct omcid *onu)
{
	struct observed *observed = &onu->apply.observed;
	uint32_t dev_id = onu->pon.caps.dev_id;
	int err;

	memset(observed, 0, sizeof(*observed));
	err = pon_tcont_dump(&onu->pon.lib, dev_id, observed_tcont, observed);
	if (err) {
		fail(onu, "tcont dump");
		return err;
	}
	err = pon_gem_dump(&onu->pon.lib, dev_id, observed_gem, observed);
	if (err) {
		fail(onu, "gem dump");
		return err;
	}
	err = pon_gem_map_dump(&onu->pon.lib, dev_id, observed_map, observed);
	if (err) {
		fail(onu, "gem map dump");
		return err;
	}
	if (onu->pon.caps.ifindex) {
		err = oa_tc_observe(&onu->rtnl, onu->pon.caps.ifindex,
				    &observed->tc);
		if (err) {
			fail_tc(onu, "tc dump");
			return err;
		}
	}
	err = oa_links_dump(&onu->rtnl, link_wanted, onu, &observed->links);
	if (err) {
		fail_tc(onu, "link dump");
		return err;
	}
	return 0;
}

/**
 * gem_is_mine - whether this process created a GEM port
 * @apply: the reconciler
 * @gem_id: the GEM port
 *
 * Return: true when gem_mine records @gem_id.
 */
static bool gem_is_mine(struct apply *apply, uint32_t gem_id)
{
	unsigned int i;

	for (i = 0; i < apply->n_gem_mine; i++) {
		if (apply->gem_mine[i] == gem_id)
			return true;
	}
	return false;
}

/**
 * gem_mine_add - record a GEM port this process created
 * @apply: the reconciler
 * @gem_id: the GEM port
 */
static void gem_mine_add(struct apply *apply, uint32_t gem_id)
{
	if (gem_is_mine(apply, gem_id) || apply->n_gem_mine >= MODEL_GEM_MAX)
		return;
	apply->gem_mine[apply->n_gem_mine++] = gem_id;
}

/**
 * gem_mine_del - forget a GEM port that was deleted
 * @apply: the reconciler
 * @gem_id: the GEM port
 */
static void gem_mine_del(struct apply *apply, uint32_t gem_id)
{
	unsigned int i;

	for (i = 0; i < apply->n_gem_mine; i++) {
		if (apply->gem_mine[i] != gem_id)
			continue;
		apply->gem_mine[i] = apply->gem_mine[--apply->n_gem_mine];
		return;
	}
}

/**
 * map_in - whether a set of mapper rules holds a rule
 * @maps: the set
 * @count: the number of entries of @maps
 * @map: the rule
 *
 * Return: true when @maps holds a rule equal to @map.
 */
static bool map_in(const struct pon_gem_map *maps, unsigned int count,
		   const struct pon_gem_map *map)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (map_same(&maps[i], map))
			return true;
	}
	return false;
}

/**
 * map_is_mine - whether this process created a mapper rule
 * @apply: the reconciler
 * @map: the rule
 *
 * Return: true when map_mine records @map.
 */
static bool map_is_mine(struct apply *apply, const struct pon_gem_map *map)
{
	return map_in(apply->map_mine, apply->n_map_mine, map);
}

/**
 * map_mine_add - record a mapper rule this process created
 * @apply: the reconciler
 * @map: the rule
 */
static void map_mine_add(struct apply *apply, const struct pon_gem_map *map)
{
	if (map_is_mine(apply, map) ||
	    apply->n_map_mine >= MODEL_MAPPER_RULES_MAX)
		return;
	apply->map_mine[apply->n_map_mine++] = *map;
}

/**
 * map_mine_del - forget a mapper rule that was deleted
 * @apply: the reconciler
 * @map: the rule
 */
static void map_mine_del(struct apply *apply, const struct pon_gem_map *map)
{
	unsigned int i;

	for (i = 0; i < apply->n_map_mine; i++) {
		if (!map_same(&apply->map_mine[i], map))
			continue;
		apply->map_mine[i] = apply->map_mine[--apply->n_map_mine];
		return;
	}
}

/**
 * tcont_find - look a T-CONT up by its index
 * @tconts: the T-CONTs
 * @count: the number of entries of @tconts
 * @index: the T-CONT index
 *
 * Return: the T-CONT, or NULL.
 */
static const struct model_tcont *tcont_find(const struct model_tcont *tconts,
					    unsigned int count, uint32_t index)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (tconts[i].index == index)
			return &tconts[i];
	}
	return NULL;
}

static int tcont_holder(const struct observed *observed, uint32_t alloc_id)
{
	unsigned int i;

	for (i = 0; i < observed->n_tconts; i++) {
		if (observed->tconts[i].alloc_id == alloc_id &&
		    observed->tconts[i].index < MODEL_TCONT_MAX)
			return observed->tconts[i].index;
	}
	return -1;
}

static int tcont_index_free(const struct omcid *onu, const bool *used,
			    const bool *held)
{
	uint32_t i, max = onu->pon.caps.max_tconts;
	int index = -1;

	if (max > MODEL_TCONT_MAX)
		max = MODEL_TCONT_MAX;
	for (i = 0; i < max; i++) {
		if (used[i])
			continue;
		if (!held[i])
			return i;
		if (index < 0)
			index = i;
	}
	return index;
}

static void tconts_move(struct desired *desired, const int *to)
{
	int moved[MODEL_TCONT_MAX];
	unsigned int i;

	for (i = 0; i < MODEL_TCONT_MAX; i++)
		moved[i] = i;
	for (i = 0; i < desired->n_tconts; i++) {
		if (to[i] < 0)
			continue;
		moved[desired->tconts[i].index] = to[i];
		desired->tconts[i].index = to[i];
	}
	for (i = 0; i < desired->n_gems; i++) {
		struct model_gem *gem = &desired->gems[i];

		if (gem->tcont_index >= 0 &&
		    gem->tcont_index < MODEL_TCONT_MAX)
			gem->tcont_index = moved[gem->tcont_index];
	}
	for (i = 0; i < desired->n_scheds; i++) {
		struct model_sched *sched = &desired->scheds[i];

		if (sched->tcont_index < MODEL_TCONT_MAX)
			sched->tcont_index = moved[sched->tcont_index];
	}
}

static int tcont_index_pick(const struct omcid *onu,
			    const struct model_tcont *tcont,
			    enum tcont_place place, const bool *used,
			    const bool *held)
{
	int own = tcont->me_id & 0xff;
	int holder = tcont_holder(&onu->apply.observed, tcont->alloc_id);

	switch (place) {
	case TCONT_PLACE_OWN_HOLDER:
		return holder == own ? own : -1;
	case TCONT_PLACE_HOLDER:
		return holder;
	case TCONT_PLACE_OWN:
		return held[own] && onu->apply.settling ? -1 : own;
	default:
		return tcont_index_free(onu, used, held);
	}
}

static void tconts_place(struct omcid *onu)
{
	const struct observed *observed = &onu->apply.observed;
	struct desired *desired = &onu->apply.desired;
	bool used[MODEL_TCONT_MAX] = { false };
	bool held[MODEL_TCONT_MAX] = { false };
	int to[MODEL_TCONT_MAX];
	unsigned int i, place;

	for (i = 0; i < observed->n_tconts; i++) {
		if (observed->tconts[i].index < MODEL_TCONT_MAX &&
		    observed->tconts[i].alloc_id != 0xffff)
			held[observed->tconts[i].index] = true;
	}
	for (i = 0; i < desired->n_tconts; i++)
		to[i] = -1;

	for (place = 0; place < TCONT_PLACES; place++) {
		for (i = 0; i < desired->n_tconts; i++) {
			const struct model_tcont *tcont = &desired->tconts[i];
			int index;

			if (to[i] >= 0 ||
			    (tcont->me_id & 0xff) >= MODEL_TCONT_MAX)
				continue;
			index = tcont_index_pick(onu, tcont, place, used, held);
			if (index < 0 || used[index])
				continue;
			to[i] = index;
			used[index] = true;
		}
	}
	tconts_move(desired, to);
}

/**
 * gem_desired - look a GEM port of the desired state up
 * @desired: the desired state
 * @gem_id: the GEM port
 *
 * Return: the GEM port, or NULL.
 */
static const struct model_gem *gem_desired(struct desired *desired,
					   uint32_t gem_id)
{
	return model_gem_find(desired, gem_id);
}

/**
 * gem_decides - whether a GEM port gives the kernel object its settings
 * @desired: the desired state
 * @gem: a GEM port of @desired
 *
 * Several GEM port network CTPs can name one GEM port (ITU-T G.988 clause
 * 9.2.3), and the kernel holds one object for it. The first live one of the
 * desired state decides on its settings.
 *
 * Return: true for the live GEM port that decides.
 */
static bool gem_decides(struct desired *desired, const struct model_gem *gem)
{
	return gem->state == GEM_STATE_LIVE &&
	       gem_desired(desired, gem->gem_id) == gem;
}

/**
 * gem_observed - look a GEM port of the kernel up
 * @observed: the observed state
 * @gem_id: the GEM port
 *
 * Return: the GEM port, or NULL.
 */
static const struct model_gem *gem_observed(struct observed *observed,
					    uint32_t gem_id)
{
	unsigned int i;

	for (i = 0; i < observed->n_gems; i++) {
		if (observed->gems[i].gem_id == gem_id)
			return &observed->gems[i];
	}
	return NULL;
}

/**
 * gem_queue - the priority queue of a GEM port
 * @gem: the GEM port
 *
 * A GEM port with no priority queue of its own rides queue 0, as the
 * kernel defaults it, so the desired and the observed side agree on that.
 *
 * Return: the queue.
 */
static int gem_queue(const struct model_gem *gem)
{
	return gem->hwq < 0 ? 0 : gem->hwq;
}

/**
 * gem_same - whether two GEM ports have the same settings
 * @one: a GEM port
 * @other: another GEM port
 *
 * Return: true when direction, T-CONT, key ring, queue, offload, pushed tag
 * and flow VID are equal.
 */
static bool gem_same(const struct model_gem *one,
		     const struct model_gem *other)
{
	return one->dir == other->dir &&
	       one->tcont_index == other->tcont_index &&
	       one->key_ring == other->key_ring &&
	       gem_queue(one) == gem_queue(other) &&
	       one->no_offload == other->no_offload &&
	       one->flow_vid == other->flow_vid &&
	       tcrules_push_same(&one->push, &other->push);
}

/**
 * deletable_gem - whether a run may delete a GEM port
 * @apply: the reconciler
 * @gem_id: the GEM port
 *
 * Return: true once the MIB reset armed the deletes, or for a GEM port
 * this process created.
 */
static bool deletable_gem(struct apply *apply, uint32_t gem_id)
{
	return apply->armed || gem_is_mine(apply, gem_id);
}

/**
 * gone - whether a delete left the object gone
 * @err: the result of the delete
 *
 * The kernel is the authority: an object that is already gone when its
 * delete arrives is deleted.
 *
 * Return: true for success or -ENOENT.
 */
static bool gone(int err)
{
	return err == 0 || err == -ENOENT;
}

/**
 * map_delete - delete a mapper rule the dump reported
 * @onu: the daemon
 * @map: the rule, marked with GEM port 0xffffffff once deleted
 *
 * Return: 0, or 1 when the delete failed.
 */
static int map_delete(struct omcid *onu, struct pon_gem_map *map)
{
	struct apply *apply = &onu->apply;

	if (!gone(gem_map_request(onu, false, map))) {
		fail(onu, "gem-map-del");
		return 1;
	}
	apply->stats.deletes++;
	map_mine_del(apply, map);
	map->gem_id = 0xffffffff;
	return 0;
}

/**
 * maps_of_gem_delete - delete the mapper rules of a GEM port
 * @onu: the daemon
 * @gem_id: the GEM port
 *
 * Return: the number of failed deletes.
 */
static int maps_of_gem_delete(struct omcid *onu, uint32_t gem_id)
{
	struct observed *observed = &onu->apply.observed;
	unsigned int i;
	int errors = 0;

	for (i = 0; i < observed->n_maps; i++) {
		struct pon_gem_map *map = &observed->maps[i];

		if (map->gem_id == gem_id && map->gem_id != 0xffffffff)
			errors += map_delete(onu, map);
	}
	return errors;
}

/**
 * deletable_map - whether a run may delete a mapper rule
 * @apply: the reconciler
 * @map: the rule
 *
 * Return: true once the MIB reset armed the deletes, or for a rule this
 * process created.
 */
static bool deletable_map(struct apply *apply, const struct pon_gem_map *map)
{
	return apply->armed || map_is_mine(apply, map);
}

/**
 * mapdev_rules - the rules of one kernel mapper
 * @onu: the daemon
 * @mapdev: the mapper
 * @out: the rules, which grow
 * @n: the number of entries of @out
 * @absent: incremented for each rule whose gem-mapper network device the
 *	    link dump does not hold
 */
static void mapdev_rules(struct omcid *onu, const struct model_mapdev *mapdev,
			 struct pon_gem_map *out, unsigned int *n,
			 unsigned int *absent)
{
	const struct oa_link *link = NULL;
	unsigned int pbit;

	if (mapdev->ifname[0])
		link = rtnl_link_find(&onu->apply.observed.links,
				      mapdev->ifname);
	for (pbit = 0; pbit < MODEL_PBITS; pbit++) {
		struct pon_gem_map *map = &out[*n];

		if (mapdev->gem_of_pbit[pbit] == MAPPER_GEM_NONE)
			continue;
		if (mapdev->ifname[0] && !link) {
			(*absent)++;
			continue;
		}
		memset(map, 0, sizeof(*map));
		map->dev_id = onu->pon.caps.dev_id;
		map->gem_id = mapdev->gem_of_pbit[pbit];
		map->pbit = pbit;
		map->ifindex = link ? link->ifindex : 0;
		(*n)++;
	}
}

/**
 * maps_desired - the mapper rules of the desired state
 * @onu: the daemon
 * @out: the rules, room for MODEL_MAPPER_RULES_MAX entries
 * @absent: set to the number of rules whose gem-mapper network device the
 *	    link dump does not hold; they are not in @out
 *
 * The mapper of the PON data interface has ifindex 0, a gem-mapper network
 * device the ifindex of the link dump.
 *
 * Return: the number of entries of @out.
 */
static unsigned int maps_desired(struct omcid *onu, struct pon_gem_map *out,
				 unsigned int *absent)
{
	struct desired *desired = &onu->apply.desired;
	unsigned int i, n = 0;

	*absent = 0;
	mapdev_rules(onu, &desired->veip_mapper, out, &n, absent);
	for (i = 0; i < desired->n_mapdevs; i++)
		mapdev_rules(onu, &desired->mapdevs[i], out, &n, absent);
	return n;
}

/**
 * link_is_mine - whether this process created a GEM network device
 * @apply: the reconciler
 * @name: the name of the device
 *
 * Return: true when links_mine records @name.
 */
static bool link_is_mine(struct apply *apply, const char *name)
{
	unsigned int i;

	for (i = 0; i < apply->n_links_mine; i++) {
		if (!strcmp(apply->links_mine[i], name))
			return true;
	}
	return false;
}

/**
 * link_mine_add - record a GEM network device this process created
 * @apply: the reconciler
 * @name: the name of the device
 */
static void link_mine_add(struct apply *apply, const char *name)
{
	if (link_is_mine(apply, name) ||
	    apply->n_links_mine >= APPLY_LINKS_MINE_MAX)
		return;
	snprintf(apply->links_mine[apply->n_links_mine++], IFNAMSIZ, "%s",
		 name);
}

/**
 * link_mine_del - forget a GEM network device that was deleted
 * @apply: the reconciler
 * @name: the name of the device
 */
static void link_mine_del(struct apply *apply, const char *name)
{
	unsigned int i;

	for (i = 0; i < apply->n_links_mine; i++) {
		if (strcmp(apply->links_mine[i], name))
			continue;
		memcpy(apply->links_mine[i],
		       apply->links_mine[--apply->n_links_mine], IFNAMSIZ);
		return;
	}
}

/**
 * filter_mine_forget - forget the filters of a network device that went
 * @apply: the reconciler
 * @ifindex: the device
 */
static void filter_mine_forget(struct apply *apply, unsigned int ifindex)
{
	unsigned int i = 0;

	while (i < apply->n_filter_mine) {
		if (apply->filter_mine[i].ifindex == ifindex)
			apply->filter_mine[i] =
				apply->filter_mine[--apply->n_filter_mine];
		else
			i++;
	}
}

/**
 * link_delete - delete a GEM network device
 * @onu: the daemon
 * @link: the device as the link dump reported it
 *
 * A deleted device leaves the observed links; the filters on it leave the
 * record of what this process installed. The kernel deletes the rules of
 * a gem-mapper network device with it, so they leave the observed rules
 * and the record too.
 *
 * Return: 0, or 1 when the delete failed.
 */
static int link_delete(struct omcid *onu, const struct oa_link *link)
{
	struct apply *apply = &onu->apply;
	struct observed *observed = &apply->observed;

	if (!gone(pon_gem_link_del(&onu->rtnl, link->ifindex))) {
		fail_tc(onu, link->name);
		return 1;
	}
	LOG_N("apply: %s deleted", link->name);
	apply->stats.link_deletes++;
	link_mine_del(apply, link->name);
	filter_mine_forget(apply, link->ifindex);
	observed->n_maps = maps_drop_ifindex(observed->maps, observed->n_maps,
					     link->ifindex);
	apply->n_map_mine = maps_drop_ifindex(apply->map_mine,
					      apply->n_map_mine, link->ifindex);
	rtnl_link_forget(&apply->observed.links, link);
	return 0;
}

/**
 * gem_netdev_desired - the live GEM port that wants a network device
 * @desired: the desired state
 * @name: the name of the device
 *
 * Return: the GEM port, or NULL.
 */
static const struct model_gem *gem_netdev_desired(struct desired *desired,
						  const char *name)
{
	unsigned int i;

	for (i = 0; i < desired->n_gems; i++) {
		if (desired->gems[i].netdev &&
		    desired->gems[i].state == GEM_STATE_LIVE &&
		    !strcmp(desired->gems[i].ifname, name))
			return &desired->gems[i];
	}
	return NULL;
}

/**
 * gem_link_wanted - whether the desired state keeps a GEM network device
 * @desired: the desired state
 * @link: the device as the link dump reported it
 *
 * Return: true when a live GEM port wants the device on the same GEM port,
 * with the same hardware address where both sides name one.
 */
static bool gem_link_wanted(struct desired *desired,
			    const struct oa_link *link)
{
	const struct model_gem *gem = gem_netdev_desired(desired, link->name);

	if (!gem || gem->gem_id != link->gem_id)
		return false;
	return !gem->mac_set || !link->addr_set ||
	       !memcmp(gem->mac, link->addr, sizeof(gem->mac));
}

/**
 * link_kept - whether the desired state keeps a network device of the dump
 * @desired: the desired state
 * @link: the device as the link dump reported it
 *
 * Return: false for a GEM network device that gem_link_wanted() refuses or
 * a gem-mapper network device the desired state does not name; true for
 * every other device, which is not omcid's to delete.
 */
static bool link_kept(struct desired *desired, const struct oa_link *link)
{
	if (!strcmp(link->kind, "gem"))
		return gem_link_wanted(desired, link);
	if (!strcmp(link->kind, "gem-mapper"))
		return model_mapdev_find(desired, link->name);
	return true;
}

/**
 * commit_links_delete - delete the GEM and gem-mapper network devices
 * nothing wants
 * @onu: the daemon
 *
 * Only a device this process created goes, until the MIB reset armed the
 * deletes.
 *
 * Return: the number of failed deletes.
 */
static int commit_links_delete(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	struct oa_links *links = &apply->observed.links;
	unsigned int i;
	int errors = 0;

	for (i = links->n; i-- > 0;) {
		const struct oa_link *link = &links->l[i];

		if (link_kept(&apply->desired, link))
			continue;
		if (!apply->armed && !link_is_mine(apply, link->name))
			continue;
		errors += link_delete(onu, link);
	}
	return errors;
}

/**
 * gem_netdev_release - delete the network device of a GEM port
 * @onu: the daemon
 * @gem_id: the GEM port
 *
 * Return: 0, or 1 when the delete failed.
 */
static int gem_netdev_release(struct omcid *onu, uint32_t gem_id)
{
	struct oa_links *links = &onu->apply.observed.links;
	unsigned int i;

	for (i = 0; i < links->n; i++) {
		const struct oa_link *link = &links->l[i];

		if (strcmp(link->kind, "gem") || link->gem_id != gem_id)
			continue;
		return link_delete(onu, link);
	}
	return 0;
}

/**
 * link_create_note - account for one create of a network device
 * @onu: the daemon
 * @name: the device
 * @err: the result of the create
 * @created: incremented when the create succeeded
 *
 * Return: 0, or 1 when the create failed.
 */
static int link_create_note(struct omcid *onu, const char *name, int err,
			    unsigned int *created)
{
	if (err) {
		fail_tc(onu, name);
		return 1;
	}
	LOG_N("apply: %s created", name);
	onu->apply.stats.link_creates++;
	link_mine_add(&onu->apply, name);
	(*created)++;
	return 0;
}

/**
 * gem_netdevs_create - create the missing GEM and gem-mapper network devices
 * @onu: the daemon
 *
 * Only the GEM and gem-mapper network devices: their link kinds are
 * omcid's own and the distribution cannot create one. The bridges, the
 * port membership and every bring-up are the distribution's, from what
 * network_publish() declares. The links are dumped again after a create.
 *
 * Return: the number of failed operations.
 */
static int gem_netdevs_create(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	struct desired *desired = &apply->desired;
	struct oa_links *links = &apply->observed.links;
	unsigned int i, created = 0;
	int errors = 0;

	for (i = 0; i < desired->n_gems; i++) {
		const struct model_gem *gem = &desired->gems[i];
		int err;

		if (!gem->netdev || gem->state != GEM_STATE_LIVE ||
		    rtnl_link_find(links, gem->ifname))
			continue;
		err = pon_gem_link_add(&onu->rtnl, gem->ifname,
				       onu->pon.caps.ifindex, gem->gem_id,
				       gem->mac_set ? gem->mac : NULL);
		errors += link_create_note(onu, gem->ifname, err, &created);
	}
	for (i = 0; i < desired->n_mapdevs; i++) {
		const char *name = desired->mapdevs[i].ifname;
		int err;

		if (rtnl_link_find(links, name))
			continue;
		err = pon_mapper_link_add(&onu->rtnl, name,
					  onu->pon.caps.ifindex, NULL);
		errors += link_create_note(onu, name, err, &created);
	}
	if (created && oa_links_dump(&onu->rtnl, link_wanted, onu, links)) {
		fail_tc(onu, "link dump");
		errors++;
	}
	return errors;
}

/**
 * uni_link_modes - set the link modes of one subscriber port
 * @onu: the daemon
 * @port: the bridge port of the subscriber port
 *
 * A port keeps its modes when ITU-T G.988 clause 9.5.1 does not define
 * its auto detection code.
 *
 * Return: 0, or 1 when ethtool failed.
 */
static int uni_link_modes(struct omcid *onu,
			  const struct model_bridge_port *port)
{
	struct oa_link_want want;
	struct oa_link_modes cur;
	int err;

	if (eth_autodetect_decode(port->autodetect, &want))
		return 0;
	err = oa_ethtool_link_get(&onu->ethtool, port->device, &cur);
	if (!err)
		err = oa_ethtool_link_set(&onu->ethtool, port->device, &want,
					  &cur);
	if (err) {
		fail_text(onu, port->device, oa_ethtool_error(&onu->ethtool));
		return 1;
	}
	return 0;
}

/**
 * uni_modes - set the link modes of the subscriber ports
 * @onu: the daemon
 *
 * The link modes of a subscriber port are ethtool's, not netifd's: they
 * come from the auto detection code of the PPTP Ethernet UNI (ITU-T G.988
 * clause 9.5.1) and have no interface option.
 *
 * Return: the number of failed ports.
 */
static int uni_modes(struct omcid *onu)
{
	struct desired *desired = &onu->apply.desired;
	unsigned int i, j;
	int errors = 0;

	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		if (!bridge->bridged && !bridge->uni_mapper)
			continue;
		for (j = 0; j < bridge->n_ports; j++) {
			const struct model_bridge_port *port =
				&bridge->ports[j];

			if (port->kind == PORT_UNI && port->device[0])
				errors += uni_link_modes(onu, port);
		}
	}
	return errors;
}

static int filters_commit(struct omcid *onu, unsigned int ifindex,
			  struct tc_filters *fs, struct oa_tc_observed *tc,
			  bool stale_delete);
static int filters_install(struct omcid *onu, unsigned int ifindex,
			   struct tc_filters *fs, struct oa_tc_observed *tc);
static bool filter_observed(struct oa_tc_observed *tc,
			    const struct oa_filter *filter);
static bool filter_seen_omcid(const struct oa_filter_seen *seen);
static const struct oa_filter *filter_desired(struct tc_filters *fs,
					      const struct oa_filter_seen *seen);
static int filter_delete(struct omcid *onu, unsigned int ifindex,
			 struct oa_filter_seen *seen);

static int clsact_add(struct omcid *onu, unsigned int ifindex,
		      const char *what)
{
	if (oa_tc_clsact(&onu->rtnl, ifindex)) {
		fail_tc(onu, what);
		return 1;
	}
	onu->apply.stats.tc_replaces++;
	return 0;
}

static int port_tc_prepare(struct omcid *onu, const struct oa_link *link)
{
	struct oa_tc_observed *tc = &onu->apply.port_tc;

	if (oa_tc_observe(&onu->rtnl, link->ifindex, tc)) {
		fail_tc(onu, link->name);
		return 1;
	}
	return tc->clsact ? 0 : clsact_add(onu, link->ifindex, link->name);
}

static int gem_devices_drop(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	struct oa_links *links = &apply->observed.links;
	unsigned int i;
	int errors = 0;

	for (i = 0; i < links->n; i++) {
		const struct oa_link *link = &links->l[i];

		if (!link_is_gem(link))
			continue;
		if (port_tc_prepare(onu, link)) {
			errors++;
			continue;
		}
		errors += filters_install(onu, link->ifindex, &apply->filters,
					  &apply->port_tc);
	}
	return errors;
}

static int lock_drops_prune(struct omcid *onu, const struct oa_link *link)
{
	struct oa_tc_observed *tc = &onu->apply.port_tc;
	unsigned int i;
	int errors = 0;

	if (onu->apply.closed)
		return 0;
	for (i = 0; i < tc->n_filters; i++) {
		struct oa_filter_seen *seen = &tc->filters[i];

		if (!filter_seen_omcid(seen) ||
		    !filter_desired(&lock_filters, seen))
			continue;
		errors += filter_delete(onu, link->ifindex, seen);
	}
	return errors;
}

/**
 * ports_tc - the filters of the subscriber ports and GEM network devices
 * @onu: the daemon
 *
 * A device outside the plan loses the filters this process installed. Once
 * the MIB reset armed the deletes, it also loses the other filters with
 * the cookie of omcid. Its clsact and the filters without the cookie stay,
 * as other users may own them. A GEM network device keeps its filters while
 * the ONU is locked. Without that lock, and once the subscriber side is open,
 * it also loses the drop filters of a lock that an earlier process installed.
 *
 * Return: the number of failed operations.
 */
static int ports_tc(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	struct oa_links *links = &apply->observed.links;
	struct oa_tc_observed *tc = &apply->port_tc;
	unsigned int i;
	int errors = 0;

	for (i = 0; i < apply->plan.n; i++) {
		struct tc_device *dev = apply->plan.dev[i];
		const struct oa_link *link =
			rtnl_link_find(links, dev->name);

		if (!link)
			continue;
		if (port_tc_prepare(onu, link)) {
			errors++;
			continue;
		}
		mcast_filters_check(onu, link->name, tc);
		errors += filters_commit(onu, link->ifindex, &dev->filters, tc,
					 apply->armed);
		errors += lock_drops_prune(onu, link);
	}
	for (i = 0; i < links->n; i++) {
		const struct oa_link *link = &links->l[i];

		if (plan_has(&apply->plan, link->name))
			continue;
		if (apply->desired.onu_locked && link_is_gem(link))
			continue;
		if (oa_tc_observe(&onu->rtnl, link->ifindex, tc) || !tc->clsact)
			continue;
		errors += filters_commit(onu, link->ifindex, &no_filters, tc,
					 apply->armed);
		errors += lock_drops_prune(onu, link);
	}
	return errors;
}

/**
 * commit_links - bring the network devices to the desired state
 * @onu: the daemon
 *
 * Creates the missing GEM network devices, then sets the link modes and
 * the filters of the ports.
 *
 * Return: the number of failed operations.
 */
static int commit_links(struct omcid *onu)
{
	int errors = gem_netdevs_create(onu);

	errors += uni_modes(onu);
	return errors + ports_tc(onu);
}

/**
 * audit_links - count the GEM and gem-mapper network devices and port
 * filters missing
 * @onu: the daemon
 * @absent: incremented by the filters of each planned device that does not
 *	    exist and that no run creates, as a subscriber port that is not
 *	    there
 *
 * Only what omcid owns counts. The bridges, the port membership, the
 * bridge port flags and every up state are the distribution's, from the
 * set network_publish() declares.
 *
 * Return: the mismatches a run can repair.
 */
static unsigned int audit_links(struct omcid *onu, unsigned int *absent)
{
	struct apply *apply = &onu->apply;
	struct desired *desired = &apply->desired;
	struct oa_links *links = &apply->observed.links;
	unsigned int i, j, mismatches = 0;

	for (i = 0; i < desired->n_gems; i++) {
		const struct model_gem *gem = &desired->gems[i];

		if (!gem->netdev || gem->state != GEM_STATE_LIVE)
			continue;
		if (!rtnl_link_find(links, gem->ifname))
			mismatches++;
	}
	for (i = 0; i < desired->n_mapdevs; i++) {
		if (!rtnl_link_find(links, desired->mapdevs[i].ifname))
			mismatches++;
	}
	for (i = 0; i < apply->plan.n; i++) {
		struct tc_device *dev = apply->plan.dev[i];
		const struct oa_link *link = rtnl_link_find(links, dev->name);

		if (!link && !gem_netdev_desired(desired, dev->name)) {
			*absent += dev->filters.n;
			continue;
		}
		if (!link ||
		    oa_tc_observe(&onu->rtnl, link->ifindex, &apply->port_tc)) {
			mismatches += dev->filters.n;
			continue;
		}
		tcrules_handles_set(&dev->filters);
		mcast_filters_check(onu, link->name, &apply->port_tc);
		for (j = 0; j < dev->filters.n; j++) {
			if (!filter_observed(&apply->port_tc,
					     &dev->filters.f[j]))
				mismatches++;
		}
	}
	return mismatches;
}

/**
 * gem_remove - delete a GEM port with its mapper rules and network device
 * @onu: the daemon
 * @gem_id: the GEM port ID
 *
 * A GEM port the kernel no longer holds counts as deleted.
 *
 * Return: the number of failed operations.
 */
static int gem_remove(struct omcid *onu, uint32_t gem_id)
{
	struct apply *apply = &onu->apply;
	int errors = 0;

	errors += maps_of_gem_delete(onu, gem_id);
	errors += gem_netdev_release(onu, gem_id);
	if (!gone(pon_gem_del(&onu->pon.lib, onu->pon.caps.dev_id, gem_id))) {
		fail(onu, "gem-del");
		return errors + 1;
	}
	apply->stats.deletes++;
	gem_mine_del(apply, gem_id);
	return errors;
}

/**
 * commit_deletes - delete the mapper rules, GEM ports and T-CONTs nothing
 * wants
 * @onu: the daemon
 *
 * A rule whose P-bit maps to another GEM port than the desired one goes,
 * as the kernel refuses a second rule for one P-bit of a mapper.
 * The order follows the dependencies: rules, then GEM ports with their
 * rules and network devices, then T-CONTs. A GEM port whose settings
 * differ from the desired ones goes whoever created it. Any other object
 * goes only when this process created it, or once the MIB reset armed the
 * deletes.
 *
 * Return: the number of failed operations.
 */
static int commit_deletes(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	struct desired *desired = &apply->desired;
	struct observed *observed = &apply->observed;
	struct pon_gem_map want[MODEL_MAPPER_RULES_MAX];
	unsigned int i, n_want, absent;
	int errors = 0;

	n_want = maps_desired(onu, want, &absent);
	for (i = 0; i < observed->n_maps; i++) {
		struct pon_gem_map *map = &observed->maps[i];

		if (map_in(want, n_want, map) || !deletable_map(apply, map))
			continue;
		errors += map_delete(onu, map);
	}

	for (i = 0; i < observed->n_gems; i++) {
		const struct model_gem *gem = &observed->gems[i];
		const struct model_gem *want =
			gem_desired(desired, gem->gem_id);

		if (want && gem_same(want, gem))
			continue;
		if (!want && !deletable_gem(apply, gem->gem_id))
			continue;
		errors += gem_remove(onu, gem->gem_id);
	}

	for (i = 0; i < observed->n_tconts; i++) {
		uint32_t index = observed->tconts[i].index;

		if (index >= MODEL_TCONT_MAX ||
		    tcont_find(desired->tconts, desired->n_tconts, index))
			continue;
		if (!apply->armed && !apply->tcont_mine[index])
			continue;
		if (!gone(pon_tcont_del(&onu->pon.lib, onu->pon.caps.dev_id,
					index))) {
			fail(onu, "tcont-del");
			errors++;
			continue;
		}
		apply->stats.deletes++;
		apply->tcont_mine[index] = false;
	}
	return errors;
}

/**
 * gem_create - create a GEM port
 * @onu: the daemon
 * @gem: the GEM port
 *
 * Return: 0, or a negative errno.
 */
static int gem_create(struct omcid *onu, const struct model_gem *gem)
{
	struct pon_gem pg = {
		.dev_id = onu->pon.caps.dev_id,
		.id = gem->gem_id,
		.dir = gem->dir,
		.tcont_index = gem->tcont_index,
		.key_ring = gem->key_ring,
		.queue = gem_queue(gem),
		.no_offload = gem->no_offload,
		.push_set = gem->push.set,
		.push_tpid = gem->push.tpid,
		.push_vid = gem->push.vid,
		.push_pbit = gem->push.pbit,
		.flow_vid = gem->flow_vid,
	};

	return pon_gem_new(&onu->pon.lib, &pg);
}

/**
 * commit_creates - create the missing T-CONTs and GEM ports
 * @onu: the daemon
 *
 * A GEM port whose settings differ is deleted with its rules and network
 * device and created again, except while the reconciler settles. The
 * mapper rules follow the network devices, see maps_create().
 *
 * Return: the number of failed operations.
 */
static int commit_creates(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	struct desired *desired = &apply->desired;
	struct observed *observed = &apply->observed;
	unsigned int i;
	int errors = 0;

	memset(apply->tcont_set_now, 0, sizeof(apply->tcont_set_now));
	for (i = 0; i < desired->n_tconts; i++) {
		const struct model_tcont *tcont = &desired->tconts[i];
		const struct model_tcont *have =
			tcont_find(observed->tconts, observed->n_tconts,
				   tcont->index);

		if (tcont->index >= MODEL_TCONT_MAX ||
		    (have && have->alloc_id == tcont->alloc_id))
			continue;
		if (pon_tcont_set(&onu->pon.lib, onu->pon.caps.dev_id,
				  tcont->index, tcont->alloc_id)) {
			fail(onu, "tcont-set");
			errors++;
			continue;
		}
		apply->stats.creates++;
		apply->tcont_mine[tcont->index] = true;
		apply->tcont_set_now[tcont->index] = true;
	}

	for (i = 0; i < desired->n_gems; i++) {
		const struct model_gem *gem = &desired->gems[i];
		const struct model_gem *have;

		if (!gem_decides(desired, gem))
			continue;
		have = gem_observed(observed, gem->gem_id);
		if (have && (gem_same(have, gem) || apply->settling))
			continue;
		if (have) {
			errors += maps_of_gem_delete(onu, gem->gem_id);
			errors += gem_netdev_release(onu, gem->gem_id);
			if (!gone(pon_gem_del(&onu->pon.lib,
					      onu->pon.caps.dev_id,
					      gem->gem_id))) {
				fail(onu, "gem-del before re-add");
				errors++;
				continue;
			}
		}
		if (gem_create(onu, gem)) {
			fail(onu, "gem-new");
			errors++;
			continue;
		}
		apply->stats.creates++;
		gem_mine_add(apply, gem->gem_id);
	}
	return errors;
}

/**
 * maps_create - create the missing mapper rules
 * @onu: the daemon
 *
 * Runs after the network devices are created, as a rule of a gem-mapper
 * network device names its ifindex. A rule waits for its GEM port to be
 * desired. A rule whose device the link dump does not hold counts as a
 * failure, so that a retry creates it.
 *
 * Return: the number of failed operations.
 */
static int maps_create(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	struct observed *observed = &apply->observed;
	struct pon_gem_map want[MODEL_MAPPER_RULES_MAX];
	unsigned int i, n_want, absent;
	int errors;

	n_want = maps_desired(onu, want, &absent);
	errors = absent;
	for (i = 0; i < n_want; i++) {
		if (map_in(observed->maps, observed->n_maps, &want[i]) ||
		    !gem_desired(&apply->desired, want[i].gem_id))
			continue;
		if (gem_map_request(onu, true, &want[i])) {
			fail(onu, "gem-map-set");
			errors++;
			continue;
		}
		apply->stats.creates++;
		map_mine_add(apply, &want[i]);
	}
	return errors;
}

/**
 * qdisc_observed - the qdisc the dump reported for a T-CONT
 * @tc: the tc state of the data interface
 * @tcont_index: the T-CONT index
 *
 * Return: the qdisc, or NULL.
 */
static const struct oa_qdisc_seen *qdisc_observed(struct oa_tc_observed *tc,
						  uint32_t tcont_index)
{
	unsigned int i;

	for (i = 0; i < tc->n_qdiscs; i++) {
		if (tc->qdiscs[i].tcont_index == tcont_index)
			return &tc->qdiscs[i];
	}
	return NULL;
}

static const struct oa_qdisc_seen *
sched_observed(struct oa_tc_observed *tc, const struct model_sched *sched)
{
	const struct oa_qdisc_seen *qdisc = qdisc_observed(tc,
							   sched->tcont_index);

	return qdisc && tc_sched_matches(qdisc, sched) ? qdisc : NULL;
}

/**
 * sched_desired - the desired scheduler of a T-CONT
 * @desired: the desired state
 * @tcont_index: the T-CONT index
 *
 * Return: the scheduler, or NULL.
 */
static const struct model_sched *sched_desired(struct desired *desired,
					       uint32_t tcont_index)
{
	unsigned int i;

	for (i = 0; i < desired->n_scheds; i++) {
		if (desired->scheds[i].tcont_index == tcont_index)
			return &desired->scheds[i];
	}
	return NULL;
}

/**
 * filter_seen_omcid - whether a dumped filter carries the cookie of omcid
 * @seen: the dumped filter
 *
 * Return: true for a flower filter with the cookie TC_COOKIE.
 */
static bool filter_seen_omcid(const struct oa_filter_seen *seen)
{
	return seen->flower && seen->cookie_len == TC_COOKIE_LEN &&
	       !memcmp(seen->cookie, TC_COOKIE, TC_COOKIE_LEN);
}

/**
 * filter_seen_is - whether a dumped filter sits where a desired one goes
 * @seen: the dumped filter
 * @filter: the desired filter
 *
 * Return: true when direction, chain, priority and handle are equal.
 */
static bool filter_seen_is(const struct oa_filter_seen *seen,
			   const struct oa_filter *filter)
{
	return seen->dir == filter->dir && seen->chain == filter->chain &&
	       seen->prio == filter->prio && seen->handle == filter->handle;
}

/**
 * filter_seen_same - whether two dumped filters are one filter
 * @one: a filter
 * @other: another filter
 *
 * Return: true when direction, chain, priority and handle are equal.
 */
static bool filter_seen_same(const struct oa_filter_seen *one,
			     const struct oa_filter_seen *other)
{
	return one->dir == other->dir && one->chain == other->chain &&
	       one->prio == other->prio && one->handle == other->handle;
}

/**
 * filter_desired - the desired filter at the position of a dumped one
 * @fs: the desired filters
 * @seen: the dumped filter
 *
 * Return: the desired filter, or NULL.
 */
static const struct oa_filter *filter_desired(struct tc_filters *fs,
					      const struct oa_filter_seen *seen)
{
	unsigned int i;

	for (i = 0; i < fs->n; i++) {
		if (filter_seen_is(seen, &fs->f[i]))
			return &fs->f[i];
	}
	return NULL;
}

/**
 * filter_observed - whether the dump holds a desired filter
 * @tc: the tc state of a device
 * @filter: the desired filter
 *
 * Return: true when a dumped filter with the cookie of omcid sits at the
 * position of @filter.
 */
static bool filter_observed(struct oa_tc_observed *tc,
			    const struct oa_filter *filter)
{
	unsigned int i;

	for (i = 0; i < tc->n_filters; i++) {
		if (filter_seen_is(&tc->filters[i], filter) &&
		    filter_seen_omcid(&tc->filters[i]))
			return true;
	}
	return false;
}

/**
 * filter_mine_find - the record of a filter this process installed
 * @apply: the reconciler
 * @ifindex: the device of the filter
 * @seen: the filter
 *
 * Return: the index in filter_mine, or -1.
 */
static int filter_mine_find(struct apply *apply, unsigned int ifindex,
			    const struct oa_filter_seen *seen)
{
	unsigned int i;

	for (i = 0; i < apply->n_filter_mine; i++) {
		const struct apply_filter *entry = &apply->filter_mine[i];

		if (entry->ifindex == ifindex &&
		    filter_seen_same(&entry->seen, seen))
			return i;
	}
	return -1;
}

/**
 * filter_is_mine - whether this process installed a filter
 * @apply: the reconciler
 * @ifindex: the device of the filter
 * @seen: the filter
 *
 * Return: true when filter_mine records it.
 */
static bool filter_is_mine(struct apply *apply, unsigned int ifindex,
			   const struct oa_filter_seen *seen)
{
	return filter_mine_find(apply, ifindex, seen) >= 0;
}

/**
 * filter_mine_grow - make room for one more record of a filter
 * @apply: the reconciler
 *
 * The room doubles from TC_FILTER_MAX entries up to
 * APPLY_FILTERS_MINE_MAX.
 *
 * Return: true when @apply has room for one more entry.
 */
static bool filter_mine_grow(struct apply *apply)
{
	struct apply_filter *grown;
	unsigned int size;

	if (apply->n_filter_mine < apply->filter_mine_size)
		return true;
	if (apply->filter_mine_size >= APPLY_FILTERS_MINE_MAX)
		return false;
	size = apply->filter_mine_size ? apply->filter_mine_size * 2 :
					 TC_FILTER_MAX;
	if (size > APPLY_FILTERS_MINE_MAX)
		size = APPLY_FILTERS_MINE_MAX;
	grown = realloc(apply->filter_mine, size * sizeof(*grown));
	if (!grown) {
		LOG_W("apply: no memory for the records of %u filters", size);
		return false;
	}
	apply->filter_mine = grown;
	apply->filter_mine_size = size;
	return true;
}

/**
 * filter_mine_add - record a filter this process installed
 * @apply: the reconciler
 * @ifindex: the device of the filter
 * @filter: the filter
 */
static void filter_mine_add(struct apply *apply, unsigned int ifindex,
			    const struct oa_filter *filter)
{
	struct apply_filter entry = {
		.ifindex = ifindex,
		.seen = { filter->dir, filter->chain, filter->prio,
			  filter->handle, true },
	};

	if (filter_is_mine(apply, ifindex, &entry.seen) ||
	    !filter_mine_grow(apply))
		return;
	apply->filter_mine[apply->n_filter_mine++] = entry;
}

/**
 * filter_mine_del - forget a filter that was deleted
 * @apply: the reconciler
 * @ifindex: the device of the filter
 * @seen: the filter
 */
static void filter_mine_del(struct apply *apply, unsigned int ifindex,
			    const struct oa_filter_seen *seen)
{
	int slot = filter_mine_find(apply, ifindex, seen);

	if (slot >= 0)
		apply->filter_mine[slot] =
			apply->filter_mine[--apply->n_filter_mine];
}

/**
 * filter_fail - count a failed filter request and log it
 * @onu: the daemon
 * @what: the operation
 * @dir: the direction of the filter
 * @chain: the chain of the filter
 * @prio: the priority of the filter
 * @handle: the handle of the filter
 */
static void filter_fail(struct omcid *onu, const char *what, uint8_t dir,
			uint8_t chain, uint16_t prio, uint32_t handle)
{
	char text[64];

	snprintf(text, sizeof(text), "%s %s chain %u prio %u handle %08x", what,
		 dir == OA_INGRESS ? "ingress" : "egress", chain, prio, handle);
	fail_tc(onu, text);
}

/**
 * filter_delete - delete a dumped filter
 * @onu: the daemon
 * @ifindex: the device of the filter
 * @seen: the filter, marked with handle 0 once deleted
 *
 * Return: 0, or 1 when the delete failed.
 */
static int filter_delete(struct omcid *onu, unsigned int ifindex,
			 struct oa_filter_seen *seen)
{
	struct apply *apply = &onu->apply;

	LOG_D("apply: filter delete %s chain %u prio %u handle %08x",
	      seen->dir == OA_INGRESS ? "ingress" : "egress", seen->chain,
	      seen->prio, seen->handle);
	if (!gone(oa_tc_filter_del(&onu->rtnl, ifindex, seen))) {
		filter_fail(onu, "filter delete", seen->dir, seen->chain,
			    seen->prio, seen->handle);
		return 1;
	}
	apply->stats.tc_deletes++;
	filter_mine_del(apply, ifindex, seen);
	seen->handle = 0;
	return 0;
}

static int filters_install(struct omcid *onu, unsigned int ifindex,
			   struct tc_filters *fs, struct oa_tc_observed *tc)
{
	struct apply *apply = &onu->apply;
	unsigned int i, j;
	int errors = 0;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		if (filter_observed(tc, filter))
			continue;
		for (j = 0; j < tc->n_filters; j++) {
			struct oa_filter_seen *seen = &tc->filters[j];

			if (!seen->handle || seen->dir != filter->dir ||
			    seen->chain != filter->chain ||
			    seen->prio != filter->prio)
				continue;
			if (filter_seen_omcid(seen) && filter_desired(fs, seen))
				continue;
			errors += filter_delete(onu, ifindex, seen);
		}
		LOG_D("apply: filter replace %s chain %u prio %u handle %08x",
		      filter->dir == OA_INGRESS ? "ingress" : "egress",
		      filter->chain, filter->prio, filter->handle);
		if (oa_tc_filter_replace(&onu->rtnl, ifindex, filter)) {
			filter_fail(onu, "filter", filter->dir, filter->chain,
				    filter->prio, filter->handle);
			errors++;
			continue;
		}
		apply->stats.tc_replaces++;
		filter_mine_add(apply, ifindex, filter);
	}

	return errors;
}

static bool join_filter_known(const struct omcid *onu, unsigned int ifindex,
			      const struct oa_filter_seen *seen)
{
	const struct oa_links *links = &onu->apply.observed.links;
	unsigned int i;

	if (tcrules_flow_index(seen) < 0)
		return false;
	for (i = 0; i < links->n; i++)
		if (links->l[i].ifindex == ifindex)
			return mcast_filter_known(onu, links->l[i].name, seen);
	return false;
}

static int filters_prune(struct omcid *onu, unsigned int ifindex,
			 struct tc_filters *fs, struct oa_tc_observed *tc,
			 bool stale_delete)
{
	unsigned int i;
	int errors = 0;

	for (i = 0; i < tc->n_filters; i++) {
		struct oa_filter_seen *seen = &tc->filters[i];

		if (!seen->handle || !filter_seen_omcid(seen) ||
		    filter_desired(fs, seen))
			continue;
		if (join_filter_known(onu, ifindex, seen))
			continue;
		if (!stale_delete && tcrules_flow_index(seen) < 0 &&
		    !filter_is_mine(&onu->apply, ifindex, seen))
			continue;
		errors += filter_delete(onu, ifindex, seen);
	}
	return errors;
}

/**
 * filters_commit - bring the filters of one device to the desired set
 * @onu: the daemon
 * @ifindex: the device
 * @fs: the desired filters
 * @tc: the tc state the dump reported for the device
 * @stale_delete: delete the filters of omcid that another process installed
 *
 * A filter at a position the desired set uses is replaced whatever
 * installed it, unless it is a desired filter with the cookie of omcid:
 * one priority can hold many desired filters; a replace of one of them
 * leaves the others in place. Another filter goes when it carries
 * the cookie of omcid and this process installed it, or with
 * @stale_delete. A filter of a join goes when the join table does not have
 * it; the others are the business of the multicast control function.
 *
 * Return: the number of failed operations.
 */
static int filters_commit(struct omcid *onu, unsigned int ifindex,
			  struct tc_filters *fs, struct oa_tc_observed *tc,
			  bool stale_delete)
{
	int errors;

	tcrules_handles_set(fs);
	errors = filters_install(onu, ifindex, fs, tc);
	return errors + filters_prune(onu, ifindex, fs, tc, stale_delete);
}

static int pon_filters_commit(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	struct oa_tc_observed *tc = &apply->observed.tc;
	unsigned int ifindex = onu->pon.caps.ifindex;
	int errors;

	if (!ifindex) {
		fail_text(onu, "close", "the PON device has no data interface");
		return 1;
	}
	if (!tc->clsact && clsact_add(onu, ifindex, "clsact"))
		return 1;
	tcrules_handles_set(&apply->filters);
	errors = filters_install(onu, ifindex, &apply->filters, tc);
	if (errors && apply->desired.veip_locked)
		return errors;
	return errors + filters_prune(onu, ifindex, &apply->filters, tc, true);
}

/**
 * commit_tc - bring the tc state of the data interface to the desired one
 * @onu: the daemon
 *
 * The data interface gets its mq root, its clsact, the schedulers of the
 * T-CONTs and the filters. A scheduler nothing wants falls back to
 * fq_codel when this process installed it, or once the MIB reset armed
 * the deletes. A T-CONT the current run set gets its scheduler again. A
 * stale filter at a position the desired set uses would classify beside
 * the wanted one, so it goes whatever created it; so does a filter with the
 * cookie of omcid at a position nothing uses. The scheduler of a T-CONT at an
 * index of MODEL_TCONT_MAX or above is left alone.
 *
 * Return: the number of failed operations.
 */
static int commit_tc(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	struct desired *desired = &apply->desired;
	struct oa_tc_observed *tc = &apply->observed.tc;
	unsigned int ifindex = onu->pon.caps.ifindex;
	unsigned int i;
	int errors = 0;

	if (!ifindex)
		return 0;

	if (!tc->mq_root) {
		if (oa_tc_mq_root(&onu->rtnl, ifindex)) {
			fail_tc(onu, "mq root");
			return 1;
		}
		apply->stats.tc_replaces++;
	}

	for (i = 0; i < tc->n_qdiscs; i++) {
		const struct oa_qdisc_seen *qdisc = &tc->qdiscs[i];
		uint32_t index = qdisc->tcont_index;

		if (!qdisc->ets || index >= MODEL_TCONT_MAX ||
		    sched_desired(desired, index))
			continue;
		if (!apply->armed && !apply->sched_mine[index])
			continue;
		if (oa_tc_fq_codel_replace(&onu->rtnl, ifindex, index)) {
			fail_tc(onu, "ets removal");
			errors++;
			continue;
		}
		apply->stats.tc_deletes++;
		apply->sched_mine[index] = false;
	}

	for (i = 0; i < desired->n_scheds; i++) {
		const struct model_sched *sched = &desired->scheds[i];
		uint32_t index = sched->tcont_index;
		struct oa_ets ets;

		if (index >= MODEL_TCONT_MAX)
			continue;
		if (sched_observed(tc, sched) && !apply->tcont_set_now[index])
			continue;
		tcrules_ets(sched, &ets);
		if (oa_tc_ets_replace(&onu->rtnl, ifindex, &ets)) {
			fail_tc(onu, "ets");
			errors++;
			continue;
		}
		apply->stats.tc_replaces++;
		apply->sched_mine[index] = true;
	}

	return errors + pon_filters_commit(onu);
}

/**
 * audit_tc - count the parts of the tc state of the data interface missing
 * @onu: the daemon
 *
 * A T-CONT at an index of MODEL_TCONT_MAX or above counts in
 * limits_check(), not here.
 *
 * Return: the number of mismatches.
 */
static unsigned int audit_tc(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	struct desired *desired = &apply->desired;
	struct oa_tc_observed *tc = &apply->observed.tc;
	unsigned int i, mismatches = 0;

	if (!onu->pon.caps.ifindex)
		return 0;
	if (!tc->mq_root)
		mismatches++;
	if (!tc->clsact)
		mismatches++;
	for (i = 0; i < desired->n_scheds; i++) {
		const struct model_sched *sched = &desired->scheds[i];

		if (sched->tcont_index >= MODEL_TCONT_MAX)
			continue;
		if (!sched_observed(tc, sched))
			mismatches++;
	}
	tcrules_handles_set(&apply->filters);
	for (i = 0; i < apply->filters.n; i++) {
		if (!filter_observed(tc, &apply->filters.f[i]))
			mismatches++;
	}
	return mismatches;
}

/**
 * limits_report - log each count of what is left out that changed
 * @last: the counts last reported
 * @now: the counts now
 *
 * A count that fell to 0 is not logged.
 */
static void limits_report(const struct apply_limits *last,
			  const struct apply_limits *now)
{
	if (now->gems && now->gems != last->gems)
		LOG_W("apply: %u GEM ports do not fit the table of %u",
		      now->gems, MODEL_GEM_MAX);
	if (now->gem_settings && now->gem_settings != last->gem_settings)
		LOG_W("apply: the settings of %u GEM port network CTPs are left out, another one with the same Port-ID decides",
		      now->gem_settings);
	if (now->devices && now->devices != last->devices)
		LOG_W(
		      "apply: %u network devices get no filters, the limit is %u",
		      now->devices, TC_DEVICE_MAX);
	if (now->links && now->links != last->links)
		LOG_W(
		      "apply: the link dump left %u network devices out, the limit is %u",
		      now->links, OA_LINKS_MAX);
	if (now->maps && now->maps != last->maps)
		LOG_W("apply: %u steering rules do not fit the table",
		      now->maps);
	if (now->filters && now->filters != last->filters)
		LOG_W("apply: %u filters over the limit", now->filters);
	if (now->rules && now->rules != last->rules)
		LOG_W("apply: %u VLAN rules not expressible", now->rules);
	if (now->scheds && now->scheds != last->scheds)
		LOG_W(
		      "apply: %u schedulers the hardware cannot serve as configured",
		      now->scheds);
	if (now->colors && now->colors != last->colors)
		LOG_W(
		      "apply: %u priority queues with a color marking, which is not applied",
		      now->colors);
	if (now->bridges && now->bridges != last->bridges)
		LOG_W("apply: %u bridge configurations not supported",
		      now->bridges);
	if (now->tconts && now->tconts != last->tconts)
		LOG_W("apply: %u T-CONTs at index %u or above not set",
		      now->tconts, MODEL_TCONT_MAX);
	if (now->mac_filters && now->mac_filters != last->mac_filters)
		LOG_W("apply: %u MAC filters of bridge ports not applied",
		      now->mac_filters);
	if (now->rates && now->rates != last->rates)
		LOG_W("apply: %u rate limits not applied", now->rates);
	if (now->mcast && now->mcast != last->mcast)
		LOG_W("apply: %u multicast features not applied", now->mcast);
}

/**
 * gem_settings_left_out - count the GEM ports whose settings do not count
 * @desired: the desired state
 *
 * Return: the live GEM ports whose settings differ from those of the one
 * that decides, see gem_decides().
 */
static unsigned int gem_settings_left_out(struct desired *desired)
{
	unsigned int i, count = 0;

	for (i = 0; i < desired->n_gems; i++) {
		const struct model_gem *gem = &desired->gems[i];

		if (gem->state == GEM_STATE_LIVE &&
		    !gem_same(gem_desired(desired, gem->gem_id), gem))
			count++;
	}
	return count;
}

/**
 * tconts_beyond - count the T-CONTs the reconciler cannot track
 * @desired: the desired state
 *
 * Return: the T-CONTs at an index of MODEL_TCONT_MAX or above.
 */
static unsigned int tconts_beyond(const struct desired *desired)
{
	unsigned int i, count = 0;

	for (i = 0; i < desired->n_tconts; i++) {
		if (desired->tconts[i].index >= MODEL_TCONT_MAX)
			count++;
	}
	return count;
}

/**
 * vlan_rules_dropped - count the tagging rules beyond the table of the model
 * @desired: the desired state
 *
 * Return: the rules_dropped of every extended VLAN tagging operation, on
 * the VEIP path and on the ports of the bridges.
 */
static unsigned int vlan_rules_dropped(const struct desired *desired)
{
	unsigned int count = desired->uni_vlan.rules_dropped;
	unsigned int i, j;

	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		for (j = 0; j < bridge->n_ports; j++)
			count += bridge->ports[j].vlan.rules_dropped;
	}
	return count;
}

/**
 * mcast_unapplied - count the multicast features the model does not build
 * @desired: the desired state
 *
 * Return: the bits of enum mcast_unsupported over every bridge.
 */
static unsigned int mcast_unapplied(const struct desired *desired)
{
	unsigned int i, count = 0;

	for (i = 0; i < desired->n_bridges; i++) {
		uint32_t bits = desired->bridges[i].mcast_unsupported;

		count += __builtin_popcount(bits);
	}
	return count;
}

/**
 * limits_check - count what is left out
 * @apply: the reconciler
 *
 * Counts what did not fit a table and what is not applied, on the data
 * interface and on the network devices of the plan. A change of a count
 * goes to the log once.
 *
 * Return: the GEM ports, network devices, links and T-CONTs left out.
 */
static unsigned int limits_check(struct apply *apply)
{
	struct apply_limits now = {
		.gems = apply->desired.gems_dropped,
		.gem_settings = gem_settings_left_out(&apply->desired),
		.devices = apply->plan.dropped,
		.links = apply->observed.links.dropped,
		.maps = apply->desired.maps_dropped,
		.filters = apply->filters.dropped,
		.rules = apply->filters.unsupported +
			 vlan_rules_dropped(&apply->desired),
		.scheds = apply->desired.scheds_unsupported,
		.colors = apply->desired.colors_unsupported,
		.bridges = apply->desired.bridges_unsupported,
		.tconts = tconts_beyond(&apply->desired),
		.mac_filters = apply->desired.filters_unsupported,
		.rates = apply->desired.rates_unsupported,
		.mcast = mcast_unapplied(&apply->desired),
	};
	unsigned int i;

	for (i = 0; i < apply->plan.n; i++) {
		now.filters += apply->plan.dev[i]->filters.dropped;
		now.rules += apply->plan.dev[i]->filters.unsupported;
	}
	limits_report(&apply->limits, &now);
	apply->limits = now;
	return now.gems + now.devices + now.links + now.tconts;
}

/**
 * apply_audit - count the desired objects the kernel does not hold
 * @onu: the daemon
 *
 * What did not fit a table counts as well: a GEM port the model left out,
 * a network device that got no filters, a network device the link dump left
 * out, a T-CONT at an index of MODEL_TCONT_MAX or above. So do the filters
 * of a subscriber port that does not exist. No run
 * repairs these; last_repairable counts the others.
 *
 * Return: the number of mismatches, or the negative errno of a dump that
 * failed.
 */
int apply_audit(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	struct desired *desired = &apply->desired;
	struct observed *observed = &apply->observed;
	struct pon_gem_map want[MODEL_MAPPER_RULES_MAX];
	unsigned int i, mismatches = 0, lasting, n_want, absent;
	int err;

	apply->stats.audits++;
	ob_network_reconcile();
	tcrules_compile(desired, &apply->filters);
	tcrules_devices_compile(desired, &apply->plan);
	err = observe(onu);
	if (err)
		return err;
	tconts_place(onu);
	lasting = limits_check(apply);
	mismatches += audit_tc(onu);
	mismatches += audit_links(onu, &lasting);
	for (i = 0; i < desired->n_tconts; i++) {
		const struct model_tcont *tcont = &desired->tconts[i];
		const struct model_tcont *have;

		if (tcont->index >= MODEL_TCONT_MAX)
			continue;
		have = tcont_find(observed->tconts, observed->n_tconts,
				  tcont->index);
		if (!have || have->alloc_id != tcont->alloc_id)
			mismatches++;
	}
	for (i = 0; i < desired->n_gems; i++) {
		const struct model_gem *gem = &desired->gems[i];
		const struct model_gem *have;

		if (!gem_decides(desired, gem))
			continue;
		have = gem_observed(observed, gem->gem_id);
		if (!have || !gem_same(have, gem))
			mismatches++;
	}
	n_want = maps_desired(onu, want, &absent);
	mismatches += absent;
	for (i = 0; i < n_want; i++) {
		if (!map_in(observed->maps, observed->n_maps, &want[i]))
			mismatches++;
	}
	apply->last_repairable = mismatches;
	mismatches += lasting;
	apply->last_mismatches = mismatches;
	apply->stats.mismatches += mismatches;
	return mismatches;
}

/**
 * retry_cb - run again after a failed run
 * @priv: the daemon
 *
 * Context: the event loop.
 */
static void retry_cb(void *priv)
{
	struct omcid *onu = priv;

	onu->apply.stats.retries++;
	apply_run(onu);
}

static bool change_waits(const struct apply *apply)
{
	return apply->provisioning && !apply->settling;
}

static bool provisioned(const struct omcid *onu)
{
	return onu->operational && !onu->apply.settling &&
	       !change_waits(&onu->apply);
}

/**
 * apply_scheds_check - count the schedulers that the hardware does not run
 * @onu: the daemon, after an apply_audit() that read the kernel
 *
 * The kernel accepts a scheduler that the driver does not take and then runs
 * it in software. Every scheduler that is in place counts. A count that rose
 * from 0 or changed goes to the log once; a MIB reset starts it at 0 again.
 * The count stays as it is while the ONU is not operational, the reconciler
 * settles or the runs wait for the OLT: a T-CONT without a channel has no
 * hardware to run on.
 */
void apply_scheds_check(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	struct desired *desired = &apply->desired;
	unsigned int i, count = 0;

	if (!provisioned(onu))
		return;
	for (i = 0; i < desired->n_scheds; i++) {
		const struct oa_qdisc_seen *qdisc =
			sched_observed(&apply->observed.tc,
				       &desired->scheds[i]);

		if (qdisc && !qdisc->offloaded)
			count++;
	}
	if (count && count != apply->scheds_software)
		LOG_N("apply: %u T-CONT schedulers run in software, the hardware did not take them",
		      count);
	apply->scheds_software = count;
}

static void audit_periodic(struct omcid *onu)
{
	int mismatches = apply_audit(onu);

	if (mismatches < 0)
		return;
	apply_scheds_check(onu);
	if (mismatches && onu->apply.last_repairable)
		apply_schedule(onu);
}

/**
 * audit_cb - the periodic audit
 * @priv: the daemon
 *
 * Skipped while the reconciler settles or the runs wait for the OLT.
 * Schedules a run only for a mismatch that a run can repair.
 *
 * Context: the event loop.
 */
static void audit_cb(void *priv)
{
	struct omcid *onu = priv;

	if (provisioned(onu))
		audit_periodic(onu);
	ob_timer_set(onu->apply.audit, APPLY_AUDIT_MS);
}

static void settle_restart(struct omcid *onu)
{
	struct apply *apply = &onu->apply;

	apply->provisioning = false;
	ob_timer_cancel(apply->quiet_timer);
	if (mib_mds_get(&onu->omci.mib))
		ob_timer_set(apply->cap_timer, APPLY_SETTLE_MAX_MS);
	else
		ob_timer_cancel(apply->cap_timer);
}

static void offload_block_commit(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	bool locked = apply->desired.veip_locked;

	if (apply->offload_blocked == locked) {
		apply->offload_block_failed = false;
		return;
	}
	if (!pon_dev_offload_block_set(&onu->pon.lib, onu->pon.caps.dev_id,
				       locked)) {
		apply->offload_blocked = locked;
		apply->offload_block_failed = false;
		return;
	}
	apply->stats.offload_block_failures++;
	if (!apply->offload_block_failed)
		LOG_W("apply: the kernel refused the offload block: %s",
		      pon_error(&onu->pon.lib));
	apply->offload_block_failed = true;
}

/**
 * apply_desired_build - build the desired state from the MIB
 * @onu: the daemon
 */
void apply_desired_build(struct omcid *onu)
{
	struct apply *apply = &onu->apply;

	model_build(&onu->omci.mib, &onu->cfg, onu->omci.tc_layer,
		    &apply->desired);
	if (apply->closed)
		apply->desired.veip_locked = true;
	apply->desired.mcast_report_ready = apply->desired.mcast_report &&
					    if_nametoindex(MCAST_REPORT_DEVICE);
	mcast_sync(onu);
}

static int lock_commit(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	int errors = pon_filters_commit(onu);
	unsigned int unseen = 0;

	if (apply->desired.onu_locked) {
		errors += gem_devices_drop(onu);
		unseen = apply->observed.links.dropped;
	}
	apply->traffic_dropped = !errors && !unseen;
	offload_block_commit(onu);
	return errors;
}

static int close_commit(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	int errors = lock_commit(onu);

	if (errors) {
		apply->close_failed = true;
		return errors;
	}
	if (!apply->close_failed)
		return 0;
	apply->close_failed = false;
	LOG_N("apply: the subscriber side is closed until the OLT provisioned the ONU");
	if (apply->settling)
		settle_restart(onu);
	return 0;
}

/**
 * apply_close - stop the subscriber traffic until the OLT provisioned the ONU
 * @onu: the daemon
 */
void apply_close(struct omcid *onu)
{
	onu->apply.closed = true;
	onu->apply.close_failed = true;
	apply_run(onu);
}

/**
 * apply_run - reconcile once
 * @onu: the daemon
 *
 * Held while the ONU is not operational, and while the OLT changes the MIB
 * without a MIB reset (apply_activity()), except for the drop filters and the
 * offload block of a lock or of a closed subscriber side. In every run these
 * come first, and nothing else takes place until they are in. A lock of the ONU
 * drops the frames of the GEM and gem-mapper network devices too. Deletes go
 * next in dependency order, then creates. While the OLT provisions again after
 * a MIB reset, only the T-CONTs, the GEM ports, the GEM and gem-mapper network
 * devices and the mapper rules that are missing are created; the deletes, the
 * traffic control, the port settings, the network set and the report of what
 * is left out wait for the end of the settle. A failed operation arms a retry
 * with growing backoff. Failures that repeat APPLY_RETRY_LOUD times at the
 * longest delay go on at debug level.
 *
 * Return: the number of failed operations, or -1 when the kernel could
 * not be read.
 */
int apply_run(struct omcid *onu)
{
	struct apply *apply = &onu->apply;
	bool held = !onu->operational || change_waits(apply);
	bool drops = apply->closed || model_veip_locked(&onu->omci.mib);
	int errors;

	apply->pending = false;
	if (held)
		apply->stats.held++;
	else
		apply->stats.commits++;
	if (held && !(drops && onu->pon.caps.present))
		return 0;

	apply->run_hash = APPLY_HASH_BASIS;
	apply_desired_build(onu);
	tcrules_compile(&apply->desired, &apply->filters);
	tcrules_devices_compile(&apply->desired, &apply->plan);
	if (!apply->settling && !held)
		limits_check(apply);
	if (observe(onu)) {
		apply->traffic_dropped = false;
		errors = -1;
		goto retry;
	}

	tconts_place(onu);

	errors = 0;
	if (apply->closed)
		errors = close_commit(onu);
	else if (drops)
		errors = lock_commit(onu);
	if (held || errors)
		goto done;
	if (!apply->settling) {
		errors = commit_links_delete(onu);
		errors += commit_deletes(onu);
		if (observe(onu)) {
			errors = -1;
			goto retry;
		}
	}
	errors += commit_creates(onu);
	if (apply->settling) {
		errors += gem_netdevs_create(onu);
		errors += maps_create(onu);
	} else {
		if (!drops)
			apply->traffic_dropped = false;
		errors += commit_links(onu);
		errors += maps_create(onu);
		errors += commit_tc(onu);
		if (!drops)
			offload_block_commit(onu);
		network_publish(onu);
		mcast_settled(onu);
	}

done:
	if (!errors) {
		apply->retry_ms = 0;
		apply->repeats = 0;
		apply->quiet = false;
		ob_timer_cancel(apply->retry);
		if (!apply->settling && !held)
			apply_audit(onu);
		return 0;
	}

retry:
	apply->retry_ms = apply->retry_ms ? apply->retry_ms * 2 :
					    APPLY_RETRY_MIN_MS;
	if (apply->retry_ms > APPLY_RETRY_MAX_MS)
		apply->retry_ms = APPLY_RETRY_MAX_MS;
	repeats_count(apply);
	ob_timer_set(apply->retry, apply->retry_ms);
	return errors;
}

/**
 * run_cb - run a scheduled reconcile
 * @priv: the daemon
 *
 * Context: the event loop.
 */
static void run_cb(void *priv)
{
	struct omcid *onu = priv;

	apply_run(onu);
}

/**
 * apply_schedule - reconcile soon, coalescing a burst of changes
 * @onu: the daemon
 */
void apply_schedule(struct omcid *onu)
{
	struct apply *apply = &onu->apply;

	if (apply->pending)
		return;
	apply->pending = true;
	ob_timer_set(apply->run, APPLY_DEBOUNCE_MS);
}

static const char *settle_cause(const struct apply *apply)
{
	return apply->armed ? "the MIB reset" : "the first write of the OLT";
}

/**
 * quiet_end - end the wait for the OLT and reconcile in full
 * @onu: the daemon
 * @why: the reason, for the log
 */
static void quiet_end(struct omcid *onu, const char *why)
{
	struct apply *apply = &onu->apply;

	if (apply->settling && (!onu->operational || apply->close_failed))
		return;
	if (apply->settling)
		LOG_N("apply: settled after %s, %s", settle_cause(apply), why);
	if (apply->closed && apply->settling) {
		LOG_N("apply: the first provisioning ended, the MIB decides on the subscriber side");
		apply->closed = false;
	}
	apply->settling = false;
	apply->provisioning = false;
	ob_timer_cancel(apply->quiet_timer);
	ob_timer_cancel(apply->cap_timer);
	apply_run(onu);
}

/**
 * quiet_cb - the OLT sent nothing for APPLY_SETTLE_QUIET_MS
 * @priv: the daemon
 *
 * Context: the event loop.
 */
static void quiet_cb(void *priv)
{
	struct omcid *onu = priv;

	if (onu->apply.settling && !model_path_complete(&onu->apply.desired))
		return;
	quiet_end(onu, "the OLT went quiet");
}

/**
 * cap_cb - the wait for the OLT reached APPLY_SETTLE_MAX_MS in a settle, or
 * APPLY_CHANGE_MAX_MS after another change
 * @priv: the daemon
 *
 * Context: the event loop.
 */
static void cap_cb(void *priv)
{
	quiet_end(priv, "at the time limit");
}

static void settle_begin(struct omcid *onu)
{
	struct apply *apply = &onu->apply;

	apply->settling = true;
	apply->scheds_software = 0;
	apply->stats.settles++;
	settle_restart(onu);
	LOG_N("apply: settling after %s", settle_cause(apply));
}

/**
 * apply_arm - allow deletes of objects this process did not create
 * @onu: the daemon
 *
 * Called on the OLT's MIB reset: from then on the MIB explains every
 * kernel object. Anything it does not explain goes once the OLT has
 * provisioned again. Until then the reconciler settles: it creates what
 * the MIB names and deletes nothing. The settle ends APPLY_SETTLE_QUIET_MS
 * after the last PDU of the OLT's provisioning, once the MIB names a
 * complete service path, or APPLY_SETTLE_MAX_MS after the first write.
 */
void apply_arm(struct omcid *onu)
{
	onu->apply.armed = true;
	settle_begin(onu);
	apply_schedule(onu);
}

/**
 * apply_resume - reconcile once the ONU is operational
 * @onu: the daemon
 */
void apply_resume(struct omcid *onu)
{
	struct apply *apply = &onu->apply;

	if (apply->settling)
		settle_restart(onu);
	apply_schedule(onu);
}

static bool lock_is_new(struct omcid *onu)
{
	const struct desired *desired = &onu->apply.desired;
	struct mib *mib = &onu->omci.mib;

	return (!desired->veip_locked && model_veip_locked(mib)) ||
	       (!desired->onu_locked && model_onu_locked(mib));
}

/**
 * apply_activity - note a PDU of the OLT
 * @onu: the daemon
 * @mib_changed: the PDU changed the MIB
 *
 * A change starts the OLT's provisioning; from then on every PDU puts its
 * end APPLY_SETTLE_QUIET_MS away. During the settle after a MIB reset a
 * change schedules a run, which only creates. Without a settle the runs
 * wait for the end, APPLY_CHANGE_MAX_MS after the first change at the
 * latest, so that an object the OLT deletes and creates again stays. A new
 * lock of the VEIP service schedules a run, which only stops the traffic.
 */
void apply_activity(struct omcid *onu, bool mib_changed)
{
	struct apply *apply = &onu->apply;

	if (mib_changed && apply->closed && !apply->settling &&
	    !onu->session_kept)
		settle_begin(onu);
	if (!mib_changed && !apply->provisioning)
		return;
	if (!apply->provisioning)
		ob_timer_set(apply->cap_timer, apply->settling ?
					       APPLY_SETTLE_MAX_MS :
					       APPLY_CHANGE_MAX_MS);
	apply->provisioning = true;
	ob_timer_set(apply->quiet_timer, APPLY_SETTLE_QUIET_MS);
	if (mib_changed && (apply->settling || lock_is_new(onu)))
		apply_schedule(onu);
}

/**
 * apply_init - start the periodic audit
 * @onu: the daemon
 *
 * Return: 0, or a negative errno.
 */
int apply_init(struct omcid *onu)
{
	struct apply *apply = &onu->apply;

	memset(apply, 0, sizeof(*apply));
	tcrules_lock_compile(&lock_filters);
	apply->run = ob_timer_new(run_cb, onu);
	apply->retry = ob_timer_new(retry_cb, onu);
	apply->audit = ob_timer_new(audit_cb, onu);
	apply->quiet_timer = ob_timer_new(quiet_cb, onu);
	apply->cap_timer = ob_timer_new(cap_cb, onu);
	if (!apply->run || !apply->retry || !apply->audit ||
	    !apply->quiet_timer || !apply->cap_timer)
		return -ENOMEM;
	ob_timer_set(apply->audit, APPLY_AUDIT_MS);
	return 0;
}

/**
 * apply_done - stop the timers, free the plan and the records of filters
 * @onu: the daemon
 */
void apply_done(struct omcid *onu)
{
	struct apply *apply = &onu->apply;

	ob_timer_free(apply->run);
	ob_timer_free(apply->retry);
	ob_timer_free(apply->audit);
	ob_timer_free(apply->quiet_timer);
	ob_timer_free(apply->cap_timer);
	apply->run = NULL;
	apply->retry = NULL;
	apply->audit = NULL;
	apply->quiet_timer = NULL;
	apply->cap_timer = NULL;
	tcrules_plan_free(&apply->plan);
	free(apply->filter_mine);
	apply->filter_mine = NULL;
	apply->n_filter_mine = 0;
	apply->filter_mine_size = 0;
}
