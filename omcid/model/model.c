// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdio.h>
#include <string.h>

#include <libubox/utils.h>

#include "apply/tcrules.h"
#include "model/model.h"
#include "omci/frame.h"
#include "omci/tables.h"
#include "seed.h"

/**
 * struct forward_op - one forward operation of a VLAN tagging filter
 * @tagged: the action on tagged frames, enum model_filter_action
 * @field: the field of the tag the filter compares, enum model_filter_field
 * @untagged: the action on untagged frames, enum model_filter_action
 *
 * forward_ops holds ITU-T G.988 Table 9.3.11-1, indexed by the forward
 * operation. Action h is positive filtering in both directions; j is
 * positive filtering of the frames that leave the bridge, with no flooding
 * to the port; g is negative filtering of the frames that leave the bridge;
 * a is plain bridging; c discards.
 */
struct forward_op {
	uint8_t tagged;
	uint8_t field;
	uint8_t untagged;
};

/**
 * struct queue_pick - an upstream priority queue of a T-CONT
 * @me_id: the priority queue instance
 * @priority: the priority of the related port field, 0 the highest
 * @strict: true when the queue is served by strict priority
 */
struct queue_pick {
	uint16_t me_id;
	uint16_t priority;
	bool strict;
};

static const struct forward_op forward_ops[] = {
	[0x00] = { FILTER_BRIDGE, FILTER_FIELD_NONE, FILTER_BRIDGE },
	[0x01] = { FILTER_DISCARD, FILTER_FIELD_NONE, FILTER_BRIDGE },
	[0x02] = { FILTER_BRIDGE, FILTER_FIELD_NONE, FILTER_DISCARD },
	[0x03] = { FILTER_POSITIVE, FILTER_FIELD_VID, FILTER_BRIDGE },
	[0x04] = { FILTER_POSITIVE, FILTER_FIELD_VID, FILTER_DISCARD },
	[0x05] = { FILTER_NEGATIVE, FILTER_FIELD_VID, FILTER_BRIDGE },
	[0x06] = { FILTER_NEGATIVE, FILTER_FIELD_VID, FILTER_DISCARD },
	[0x07] = { FILTER_POSITIVE, FILTER_FIELD_PBIT, FILTER_BRIDGE },
	[0x08] = { FILTER_POSITIVE, FILTER_FIELD_PBIT, FILTER_DISCARD },
	[0x09] = { FILTER_NEGATIVE, FILTER_FIELD_PBIT, FILTER_BRIDGE },
	[0x0a] = { FILTER_NEGATIVE, FILTER_FIELD_PBIT, FILTER_DISCARD },
	[0x0b] = { FILTER_POSITIVE, FILTER_FIELD_TCI, FILTER_BRIDGE },
	[0x0c] = { FILTER_POSITIVE, FILTER_FIELD_TCI, FILTER_DISCARD },
	[0x0d] = { FILTER_NEGATIVE, FILTER_FIELD_TCI, FILTER_BRIDGE },
	[0x0e] = { FILTER_NEGATIVE, FILTER_FIELD_TCI, FILTER_DISCARD },
	[0x0f] = { FILTER_POSITIVE, FILTER_FIELD_VID, FILTER_BRIDGE },
	[0x10] = { FILTER_POSITIVE, FILTER_FIELD_VID, FILTER_DISCARD },
	[0x11] = { FILTER_POSITIVE, FILTER_FIELD_PBIT, FILTER_BRIDGE },
	[0x12] = { FILTER_POSITIVE, FILTER_FIELD_PBIT, FILTER_DISCARD },
	[0x13] = { FILTER_POSITIVE, FILTER_FIELD_TCI, FILTER_BRIDGE },
	[0x14] = { FILTER_POSITIVE, FILTER_FIELD_TCI, FILTER_DISCARD },
	[0x15] = { FILTER_BRIDGE, FILTER_FIELD_NONE, FILTER_DISCARD },
	[0x16] = { FILTER_POSITIVE_DA, FILTER_FIELD_VID, FILTER_BRIDGE },
	[0x17] = { FILTER_POSITIVE_DA, FILTER_FIELD_VID, FILTER_DISCARD },
	[0x18] = { FILTER_POSITIVE_DA, FILTER_FIELD_PBIT, FILTER_BRIDGE },
	[0x19] = { FILTER_POSITIVE_DA, FILTER_FIELD_PBIT, FILTER_DISCARD },
	[0x1a] = { FILTER_POSITIVE_DA, FILTER_FIELD_TCI, FILTER_BRIDGE },
	[0x1b] = { FILTER_POSITIVE_DA, FILTER_FIELD_TCI, FILTER_DISCARD },
	[0x1c] = { FILTER_POSITIVE, FILTER_FIELD_VID, FILTER_BRIDGE },
	[0x1d] = { FILTER_POSITIVE, FILTER_FIELD_VID, FILTER_DISCARD },
	[0x1e] = { FILTER_POSITIVE, FILTER_FIELD_PBIT, FILTER_BRIDGE },
	[0x1f] = { FILTER_POSITIVE, FILTER_FIELD_PBIT, FILTER_DISCARD },
	[0x20] = { FILTER_POSITIVE, FILTER_FIELD_TCI, FILTER_BRIDGE },
	[0x21] = { FILTER_POSITIVE, FILTER_FIELD_TCI, FILTER_DISCARD },
};

/**
 * inst_of - an instance of the MIB
 * @mib: the MIB
 * @class_id: the class
 * @instance: the instance
 *
 * Return: the instance, or NULL when the MIB does not hold it.
 */
static struct mib_inst *inst_of(struct mib *mib, uint16_t class_id,
				uint16_t instance)
{
	return mib_inst_find(mib, class_id, instance);
}

/**
 * tcont_index_of - the index of a T-CONT of the desired state
 * @desired: the desired state, with its T-CONTs
 * @tcont_me_id: the T-CONT instance
 *
 * Return: the index, or -1 when the T-CONT has no alloc-id.
 */
static int tcont_index_of(struct desired *desired, uint16_t tcont_me_id)
{
	unsigned int i;

	for (i = 0; i < desired->n_tconts; i++) {
		if (desired->tconts[i].me_id == tcont_me_id)
			return desired->tconts[i].index;
	}
	return -1;
}

/**
 * tconts_collect - the T-CONTs that carry an alloc-id
 * @mib: the MIB
 * @desired: the desired state, whose T-CONTs grow
 *
 * The index of a T-CONT is the low byte of its instance.
 */
static void tconts_collect(struct mib *mib, struct desired *desired)
{
	struct mib_inst *inst;

	mib_for_each_inst(mib, inst) {
		uint32_t alloc;

		if (inst->class_id != ME_CLASS_TCONT)
			continue;
		alloc = mib_attr_uint(inst, 1);
		if (alloc == TCONT_ALLOC_UNASSIGNED ||
		    alloc == TCONT_ALLOC_UNASSIGNED_GPON)
			continue;
		if (desired->n_tconts >= MODEL_TCONT_MAX)
			break;
		desired->tconts[desired->n_tconts].me_id = inst->instance;
		desired->tconts[desired->n_tconts].index =
			inst->instance & 0xff;
		desired->tconts[desired->n_tconts].alloc_id = alloc;
		desired->n_tconts++;
	}
}

static bool queue_in_use(struct mib *mib, uint16_t queue_me)
{
	struct mib_inst *inst;

	mib_for_each_inst(mib, inst) {
		if (inst->class_id == ME_CLASS_GEM_CTP &&
		    mib_attr_uint(inst, 4) == queue_me)
			return true;
	}
	return false;
}

static unsigned int queue_weight(struct mib *mib, uint16_t queue_me)
{
	unsigned int weight;

	weight = mib_attr_uint(inst_of(mib, ME_CLASS_PRIORITY_QUEUE, queue_me),
			       8);
	return weight ? weight : 1;
}

static void sched_queue_place(struct mib *mib, struct model_sched *sched,
			      uint16_t queue_me, unsigned int hwq)
{
	unsigned int band = sched->nstrict + hwq;

	if (sched->queue_me[hwq]) {
		sched->shared_me = queue_me;
		sched->shared_hwq = hwq;
		return;
	}
	sched->queue_me[hwq] = queue_me;
	if (band < MODEL_QUEUES)
		sched->quanta[band] = queue_weight(mib, queue_me);
}

static void sched_share(struct mib *mib, struct desired *desired,
			struct model_sched *sched)
{
	const uint16_t queues[] = {
		sched->queue_me[sched->shared_hwq], sched->shared_me
	};
	unsigned int band = sched->nstrict + sched->shared_hwq;
	unsigned int i, users = 0, weight = 0;

	for (i = 0; i < ARRAY_SIZE(queues); i++) {
		if (!queue_in_use(mib, queues[i]))
			continue;
		users++;
		weight += queue_weight(mib, queues[i]);
	}
	if (users == ARRAY_SIZE(queues))
		desired->scheds_unsupported++;
	if (band < MODEL_QUEUES)
		sched->quanta[band] = weight > UINT8_MAX ? UINT8_MAX : weight;
}

/**
 * sched_of_tcont - the scheduler of one T-CONT
 * @mib: the MIB
 * @desired: the desired state, whose schedulers grow
 * @entry: the T-CONT
 *
 * The scheduler comes from the upstream priority queues of @entry and the
 * traffic schedulers they point at. A queue without a traffic scheduler
 * takes the policy of the T-CONT, ITU-T G.988 clause 9.2.2 attribute 3.
 * The highest hardware queue is strict and carries the control frames
 * only. The hardware serves strict queues above weighted ones, so a strict
 * queue of rank r sits on hardware queue 6 minus r; a weighted queue of
 * rank r sits on hardware queue r. The hardware has no mode for one weighted
 * queue, so a single one becomes the lowest strict queue. The last two of
 * eight queues share a hardware queue. The place of a queue does not depend
 * on the GEM ports, so a new GEM port moves no other one.
 */
static void sched_of_tcont(struct mib *mib, struct desired *desired,
			   const struct model_tcont *entry)
{
	struct mib_inst *tcont = inst_of(mib, ME_CLASS_TCONT, entry->me_id);
	struct model_sched *sched;
	struct mib_inst *inst;
	struct queue_pick queues[MODEL_QUEUES];
	unsigned int n = 0, i, j, nstrict = 0, strict_rank = 0, wrr_rank = 0;
	unsigned int wrr_last = 0;
	uint32_t tcont_policy = SCHED_POLICY_STRICT;

	if (tcont)
		tcont_policy = mib_attr_uint(tcont, TCONT_POLICY);

	mib_for_each_inst(mib, inst) {
		const uint8_t *related;
		struct mib_inst *scheduler;
		uint32_t policy = tcont_policy;
		uint32_t sched_id;

		if (inst->class_id != ME_CLASS_PRIORITY_QUEUE ||
		    !(inst->instance & QUEUE_UPSTREAM))
			continue;
		related = mib_attr_ptr(inst, 6);
		if (!related || omci_get_u16(related) != entry->me_id)
			continue;
		if (n >= MODEL_QUEUES) {
			desired->scheds_unsupported++;
			break;
		}
		sched_id = mib_attr_uint(inst, 7);
		scheduler = sched_id ? inst_of(mib, ME_CLASS_TRAFFIC_SCHEDULER,
					       sched_id) : NULL;
		if (scheduler)
			policy = mib_attr_uint(scheduler, SCHED_POLICY);
		queues[n].me_id = inst->instance;
		queues[n].priority = omci_get_u16(related + 2);
		queues[n].strict = policy != SCHED_POLICY_WRR;
		if (mib_attr_uint(inst, QUEUE_COLOR_MARKING))
			desired->colors_unsupported++;
		n++;
	}
	if (!n)
		return;

	for (i = 1; i < n; i++) {
		for (j = i; j > 0 &&
		     queues[j - 1].priority > queues[j].priority; j--) {
			struct queue_pick tmp = queues[j];

			queues[j] = queues[j - 1];
			queues[j - 1] = tmp;
		}
	}

	for (i = 0; i < n; i++)
		nstrict += queues[i].strict;
	if (nstrict < MODEL_QUEUES_DATA)
		wrr_last = MODEL_QUEUES_DATA - 1 - nstrict;

	sched = &desired->scheds[desired->n_scheds++];
	memset(sched, 0, sizeof(*sched));
	sched->tcont_index = entry->index;
	sched->nstrict = wrr_last ? nstrict + 1 : MODEL_QUEUES;
	for (i = 0; i < n; i++) {
		if (!queues[i].strict)
			continue;
		sched_queue_place(mib, sched, queues[i].me_id,
				  strict_rank < MODEL_QUEUES_DATA ?
				  MODEL_QUEUES_DATA - 1 - strict_rank : 0);
		strict_rank++;
	}
	for (i = 0; i < n; i++) {
		if (queues[i].strict)
			continue;
		sched_queue_place(mib, sched, queues[i].me_id,
				  wrr_rank < wrr_last ? wrr_rank : wrr_last);
		wrr_rank++;
	}
	if (sched->shared_me)
		sched_share(mib, desired, sched);
	for (i = sched->nstrict; i < MODEL_QUEUES; i++) {
		if (!sched->quanta[i])
			sched->quanta[i] = 1;
	}
}

/**
 * scheds_collect - the scheduler of every T-CONT
 * @mib: the MIB
 * @desired: the desired state, with its T-CONTs
 */
static void scheds_collect(struct mib *mib, struct desired *desired)
{
	unsigned int i;

	for (i = 0; i < desired->n_tconts; i++)
		sched_of_tcont(mib, desired, &desired->tconts[i]);
}

/**
 * hwq_of_queue - the hardware queue of an upstream priority queue
 * @desired: the desired state, with its schedulers
 * @queue_me: the priority queue instance
 *
 * Return: the hardware queue, or -1 when no scheduler holds the queue.
 */
static int hwq_of_queue(struct desired *desired, uint16_t queue_me)
{
	unsigned int i, j;

	if (!(queue_me & QUEUE_UPSTREAM))
		return -1;
	for (i = 0; i < desired->n_scheds; i++) {
		const struct model_sched *sched = &desired->scheds[i];

		if (sched->shared_me == queue_me)
			return sched->shared_hwq;
		for (j = 0; j < MODEL_QUEUES_DATA; j++) {
			if (sched->queue_me[j] == queue_me)
				return j;
		}
	}
	return -1;
}

/**
 * police_of - the policer a traffic descriptor asks for
 * @mib: the MIB
 * @td_id: the traffic descriptor instance, 0 or 0xffff for none
 * @police: the rates and burst sizes, written
 *
 * Return: true when the traffic descriptor exists and sets a rate.
 */
static bool police_of(struct mib *mib, uint16_t td_id,
		      struct oa_police *police)
{
	struct mib_inst *td;

	if (!td_id || td_id == TRAFFIC_DESCRIPTOR_NULL)
		return false;
	td = inst_of(mib, ME_CLASS_TRAFFIC_DESCRIPTOR, td_id);
	if (!td)
		return false;
	police->cir = mib_attr_uint(td, 1);
	police->pir = mib_attr_uint(td, 2);
	police->cbs = mib_attr_uint(td, 3);
	police->pbs = mib_attr_uint(td, 4);
	return police->cir || police->pir;
}

/**
 * gems_collect - the GEM ports of the MIB
 * @mib: the MIB
 * @tc_layer: the TC layer of the PON
 * @desired: the desired state, with its T-CONTs and schedulers
 *
 * A GEM port with a direction of 0 is bidirectional. One with an unknown
 * key ring is not live; the broadcast key ring is served with the keys of
 * the ME 332 broadcast key table; neither is an upstream one without a
 * T-CONT, nor one on a T-CONT the reconciler does not set (an index of
 * MODEL_TCONT_MAX or above). ITU-T G.988 clause 9.2.3 defines the key ring
 * in G.987 systems only, so a G.984 GEM port has none.
 */
static void gems_collect(struct mib *mib, enum omci_tc_layer tc_layer,
			 struct desired *desired)
{
	struct mib_inst *inst;

	mib_for_each_inst(mib, inst) {
		struct model_gem *gem;
		uint32_t dir, ring = PON_GEM_KEY_RING_NONE;

		if (inst->class_id != ME_CLASS_GEM_CTP)
			continue;
		if (desired->n_gems >= MODEL_GEM_MAX) {
			desired->gems_dropped++;
			continue;
		}
		gem = &desired->gems[desired->n_gems++];
		memset(gem, 0, sizeof(*gem));
		gem->me_id = inst->instance;
		gem->gem_id = mib_attr_uint(inst, 1);
		dir = mib_attr_uint(inst, 3);
		gem->dir = dir ? dir : GEM_DIR_BIDIR;
		gem->ctp_dir = gem->dir;
		gem->tcont_index = tcont_index_of(desired,
						  mib_attr_uint(inst, 2));
		if (tc_layer != OMCI_TC_LAYER_G984)
			ring = mib_attr_uint(inst, 10);
		gem->key_ring = ring;
		gem->state = GEM_STATE_LIVE;
		if (ring > PON_GEM_KEY_RING_UNICAST_DOWNSTREAM)
			gem->state = GEM_STATE_UNSUPPORTED_KEY_RING;
		else if (gem->dir != GEM_DIR_DOWNSTREAM && gem->tcont_index < 0)
			gem->state = GEM_STATE_NO_TCONT;
		else if (gem->dir != GEM_DIR_DOWNSTREAM &&
			 gem->tcont_index >= MODEL_TCONT_MAX)
			gem->state = GEM_STATE_UNSUPPORTED_TCONT;
		if (gem->dir == GEM_DIR_DOWNSTREAM)
			gem->tcont_index = -1;
		gem->hwq = hwq_of_queue(desired, mib_attr_uint(inst, 4));
		gem->police_us_set = police_of(mib, mib_attr_uint(inst, 5),
					       &gem->police_us);
		gem->police_ds_set = police_of(mib, mib_attr_uint(inst, 9),
					       &gem->police_ds);
	}
}

/**
 * gem_by_me_id - the GEM port of a GEM port network CTP
 * @desired: the desired state, with its GEM ports
 * @me_id: the GEM port network CTP instance
 *
 * Return: the GEM port, live or not, or NULL when there is none.
 */
static struct model_gem *gem_by_me_id(struct desired *desired, uint16_t me_id)
{
	unsigned int i;

	for (i = 0; i < desired->n_gems; i++) {
		if (desired->gems[i].me_id == me_id)
			return &desired->gems[i];
	}
	return NULL;
}

/**
 * gem_live_index - the position of a live desired GEM port
 * @desired: the desired state
 * @gem_id: the GEM port id
 *
 * Return: the index into the gems of @desired, or -1 when no live GEM port has
 * that id.
 */
static int gem_live_index(const struct desired *desired, uint32_t gem_id)
{
	unsigned int i;

	for (i = 0; i < desired->n_gems; i++) {
		if (desired->gems[i].gem_id == gem_id &&
		    desired->gems[i].state == GEM_STATE_LIVE)
			return i;
	}
	return -1;
}

/**
 * gem_live_find - the live desired GEM port with a given id, for a writer
 * @desired: the desired state
 * @gem_id: the GEM port id
 *
 * Return: the GEM port, or NULL when it is not desired.
 */
static struct model_gem *gem_live_find(struct desired *desired, uint32_t gem_id)
{
	int index = gem_live_index(desired, gem_id);

	return index < 0 ? NULL : &desired->gems[index];
}

/**
 * key_ring_join - the key ring of a GEM port of two one-way CTPs
 * @up: the key ring of the upstream CTP
 * @down: the key ring of the downstream CTP
 *
 * Return: the key ring that encrypts each direction as its CTP asks.
 */
static uint32_t key_ring_join(uint32_t up, uint32_t down)
{
	if (up == PON_GEM_KEY_RING_UNICAST)
		return up;
	if (down == PON_GEM_KEY_RING_UNICAST)
		return PON_GEM_KEY_RING_UNICAST_DOWNSTREAM;
	return down;
}

/**
 * gem_join - make one GEM port of two one-way ones with the same id
 * @gem: the GEM port that stays live
 * @other: the one with the opposite direction
 */
static void gem_join(struct model_gem *gem, struct model_gem *other)
{
	bool upstream = gem->dir == GEM_DIR_UPSTREAM;
	const struct model_gem up = upstream ? *gem : *other;
	const struct model_gem down = upstream ? *other : *gem;

	gem->dir = GEM_DIR_BIDIR;
	gem->tcont_index = up.tcont_index;
	gem->hwq = up.hwq;
	gem->key_ring = key_ring_join(up.key_ring, down.key_ring);
	gem->police_us_set = up.police_us_set;
	gem->police_us = up.police_us;
	gem->police_ds_set = down.police_ds_set;
	gem->police_ds = down.police_ds;
	other->state = GEM_STATE_JOINED;
}

/**
 * gems_join - join the one-way GEM ports that share an id
 * @desired: the desired state, with its GEM ports
 *
 * ITU-T G.988 clause 9.2.3 lets an upstream and a downstream GEM port network
 * CTP name one Port-ID. The kernel has one GEM port for each id, so the first
 * live one takes the direction it lacks from the next live one that has it.
 */
static void gems_join(struct desired *desired)
{
	unsigned int i;

	for (i = 0; i < desired->n_gems; i++) {
		struct model_gem *other = &desired->gems[i];
		struct model_gem *gem = gem_live_find(desired, other->gem_id);

		if (!gem || other->state != GEM_STATE_LIVE)
			continue;
		if ((gem->dir ^ other->dir) == GEM_DIR_BIDIR)
			gem_join(gem, other);
	}
}

/**
 * gem_upstream - the live GEM port a CTP sends its upstream frames to
 * @desired: the desired state, with its GEM ports
 * @gem: the GEM port of the CTP, or NULL
 *
 * Return: the GEM port, or NULL when the CTP carries only downstream traffic
 * (ITU-T G.988 clause 9.2.3 direction 2) or is not live.
 */
static struct model_gem *gem_upstream(struct desired *desired,
				      struct model_gem *gem)
{
	if (!gem || gem->ctp_dir == GEM_DIR_DOWNSTREAM)
		return NULL;
	if (gem->state == GEM_STATE_JOINED)
		return gem_live_find(desired, gem->gem_id);
	return gem->state == GEM_STATE_LIVE ? gem : NULL;
}

/**
 * gem_of_iwtp - the GEM port of a GEM interworking termination point
 * @mib: the MIB
 * @desired: the desired state, with its GEM ports
 * @class_id: the class of the interworking termination point, unicast or
 *	      multicast
 * @iwtp_id: the interworking termination point instance
 *
 * Return: the GEM port, live or not, or NULL when there is none.
 */
static struct model_gem *gem_of_iwtp(struct mib *mib, struct desired *desired,
				     uint16_t class_id, uint16_t iwtp_id)
{
	struct mib_inst *iwtp = inst_of(mib, class_id, iwtp_id);

	if (!iwtp)
		return NULL;
	return gem_by_me_id(desired, mib_attr_uint(iwtp, 1));
}

/**
 * map_add - add one steering rule, or one upstream discard
 * @desired: the desired state
 * @scope: the scope of the rule
 * @gem_id: the GEM port the frames go to, MODEL_MAP_SCOPE() for frames
 *	    that go on to another scope, or MODEL_MAP_DISCARD for frames
 *	    that go nowhere
 * @tag: 0 untagged, 1 tagged, -1 either
 * @vid: the VID, or -1
 * @pbit: the P-bit, or -1
 * @dscp: the DSCP, or -1
 *
 * A discard lands in the drops of @desired, every other rule in the maps.
 * A rule that is already there is not added twice.
 */
static void map_add(struct desired *desired, uint8_t scope, uint32_t gem_id,
		    int tag, int vid, int pbit, int dscp)
{
	struct model_map map = { gem_id, tag, vid, pbit, dscp, scope };
	struct model_map *maps = desired->maps;
	unsigned int *count = &desired->n_maps;
	unsigned int i;

	if (gem_id == MODEL_MAP_DISCARD) {
		maps = desired->drops;
		count = &desired->n_drops;
	}
	for (i = 0; i < *count; i++) {
		if (model_map_equal(&maps[i], &map))
			return;
	}
	if (*count >= MODEL_MAP_MAX) {
		desired->maps_dropped++;
		return;
	}
	maps[(*count)++] = map;
}

/**
 * model_vlan_filter_decode - the VLAN tagging filter of a bridge port
 * @mib: the MIB
 * @port_me: the bridge port configuration data instance
 * @filter: the decoded filter, present when the port has one
 */
static void model_vlan_filter_decode(struct mib *mib, uint16_t port_me,
				     struct model_vlan_filter *filter)
{
	struct mib_inst *vf = inst_of(mib, ME_CLASS_VLAN_FILTER, port_me);
	const uint8_t *list;
	unsigned int i, op;

	memset(filter, 0, sizeof(*filter));
	if (!vf)
		return;
	filter->present = true;
	op = mib_attr_uint(vf, 2);
	if (op < ARRAY_SIZE(forward_ops)) {
		filter->tagged = forward_ops[op].tagged;
		filter->field = forward_ops[op].field;
		filter->untagged = forward_ops[op].untagged;
	} else {
		filter->reserved = true;
	}
	filter->n_entries = mib_attr_uint(vf, 3);
	if (filter->n_entries > MODEL_VID_MAX)
		filter->n_entries = MODEL_VID_MAX;
	list = mib_attr_ptr(vf, 1);
	for (i = 0; list && i < filter->n_entries; i++)
		filter->tci[i] = omci_get_u16(list + i * 2);
}

/**
 * map_for_port - the steering rules of a GEM port behind a bridge port
 * @desired: the desired state, whose maps grow
 * @scope: the scope of the rules
 * @gem_id: the GEM port, or MODEL_MAP_SCOPE() for the scope of the port
 * @filter: the VLAN tagging filter of the bridge port
 * @pbit: the P-bit the GEM port takes, or -1 for any
 *
 * The rules are those a GEM port needs so that the upstream frames of the
 * bridge port reach it.
 */
static void map_for_port(struct desired *desired, uint8_t scope,
			 uint32_t gem_id,
			 const struct model_vlan_filter *filter, int pbit)
{
	unsigned int i;

	if (!filter->present) {
		map_add(desired, scope, gem_id, -1, -1, pbit, -1);
		return;
	}

	if (filter->untagged == FILTER_BRIDGE && pbit < 0)
		map_add(desired, scope, gem_id, 0, -1, -1, -1);

	switch (filter->tagged) {
	case FILTER_DISCARD:
		return;
	case FILTER_BRIDGE:
	case FILTER_NEGATIVE:
		map_add(desired, scope, gem_id, 1, -1, pbit, -1);
		return;
	default:
		break;
	}

	for (i = 0; i < filter->n_entries; i++) {
		uint16_t tci = filter->tci[i];

		switch (filter->field) {
		case FILTER_FIELD_VID:
			map_add(desired, scope, gem_id, 1, tci & 0xfff, pbit,
				-1);
			break;
		case FILTER_FIELD_PBIT:
			if (pbit < 0 || pbit == (tci >> 13))
				map_add(desired, scope, gem_id, 1, -1,
					tci >> 13, -1);
			break;
		case FILTER_FIELD_TCI:
			if (pbit < 0 || pbit == (tci >> 13))
				map_add(desired, scope, gem_id, 1, tci & 0xfff,
					tci >> 13, -1);
			break;
		default:
			map_add(desired, scope, gem_id, 1, -1, pbit, -1);
			break;
		}
	}
}

/**
 * bridge_port_of - the bridge port of a termination point
 * @mib: the MIB
 * @tp_type: the termination point type of the bridge port
 * @tp_pointer: the termination point instance
 *
 * Return: the first MAC bridge port configuration data that points at the
 * termination point, or NULL.
 */
static struct mib_inst *bridge_port_of(struct mib *mib, uint8_t tp_type,
				       uint16_t tp_pointer)
{
	struct mib_inst *inst;

	mib_for_each_inst(mib, inst) {
		if (inst->class_id != ME_CLASS_BRIDGE_PORT)
			continue;
		if (mib_attr_uint(inst, BRIDGE_PORT_TP_TYPE) == tp_type &&
		    mib_attr_uint(inst, BRIDGE_PORT_TP_POINTER) == tp_pointer)
			return inst;
	}
	return NULL;
}

/**
 * model_dscp_pbit - one entry of a DSCP to P-bit mapping attribute
 * @map: the 24 bytes, 64 groups of 3 bits
 * @dscp: 0..63
 *
 * Return: the P-bit value.
 */
static uint8_t model_dscp_pbit(const uint8_t *map, unsigned int dscp)
{
	unsigned int bit = dscp * 3;
	unsigned int byte = bit / 8, shift = bit % 8;
	unsigned int word = ((unsigned int)map[byte] << 8) |
			    (byte + 1 < 24 ? map[byte + 1] : 0);

	return (word >> (13 - shift)) & 7;
}

/**
 * mapper_decode - the P-bit to GEM port table of an 802.1p mapper
 * @mib: the MIB
 * @desired: the desired state, with its GEM ports
 * @mapper: the 802.1p mapper service profile instance
 * @table: the table, overwritten
 *
 * Per P-bit the GEM port, MODEL_MAP_DISCARD for a null interwork TP
 * pointer (ITU-T G.988 clause 9.3.10), or MAPPER_GEM_NONE for a GEM port
 * that is not live or carries only downstream traffic (clause 9.2.3
 * direction 2).
 */
static void mapper_decode(struct mib *mib, struct desired *desired,
			  struct mib_inst *mapper, struct model_mapper *table)
{
	const uint8_t *dscp_map = mib_attr_ptr(mapper, 11);
	unsigned int i;

	memset(table, 0, sizeof(*table));
	table->present = true;
	table->unmarked = mib_attr_uint(mapper, 10);
	table->default_pbit = mib_attr_uint(mapper, 12) & 7;
	if (dscp_map) {
		table->dscp_set = true;
		for (i = 0; i < 64; i++)
			table->dscp_pbit[i] = model_dscp_pbit(dscp_map, i);
	}
	for (i = 0; i < 8; i++) {
		uint32_t iwtp_id = mib_attr_uint(mapper, 2 + i);
		struct model_gem *gem;

		table->gem_of_pbit[i] = MAPPER_GEM_NONE;
		if (iwtp_id == MAPPER_POINTER_NULL) {
			table->gem_of_pbit[i] = MODEL_MAP_DISCARD;
			continue;
		}
		gem = gem_of_iwtp(mib, desired, ME_CLASS_GEM_IWTP, iwtp_id);
		gem = gem_upstream(desired, gem);
		if (!gem)
			continue;
		table->gem_of_pbit[i] = gem->gem_id;
	}
}

/**
 * model_mapper_untagged_pbit - the P-bit of an untagged frame without a rule
 * @mapper: the mapper, with the DSCP option
 *
 * The P-bit that most DSCP values map to, among those that have a GEM
 * port, takes every untagged frame no DSCP rule names. That covers the
 * frames without a DSCP too.
 *
 * Return: the P-bit, or 8 when no P-bit has a GEM port.
 */
unsigned int model_mapper_untagged_pbit(const struct model_mapper *mapper)
{
	unsigned int count[8] = { 0 };
	unsigned int best = 8, dscp, pbit;

	for (dscp = 0; dscp < 64; dscp++)
		count[mapper->dscp_pbit[dscp]]++;
	for (pbit = 0; pbit < 8; pbit++) {
		if (mapper->gem_of_pbit[pbit] == MODEL_MAP_DISCARD ||
		    mapper->gem_of_pbit[pbit] == MAPPER_GEM_NONE)
			continue;
		if (best == 8 || count[pbit] > count[best])
			best = pbit;
	}
	return best;
}

/**
 * model_mapper_dscp_gem - the GEM port of an untagged frame by its DSCP
 * @mapper: the mapper, with the DSCP option
 * @dscp: the DSCP, 0..63
 *
 * ITU-T G.988 clause 9.3.10 sends the frame to the GEM port of the P-bit
 * its DSCP maps to. While the P-bit of model_mapper_untagged_pbit() has a
 * GEM port, a frame whose P-bit has none is discarded, so that the rule
 * of that P-bit does not take it.
 *
 * Return: the GEM port, MODEL_MAP_DISCARD, or MAPPER_GEM_NONE when no
 * P-bit has a GEM port.
 */
uint32_t model_mapper_dscp_gem(const struct model_mapper *mapper,
			       unsigned int dscp)
{
	uint32_t gem_id = mapper->gem_of_pbit[mapper->dscp_pbit[dscp]];

	if (gem_id == MAPPER_GEM_NONE &&
	    model_mapper_untagged_pbit(mapper) < 8)
		return MODEL_MAP_DISCARD;
	return gem_id;
}

/**
 * mapper_dscp_rules - the untagged rules of a mapper that reads the DSCP
 * @desired: the desired state
 * @mapper: the mapper
 *
 * Every DSCP value whose P-bit is not the one model_mapper_untagged_pbit()
 * picks gets its own rule or discard, see model_mapper_dscp_gem(); that
 * P-bit takes the other untagged frames.
 */
static void mapper_dscp_rules(struct desired *desired, uint8_t scope,
			      const struct model_mapper *mapper)
{
	unsigned int best = model_mapper_untagged_pbit(mapper), dscp;

	for (dscp = 0; dscp < 64; dscp++) {
		uint32_t gem_id = model_mapper_dscp_gem(mapper, dscp);

		if (mapper->dscp_pbit[dscp] == best ||
		    gem_id == MAPPER_GEM_NONE)
			continue;
		map_add(desired, scope, gem_id, 0, -1, -1, dscp);
	}
	if (best < 8)
		map_add(desired, scope, mapper->gem_of_pbit[best], 0, -1, -1,
			-1);
}

/**
 * port_find - the bridge port of a termination point
 * @desired: the desired state, with its bridges
 * @tp_type: the termination point type, or 0 to find the bridge port by
 *	     its own instance
 * @pointer: the termination point instance, or the bridge port instance
 * @bridge: the bridge of the port, written when a port is found
 *
 * Return: the bridge port, or NULL.
 */
static struct model_bridge_port *port_find(struct desired *desired,
					   uint8_t tp_type, uint16_t pointer,
					   struct model_bridge **bridge)
{
	unsigned int i, j;

	for (i = 0; i < desired->n_bridges; i++) {
		for (j = 0; j < desired->bridges[i].n_ports; j++) {
			struct model_bridge_port *port =
				&desired->bridges[i].ports[j];

			if ((tp_type == 0 && port->me_id == pointer) ||
			    (tp_type && port->tp_type == tp_type &&
			     port->tp_pointer == pointer)) {
				*bridge = &desired->bridges[i];
				return port;
			}
		}
	}
	return NULL;
}

/**
 * veip_port_filter - the VLAN tagging filter of the VEIP port of a bridge
 * @desired: the desired state, with its bridges
 * @bridge_me: a MAC bridge service profile instance
 *
 * Return: the filter of the VEIP port of the VEIP bridge @bridge_me, or
 * NULL when that port has none.
 */
static const struct model_vlan_filter *
veip_port_filter(const struct desired *desired, uint16_t bridge_me)
{
	unsigned int i, j;

	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		if (bridge->sfu || bridge->me_id != bridge_me)
			continue;
		for (j = 0; j < bridge->n_ports; j++) {
			if (bridge->ports[j].kind == PORT_VEIP &&
			    bridge->ports[j].filter.present)
				return &bridge->ports[j].filter;
		}
	}
	return NULL;
}

static bool vlan_filter_equal(const struct model_vlan_filter *first,
			      const struct model_vlan_filter *second)
{
	return first->present == second->present &&
	       first->tagged == second->tagged &&
	       first->field == second->field &&
	       first->untagged == second->untagged &&
	       first->n_entries == second->n_entries &&
	       !memcmp(first->tci, second->tci,
		       first->n_entries * sizeof(first->tci[0]));
}

/**
 * model_veip_filter - the VLAN tagging filter that every VEIP port holds
 * @desired: the desired state, with its bridges
 *
 * The PON data interface carries the frames of every VEIP bridge and
 * cannot tell them apart. It applies the filter of a VEIP port (ITU-T
 * G.988 clause 9.3.11) to every frame, so only while the VEIP port of each
 * VEIP bridge holds the same filter.
 *
 * Return: that filter, or NULL when a VEIP port has none or two differ.
 */
const struct model_vlan_filter *model_veip_filter(const struct desired *desired)
{
	const struct model_bridge_port *port = NULL;
	const struct model_vlan_filter *found = NULL;

	while ((port = model_veip_port_next(desired, port))) {
		if (!port->filter.present)
			return NULL;
		if (found && !vlan_filter_equal(found, &port->filter))
			return NULL;
		found = &port->filter;
	}
	return found;
}

static uint8_t scope_new(struct desired *desired, bool tagging,
			 uint8_t bridge, uint8_t port)
{
	struct model_scope *scope;

	if (desired->n_scopes >= MODEL_SCOPE_MAX) {
		desired->bridges_unsupported++;
		return MODEL_SCOPE_NONE;
	}
	scope = &desired->scopes[desired->n_scopes];
	scope->tagging = tagging;
	scope->bridge = bridge;
	scope->port = port;
	return desired->n_scopes++;
}

static uint8_t bridge_scope_find(const struct desired *desired, uint8_t bridge)
{
	uint8_t i;

	for (i = MODEL_SCOPE_ROOT + 1; i < desired->n_scopes; i++) {
		if (!desired->scopes[i].tagging && !desired->scopes[i].rest &&
		    desired->scopes[i].bridge == bridge)
			return i;
	}
	return MODEL_SCOPE_NONE;
}

static uint8_t bridge_scope_get(struct desired *desired, uint16_t bridge_me)
{
	const struct model_vlan_filter *veip =
		veip_port_filter(desired, bridge_me);
	struct model_vlan_filter filter;
	uint8_t bridge = 0, scope;

	if (!veip || model_veip_filter(desired))
		return MODEL_SCOPE_ROOT;
	while (desired->bridges[bridge].sfu ||
	       desired->bridges[bridge].me_id != bridge_me)
		bridge++;
	scope = bridge_scope_find(desired, bridge);
	if (scope != MODEL_SCOPE_NONE)
		return scope;
	scope = scope_new(desired, false, bridge, 0);
	if (scope == MODEL_SCOPE_NONE)
		return scope;
	filter = *veip;
	if (filter.tagged == FILTER_NEGATIVE ||
	    filter.tagged == FILTER_POSITIVE_DA)
		filter.tagged = FILTER_BRIDGE;
	map_for_port(desired, MODEL_SCOPE_ROOT, MODEL_MAP_SCOPE(scope),
		     &filter, -1);
	return scope;
}

static uint8_t scope_tail(const struct desired *desired, uint8_t scope)
{
	while (scope != MODEL_SCOPE_NONE && desired->scopes[scope].next)
		scope = desired->scopes[scope].next;
	return scope;
}

struct scope_split {
	uint8_t from;
	uint8_t to;
};

static void negative_split(struct desired *desired, uint8_t scope,
			   struct model_vlan_filter *filter,
			   struct scope_split *split)
{
	struct model_vlan_filter listed;

	if (!filter->present || filter->tagged != FILTER_NEGATIVE)
		return;
	split->from = scope;
	split->to = scope_new(desired, false, 0, 0);
	if (split->to == MODEL_SCOPE_NONE)
		return;
	desired->scopes[split->to].rest = true;
	listed = *filter;
	listed.untagged = FILTER_DISCARD;
	listed.tagged = FILTER_POSITIVE;
	map_for_port(desired, scope, MODEL_MAP_SCOPE(split->to), &listed, -1);
	filter->tagged = FILTER_BRIDGE;
}

static void scope_split_close(struct desired *desired,
			      const struct scope_split *split)
{
	if (split->to == MODEL_SCOPE_NONE)
		return;
	map_add(desired, split->from, MODEL_MAP_SCOPE(split->to), -1, -1, -1,
		-1);
	desired->scopes[split->from].next = split->to;
}

static uint8_t port_scope_get(struct desired *desired, uint16_t port_me,
			      struct model_vlan_filter *filter,
			      struct scope_split *split)
{
	struct model_bridge *bridge;
	struct model_bridge_port *port = port_find(desired, 0, port_me,
						   &bridge);
	uint8_t parent, scope;

	split->to = MODEL_SCOPE_NONE;
	if (!port)
		return MODEL_SCOPE_ROOT;
	parent = scope_tail(desired, bridge_scope_get(desired, bridge->me_id));
	if (parent == MODEL_SCOPE_NONE)
		return parent;
	negative_split(desired, parent, filter, split);
	if (!port->vlan.present)
		return parent;
	scope = scope_new(desired, true, bridge - desired->bridges,
			  port - bridge->ports);
	if (scope == MODEL_SCOPE_NONE)
		return scope;
	map_for_port(desired, parent, MODEL_MAP_SCOPE(scope), filter, -1);
	memset(filter, 0, sizeof(*filter));
	return scope;
}

/**
 * port_on_veip_path - whether a bridge port belongs to a VEIP bridge
 * @mib: the MIB
 * @desired: the desired state, with its bridges
 * @port: the MAC bridge port configuration data
 *
 * A port of an SFU bridge is left to the filters of its network devices.
 * A port of a bridge with neither a VEIP nor a UNI or IP host serves
 * nothing the model builds; it is counted in bridges_unsupported.
 *
 * Return: true when the bridge of @port is not an SFU bridge and has a
 * VEIP port.
 */
static bool port_on_veip_path(struct mib *mib, struct desired *desired,
			      struct mib_inst *port)
{
	uint16_t bridge_me = mib_attr_uint(port, BRIDGE_PORT_BRIDGE_ID);
	unsigned int i, j;

	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		if (bridge->me_id != bridge_me || bridge->uni_mapper)
			continue;
		if (bridge->sfu)
			return false;
		for (j = 0; j < bridge->n_ports; j++) {
			if (bridge->ports[j].kind == PORT_VEIP)
				return true;
		}
		break;
	}
	desired->bridges_unsupported++;
	return false;
}

static void mapper_scope_rules(struct mib *mib, struct desired *desired,
			       struct mib_inst *mapper, uint8_t scope,
			       const struct model_vlan_filter *filter)
{
	struct model_mapper table;
	unsigned int pbit;

	mapper_decode(mib, desired, mapper, &table);
	for (pbit = 0; pbit < 8; pbit++) {
		const struct model_gem *gem;

		gem = model_gem_find(desired, table.gem_of_pbit[pbit]);
		if (gem && gem->netdev)
			table.gem_of_pbit[pbit] = MAPPER_GEM_NONE;
		if (table.gem_of_pbit[pbit] != MAPPER_GEM_NONE)
			map_for_port(desired, scope, table.gem_of_pbit[pbit],
				     filter, pbit);
	}

	if (filter->present && filter->untagged == FILTER_DISCARD)
		return;

	if (table.unmarked == MAPPER_UNMARKED_DEFAULT_PBIT) {
		uint32_t gem_id = table.gem_of_pbit[table.default_pbit];

		if (gem_id != MAPPER_GEM_NONE)
			map_add(desired, scope, gem_id, 0, -1, -1, -1);
		return;
	}
	if (table.dscp_set)
		mapper_dscp_rules(desired, scope, &table);
}

static bool port_floods(struct desired *desired, uint16_t port_me)
{
	struct model_bridge *bridge;
	struct model_bridge_port *port = port_find(desired, 0, port_me,
						   &bridge);
	const struct model_gem *gem;

	if (!port || !port->n_gems)
		return false;
	gem = model_gem_find(desired, port->gem_ids[0]);
	return gem && gem->flood;
}

/**
 * mapper_rules - the steering rules of one 802.1p mapper on the VEIP path
 * @mib: the MIB
 * @desired: the desired state, whose maps and drops grow
 * @mapper: the 802.1p mapper service profile instance
 *
 * A GEM port that carries only downstream traffic, ITU-T G.988 clause 9.2.3
 * direction 2, gets no upstream rule. Frames of a P-bit whose interwork TP
 * pointer is null are discarded (clause 9.3.10). A P-bit whose GEM port is
 * not live yet gets neither a rule nor a discard for its tagged frames;
 * its untagged frames by DSCP follow model_mapper_dscp_gem(). Only a
 * mapper on a port of a VEIP bridge gets rules (see port_on_veip_path());
 * a mapper without a bridge port is mappers_collect()'s.
 */
static void mapper_rules(struct mib *mib, struct desired *desired,
			 struct mib_inst *mapper)
{
	struct mib_inst *port = bridge_port_of(mib, BRIDGE_PORT_TP_MAPPER,
					       mapper->instance);
	struct model_vlan_filter filter;
	struct scope_split split;
	uint8_t scope;

	if (!port || !port_on_veip_path(mib, desired, port))
		return;
	if (port_floods(desired, port->instance))
		return;
	model_vlan_filter_decode(mib, port->instance, &filter);
	scope = port_scope_get(desired, port->instance, &filter, &split);
	if (scope != MODEL_SCOPE_NONE)
		mapper_scope_rules(mib, desired, mapper, scope, &filter);
	scope_split_close(desired, &split);
}

/**
 * iwtp_rules - the steering rules of one GEM interworking termination point
 * @mib: the MIB
 * @desired: the desired state, whose maps grow
 * @iwtp: the GEM interworking termination point
 *
 * Only a live upstream GEM port without a network device of its own gets
 * rules. The termination point must serve a MAC bridge: interworking
 * option 1 of ITU-T G.988 clause 9.2.4, on a port of a VEIP bridge (see
 * port_on_veip_path()).
 */
static void iwtp_rules(struct mib *mib, struct desired *desired,
		       struct mib_inst *iwtp)
{
	struct model_gem *gem = gem_by_me_id(desired, mib_attr_uint(iwtp, 1));
	uint32_t option = mib_attr_uint(iwtp, 2);
	struct mib_inst *port;
	struct model_vlan_filter filter;
	struct scope_split split;
	uint8_t scope;

	gem = gem_upstream(desired, gem);
	if (!gem || gem->netdev)
		return;
	if (option != IWTP_OPTION_BRIDGE)
		return;
	port = bridge_port_of(mib, BRIDGE_PORT_TP_GEM_IWTP, iwtp->instance);
	if (!port || !port_on_veip_path(mib, desired, port))
		return;
	model_vlan_filter_decode(mib, port->instance, &filter);
	scope = port_scope_get(desired, port->instance, &filter, &split);
	if (scope != MODEL_SCOPE_NONE)
		map_for_port(desired, scope, gem->gem_id, &filter, -1);
	scope_split_close(desired, &split);
}

/**
 * model_vlan_rule_decode - unpack one row of the tagging operation table
 * @row: the 16 bytes, ITU-T G.988 Figure 9.3.13-1
 * @rule: the fields
 */
void model_vlan_rule_decode(const uint8_t *row, struct model_vlan_rule *rule)
{
	uint32_t w1 = omci_get_u32(row);
	uint32_t w2 = omci_get_u32(row + 4);
	uint32_t w3 = omci_get_u32(row + 8);
	uint32_t w4 = omci_get_u32(row + 12);

	rule->f_outer_prio = w1 >> 28;
	rule->f_outer_vid = (w1 >> 15) & 0x1fff;
	rule->f_outer_tpid = (w1 >> 12) & 7;
	rule->f_inner_prio = w2 >> 28;
	rule->f_inner_vid = (w2 >> 15) & 0x1fff;
	rule->f_inner_tpid = (w2 >> 12) & 7;
	rule->f_extended = (w2 >> 4) & 0xff;
	rule->f_ethertype = w2 & 0xf;
	rule->t_remove = w3 >> 30;
	rule->t_outer_prio = (w3 >> 16) & 0xf;
	rule->t_outer_vid = (w3 >> 3) & 0x1fff;
	rule->t_outer_tpid = w3 & 7;
	rule->t_inner_prio = (w4 >> 16) & 0xf;
	rule->t_inner_vid = (w4 >> 3) & 0x1fff;
	rule->t_inner_tpid = w4 & 7;
}

/**
 * vlan_rule_compare - the order of two rows of the tagging operation table
 * @first: one row
 * @second: the other row
 *
 * A default rule sorts after every other rule; the rest sort by their
 * filter fields.
 *
 * Return: less than, equal to or greater than 0 as @first sorts before,
 * with or after @second.
 */
static int vlan_rule_compare(const uint8_t *first, const uint8_t *second)
{
	bool first_default = omci_evtocd_row_default(first) !=
			     EVTOCD_ROW_RULE;
	bool second_default = omci_evtocd_row_default(second) !=
			      EVTOCD_ROW_RULE;

	if (first_default != second_default)
		return first_default ? 1 : -1;
	return memcmp(first, second, EVTOCD_ROW_KEY);
}

/**
 * vlan_collect - one extended VLAN tagging operation
 * @mib: the MIB
 * @evtocd: the extended VLAN tagging operation configuration data
 * @vlan: the operation, overwritten
 */
static void vlan_collect(struct mib *mib, struct mib_inst *evtocd,
			 struct model_vlan *vlan)
{
	const uint8_t *dscp_map;
	struct mib_row *row;
	uint8_t keys[MODEL_VLAN_RULES_MAX][16];
	unsigned int n = 0, i, j;

	memset(vlan, 0, sizeof(*vlan));
	vlan->present = true;
	vlan->me_id = evtocd->instance;
	vlan->input_tpid = mib_attr_uint(evtocd, 3);
	vlan->output_tpid = mib_attr_uint(evtocd, 4);
	vlan->downstream_mode = mib_attr_uint(evtocd, 5);
	dscp_map = mib_attr_ptr(evtocd, 8);
	if (dscp_map) {
		vlan->dscp_map_set = true;
		for (i = 0; i < 64; i++)
			vlan->dscp_pbit[i] = model_dscp_pbit(dscp_map, i);
	}

	list_for_each_entry(row, &evtocd->rows[EVTOCD_ATTR_ROWS - 1], list) {
		if (row->len < EVTOCD_ROW_SIZE)
			continue;
		if (omci_evtocd_row_default(row->data) ==
		    EVTOCD_ROW_DEFAULT_PASS)
			continue;
		if (n >= MODEL_VLAN_RULES_MAX) {
			vlan->rules_dropped++;
			continue;
		}
		memcpy(keys[n++], row->data, 16);
	}
	for (i = 1; i < n; i++) {
		for (j = i; j > 0 &&
		     vlan_rule_compare(keys[j - 1], keys[j]) > 0; j--) {
			uint8_t tmp[16];

			memcpy(tmp, keys[j], 16);
			memcpy(keys[j], keys[j - 1], 16);
			memcpy(keys[j - 1], tmp, 16);
		}
	}
	for (i = 0; i < n; i++)
		model_vlan_rule_decode(keys[i], &vlan->rules[i]);
	vlan->n_rules = n;
}

/**
 * pack_locked - whether the circuit pack of a slot is locked
 * @mib: the MIB
 * @slot: the slot, the first byte of the ME id of a port on it
 *
 * ITU-T G.988 clause 9.1.6 administrative state "locks (1) and unlocks (0)
 * the functions performed by this ME".
 *
 * Return: true when the circuit pack exists and is locked.
 */
static bool pack_locked(struct mib *mib, uint8_t slot)
{
	struct mib_inst *pack = inst_of(mib, ME_CLASS_CIRCUIT_PACK,
					0x0100 | slot);

	return pack && mib_attr_uint(pack, CIRCUIT_PACK_ADMIN_STATE);
}

/**
 * model_uni_locked - whether a UNI port is locked
 * @mib: the MIB
 * @uni_me: the PPTP Ethernet UNI instance
 *
 * The port is locked by its own administrative state, by that of its
 * UNI-G or by that of the circuit pack it sits on. A UNI numbered without
 * a slot sits on the Ethernet circuit pack of the seed.
 *
 * Return: true when locked.
 */
bool model_uni_locked(struct mib *mib, uint16_t uni_me)
{
	struct mib_inst *uni = inst_of(mib, ME_CLASS_PPTP_ETH_UNI, uni_me);
	struct mib_inst *unig = inst_of(mib, ME_CLASS_UNI_G, uni_me);
	uint8_t slot = uni_me >> 8;

	if (uni && mib_attr_uint(uni, UNI_ADMIN_STATE))
		return true;
	if (pack_locked(mib, slot ? slot : SEED_SLOT_ETH))
		return true;
	return unig && mib_attr_uint(unig, UNI_G_ADMIN_STATE);
}

/**
 * model_onu_locked - whether the OLT locks the whole ONU
 * @mib: the MIB
 *
 * ITU-T G.988 clause 9.1.1: the ONU-G administrative state "locks (1) and
 * unlocks (0) the functions performed by the ONU as an entirety"; clause
 * A.1.6 adds that the lock prevents "all user traffic from flowing until
 * the OLT unlocks the ONU-G". The circuit pack of the PON slot locks the
 * same.
 *
 * Return: true when locked.
 */
bool model_onu_locked(struct mib *mib)
{
	struct mib_inst *onu_g = inst_of(mib, ME_CLASS_ONU_G, 0);

	return (onu_g && mib_attr_uint(onu_g, ONU_G_ADMIN_STATE)) ||
	       pack_locked(mib, SEED_SLOT_PON);
}

/**
 * model_veip_locked - whether an administrative lock stops the VEIP service
 * @mib: the MIB
 *
 * Return: true when the ONU, a VEIP or the circuit pack of a VEIP is locked.
 */
bool model_veip_locked(struct mib *mib)
{
	struct mib_inst *inst;

	if (model_onu_locked(mib))
		return true;
	mib_for_each_inst(mib, inst) {
		if (inst->class_id != ME_CLASS_VEIP)
			continue;
		if (mib_attr_uint(inst, VEIP_ADMIN_STATE) ||
		    pack_locked(mib, inst->instance >> 8))
			return true;
	}
	return false;
}

/**
 * uni_mtu - the MTU of a UNI port
 * @mib: the MIB
 * @uni_me: the PPTP Ethernet UNI instance
 *
 * Return: the max frame size of the UNI less ETH_FRAME_OVERHEAD, or 0 when
 * the UNI is missing or its frame size is not above the overhead.
 */
static unsigned int uni_mtu(struct mib *mib, uint16_t uni_me)
{
	struct mib_inst *uni = inst_of(mib, ME_CLASS_PPTP_ETH_UNI, uni_me);
	unsigned int frame = uni ? mib_attr_uint(uni, UNI_MAX_FRAME_SIZE) : 0;

	return frame > ETH_FRAME_OVERHEAD ? frame - ETH_FRAME_OVERHEAD : 0;
}

/**
 * uni_autodetect - the auto detection configuration of a UNI port
 * @mib: the MIB
 * @uni_me: the PPTP Ethernet UNI instance
 *
 * Return: attribute 3 of the UNI, or 0 (auto) when the UNI is missing.
 */
static uint8_t uni_autodetect(struct mib *mib, uint16_t uni_me)
{
	struct mib_inst *uni = inst_of(mib, ME_CLASS_PPTP_ETH_UNI, uni_me);

	return uni ? mib_attr_uint(uni, UNI_AUTODETECT) : 0;
}

/**
 * port_gem_add - add a GEM port to a bridge port
 * @port: the bridge port
 * @gem: the GEM port, or NULL for none
 *
 * A GEM port the bridge port holds already is not added twice; one beyond
 * MODEL_PORT_GEMS_MAX is not added.
 */
static void port_gem_add(struct model_bridge_port *port,
			 const struct model_gem *gem)
{
	unsigned int i;

	if (!gem)
		return;
	for (i = 0; i < port->n_gems; i++) {
		if (port->gem_ids[i] == gem->gem_id)
			break;
	}
	if (i == MODEL_PORT_GEMS_MAX)
		return;
	if (i == port->n_gems)
		port->gem_ids[port->n_gems++] = gem->gem_id;
	port->gem_dirs[i] |= gem->ctp_dir;
}

/**
 * port_gem_index - the position of a GEM port in a bridge port
 * @port: the bridge port
 * @gem_id: the GEM port id
 * @dirs: the directions its entry must have
 *
 * Return: the index into the GEM ports of @port, or -1 for none.
 */
static int port_gem_index(const struct model_bridge_port *port, uint32_t gem_id,
			  uint8_t dirs)
{
	unsigned int i;

	for (i = 0; i < port->n_gems; i++) {
		if (port->gem_ids[i] == gem_id && port->gem_dirs[i] == dirs)
			return i;
	}
	return -1;
}

/**
 * port_gem_remove - take a GEM port off a bridge port
 * @port: the bridge port
 * @index: the index into its GEM ports
 */
static void port_gem_remove(struct model_bridge_port *port, unsigned int index)
{
	unsigned int after = --port->n_gems - index;

	memmove(&port->gem_ids[index], &port->gem_ids[index + 1],
		after * sizeof(port->gem_ids[0]));
	memmove(&port->gem_dirs[index], &port->gem_dirs[index + 1],
		after * sizeof(port->gem_dirs[0]));
}

/**
 * gem_port_place - put a joined GEM port on one port of a bridge
 * @bridge: the bridge
 * @gem: the GEM port
 *
 * A network device can be one Linux bridge port only. When two bridge ports
 * hold the two directions, the one that sends upstream keeps the GEM port and
 * the other one stays the source of its downstream rules.
 */
static void gem_port_place(struct model_bridge *bridge, struct model_gem *gem)
{
	struct model_bridge_port *up = NULL;
	unsigned int i;
	int index;

	for (i = 0; i < bridge->n_ports && !up; i++) {
		if (port_gem_index(&bridge->ports[i], gem->gem_id,
				   GEM_DIR_UPSTREAM) >= 0)
			up = &bridge->ports[i];
	}
	for (i = 0; up && i < bridge->n_ports; i++) {
		index = port_gem_index(&bridge->ports[i], gem->gem_id,
				       GEM_DIR_DOWNSTREAM);
		if (index < 0)
			continue;
		port_gem_remove(&bridge->ports[i], index);
		gem->ds_port_set = true;
		gem->ds_port = bridge->ports[i].me_id;
	}
}

/**
 * gem_ports_place - put each joined GEM port on one port of a bridge
 * @desired: the desired state, with its GEM ports
 * @bridge: the bridge, with its ports
 */
static void gem_ports_place(struct desired *desired,
			    struct model_bridge *bridge)
{
	unsigned int i;

	for (i = 0; i < desired->n_gems; i++) {
		struct model_gem *gem = &desired->gems[i];

		if (gem->state == GEM_STATE_LIVE && gem->dir == GEM_DIR_BIDIR &&
		    gem->ctp_dir != GEM_DIR_BIDIR)
			gem_port_place(bridge, gem);
	}
}

static bool mac_get(struct mib_inst *inst, unsigned int attr, uint8_t *mac)
{
	static const uint8_t none[6];
	const uint8_t *value = inst ? mib_attr_ptr(inst, attr) : NULL;

	if (!value || !memcmp(value, none, sizeof(none)))
		return false;
	memcpy(mac, value, sizeof(none));
	return true;
}

/**
 * iphost_collect - the settings of an IP host
 * @mib: the MIB
 * @me_id: the IP host config data instance
 * @iphost: the settings, overwritten
 *
 * The host is enabled when its IP options turn on DHCP or the IP stack,
 * which departs from ITU-T G.988 clause 9.4.1, where 0x08 alone enables
 * the stack. A MAC address of zero is no MAC address.
 */
static void iphost_collect(struct mib *mib, uint16_t me_id,
			   struct model_iphost *iphost)
{
	struct mib_inst *host = inst_of(mib, ME_CLASS_IP_HOST, me_id);

	memset(iphost, 0, sizeof(*iphost));
	iphost->me_id = me_id;
	if (!host)
		return;
	iphost->enabled = mib_attr_uint(host, IPHOST_OPTIONS) &
			  (IPHOST_OPTION_DHCP | IPHOST_OPTION_STACK);
	iphost->dhcp = mib_attr_uint(host, IPHOST_OPTIONS) & IPHOST_OPTION_DHCP;
	iphost->ping = mib_attr_uint(host, IPHOST_OPTIONS) & IPHOST_OPTION_PING;
	iphost->traceroute = mib_attr_uint(host, IPHOST_OPTIONS) &
			     IPHOST_OPTION_TRACEROUTE;
	iphost->mac_set = mac_get(host, IPHOST_MAC, iphost->mac);
	iphost->address = mib_attr_uint(host, IPHOST_ADDRESS);
	iphost->mask = mib_attr_uint(host, IPHOST_MASK);
	iphost->gateway = mib_attr_uint(host, IPHOST_GATEWAY);
	iphost->dns[0] = mib_attr_uint(host, IPHOST_DNS1);
	iphost->dns[1] = mib_attr_uint(host, IPHOST_DNS2);
}

/**
 * mac_filter_collect - the MAC filters of a bridge port
 * @mib: the MIB
 * @desired: the desired state, whose count of filters it cannot apply grows
 * @port: the bridge port, whose MAC filters are written
 *
 * The MAC bridge port filter pre-assign table (ITU-T G.988 clause 9.3.7)
 * filters a group when its attribute is 1. The MAC bridge port filter
 * table data (clause 9.3.6) gives one entry per row; a row beyond
 * MODEL_MAC_ENTRIES_MAX is counted.
 */
static void mac_filter_collect(struct mib *mib, struct desired *desired,
			       struct model_bridge_port *port)
{
	struct mib_inst *table = inst_of(mib, ME_CLASS_PORT_FILTER_TABLE,
					 port->me_id);
	struct model_mac_filter *mac = &port->mac;
	struct mib_inst *preassign;
	struct mib_row *row;
	unsigned int i;

	preassign = inst_of(mib, ME_CLASS_PORT_FILTER_PREASSIGN, port->me_id);
	for (i = 0; preassign && i < PREASSIGN_GROUPS; i++) {
		if (mib_attr_uint(preassign, 1 + i) == 1)
			mac->preassign |= 1 << i;
	}
	if (!table)
		return;
	list_for_each_entry(row, &table->rows[0], list) {
		struct model_mac_entry *entry;

		if (row->len < PORT_FILTER_ROW)
			continue;
		if (mac->n_entries >= MODEL_MAC_ENTRIES_MAX) {
			desired->filters_unsupported++;
			continue;
		}
		entry = &mac->entries[mac->n_entries++];
		entry->filter = row->data[1] & PORT_FILTER_ROW_FILTER;
		entry->source = row->data[1] & PORT_FILTER_ROW_SOURCE;
		memcpy(entry->mac, row->data + 2, sizeof(entry->mac));
	}
}

/**
 * mac_filter_unplaced - count the MAC filters of a port nothing applies
 * @desired: the desired state
 * @port: the bridge port, whose MAC filters are cleared
 */
static void mac_filter_unplaced(struct desired *desired,
				struct model_bridge_port *port)
{
	desired->filters_unsupported += port->mac.n_entries +
					__builtin_popcount(port->mac.preassign);
	memset(&port->mac, 0, sizeof(port->mac));
}

/**
 * mac_filters_place - drop the MAC filters of the ports nothing builds
 * @desired: the desired state
 * @bridge: the bridge, with its ports and its kind
 *
 * The filters of a port apply where the frames leave the bridge through
 * it: on the network device of a UNI, GEM, mapper or IP host port of an
 * SFU bridge, on the PON data interface for the VEIP, GEM and mapper ports
 * of a VEIP bridge. No frame leaves the bridge through a multicast GEM
 * port. Every other port with MAC filters is counted.
 */
static void mac_filters_place(struct desired *desired,
			      struct model_bridge *bridge)
{
	bool veip = false;
	unsigned int i;

	for (i = 0; i < bridge->n_ports; i++)
		veip |= bridge->ports[i].kind == PORT_VEIP;
	for (i = 0; i < bridge->n_ports; i++) {
		struct model_bridge_port *port = &bridge->ports[i];
		bool placed;

		switch (port->kind) {
		case PORT_UNI:
			placed = bridge->sfu && port->device[0];
			break;
		case PORT_IPHOST:
			placed = bridge->sfu;
			break;
		case PORT_GEM:
		case PORT_MAPPER:
			placed = bridge->sfu || veip;
			break;
		case PORT_VEIP:
		case PORT_MCAST:
			placed = true;
			break;
		default:
			placed = false;
			break;
		}
		if (!placed)
			mac_filter_unplaced(desired, port);
	}
}

/**
 * port_downstream_only - whether the live GEM ports of a port only receive
 * @desired: the desired state, with its GEM ports
 * @port: the bridge port, with its GEM ports
 *
 * Return: true when the port has a live GEM port and every live one has
 * the direction ANI-to-UNI of ITU-T G.988 clause 9.2.3.
 */
static bool port_downstream_only(struct desired *desired,
				 const struct model_bridge_port *port)
{
	unsigned int i, live = 0;

	for (i = 0; i < port->n_gems; i++) {
		const struct model_gem *gem = gem_live_find(desired,
							    port->gem_ids[i]);

		if (!gem)
			continue;
		if (gem->dir != GEM_DIR_DOWNSTREAM &&
		    port->gem_dirs[i] != GEM_DIR_DOWNSTREAM)
			return false;
		live++;
	}
	return live > 0;
}

/**
 * model_uni_device - the network device of a subscriber port
 * @cfg: the board configuration
 * @uni_me: the PPTP Ethernet UNI instance
 *
 * Return: the name of the device, or NULL when the board has no such port.
 */
const char *model_uni_device(const struct omcid_config *cfg, uint16_t uni_me)
{
	unsigned int uni = seed_uni_port(uni_me);

	return uni >= 1 && uni <= cfg->n_uni ? cfg->uni[uni - 1].device : NULL;
}

/**
 * uni_port_fill - the settings of a port on a PPTP Ethernet UNI
 * @mib: the MIB
 * @cfg: the board profile, for the UNI devices
 * @port: the port, whose termination point names the UNI
 */
static void uni_port_fill(struct mib *mib, const struct omcid_config *cfg,
			  struct model_bridge_port *port)
{
	const char *device = model_uni_device(cfg, port->tp_pointer);

	port->kind = PORT_UNI;
	if (device)
		snprintf(port->device, sizeof(port->device), "%s", device);
	port->locked = model_uni_locked(mib, port->tp_pointer);
	port->mtu = uni_mtu(mib, port->tp_pointer);
	port->autodetect = uni_autodetect(mib, port->tp_pointer);
}

/**
 * mapper_port_fill - the settings of a port on an 802.1p mapper
 * @mib: the MIB
 * @desired: the desired state, with its GEM ports
 * @port: the port, whose termination point names the mapper
 *
 * The port takes the P-bit table of the mapper and every GEM port its
 * interwork TP pointers name.
 */
static void mapper_port_fill(struct mib *mib, struct desired *desired,
			     struct model_bridge_port *port)
{
	struct mib_inst *mapper = inst_of(mib, ME_CLASS_MAPPER,
					  port->tp_pointer);
	unsigned int i;

	port->kind = PORT_MAPPER;
	if (!mapper)
		return;
	mapper_decode(mib, desired, mapper, &port->mapper);
	for (i = 0; i < 8; i++) {
		uint32_t iwtp_id = mib_attr_uint(mapper, 2 + i);

		if (iwtp_id != MAPPER_POINTER_NULL)
			port_gem_add(port, gem_of_iwtp(mib, desired,
						       ME_CLASS_GEM_IWTP,
						       iwtp_id));
	}
}

static uint8_t stp_seconds(struct mib_inst *bridge, unsigned int attr)
{
	return (mib_attr_uint(bridge, attr) + BRIDGE_STP_TICKS / 2) /
	       BRIDGE_STP_TICKS;
}

static void stp_collect(struct mib_inst *inst, struct model_bridge *bridge)
{
	struct model_stp *stp = &bridge->stp;

	stp->enabled = mib_attr_uint(inst, BRIDGE_STP);
	stp->priority = mib_attr_uint(inst, BRIDGE_PRIORITY);
	stp->max_age = stp_seconds(inst, BRIDGE_MAX_AGE);
	stp->hello_time = stp_seconds(inst, BRIDGE_HELLO_TIME);
	stp->forward_delay = stp_seconds(inst, BRIDGE_FORWARD_DELAY);
}

static unsigned int stp_unapplied_count(const struct model_bridge *bridge)
{
	unsigned int i, count = 0;

	if (!bridge->stp.enabled)
		return 0;
	if (!bridge->bridged)
		return 1;
	for (i = 0; i < bridge->n_ports; i++)
		count += bridge->ports[i].stp_cost || !bridge->ports[i].stp;
	return count;
}

static bool port_target_exists(struct mib *mib,
			       const struct model_bridge_port *port)
{
	switch (port->kind) {
	case PORT_UNI:
		return port->device[0];
	case PORT_VEIP:
		return inst_of(mib, ME_CLASS_VEIP, port->tp_pointer);
	case PORT_GEM:
		return inst_of(mib, ME_CLASS_GEM_IWTP, port->tp_pointer);
	case PORT_MAPPER:
		return inst_of(mib, ME_CLASS_MAPPER, port->tp_pointer);
	case PORT_MCAST:
		return inst_of(mib, ME_CLASS_MCAST_GEM_IWTP, port->tp_pointer);
	case PORT_IPHOST:
		return inst_of(mib, ME_CLASS_IP_HOST, port->tp_pointer);
	default:
		return false;
	}
}

/**
 * port_collect - one MAC bridge port of a bridge
 * @mib: the MIB
 * @cfg: the board profile, for the UNI devices
 * @desired: the desired state
 * @bridge: the bridge, whose ports grow
 * @inst: the MAC bridge port configuration data instance
 *
 * A port of an 802.1p mapper takes every GEM port of the mapper and the
 * mapper's P-bit table. A GEM or mapper port whose live GEM ports carry
 * downstream traffic only, or whose GEM interworking termination point
 * serves downstream broadcast (ITU-T G.988 clause 9.2.4 option 6), only
 * receives.
 */
static void port_collect(struct mib *mib, const struct omcid_config *cfg,
			 struct desired *desired, struct model_bridge *bridge,
			 struct mib_inst *inst)
{
	struct model_bridge_port *port;
	struct mib_inst *iwtp;

	if (bridge->n_ports >= MODEL_BRIDGE_PORTS_MAX) {
		desired->bridges_unsupported++;
		return;
	}
	port = &bridge->ports[bridge->n_ports++];
	memset(port, 0, sizeof(*port));
	port->me_id = inst->instance;
	port->tp_type = mib_attr_uint(inst, BRIDGE_PORT_TP_TYPE);
	port->tp_pointer = mib_attr_uint(inst, BRIDGE_PORT_TP_POINTER);
	port->stp = mib_attr_uint(inst, BRIDGE_PORT_STP);
	port->stp_cost = mib_attr_uint(inst, BRIDGE_PORT_PATH_COST);
	model_vlan_filter_decode(mib, port->me_id, &port->filter);
	mac_filter_collect(mib, desired, port);

	switch (port->tp_type) {
	case BRIDGE_PORT_TP_PPTP_UNI:
		uni_port_fill(mib, cfg, port);
		break;
	case BRIDGE_PORT_TP_VEIP:
		port->kind = PORT_VEIP;
		break;
	case BRIDGE_PORT_TP_GEM_IWTP:
		port->kind = PORT_GEM;
		port_gem_add(port, gem_of_iwtp(mib, desired, ME_CLASS_GEM_IWTP,
					       port->tp_pointer));
		iwtp = inst_of(mib, ME_CLASS_GEM_IWTP, port->tp_pointer);
		port->receive_only = iwtp && mib_attr_uint(iwtp, IWTP_OPTION) ==
					     IWTP_OPTION_BROADCAST;
		break;
	case BRIDGE_PORT_TP_MCAST_IWTP:
		port->kind = PORT_MCAST;
		port_gem_add(port, gem_of_iwtp(mib, desired,
					       ME_CLASS_MCAST_GEM_IWTP,
					       port->tp_pointer));
		break;
	case BRIDGE_PORT_TP_MAPPER:
		mapper_port_fill(mib, desired, port);
		break;
	case BRIDGE_PORT_TP_IPHOST:
		port->kind = PORT_IPHOST;
		break;
	default:
		port->kind = PORT_UNKNOWN;
		break;
	}
	if (port->kind == PORT_GEM || port->kind == PORT_MAPPER)
		port->receive_only |= port_downstream_only(desired, port);
	if (!port_target_exists(mib, port))
		desired->bridges_unsupported++;
}

static void bridge_ports_orphan_count(struct mib *mib, struct desired *desired)
{
	struct mib_inst *inst;

	mib_for_each_inst(mib, inst) {
		if (inst->class_id == ME_CLASS_BRIDGE_PORT &&
		    !inst_of(mib, ME_CLASS_BRIDGE,
			     mib_attr_uint(inst, BRIDGE_PORT_BRIDGE_ID)))
			desired->bridges_unsupported++;
	}
}

/**
 * mcast_bridge_defaults - the multicast settings of a bridge without profile
 * @mcast: the settings, written
 *
 * IGMPv2 and MLDv1 with a robustness of 2. The query interval (125 s), the
 * query response interval (10 s) and the last member query interval (1 s)
 * are the defaults ITU-T G.988 clause 9.3.27 recommends. The intervals are
 * in centiseconds.
 */
static void mcast_bridge_defaults(struct oa_bridge_mcast *mcast)
{
	mcast->igmp_version = MCAST_IGMP_V2;
	mcast->mld_version = 1;
	mcast->last_member_count = MCAST_ROBUSTNESS_DEFAULT;
	mcast->query_interval = MCAST_QUERY_INTERVAL_DEFAULT * MCAST_CS_PER_S;
	mcast->query_response_interval = MCAST_QUERY_RESPONSE_DEFAULT *
					 MCAST_CS_PER_DS;
	mcast->last_member_interval = MCAST_LAST_MEMBER_DEFAULT *
				      MCAST_CS_PER_DS;
	mcast->membership_interval = mcast->last_member_count *
				     mcast->query_interval +
				     mcast->query_response_interval;
}

/**
 * or_default - a value, or its default when it is 0
 * @value: the value
 * @def: the default
 *
 * Return: @value, or @def when @value is 0.
 */
static uint32_t or_default(uint32_t value, uint32_t def)
{
	return value ? value : def;
}

/**
 * mcast_bridge_from_profile - the multicast settings of a bridge
 * @ops: the multicast operations profile of the bridge
 * @mcast: the settings, updated
 *
 * An attribute of 0 keeps its default.
 *
 * Return: the unsupported features, enum mcast_unsupported.
 */
static uint32_t mcast_bridge_from_profile(struct mib_inst *ops,
					  struct oa_bridge_mcast *mcast)
{
	uint32_t unsupported = 0;
	uint32_t robustness;

	switch (mib_attr_uint(ops, MCAST_OPS_VERSION)) {
	case MCAST_IGMP_V2:
	case MCAST_IGMP_V3:
		mcast->igmp_version = mib_attr_uint(ops, MCAST_OPS_VERSION);
		break;
	case MCAST_MLD_V1:
		mcast->mld_version = 1;
		break;
	case MCAST_MLD_V2:
		mcast->mld_version = 2;
		break;
	}
	robustness = or_default(mib_attr_uint(ops, MCAST_OPS_ROBUSTNESS),
				MCAST_ROBUSTNESS_DEFAULT);
	mcast->last_member_count = robustness;
	mcast->query_interval =
		(uint64_t)or_default(mib_attr_uint(ops,
						   MCAST_OPS_QUERY_INTERVAL),
				     MCAST_QUERY_INTERVAL_DEFAULT) *
		MCAST_CS_PER_S;
	mcast->query_response_interval =
		(uint64_t)or_default(mib_attr_uint(ops,
						   MCAST_OPS_QUERY_RESPONSE),
				     MCAST_QUERY_RESPONSE_DEFAULT) *
		MCAST_CS_PER_DS;
	mcast->last_member_interval =
		(uint64_t)or_default(mib_attr_uint(ops,
						   MCAST_OPS_LAST_MEMBER),
				     MCAST_LAST_MEMBER_DEFAULT) *
		MCAST_CS_PER_DS;
	mcast->membership_interval = robustness * mcast->query_interval +
				     mcast->query_response_interval;

	if (mib_attr_uint(ops, MCAST_OPS_QUERIER_IP))
		unsupported |= MCAST_UNSUP_QUERIER_IP;
	return unsupported;
}

/**
 * mcast_subscr_collect - the multicast subscriber config info of a UNI port
 * @mib: the MIB
 * @port: the bridge port
 *
 * ITU-T G.988 clause 9.3.28: the max simultaneous groups of the ME and of
 * the package row are separate limits, 0 meaning none ("The port is also
 * constrained by the global max simultaneous groups"); the port takes the
 * lower of the two that are set.
 *
 * Return: the unsupported features, enum mcast_unsupported.
 */
static uint32_t mcast_subscr_collect(struct mib *mib,
				     struct model_bridge_port *port)
{
	struct mib_inst *cfg = inst_of(mib, ME_CLASS_MCAST_SUBSCR_CFG,
				       port->me_id);
	uint32_t unsupported = 0;
	struct mib_row *row;
	unsigned int n = 0;
	uint16_t max_groups;

	port->mcast.package_vid = MCAST_VID_UNSPECIFIED;
	if (!cfg)
		return 0;
	port->mcast.profile_set = true;
	port->mcast.profile_me = mib_attr_uint(cfg, MCAST_SUBSCR_PROFILE);
	port->brport.mcast_max_groups = mib_attr_uint(cfg,
						      MCAST_SUBSCR_MAX_GROUPS);
	if (mib_attr_uint(cfg, MCAST_SUBSCR_MAX_BANDWIDTH))
		unsupported |= MCAST_UNSUP_BANDWIDTH;
	list_for_each_entry(row, &cfg->rows[MCAST_SUBSCR_PACKAGES - 1], list) {
		if (row->len < MCAST_PACKAGE_ROW)
			continue;
		if (n++) {
			unsupported |= MCAST_UNSUP_PACKAGES;
			continue;
		}
		port->mcast.package_vid = omci_get_u16(row->data + 2);
		max_groups = omci_get_u16(row->data + 4);
		if (max_groups && (!port->brport.mcast_max_groups ||
				   max_groups < port->brport.mcast_max_groups))
			port->brport.mcast_max_groups = max_groups;
		if (omci_get_u32(row->data + 6))
			unsupported |= MCAST_UNSUP_BANDWIDTH;
		port->mcast.profile_me = omci_get_u16(row->data + 10);
	}
	if (!list_empty(&cfg->rows[MCAST_SUBSCR_PREVIEW - 1]))
		unsupported |= MCAST_UNSUP_PREVIEW;
	return unsupported;
}

/**
 * mcast_port_from_profile - the multicast tagging of a UNI port
 * @ops: the multicast operations profile
 * @port: the bridge port, with the VID (UNI) of its service package
 *
 * ITU-T G.988 clause 9.3.27 downstream controls 5 to 7 take the tag from
 * the VID (UNI) of the package. Where that field is unspecified (0xFFFF)
 * they act as controls 2 to 4. Where it "specifies untagged traffic"
 * (4096, clause 9.3.28) control 5 adds the tag of the second and third
 * bytes, while 6 and 7 strip the outer tag. A VID goes into the tag with
 * the P-bits of the second and third bytes, the only ones the profile
 * gives. tc takes no VID above MCAST_VID_MAX, and the rest of the field is
 * no single VID; both pass the traffic unchanged and count as unsupported.
 *
 * Return: the unsupported features, enum mcast_unsupported.
 */
static uint32_t mcast_port_from_profile(struct mib_inst *ops,
					struct model_bridge_port *port)
{
	const uint8_t *ds = mib_attr_ptr(ops, MCAST_OPS_DS_TCI);
	struct model_mcast_port *mcast = &port->mcast;
	uint16_t package_vid = mcast->package_vid;

	port->brport.fast_leave = mib_attr_uint(ops, MCAST_OPS_IMMEDIATE_LEAVE);
	mcast->us_control = mib_attr_uint(ops, MCAST_OPS_US_TAG_CONTROL);
	mcast->us_tci = mib_attr_uint(ops, MCAST_OPS_US_TCI);
	mcast->us_rate = mib_attr_uint(ops, MCAST_OPS_US_RATE);
	if (!ds)
		return 0;
	mcast->ds_control = ds[0];
	mcast->ds_tci = omci_get_u16(ds + 1);
	if (mcast->ds_control < MCAST_DS_ADD_UNI)
		return 0;
	if (package_vid <= MCAST_VID_MAX)
		mcast->ds_tci = (mcast->ds_tci & ~0xfff) | package_vid;
	if (package_vid <= MCAST_VID_MAX ||
	    package_vid == MCAST_VID_UNSPECIFIED) {
		mcast->ds_control -= MCAST_DS_ADD_UNI - MCAST_DS_ADD;
		return 0;
	}
	if (package_vid == MCAST_VID_UNTAGGED) {
		if (mcast->ds_control == MCAST_DS_ADD_UNI)
			mcast->ds_control = MCAST_DS_ADD;
		else
			mcast->ds_control = MCAST_DS_STRIP;
		return 0;
	}
	mcast->ds_control = MCAST_DS_PASS;
	return MCAST_UNSUP_DS_UNI_VID;
}

static void mcast_range_add(struct model_mcast_groups *groups, uint32_t first,
			    uint32_t last)
{
	struct model_mcast_range *ranges = groups->ranges;
	unsigned int start = 0, end;

	while (start < groups->n_ranges &&
	       (uint64_t)ranges[start].last + 1 < first)
		start++;
	for (end = start; end < groups->n_ranges &&
	     ranges[end].first <= (uint64_t)last + 1; end++) {
		if (ranges[end].first < first)
			first = ranges[end].first;
		if (ranges[end].last > last)
			last = ranges[end].last;
	}
	memmove(&ranges[start + 1], &ranges[end],
		(groups->n_ranges - end) * sizeof(*ranges));
	groups->n_ranges += 1 + start - end;
	ranges[start].first = first;
	ranges[start].last = last;
}

/**
 * model_groups_limited - whether a bridge port admits some groups only
 * @port: the bridge port
 *
 * Return: true when a multicast address table leaves groups out.
 */
bool model_groups_limited(const struct model_bridge_port *port)
{
	return port->groups[MCAST_FAMILY_IPV4].limited ||
	       port->groups[MCAST_FAMILY_IPV6].limited;
}

static uint32_t mcast_groups_collect(struct mib *mib,
				     struct model_bridge_port *port)
{
	static const struct {
		uint8_t attr_num;
		uint32_t mac_max;
	} tables[MCAST_FAMILY_COUNT] = {
		[MCAST_FAMILY_IPV4] = { MCAST_IWTP_ATTR_IPV4, 0x7fffff },
		[MCAST_FAMILY_IPV6] = { MCAST_IWTP_ATTR_IPV6, 0xffffffff },
	};
	struct mib_inst *iwtp = inst_of(mib, ME_CLASS_MCAST_GEM_IWTP,
					port->tp_pointer);
	uint32_t unsupported = 0;
	unsigned int i;

	if (!iwtp || !port->n_gems)
		return 0;
	for (i = 0; i < MCAST_FAMILY_COUNT; i++) {
		struct model_mcast_groups *groups = &port->groups[i];
		uint32_t max = tables[i].mac_max;
		struct mib_row *row;

		list_for_each_entry(row, &iwtp->rows[tables[i].attr_num - 1],
				    list) {
			uint32_t first = omci_get_u32(row->data +
						      MCAST_IWTP_ROW_FIRST);
			uint32_t last = omci_get_u32(row->data +
						     MCAST_IWTP_ROW_LAST);

			if (omci_get_u16(row->data) != port->gem_ids[0]) {
				unsupported |= MCAST_UNSUP_GEM_PORTS;
				continue;
			}
			if (last - first >= max) {
				mcast_range_add(groups, 0, max);
				continue;
			}
			first &= max;
			last &= max;
			if (first <= last) {
				mcast_range_add(groups, first, last);
				continue;
			}
			mcast_range_add(groups, first, max);
			mcast_range_add(groups, 0, last);
		}
		groups->limited = groups->n_ranges &&
				  (groups->ranges[0].first ||
				   groups->ranges[0].last != max);
	}
	return unsupported;
}

/**
 * mcast_collect - the multicast settings of an SFU bridge and its UNI ports
 * @mib: the MIB
 * @bridge: the bridge, with its ports
 *
 * The first multicast operations profile of a UNI port sets the bridge.
 */
static void mcast_collect(struct mib *mib, struct model_bridge *bridge)
{
	struct mib_inst *bridge_profile = NULL;
	unsigned int i;

	mcast_bridge_defaults(&bridge->mcast);
	bridge->mcast_unsupported = 0;
	for (i = 0; i < bridge->n_ports; i++) {
		struct model_bridge_port *port = &bridge->ports[i];
		struct mib_inst *ops;

		if (port->kind == PORT_MCAST)
			bridge->mcast_unsupported |=
				mcast_groups_collect(mib, port);
		if (port->kind != PORT_UNI)
			continue;
		bridge->mcast_unsupported |= mcast_subscr_collect(mib, port);
		ops = port->mcast.profile_set ?
		      inst_of(mib, ME_CLASS_MCAST_OPS, port->mcast.profile_me) :
		      NULL;
		if (!ops)
			continue;
		bridge->mcast_unsupported |=
			mcast_port_from_profile(ops, port);
		if (bridge_profile)
			continue;
		bridge_profile = ops;
		bridge->mcast_unsupported |=
			mcast_bridge_from_profile(ops, &bridge->mcast);
	}
}

static unsigned int uni_ports_count(const struct model_bridge *bridge)
{
	unsigned int i, count = 0;

	for (i = 0; i < bridge->n_ports; i++)
		count += bridge->ports[i].kind == PORT_UNI &&
			 bridge->ports[i].device[0];
	return count;
}

/**
 * brports_fill - the Linux bridge port flags of each port of a bridge
 * @bridge: the bridge
 *
 * A port whose VLAN tagging filter uses action (j) of ITU-T G.988 clause
 * 9.3.11 forwards frames by their destination address only: "The frame
 * is never flooded to this or other ports." The port takes no flooded
 * frame. A multicast GEM port learns nothing and takes no frame: a frame
 * the bridge sent there could not leave upstream. Neither does a port
 * that only receives from the PON (see port_collect()).
 *
 * The kernel forwards no frame between two isolated ports. The ports on the
 * PON side are the isolated ones, or, while the bridge keeps its UNI ports
 * apart (clause 9.3.1, port bridging ind), the UNI ports; the filters then
 * keep the ports on the PON side apart (see port_peers_drop()).
 */
static void brports_fill(struct model_bridge *bridge)
{
	unsigned int i;

	for (i = 0; i < bridge->n_ports; i++) {
		struct oa_brport *bp = &bridge->ports[i].brport;
		const struct model_vlan_filter *vf = &bridge->ports[i].filter;
		bool flood = !vf->present || vf->tagged != FILTER_POSITIVE_DA;
		uint8_t kind = bridge->ports[i].kind;

		if (bridge->ports[i].receive_only)
			kind = PORT_MCAST;
		switch (kind) {
		case PORT_MCAST:
			bp->learning = false;
			bp->unicast_flood = false;
			bp->mcast_flood = false;
			bp->bcast_flood = false;
			bp->isolated = !bridge->unis_apart;
			bp->mcast_router = BRPORT_ROUTER_DISABLED;
			continue;
		case PORT_GEM:
		case PORT_MAPPER:
			bp->isolated = !bridge->unis_apart;
			bp->mcast_router = BRPORT_ROUTER_PERMANENT;
			break;
		default:
			bp->isolated = kind == PORT_UNI && bridge->unis_apart;
			bp->mcast_router = BRPORT_ROUTER_LEARN;
			break;
		}
		bp->learning = bridge->learning;
		bp->unicast_flood = flood && !bridge->unknown_discard;
		bp->mcast_flood = flood;
		bp->bcast_flood = flood;
	}
}

/**
 * bridge_gems_count - the GEM ports of a bridge that are not multicast
 * @desired: the desired state
 * @bridge: the bridge
 * @last: the last GEM port counted, NULL when there is none
 *
 * Return: the number of GEM ports.
 */
static unsigned int bridge_gems_count(struct desired *desired,
				      const struct model_bridge *bridge,
				      struct model_gem **last)
{
	unsigned int i, j, n = 0;

	*last = NULL;
	for (i = 0; i < bridge->n_ports; i++) {
		if (bridge->ports[i].kind == PORT_MCAST)
			continue;
		for (j = 0; j < bridge->ports[i].n_gems; j++) {
			struct model_gem *gem;

			gem = gem_live_find(desired,
					    bridge->ports[i].gem_ids[j]);
			if (!gem || gem == *last)
				continue;
			*last = gem;
			n++;
		}
	}
	return n;
}

/**
 * gem_netdev_set - give a GEM port its own network device
 * @gem: the GEM port
 * @bridge_me: the MAC bridge service profile the device joins
 */
static void gem_netdev_set(struct model_gem *gem, uint16_t bridge_me)
{
	gem->netdev = true;
	gem->bridge_me = bridge_me;
	snprintf(gem->ifname, sizeof(gem->ifname), "gem%u", gem->gem_id);
}

static void port_gems_mark(struct desired *desired,
			   const struct model_bridge *bridge,
			   struct model_bridge_port *port)
{
	unsigned int i, kept = 0;

	for (i = 0; i < port->n_gems; i++) {
		struct model_gem *gem = gem_live_find(desired,
						      port->gem_ids[i]);

		if (gem && gem->netdev && gem->bridge_me != bridge->me_id) {
			desired->bridges_unsupported++;
			continue;
		}
		if (gem)
			gem_netdev_set(gem, bridge->me_id);
		port->gem_ids[kept] = port->gem_ids[i];
		port->gem_dirs[kept++] = port->gem_dirs[i];
	}
	port->n_gems = kept;
}

/**
 * bridge_gems_mark - give each GEM port of an SFU bridge its network device
 * @desired: the desired state
 * @bridge: the bridge
 */
static void bridge_gems_mark(struct desired *desired,
			     struct model_bridge *bridge)
{
	unsigned int i;

	for (i = 0; i < bridge->n_ports; i++)
		port_gems_mark(desired, bridge, &bridge->ports[i]);
}

/**
 * bridge_iphost_place - the device the IP host of an SFU bridge sits on
 * @desired: the desired state, with its GEM ports
 * @bridge: the bridge
 * @uni: whether the bridge has a UNI port with a device
 *
 * A bridge without an IP host is built as a Linux bridge. An IP host sits
 * on the Linux bridge when the bridge has a UNI or more than one GEM port.
 * With one GEM port and no UNI no Linux bridge is built: the GEM network
 * device becomes iphost<n> and carries the IP host. With neither a GEM
 * port nor a UNI no Linux bridge is built.
 */
static void bridge_iphost_place(struct desired *desired,
				struct model_bridge *bridge, bool uni)
{
	struct model_iphost *iphost = &bridge->iphost;
	struct model_gem *gem;

	bridge->bridged = true;
	if (!bridge->iphost_set)
		return;
	if (uni) {
		snprintf(iphost->device, sizeof(iphost->device), "%s",
			 bridge->device);
		return;
	}
	switch (bridge_gems_count(desired, bridge, &gem)) {
	case 0:
		bridge->bridged = false;
		return;
	case 1:
		break;
	default:
		snprintf(iphost->device, sizeof(iphost->device), "%s",
			 bridge->device);
		return;
	}
	bridge->bridged = false;
	snprintf(gem->ifname, sizeof(gem->ifname), "iphost%u",
		 (iphost->me_id - 1) & 0xff);
	gem->mac_set = iphost->mac_set;
	memcpy(gem->mac, iphost->mac, sizeof(gem->mac));
	snprintf(iphost->device, sizeof(iphost->device), "%s", gem->ifname);
}

static bool port_subscriber(const struct model_bridge_port *port)
{
	return port->kind == PORT_UNI || port->kind == PORT_VEIP;
}

static uint32_t mcast_subscriber_collect(struct mib *mib,
					 struct model_bridge *bridge,
					 struct model_bridge_port *port)
{
	struct mib_inst *ops;
	uint32_t unsupported = mcast_subscr_collect(mib, port);

	ops = port->mcast.profile_set ?
	      inst_of(mib, ME_CLASS_MCAST_OPS, port->mcast.profile_me) : NULL;
	if (!ops)
		return unsupported;
	unsupported |= mcast_port_from_profile(ops, port);
	return unsupported | mcast_bridge_from_profile(ops, &bridge->mcast);
}

static uint32_t mcast_unbuilt_collect(struct mib *mib,
				      struct model_bridge *bridge)
{
	uint32_t unsupported = 0;
	unsigned int i;

	for (i = 0; i < bridge->n_ports; i++) {
		struct model_bridge_port *port = &bridge->ports[i];

		if (port->kind == PORT_MCAST)
			unsupported |= mcast_groups_collect(mib, port);
		if (port_subscriber(port))
			unsupported |= mcast_subscriber_collect(mib, bridge,
								port);
	}
	return unsupported;
}

/**
 * model_mcast_profile_of - the multicast operations profile of a port
 * @desired: the desired state
 * @port: the subscriber port
 *
 * Return: the profile, or NULL when the port names none that exists.
 */
const struct model_mcast_profile *
model_mcast_profile_of(const struct desired *desired,
		       const struct model_bridge_port *port)
{
	unsigned int i;

	for (i = 0; port->mcast.profile_set && i < desired->n_mcast_profiles;
	     i++)
		if (desired->mcast_profiles[i].me_id == port->mcast.profile_me)
			return &desired->mcast_profiles[i];
	return NULL;
}

/**
 * model_veip_mcast_port - the VEIP bridge port with an access control
 * @desired: the desired state
 *
 * Return: the first VEIP port that names a multicast operations profile, or
 * NULL.
 */
const struct model_bridge_port *
model_veip_mcast_port(const struct desired *desired)
{
	unsigned int i, j;

	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		for (j = 0; !bridge->sfu && j < bridge->n_ports; j++) {
			const struct model_bridge_port *port =
				&bridge->ports[j];

			if (port->kind == PORT_VEIP &&
			    model_mcast_profile_of(desired, port))
				return port;
		}
	}
	return NULL;
}

/**
 * model_mcast_gem_of - the GEM port of a multicast bridge port
 * @desired: the desired state
 * @port: the bridge port
 *
 * Return: the GEM port, or NULL for another bridge port and for a GEM port
 * without a network device.
 */
const struct model_gem *model_mcast_gem_of(const struct desired *desired,
					   const struct model_bridge_port *port)
{
	const struct model_gem *gem;

	if (port->kind != PORT_MCAST || !port->n_gems)
		return NULL;
	gem = model_gem_find(desired, port->gem_ids[0]);
	return gem && gem->netdev ? gem : NULL;
}

static void mcast_acl_collect(struct mib_inst *ops, unsigned int attr_num,
			      struct model_mcast_acl *acl)
{
	unsigned int count = omci_acl_ranges_read(ops, attr_num, acl->ranges,
						  MODEL_ACL_RANGES_MAX);

	acl->n = count < MODEL_ACL_RANGES_MAX ? count : MODEL_ACL_RANGES_MAX;
	acl->dropped = count - acl->n;
}

static uint32_t mcast_profile_collect(struct mib *mib, struct desired *desired,
				      const struct model_bridge_port *port)
{
	const struct model_mcast_profile *found;
	struct model_mcast_profile *profile;
	struct mib_inst *ops;

	found = model_mcast_profile_of(desired, port);
	ops = port->mcast.profile_set ?
	      inst_of(mib, ME_CLASS_MCAST_OPS, port->mcast.profile_me) : NULL;
	if (!ops)
		return 0;
	if (!found && desired->n_mcast_profiles == MODEL_MCAST_PROFILE_MAX)
		return MCAST_UNSUP_PROFILES;
	if (!found) {
		profile = &desired->mcast_profiles[desired->n_mcast_profiles++];
		profile->me_id = ops->instance;
		profile->immediate_leave = mib_attr_uint(ops,
						MCAST_OPS_IMMEDIATE_LEAVE);
		profile->unauthorised_forward =
			mib_attr_uint(ops, MCAST_OPS_UNAUTHORISED);
		profile->robustness = mib_attr_uint(ops, MCAST_OPS_ROBUSTNESS);
		mcast_bridge_from_profile(ops, &profile->timers);
		mcast_acl_collect(ops, MCAST_OPS_DYNAMIC_ACL,
				  &profile->dynamic_acl);
		mcast_acl_collect(ops, MCAST_OPS_STATIC_ACL,
				  &profile->static_acl);
		found = profile;
	}
	return (found->dynamic_acl.dropped ? MCAST_UNSUP_DYNAMIC_ACL : 0) |
	       (found->static_acl.dropped ? MCAST_UNSUP_STATIC_ACL : 0);
}

static void mcast_profiles_collect(struct mib *mib, struct desired *desired)
{
	unsigned int i, j;

	for (i = 0; i < desired->n_bridges; i++) {
		struct model_bridge *bridge = &desired->bridges[i];

		for (j = 0; j < bridge->n_ports; j++) {
			struct model_bridge_port *port = &bridge->ports[j];

			bridge->mcast_unsupported |=
				mcast_profile_collect(mib, desired, port);
			if (bridge->sfu && model_mcast_profile_of(desired, port))
				bridge->mcast_gated = true;
		}
	}
	desired->mcast_report = model_veip_mcast_port(desired);
}

static void mcast_subscribers_count(struct mib *mib, struct desired *desired)
{
	struct mib_inst *inst;

	mib_for_each_inst(mib, inst) {
		const struct model_bridge_port *port = NULL;
		unsigned int i, j;

		if (inst->class_id != ME_CLASS_MCAST_SUBSCR_CFG)
			continue;
		for (i = 0; !port && i < desired->n_bridges; i++) {
			const struct model_bridge *bridge =
				&desired->bridges[i];

			for (j = 0; !port && j < bridge->n_ports; j++)
				if (bridge->ports[j].me_id == inst->instance)
					port = &bridge->ports[j];
		}
		if (!port || !port_subscriber(port))
			desired->mcast_subscribers_unsupported++;
	}
}

static void bridge_name_print(const struct desired *desired,
			      struct model_bridge *bridge)
{
	unsigned int number = bridge->me_id & 0xff;
	const struct model_bridge *other;

	for (other = desired->bridges; other < bridge; other++) {
		if ((other->me_id & 0xff) == number)
			number = bridge->me_id;
	}
	snprintf(bridge->device, sizeof(bridge->device), "br-sfu%u", number);
}

/**
 * bridges_collect - the MAC bridges of the MIB with their ports
 * @mib: the MIB
 * @cfg: the board profile, for the UNI devices
 * @desired: the desired state, whose bridges grow
 *
 * A bridge is an SFU bridge when it has no VEIP port but has an IP host
 * port or a UNI port with a device; the model builds it as a Linux bridge.
 * An IP host or a UNI port with a device on a bridge that is not an SFU
 * bridge counts as an unsupported bridge.
 */
static void bridges_collect(struct mib *mib, const struct omcid_config *cfg,
			    struct desired *desired)
{
	struct mib_inst *inst, *port_inst;

	mib_for_each_inst(mib, inst) {
		struct model_bridge *bridge;
		bool uni = false, veip = false, iphost = false;
		unsigned int i;

		if (inst->class_id != ME_CLASS_BRIDGE)
			continue;
		if (desired->n_bridges >= MODEL_BRIDGE_MAX) {
			desired->bridges_unsupported++;
			continue;
		}
		bridge = &desired->bridges[desired->n_bridges++];
		memset(bridge, 0, sizeof(*bridge));
		bridge->me_id = inst->instance;
		bridge->learning = mib_attr_uint(inst, BRIDGE_LEARNING);
		bridge->unknown_discard = mib_attr_uint(inst,
							BRIDGE_UNKNOWN_DISCARD);
		bridge->ageing = mib_attr_uint(inst, BRIDGE_AGEING);
		bridge->mac_set = mac_get(inst_of(mib, ME_CLASS_BRIDGE_CONFIG,
						  inst->instance),
					  BRIDGE_CONFIG_MAC, bridge->mac);
		bridge_name_print(desired, bridge);

		mib_for_each_inst(mib, port_inst) {
			if (port_inst->class_id != ME_CLASS_BRIDGE_PORT ||
			    mib_attr_uint(port_inst, BRIDGE_PORT_BRIDGE_ID) !=
			    inst->instance)
				continue;
			port_collect(mib, cfg, desired, bridge, port_inst);
		}
		stp_collect(inst, bridge);
		gem_ports_place(desired, bridge);
		for (i = 0; i < bridge->n_ports; i++) {
			uni |= bridge->ports[i].kind == PORT_UNI &&
			       bridge->ports[i].device[0];
			veip |= bridge->ports[i].kind == PORT_VEIP;
			iphost |= bridge->ports[i].kind == PORT_IPHOST;
		}
		bridge->sfu = (uni || iphost) && !veip;
		mac_filters_place(desired, bridge);
		if (!bridge->sfu) {
			bridge->mcast_unsupported =
				mcast_unbuilt_collect(mib, bridge);
			desired->bridges_unsupported += iphost;
			desired->bridges_unsupported += uni;
			desired->bridges_unsupported +=
				veip && bridge->unknown_discard;
			desired->bridges_unsupported +=
				veip && bridge->stp.enabled;
			continue;
		}
		for (i = 0; i < bridge->n_ports; i++) {
			struct model_bridge_port *port = &bridge->ports[i];

			if (port->kind == PORT_IPHOST && !bridge->iphost_set) {
				iphost_collect(mib, port->tp_pointer,
					       &bridge->iphost);
				bridge->iphost_set = true;
			}
		}
		mcast_collect(mib, bridge);
		bridge->unis_apart = uni_ports_count(bridge) > 1 &&
				     !mib_attr_uint(inst, BRIDGE_PORT_BRIDGING);
		brports_fill(bridge);
		bridge_gems_mark(desired, bridge);
		bridge_iphost_place(desired, bridge, uni);
		desired->bridges_unsupported += stp_unapplied_count(bridge);
	}
}

/**
 * bridge_has_veip - whether a bridge has a VEIP port
 * @bridge: the bridge
 *
 * Return: true when one of its ports is the VEIP.
 */
static bool bridge_has_veip(const struct model_bridge *bridge)
{
	unsigned int i;

	for (i = 0; i < bridge->n_ports; i++)
		if (bridge->ports[i].kind == PORT_VEIP)
			return true;
	return false;
}

/**
 * model_veip_bridge - the VEIP bridge, when it is the only one
 * @desired: the desired state, with its bridges
 *
 * The PON data interface carries the frames of every VEIP bridge and
 * cannot tell them apart downstream. A setting that a VEIP bridge makes
 * for all of its frames applies there only while that bridge is the one
 * VEIP bridge.
 *
 * Return: the one bridge that is not an SFU bridge and has a VEIP port,
 * or NULL when there is none or more than one.
 */
const struct model_bridge *model_veip_bridge(const struct desired *desired)
{
	const struct model_bridge *found = NULL;
	unsigned int i;

	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		if (bridge->sfu || !bridge_has_veip(bridge))
			continue;
		if (found)
			return NULL;
		found = bridge;
	}
	return found;
}

static bool port_single_gem(const struct model_bridge_port *port)
{
	const uint32_t *gems = port->mapper.gem_of_pbit;
	unsigned int pbit;

	if (port->receive_only)
		return false;
	if (port->kind == PORT_GEM)
		return true;
	if (port->kind != PORT_MAPPER || !port->mapper.present ||
	    port->n_gems != 1)
		return false;
	for (pbit = 0; pbit < MODEL_PBITS; pbit++) {
		if (gems[pbit] != port->gem_ids[0])
			return false;
	}
	return true;
}

/**
 * bridge_flood_mark - the flood GEM ports of a VEIP bridge
 * @desired: the desired state
 * @bridge: the bridge
 *
 * A GEM port whose VLAN filter repeats the filter of an earlier GEM port
 * gets a network device, so that a copy of each multicast frame reaches
 * it. A port on an 802.1p mapper that sends every P-bit to one GEM port
 * counts as that GEM port. A port that only receives from the PON does not
 * count.
 */
static void bridge_flood_mark(struct desired *desired,
			      struct model_bridge *bridge)
{
	unsigned int i, j, gem_index;

	for (i = 1; i < bridge->n_ports; i++) {
		struct model_bridge_port *port = &bridge->ports[i];

		if (!port_single_gem(port))
			continue;
		for (j = 0; j < i; j++) {
			if (port_single_gem(&bridge->ports[j]) &&
			    !memcmp(&bridge->ports[j].filter, &port->filter,
				    sizeof(port->filter)))
				break;
		}
		if (j == i)
			continue;
		for (gem_index = 0; gem_index < port->n_gems; gem_index++) {
			struct model_gem *gem =
				gem_live_find(desired,
					      port->gem_ids[gem_index]);

			if (!gem || gem->dir == GEM_DIR_DOWNSTREAM ||
			    gem->netdev)
				continue;
			gem_netdev_set(gem, bridge->me_id);
			gem->flood = true;
		}
	}
}

/**
 * floods_collect - the flood GEM ports of every VEIP bridge
 * @desired: the desired state, with its bridges
 */
static void floods_collect(struct desired *desired)
{
	unsigned int i;

	for (i = 0; i < desired->n_bridges; i++) {
		if (!desired->bridges[i].sfu &&
		    bridge_has_veip(&desired->bridges[i]))
			bridge_flood_mark(desired, &desired->bridges[i]);
	}
}

static bool bridge_retags(const struct model_bridge *bridge)
{
	unsigned int i;

	for (i = 0; i < bridge->n_ports; i++)
		if (port_subscriber(&bridge->ports[i]) &&
		    bridge->ports[i].mcast.ds_control != MCAST_DS_PASS)
			return true;
	return false;
}

static bool mcast_acl_untagged(const struct model_mcast_acl *acl)
{
	unsigned int i;

	for (i = 0; i < acl->n; i++)
		if (acl->ranges[i].valid &&
		    acl->ranges[i].vlan != ACL_VLAN_UNTAGGED)
			return false;
	return true;
}

static bool mcast_strip_idle(const struct desired *desired,
			     const struct model_bridge_port *port)
{
	const struct model_mcast_profile *profile =
		model_mcast_profile_of(desired, port);

	return port->mcast.ds_control == MCAST_DS_STRIP && profile &&
	       mcast_acl_untagged(&profile->dynamic_acl) &&
	       mcast_acl_untagged(&profile->static_acl);
}

static bool bridge_copy_retagged(const struct desired *desired,
				 const struct model_bridge *bridge)
{
	unsigned int i;

	for (i = 0; i < bridge->n_ports; i++) {
		const struct model_bridge_port *port = &bridge->ports[i];

		if (port_subscriber(port) &&
		    port->mcast.ds_control != MCAST_DS_PASS &&
		    !mcast_strip_idle(desired, port))
			return true;
	}
	return false;
}

static void veip_mcast_collect(struct desired *desired)
{
	unsigned int i, j;

	for (i = 0; i < desired->n_bridges; i++) {
		struct model_bridge *bridge = &desired->bridges[i];

		if (bridge->sfu || !bridge_has_veip(bridge))
			continue;
		for (j = 0; j < bridge->n_ports; j++) {
			struct model_bridge_port *port = &bridge->ports[j];
			struct model_gem *gem;

			if (port->kind != PORT_MCAST || !port->n_gems)
				continue;
			gem = gem_live_find(desired, port->gem_ids[0]);
			if (!gem)
				continue;
			if (!gem->netdev)
				gem_netdev_set(gem, bridge->me_id);
			gem->veip_mcast = true;
			if (gem->bridge_me != bridge->me_id &&
			    bridge_copy_retagged(desired, bridge))
				bridge->mcast_unsupported |= MCAST_UNSUP_VEIP;
		}
	}
}

static bool ani_port_receives(const struct desired *desired,
			      const struct model_bridge_port *port)
{
	unsigned int i;

	if (port->kind != PORT_GEM && port->kind != PORT_MAPPER &&
	    port->kind != PORT_MCAST)
		return false;
	for (i = 0; i < port->n_gems; i++) {
		if (model_gem_find(desired, port->gem_ids[i]))
			return true;
	}
	return false;
}

static bool bridge_on_devices(const struct desired *desired,
			      const struct model_bridge *bridge)
{
	unsigned int i;

	for (i = 0; i < bridge->n_ports; i++) {
		if (ani_port_receives(desired, &bridge->ports[i]) &&
		    bridge->ports[i].place != PORT_PLACE_DEVICE)
			return false;
	}
	return true;
}

static bool veip_filters_differ(const struct desired *desired)
{
	const struct model_bridge_port *port = NULL;

	if (model_veip_filter(desired))
		return false;
	while ((port = model_veip_port_next(desired, port))) {
		if (port->filter.present)
			return true;
	}
	return false;
}

/**
 * veip_ports_check - count the filters of VEIP ports the data interface
 * cannot hold apart
 * @desired: the desired state, with its bridges and the places of their
 *	     ports
 *
 * The PON data interface carries the frames of every VEIP bridge and
 * cannot tell them apart downstream. While there is one VEIP bridge, the
 * VLAN tagging filter and the MAC filters of its VEIP port apply there in
 * both directions. With several VEIP bridges a VLAN tagging filter that
 * they do not all hold applies upstream through the scope of its bridge
 * (see bridge_scope_get()) and downstream on the network device of each
 * ANI-side port; the frames that the data interface itself receives pass
 * what one of the filters admits, which counts once in
 * bridges_unsupported. The MAC filters of a VEIP port apply on those
 * network devices; where the data interface receives for an ANI-side port
 * of the bridge they count in filters_unsupported.
 */
static void veip_ports_check(struct desired *desired)
{
	unsigned int i, j;

	if (model_veip_bridge(desired))
		return;
	desired->bridges_unsupported += veip_filters_differ(desired);
	for (i = 0; i < desired->n_bridges; i++) {
		struct model_bridge *bridge = &desired->bridges[i];

		if (bridge->sfu || bridge_on_devices(desired, bridge))
			continue;
		for (j = 0; j < bridge->n_ports; j++) {
			if (bridge->ports[j].kind == PORT_VEIP)
				mac_filter_unplaced(desired, &bridge->ports[j]);
		}
	}
}

/**
 * model_gem_mapped - whether a steering rule sends frames to a GEM port
 * @desired: the desired state
 * @gem_id: the GEM port
 *
 * Return: true when a steering rule of @desired names @gem_id.
 */
bool model_gem_mapped(const struct desired *desired, uint32_t gem_id)
{
	unsigned int i;

	for (i = 0; i < desired->n_maps; i++) {
		if (desired->maps[i].gem_id == gem_id)
			return true;
	}
	return false;
}

/**
 * model_path_complete - whether the MIB names a complete service path
 * @desired: the desired state
 *
 * Return: true when frames reach a live upstream GEM port.
 */
bool model_path_complete(const struct desired *desired)
{
	unsigned int i;

	for (i = 0; i < desired->n_gems; i++) {
		const struct model_gem *gem = &desired->gems[i];

		if (gem->dir == GEM_DIR_DOWNSTREAM || gem->veip_mcast)
			continue;
		if (gem->netdev || model_gem_mapped(desired, gem->gem_id))
			return true;
	}
	return false;
}

/**
 * port_mapped - whether an ANI-side port has steering rules
 * @desired: the desired state, with its steering rules
 * @port: the bridge port
 *
 * Return: true for a GEM or mapper port with a steering rule for one of
 * its upstream GEM ports.
 */
static bool port_mapped(const struct desired *desired,
			const struct model_bridge_port *port)
{
	unsigned int i;

	if (port->kind != PORT_GEM && port->kind != PORT_MAPPER)
		return false;
	for (i = 0; i < port->n_gems; i++) {
		if (port->gem_dirs[i] != GEM_DIR_DOWNSTREAM &&
		    model_gem_mapped(desired, port->gem_ids[i]))
			return true;
	}
	return false;
}

/**
 * mapper_table_fill - the kernel mapper of an ANI-side port
 * @desired: the desired state, with its steering rules
 * @port: a GEM or mapper port with steering rules
 * @mapdev: the mapper, whose table is overwritten
 *
 * A GEM port takes every P-bit, a mapper port its P-bit table (ITU-T G.988
 * clause 9.3.10). A P-bit whose GEM port has no steering rule gets none.
 */
static void mapper_table_fill(const struct desired *desired,
			      const struct model_bridge_port *port,
			      struct model_mapdev *mapdev)
{
	unsigned int pbit;

	for (pbit = 0; pbit < MODEL_PBITS; pbit++) {
		uint32_t gem_id = port->kind == PORT_MAPPER ?
				  port->mapper.gem_of_pbit[pbit] :
				  port->gem_ids[0];

		mapdev->gem_of_pbit[pbit] = model_gem_mapped(desired, gem_id) ?
					    gem_id : MAPPER_GEM_NONE;
	}
}

static void mapdev_name_print(char *name, size_t size, uint16_t me_id)
{
	snprintf(name, size, "gmap%u", me_id & 0xff);
}

/**
 * port_mapdev_add - a gem-mapper network device for a mapper port
 * @desired: the desired state, whose mapper devices grow
 * @port: the 802.1p mapper port
 *
 * The device is gmap<n>, n the low byte of the 802.1p mapper service
 * profile instance. Its GEM ports send their upstream frames through it.
 * A port beyond MODEL_MAPDEV_MAX is counted in bridges_unsupported.
 */
static void port_mapdev_add(struct desired *desired,
			    const struct model_bridge_port *port)
{
	struct model_mapdev *mapdev;
	unsigned int pbit;

	if (desired->n_mapdevs >= MODEL_MAPDEV_MAX) {
		desired->bridges_unsupported++;
		return;
	}
	mapdev = &desired->mapdevs[desired->n_mapdevs++];
	mapdev->me_id = port->tp_pointer;
	mapdev_name_print(mapdev->ifname, sizeof(mapdev->ifname),
			  mapdev->me_id);
	mapper_table_fill(desired, port, mapdev);
	for (pbit = 0; pbit < MODEL_PBITS; pbit++) {
		struct model_gem *gem = gem_live_find(desired,
						      mapdev->gem_of_pbit[pbit]);

		if (gem)
			mapdev_name_print(gem->mapper, sizeof(gem->mapper),
					  mapdev->me_id);
	}
}

/**
 * port_gem_steer - a GEM network device for a GEM port
 * @desired: the desired state, with its GEM ports
 * @bridge_me: the MAC bridge service profile of the port
 * @port: the GEM interworking termination point port
 */
static void port_gem_steer(struct desired *desired, uint16_t bridge_me,
			   const struct model_bridge_port *port)
{
	struct model_gem *gem = gem_live_find(desired, port->gem_ids[0]);

	if (!gem)
		return;
	gem_netdev_set(gem, bridge_me);
	gem->steered = true;
}

/**
 * bridge_ports_place - where the ANI-side ports of a VEIP bridge send to
 * @desired: the desired state
 * @bridge: a VEIP bridge
 * @placed: whether an earlier port took the mapper of the data interface,
 *	    set once a port takes it
 *
 * The first port with steering rules takes the mapper of the PON data
 * interface. Each further one gets a network device of its own: a mapper
 * port a gem-mapper device, a GEM port its GEM network device.
 */
static void bridge_ports_place(struct desired *desired,
			       struct model_bridge *bridge, bool *placed)
{
	unsigned int i;

	for (i = 0; i < bridge->n_ports; i++) {
		struct model_bridge_port *port = &bridge->ports[i];

		if (!port_mapped(desired, port))
			continue;
		port->place = *placed ? PORT_PLACE_DEVICE : PORT_PLACE_PON;
		if (!*placed) {
			mapper_table_fill(desired, port, &desired->veip_mapper);
			*placed = true;
		} else if (port->kind == PORT_MAPPER) {
			port_mapdev_add(desired, port);
		} else {
			port_gem_steer(desired, bridge->me_id, port);
		}
	}
}

/**
 * veip_ports_place - the kernel mappers of the VEIP path
 * @desired: the desired state, with its bridges and steering rules
 *
 * The PON data interface holds one 802.1p mapper, which keys on the P-bit
 * alone. It serves the first ANI-side port of the VEIP bridges in MIB
 * order. The steering rules of every further port reach that port's own
 * network device, see bridge_ports_place().
 */
static void veip_ports_place(struct desired *desired)
{
	bool placed = false;
	unsigned int i;

	for (i = 0; i < desired->n_bridges; i++) {
		struct model_bridge *bridge = &desired->bridges[i];

		if (bridge->sfu || !bridge_has_veip(bridge))
			continue;
		bridge_ports_place(desired, bridge, &placed);
	}
}

/**
 * model_mapdev_find - a kernel mapper by its network device
 * @desired: the desired state
 * @ifname: the gem-mapper network device, empty for the PON data interface
 *
 * Return: the mapper, or NULL when @desired has none of that name.
 */
const struct model_mapdev *model_mapdev_find(const struct desired *desired,
					     const char *ifname)
{
	unsigned int i;

	if (!ifname[0])
		return &desired->veip_mapper;
	for (i = 0; i < desired->n_mapdevs; i++) {
		if (!strcmp(desired->mapdevs[i].ifname, ifname))
			return &desired->mapdevs[i];
	}
	return NULL;
}

/**
 * model_gem_mapdev - the kernel mapper the upstream frames of a GEM port take
 * @desired: the desired state
 * @gem: the GEM port
 *
 * Return: the mapper of its gem-mapper device or of the PON data
 * interface, or NULL for a GEM port whose own network device sends them.
 */
const struct model_mapdev *model_gem_mapdev(const struct desired *desired,
					    const struct model_gem *gem)
{
	return gem->steered ? NULL : model_mapdev_find(desired, gem->mapper);
}

/**
 * uni_mapper_add - an 802.1p mapper directly associated with a UNI
 * @mib: the MIB
 * @cfg: the board profile, for the UNI devices
 * @desired: the desired state, whose bridges grow
 * @mapper: the 802.1p mapper service profile, of TP type 1
 *
 * ITU-T G.988 clause 9.3.10 TP type 1 associates the mapper with a PPTP
 * Ethernet UNI without a MAC bridge. The frames of that UNI go to the GEM
 * ports of the mapper by P-bit, keyed on the UNI: the model holds a
 * bridge of the mapper (see struct
 * model_bridge, uni_mapper) with no Linux bridge, a UNI port and a mapper
 * port. A UNI without a device, or one a bridge port already takes, is
 * counted in bridges_unsupported.
 */
static void uni_mapper_add(struct mib *mib, const struct omcid_config *cfg,
			   struct desired *desired, struct mib_inst *mapper)
{
	struct model_bridge_port *uni, *port;
	struct model_bridge *bridge;
	uint16_t uni_me = mib_attr_uint(mapper, MAPPER_TP_POINTER);
	struct model_bridge *other;

	if (desired->n_bridges >= MODEL_BRIDGE_MAX ||
	    port_find(desired, BRIDGE_PORT_TP_PPTP_UNI, uni_me, &other)) {
		desired->bridges_unsupported++;
		return;
	}
	bridge = &desired->bridges[desired->n_bridges];
	memset(bridge, 0, sizeof(*bridge));
	uni = &bridge->ports[0];
	uni->tp_type = BRIDGE_PORT_TP_PPTP_UNI;
	uni->tp_pointer = uni_me;
	uni_port_fill(mib, cfg, uni);
	if (!uni->device[0]) {
		desired->bridges_unsupported++;
		return;
	}
	desired->n_bridges++;
	bridge->me_id = mapper->instance;
	bridge->sfu = true;
	bridge->uni_mapper = true;
	port = &bridge->ports[1];
	port->tp_type = BRIDGE_PORT_TP_MAPPER;
	port->tp_pointer = mapper->instance;
	mapper_port_fill(mib, desired, port);
	bridge->n_ports = 2;
	bridge_gems_mark(desired, bridge);
}

/**
 * mappers_collect - the 802.1p mappers that no bridge port takes
 * @mib: the MIB
 * @cfg: the board profile, for the UNI devices
 * @desired: the desired state, with its bridges
 *
 * A mapper of TP type 1 (ITU-T G.988 clause 9.3.10) serves its UNI, see
 * uni_mapper_add(). Any other mapper without a bridge port serves nothing
 * and is counted in bridges_unsupported; it gets no steering rule.
 */
static void mappers_collect(struct mib *mib, const struct omcid_config *cfg,
			    struct desired *desired)
{
	struct mib_inst *inst;

	mib_for_each_inst(mib, inst) {
		if (inst->class_id != ME_CLASS_MAPPER ||
		    bridge_port_of(mib, BRIDGE_PORT_TP_MAPPER, inst->instance))
			continue;
		if (mib_attr_uint(inst, MAPPER_TP_TYPE) ==
		    MAPPER_TP_PPTP_ETH_UNI)
			uni_mapper_add(mib, cfg, desired, inst);
		else
			desired->bridges_unsupported++;
	}
}

static bool rate_limit_get(struct mib *mib, struct desired *desired,
			   struct mib_inst *inst, unsigned int attr,
			   struct oa_police *police)
{
	uint16_t td = mib_attr_uint(inst, attr);

	if (td && td != TRAFFIC_DESCRIPTOR_NULL &&
	    !inst_of(mib, ME_CLASS_TRAFFIC_DESCRIPTOR, td))
		desired->rates_unsupported++;
	return police_of(mib, td, police);
}

static bool shared_rate_get(struct mib *mib, struct desired *desired,
			    struct mib_inst *limiter, unsigned int attr,
			    struct oa_police *police)
{
	if (!rate_limit_get(mib, desired, limiter, attr, police))
		return false;
	police->share = (limiter->instance << 1 |
			 (attr == RATE_LIMITER_MULTICAST)) + 1;
	return true;
}

static bool port_rate_placed(const struct desired *desired,
			     const struct model_bridge *bridge,
			     const struct model_bridge_port *port)
{
	if (bridge->sfu)
		return !bridge->uni_mapper;
	return port->kind == PORT_VEIP && bridge == model_veip_bridge(desired);
}

static void port_rates_collect(struct mib *mib, struct desired *desired,
			       struct model_bridge *bridge,
			       struct model_bridge_port *port)
{
	struct mib_inst *inst = inst_of(mib, ME_CLASS_BRIDGE_PORT, port->me_id);

	if (!inst || bridge->uni_mapper)
		return;
	port->police_out_set = rate_limit_get(mib, desired, inst,
					      BRIDGE_PORT_OUTBOUND_TD,
					      &port->police_out);
	port->police_in_set = rate_limit_get(mib, desired, inst,
					     BRIDGE_PORT_INBOUND_TD,
					     &port->police_in);
	if (port_rate_placed(desired, bridge, port))
		return;
	desired->rates_unsupported += port->police_out_set +
				      port->police_in_set;
	port->police_out_set = false;
	port->police_in_set = false;
}

static void bridges_rates_collect(struct mib *mib, struct desired *desired)
{
	unsigned int i, j;

	for (i = 0; i < desired->n_bridges; i++) {
		struct model_bridge *bridge = &desired->bridges[i];

		for (j = 0; j < bridge->n_ports; j++)
			port_rates_collect(mib, desired, bridge,
					   &bridge->ports[j]);
	}
}

/**
 * rate_limit_bridge - the bridge a dot1 rate limiter belongs to
 * @mib: the MIB
 * @desired: the desired state, with its bridges
 * @limiter: the dot1 rate limiter
 *
 * ITU-T G.988 clause 9.3.18: the parent is a MAC bridge service profile
 * (TP type 1) or an 802.1p mapper (TP type 2); a mapper belongs to the
 * bridge of its bridge port, or is the bridge of a mapper on a UNI (see
 * uni_mapper_add()).
 *
 * Return: the bridge, or NULL when there is none.
 */
static struct model_bridge *rate_limit_bridge(struct mib *mib,
					      struct desired *desired,
					      struct mib_inst *limiter)
{
	uint32_t parent = mib_attr_uint(limiter, RATE_LIMITER_PARENT);
	bool uni_mapper = false;
	struct mib_inst *port;
	unsigned int i;

	switch (mib_attr_uint(limiter, RATE_LIMITER_TP_TYPE)) {
	case RATE_LIMITER_TP_BRIDGE:
		break;
	case RATE_LIMITER_TP_MAPPER:
		port = bridge_port_of(mib, BRIDGE_PORT_TP_MAPPER, parent);
		if (port)
			parent = mib_attr_uint(port, BRIDGE_PORT_BRIDGE_ID);
		uni_mapper = !port;
		break;
	default:
		return NULL;
	}
	for (i = 0; i < desired->n_bridges; i++) {
		if (desired->bridges[i].me_id == parent &&
		    desired->bridges[i].uni_mapper == uni_mapper)
			return &desired->bridges[i];
	}
	return NULL;
}

static struct model_rate_limit *rate_limit_slot(struct model_bridge *bridge,
						struct mib_inst *limiter)
{
	unsigned int i;

	if (!bridge->bridged || mib_attr_uint(limiter, RATE_LIMITER_TP_TYPE) !=
					RATE_LIMITER_TP_MAPPER)
		return &bridge->rate;
	for (i = 0; i < bridge->n_ports; i++) {
		if (bridge->ports[i].kind == PORT_MAPPER &&
		    bridge->ports[i].tp_pointer ==
			    mib_attr_uint(limiter, RATE_LIMITER_PARENT))
			return &bridge->ports[i].rate;
	}
	return &bridge->rate;
}

/**
 * rate_limits_collect - the dot1 rate limiters of the bridges
 * @mib: the MIB
 * @desired: the desired state, with its bridges
 *
 * ITU-T G.988 clause 9.3.18: a traffic descriptor limits the upstream
 * broadcast and the upstream multicast frames of a bridge. The kernel can
 * police both. A limit of a bridge the compiler builds nothing for is
 * counted: one that is neither a Linux bridge nor the only VEIP bridge (see
 * model_veip_bridge()), or a second limit of that VEIP bridge.
 */
static void rate_limits_collect(struct mib *mib, struct desired *desired)
{
	bool veip_taken = false;
	struct mib_inst *inst;

	mib_for_each_inst(mib, inst) {
		struct model_rate_limit rate = { 0 };
		struct model_bridge *bridge;
		bool placed;

		if (inst->class_id != ME_CLASS_DOT1_RATE_LIMITER)
			continue;
		rate.broadcast_set = shared_rate_get(mib, desired, inst,
						     RATE_LIMITER_BROADCAST,
						     &rate.broadcast);
		rate.multicast_set = shared_rate_get(mib, desired, inst,
						     RATE_LIMITER_MULTICAST,
						     &rate.multicast);
		if (!rate.broadcast_set && !rate.multicast_set)
			continue;
		bridge = rate_limit_bridge(mib, desired, inst);
		placed = bridge && bridge->sfu &&
			 (bridge->bridged || bridge->uni_mapper);
		if (bridge && bridge == model_veip_bridge(desired) &&
		    !veip_taken) {
			placed = true;
			veip_taken = true;
		}
		if (!placed) {
			desired->rates_unsupported += rate.broadcast_set +
						      rate.multicast_set;
			continue;
		}
		*rate_limit_slot(bridge, inst) = rate;
	}
}

/**
 * vlan_slot_collect - one extended VLAN tagging operation into its slot
 * @mib: the MIB
 * @desired: the desired state
 * @inst: the extended VLAN tagging operation configuration data
 * @vlan: the slot
 *
 * A slot holds one operation; one that finds its slot taken is counted as
 * an unsupported bridge configuration.
 */
static void vlan_slot_collect(struct mib *mib, struct desired *desired,
			      struct mib_inst *inst, struct model_vlan *vlan)
{
	if (vlan->present) {
		desired->bridges_unsupported++;
		return;
	}
	vlan_collect(mib, inst, vlan);
}

/**
 * vlans_collect - every extended VLAN tagging operation of the MIB
 * @mib: the MIB
 * @desired: the desired state
 *
 * An operation on a port of an SFU bridge belongs to that port, and so
 * does the operation of an ANI-side port of a VEIP bridge: ITU-T G.988
 * clause 9.3.13 allows one per termination point. The VEIP path holds one
 * UNI-side operation, that of the VEIP; a second one is counted. So is an
 * operation of an association type the model does not know (4, 7, 9, 11,
 * 12) and one whose termination point no port of the model holds. The
 * VEIP path serves no UNI and no IP host, so an operation of such a port
 * of a VEIP bridge is counted and takes no slot.
 */
static void vlans_collect(struct mib *mib, struct desired *desired)
{
	struct mib_inst *inst;

	mib_for_each_inst(mib, inst) {
		struct model_bridge *bridge = NULL;
		struct model_bridge_port *port = NULL;
		uint32_t type, pointer;

		if (inst->class_id != ME_CLASS_EVTOCD)
			continue;
		type = mib_attr_uint(inst, 1);
		pointer = mib_attr_uint(inst, 7);
		switch (type) {
		case EVTOCD_ASSOC_VEIP:
			vlan_slot_collect(mib, desired, inst,
					  &desired->uni_vlan);
			continue;
		case EVTOCD_ASSOC_PPTP_ETH_UNI:
			port = port_find(desired, BRIDGE_PORT_TP_PPTP_UNI,
					 pointer, &bridge);
			break;
		case EVTOCD_ASSOC_BRIDGE_PORT:
			port = port_find(desired, 0, pointer, &bridge);
			break;
		case EVTOCD_ASSOC_MAPPER:
			port = port_find(desired, BRIDGE_PORT_TP_MAPPER,
					 pointer, &bridge);
			break;
		case EVTOCD_ASSOC_GEM_IWTP:
			port = port_find(desired, BRIDGE_PORT_TP_GEM_IWTP,
					 pointer, &bridge);
			break;
		case EVTOCD_ASSOC_MCAST_IWTP:
			port = port_find(desired, BRIDGE_PORT_TP_MCAST_IWTP,
					 pointer, &bridge);
			break;
		case EVTOCD_ASSOC_IPHOST:
			port = port_find(desired, BRIDGE_PORT_TP_IPHOST,
					 pointer, &bridge);
			break;
		default:
			desired->bridges_unsupported++;
			continue;
		}
		if (!port) {
			desired->bridges_unsupported++;
			continue;
		}
		if (bridge->sfu || port->kind == PORT_GEM ||
		    port->kind == PORT_MAPPER || port->kind == PORT_MCAST) {
			vlan_slot_collect(mib, desired, inst, &port->vlan);
			continue;
		}
		if (port->kind != PORT_VEIP) {
			desired->bridges_unsupported++;
			continue;
		}
		vlan_slot_collect(mib, desired, inst, &desired->uni_vlan);
	}
}

/**
 * model_gem_find - the desired GEM port with a given id
 * @desired: the desired state
 * @gem_id: the GEM port id
 *
 * Return: the GEM, or NULL when it is not desired.
 */
const struct model_gem *model_gem_find(const struct desired *desired,
				       uint32_t gem_id)
{
	int index = gem_live_index(desired, gem_id);

	return index < 0 ? NULL : &desired->gems[index];
}

/**
 * gem_no_offload - keep the flows of one GEM port away from the offload
 * @desired: the desired state
 * @gem_id: the GEM port id; a GEM port that is not live is left alone
 */
static void gem_no_offload(struct desired *desired, uint32_t gem_id)
{
	struct model_gem *gem = gem_live_find(desired, gem_id);

	if (gem)
		gem->no_offload = true;
}

/**
 * port_no_offload - keep the flows of a bridge port away from the offload
 * @desired: the desired state
 * @port: the bridge port, which holds GEM ports or the downstream rules of one
 */
static void port_no_offload(struct desired *desired,
			    const struct model_bridge_port *port)
{
	unsigned int i;

	for (i = 0; i < port->n_gems; i++)
		gem_no_offload(desired, port->gem_ids[i]);
	for (i = 0; i < desired->n_gems; i++) {
		if (desired->gems[i].ds_port_set &&
		    desired->gems[i].ds_port == port->me_id)
			desired->gems[i].no_offload = true;
	}
}

static bool veip_ports_steered(const struct desired *desired)
{
	unsigned int i;

	if (desired->n_mapdevs)
		return true;
	for (i = 0; i < desired->n_gems; i++) {
		if (desired->gems[i].steered)
			return true;
	}
	return false;
}

/**
 * model_pon_port - the ANI-side port on the mapper of the PON data interface
 * @desired: the desired state
 *
 * Return: the port of a VEIP bridge that veip_ports_place() put there, or
 * NULL when no port has steering rules.
 */
const struct model_bridge_port *model_pon_port(const struct desired *desired)
{
	unsigned int i, j;

	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		for (j = 0; j < bridge->n_ports; j++) {
			if (bridge->ports[j].place == PORT_PLACE_PON)
				return &bridge->ports[j];
		}
	}
	return NULL;
}

static bool port_is_veip(const struct desired *desired,
			 const struct model_bridge_port *port)
{
	return port->kind == PORT_VEIP;
}

static const struct model_bridge_port *
veip_bridge_port_next(const struct desired *desired,
		      const struct model_bridge_port *prev,
		      bool (*wanted)(const struct desired *desired,
				     const struct model_bridge_port *port))
{
	bool passed = !prev;
	unsigned int i, j;

	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		if (bridge->sfu || !bridge_has_veip(bridge))
			continue;
		for (j = 0; j < bridge->n_ports; j++) {
			const struct model_bridge_port *port = &bridge->ports[j];

			if (passed && wanted(desired, port))
				return port;
			passed |= port == prev;
		}
	}
	return NULL;
}

/**
 * model_veip_ani_port_next - walk the ANI-side ports of the VEIP bridges
 * @desired: the desired state
 * @prev: the port the last call returned, or NULL to start
 *
 * Return: the next GEM, mapper or multicast GEM port of a VEIP bridge that
 * holds a live GEM port, or NULL after the last one.
 */
const struct model_bridge_port *
model_veip_ani_port_next(const struct desired *desired,
			 const struct model_bridge_port *prev)
{
	return veip_bridge_port_next(desired, prev, ani_port_receives);
}

/**
 * model_veip_port_next - walk the VEIP ports of the VEIP bridges
 * @desired: the desired state
 * @prev: the port the last call returned, or NULL to start
 *
 * Return: the next VEIP port, or NULL after the last one.
 */
const struct model_bridge_port *
model_veip_port_next(const struct desired *desired,
		     const struct model_bridge_port *prev)
{
	return veip_bridge_port_next(desired, prev, port_is_veip);
}

/**
 * model_port_bridge - the bridge of a bridge port
 * @desired: the desired state
 * @port: a port of one of its bridges
 *
 * Return: the bridge that holds @port, or NULL.
 */
const struct model_bridge *
model_port_bridge(const struct desired *desired,
		  const struct model_bridge_port *port)
{
	unsigned int i;

	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		if (port >= bridge->ports &&
		    port < bridge->ports + bridge->n_ports)
			return bridge;
	}
	return NULL;
}

/**
 * model_pon_shared - whether several ports receive on the data interface
 * @desired: the desired state
 *
 * Return: true when more than one ANI-side port of the VEIP bridges holds
 * a live GEM port. The frames of each of them reach the ingress of the PON
 * data interface: from the PON, or from the network device of the port.
 */
bool model_pon_shared(const struct desired *desired)
{
	const struct model_bridge_port *first =
		model_veip_ani_port_next(desired, NULL);

	return first && model_veip_ani_port_next(desired, first);
}

/**
 * model_filter_admits_all - whether a VLAN tagging filter admits every frame
 * @filter: the filter of a bridge port
 * @tagged: true for the tagged frames, false for the untagged ones
 *
 * Return: true when every such frame enters the bridge through the port.
 */
bool model_filter_admits_all(const struct model_vlan_filter *filter,
			     bool tagged)
{
	if (!filter->present)
		return true;
	if (!tagged)
		return filter->untagged != FILTER_DISCARD;
	return filter->tagged != FILTER_DISCARD &&
	       filter->tagged != FILTER_POSITIVE;
}

static bool pon_port_tags(const struct desired *desired)
{
	const struct model_bridge_port *port = model_pon_port(desired);

	return port && tcrules_vlan_effective(&port->vlan);
}

static bool veip_push_get(const struct desired *desired,
			  struct model_push *push)
{
	bool uni = tcrules_vlan_effective(&desired->uni_vlan);
	bool ani = pon_port_tags(desired);

	if (uni == ani)
		return false;
	return tcrules_vlan_push_get(uni ? &desired->uni_vlan :
					   &model_pon_port(desired)->vlan,
				     push);
}

static bool veip_mcast_retagged(const struct desired *desired,
				const struct model_bridge *bridge,
				const struct model_bridge_port *port)
{
	const struct model_gem *gem = port->n_gems ?
		model_gem_find(desired, port->gem_ids[0]) : NULL;

	return gem && gem->veip_mcast && gem->bridge_me == bridge->me_id &&
	       bridge_retags(bridge);
}

/**
 * model_veip_mcast_vlan - the tagging operation of the multicast GEM port
 * @desired: the desired state
 *
 * ITU-T G.988 clause 9.3.27: a downstream tag control of the profile takes
 * the place of the tagging operation.
 *
 * Return: the extended VLAN tagging operation of the first multicast GEM
 * port of a VEIP bridge that has one, or NULL.
 */
const struct model_vlan *model_veip_mcast_vlan(const struct desired *desired)
{
	unsigned int i, j;

	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		for (j = 0; !bridge->sfu && j < bridge->n_ports; j++) {
			if (bridge->ports[j].kind == PORT_MCAST &&
			    bridge->ports[j].vlan.present &&
			    !veip_mcast_retagged(desired, bridge,
						 &bridge->ports[j]))
				return &bridge->ports[j].vlan;
		}
	}
	return NULL;
}

static void veip_ports_shared_check(struct desired *desired)
{
	const struct model_bridge_port *port = model_pon_port(desired);

	if (model_pon_shared(desired) && pon_port_tags(desired))
		desired->bridges_unsupported++;
	if (port && port->vlan.present && model_veip_mcast_vlan(desired))
		desired->bridges_unsupported++;
}

static bool filter_drops(const struct model_vlan_filter *filter, bool tagged)
{
	return filter->present &&
	       (tagged ? filter->tagged : filter->untagged) == FILTER_DISCARD;
}

static bool filter_admits_push(const struct model_vlan_filter *filter,
			       const struct model_push *push)
{
	if (filter->reserved || filter->n_entries != 1 ||
	    (filter->tci[0] & 0xfff) != push->vid)
		return false;
	return filter->tagged == FILTER_BRIDGE ||
	       (filter->tagged == FILTER_POSITIVE &&
		filter->field == FILTER_FIELD_VID);
}

static bool port_list_filters(const struct desired *desired,
			      const struct model_bridge *br,
			      const struct model_bridge_port *port,
			      const struct model_push *push)
{
	if (!port->filter.n_entries)
		return false;
	if (br->sfu || port->kind == PORT_MCAST || !push->set ||
	    !tcrules_vlan_effective(&desired->uni_vlan))
		return true;
	return !filter_admits_push(&port->filter, push);
}

static bool port_drops_routed(const struct desired *desired,
			      const struct model_bridge *br,
			      const struct model_bridge_port *port,
			      const struct model_push *push)
{
	bool tagged = push->set && tcrules_vlan_effective(&desired->uni_vlan);

	if (br->sfu || port->kind == PORT_MCAST)
		return false;
	return filter_drops(&port->filter, tagged);
}

static void gem_push_set(struct desired *desired, uint32_t gem_id,
			 const struct model_push *push)
{
	struct model_gem *gem = gem_live_find(desired, gem_id);

	if (gem && !gem->no_offload)
		gem->push = *push;
}

static bool frame_map_takes(const struct model_map *map, uint8_t scope,
			    const struct model_push *frame)
{
	if (map->scope != scope || map->dscp >= 0)
		return false;
	if (map->tag >= 0 && map->tag != frame->set)
		return false;
	if (map->vid >= 0 && (!frame->set || map->vid != frame->vid))
		return false;
	return map->pbit < 0 || (frame->set && map->pbit == frame->pbit);
}

static const struct model_map *frame_map_find(const struct desired *desired,
					      uint8_t scope,
					      const struct model_push *frame)
{
	unsigned int i;

	for (i = 0; i < desired->n_drops; i++) {
		if (frame_map_takes(&desired->drops[i], scope, frame))
			return NULL;
	}
	for (i = 0; i < desired->n_maps; i++) {
		if (frame_map_takes(&desired->maps[i], scope, frame))
			return &desired->maps[i];
	}
	return NULL;
}

static const struct model_gem *frame_gem_find(const struct desired *desired,
					      const struct model_push *frame)
{
	uint8_t scope = MODEL_SCOPE_ROOT;
	unsigned int i;

	for (i = 0; i < desired->n_scopes; i++) {
		const struct model_map *map =
			frame_map_find(desired, scope, frame);

		if (!map)
			return NULL;
		scope = model_map_scope(map);
		if (scope == MODEL_SCOPE_NONE)
			return model_gem_find(desired, map->gem_id);
	}
	return NULL;
}

static bool port_holds_gem(const struct model_bridge_port *port,
			   uint32_t gem_id)
{
	unsigned int i;

	for (i = 0; i < port->n_gems; i++) {
		if (port->gem_ids[i] == gem_id)
			return true;
	}
	return false;
}

static bool port_gems_shared(const struct desired *desired,
			     const struct model_bridge_port *port)
{
	const struct model_bridge_port *other = NULL;
	unsigned int i;

	while ((other = model_veip_ani_port_next(desired, other))) {
		for (i = 0; other != port && i < port->n_gems; i++) {
			if (port_holds_gem(other, port->gem_ids[i]))
				return true;
		}
	}
	return false;
}

static bool filter_admits(const struct model_vlan_filter *filter,
			  const struct model_push *frame)
{
	bool listed = false;
	unsigned int i;

	if (!filter->present)
		return true;
	if (filter->reserved)
		return false;
	if (!frame->set)
		return filter->untagged == FILTER_BRIDGE;
	if (filter->tagged == FILTER_BRIDGE)
		return true;
	if (filter->field != FILTER_FIELD_VID)
		return false;
	for (i = 0; i < filter->n_entries; i++)
		listed |= (filter->tci[i] & 0xfff) == frame->vid;
	return (filter->tagged == FILTER_POSITIVE && listed) ||
	       (filter->tagged == FILTER_NEGATIVE && !listed);
}

static bool veip_filters_admit(const struct desired *desired,
			       const struct model_bridge_port *port,
			       const struct model_push *frame)
{
	const struct model_bridge *bridge = model_port_bridge(desired, port);
	unsigned int i;

	for (i = 0; i < bridge->n_ports; i++) {
		if (bridge->ports[i].kind == PORT_VEIP &&
		    !filter_admits(&bridge->ports[i].filter, frame))
			return false;
	}
	return filter_admits(&port->filter, frame);
}

/**
 * struct port_service - the flows of the router that an ANI-side port carries
 * @vid: the VID of the flows on the data interface, 0 for the untagged ones
 * @found: whether the steering rules send such flows to the port
 * @offload: whether a forwarding engine can carry them as the host does
 * @wire: the tag of the frames on the PON
 */
struct port_service {
	uint16_t vid;
	bool found;
	bool offload;
	struct model_push wire;
};

static struct port_service port_service_try(const struct desired *desired,
					    const struct model_bridge_port *port,
					    uint16_t vid)
{
	struct model_push flow = { 0 };
	struct port_service service = { .vid = vid };
	const struct model_gem *gem;

	if (vid)
		flow = (struct model_push){ true, ETH_TYPE_8021Q, vid, 0 };
	if (!tcrules_vlan_flow_send(&desired->uni_vlan, &flow, &service.wire))
		return service;
	gem = frame_gem_find(desired, &service.wire);
	if (!gem || !port_holds_gem(port, gem->gem_id))
		return service;
	service.found = true;
	service.offload =
		(service.wire.set || !vid) &&
		veip_filters_admit(desired, port, &service.wire) &&
		tcrules_vlan_flow_returns(&desired->uni_vlan, &flow,
					  &service.wire);
	if (tcrules_push_same(&flow, &service.wire))
		service.wire = (struct model_push){ 0 };
	return service;
}

/**
 * model_veip_path - the GEM port of the untagged frames of the router
 * @desired: the desired state
 *
 * Return: the GEM port ID, or 0 when no steering rule takes the frames or
 * their tag on the PON depends on the frame.
 */
uint32_t model_veip_path(const struct desired *desired)
{
	const struct model_push untagged = { 0 };
	const struct model_gem *gem;
	struct model_push wire;

	if (!tcrules_vlan_flow_send(&desired->uni_vlan, &untagged, &wire))
		return 0;
	gem = frame_gem_find(desired, &wire);
	return gem ? gem->gem_id : 0;
}

static uint16_t port_vid_candidate(const struct desired *desired,
				   const struct model_bridge_port *port,
				   unsigned int index)
{
	const struct model_vlan *vlan = &desired->uni_vlan;
	unsigned int n_rules = vlan->present ? vlan->n_rules : 0;
	uint16_t vid;

	if (index < n_rules)
		vid = vlan->rules[index].f_inner_vid;
	else
		vid = port->filter.tci[index - n_rules] & 0xfff;
	return vid < 4095 ? vid : 0;
}

/**
 * port_service_get - the service of an ANI-side port of the VEIP bridges
 * @desired: the desired state
 * @port: the port
 *
 * The port on the mapper of the data interface can carry the untagged flows
 * of the router. Any other service has a VID: one that a rule of the UNI side
 * or the VLAN tagging filter of @port names. The kernel holds one VID per GEM
 * port, so a port with several services gives the first that the engine can
 * carry.
 *
 * Return: the service, with @found clear for a port without one.
 */
static struct port_service port_service_get(const struct desired *desired,
					    const struct model_bridge_port *port)
{
	unsigned int n = port->filter.present ? port->filter.n_entries : 0;
	struct port_service first = { 0 };
	unsigned int i;

	if (desired->uni_vlan.present)
		n += desired->uni_vlan.n_rules;
	if (port->place == PORT_PLACE_PON) {
		first = port_service_try(desired, port, 0);
		if (first.offload)
			return first;
		first.found = false;
	}
	for (i = 0; i < n; i++) {
		uint16_t vid = port_vid_candidate(desired, port, i);
		struct port_service service;

		if (!vid)
			continue;
		service = port_service_try(desired, port, vid);
		if (service.offload)
			return service;
		if (service.found && !first.found)
			first = service;
	}
	return first;
}

static void port_service_set(struct desired *desired,
			     const struct model_bridge_port *port)
{
	struct port_service service = port_service_get(desired, port);
	unsigned int i;

	service.offload &= service.found && !port->mac.n_entries &&
			   !port->mac.preassign &&
			   !tcrules_vlan_effective(&port->vlan) &&
			   !port_gems_shared(desired, port);
	if (!service.offload)
		port_no_offload(desired, port);
	for (i = 0; i < port->n_gems; i++) {
		struct model_gem *gem = gem_live_find(desired,
						      port->gem_ids[i]);

		if (!gem)
			continue;
		gem->flow_vid = service.vid;
		if (service.offload)
			gem->push = service.wire;
	}
}

static bool veip_services_possible(const struct desired *desired)
{
	const struct model_bridge_port *port = NULL;

	if (!veip_ports_steered(desired) || pon_port_tags(desired))
		return false;
	while ((port = model_veip_port_next(desired, port))) {
		if (port->mac.n_entries || port->mac.preassign)
			return false;
	}
	while ((port = model_veip_ani_port_next(desired, port))) {
		if (port->place != PORT_PLACE_NONE &&
		    port_service_get(desired, port).vid)
			return true;
	}
	return false;
}

/**
 * veip_services_set - the marks of several services on the VEIP bridges
 * @desired: the desired state
 *
 * The tagged flows of the router leave by the data interface, whichever port
 * the steering rules send them to. Once a GEM port names the VID of its flows,
 * the kernel resolves a tagged flow by its VID and refuses the VIDs that no
 * GEM port names. It resolves an untagged flow through the mapper of the data
 * interface, so a port that has that mapper and serves neither the untagged
 * flows nor a VID stays in software.
 *
 * Return: false with nothing set when the ports have no service of their own
 * that a VID names.
 */
static bool veip_services_set(struct desired *desired)
{
	const struct model_bridge_port *port = NULL;

	if (!veip_services_possible(desired))
		return false;
	while ((port = model_veip_ani_port_next(desired, port))) {
		if (port->place != PORT_PLACE_NONE)
			port_service_set(desired, port);
	}
	return true;
}

/**
 * offload_mark - the GEM ports whose flows stay away from the offload
 * @desired: the desired state
 *
 * A forwarding engine that takes a flow over sends its frames without the
 * host, so nothing the host would have done to them on the way out happens.
 * A GEM port whose frames an extended VLAN tagging operation rewrites or
 * discards is therefore not a port whose flows may be offloaded. The
 * kernel cannot see those operations for itself: they live in tc. An
 * operation of the VEIP service that adds one fixed tag to each untagged
 * frame of the router is the exception: the kernel gets the tag with the GEM
 * port, and the forwarding engine adds it. The
 * same holds for the GEM ports of an 802.1p mapper on an SFU bridge, whose
 * frames tc steers by P-bit. It holds for the GEM ports of a bridge port
 * whose MAC filters (ITU-T G.988 clauses 9.3.6 and 9.3.7) discard frames
 * and of one whose VLAN tagging filter (clause 9.3.11) has a list too. The
 * operation of the VEIP, the operation of the ANI-side port on the mapper of
 * the data interface (see model_pon_port()) and the filters of the VEIP port
 * are compiled onto the data interface, so they apply to every GEM port a
 * steering rule can send a frame to.
 *
 * A list whose one entry is the VID of the tag that the UNI side of the VEIP
 * service adds does not count, when the forward operation passes tagged frames
 * of that VID in both directions.
 *
 * A VLAN tagging filter without a list decides on the presence of a tag alone.
 * On the VEIP service it counts when it discards the frames of the router as
 * they reach it: with the added tag, or without one. A new flow never gets as
 * far as the offload then, but one that is bound already would go on.
 *
 * Where the steering rules of the VEIP bridges lead to several ANI-side ports,
 * each of those ports gets a mark for the flows it carries, see
 * veip_services_set().
 *
 * A traffic descriptor does not count. Rate limiting an offloaded flow is
 * unsolved; the user decided on 2026-09-25 to let such a flow escape the
 * limit rather than lose the acceleration.
 */
static void offload_mark(struct desired *desired)
{
	struct model_push push = { 0 };
	bool veip_filtered = false;
	unsigned int i, j;
	bool pushed = veip_push_get(desired, &push);
	bool services = veip_services_set(desired);

	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *br = &desired->bridges[i];

		for (j = 0; j < br->n_ports; j++) {
			const struct model_bridge_port *port = &br->ports[j];
			bool steered = br->sfu && port->kind == PORT_MAPPER;
			bool service = services && !br->sfu &&
				       (port->kind == PORT_VEIP ||
					port->place != PORT_PLACE_NONE);
			bool filtered = port->mac.n_entries ||
					port->mac.preassign ||
					port_list_filters(desired, br, port,
							  &push) ||
					port_drops_routed(desired, br, port,
							  &push);
			bool tags = port->place != PORT_PLACE_PON &&
				    tcrules_vlan_effective(&port->vlan);

			if (service)
				continue;
			veip_filtered |= filtered && port->kind == PORT_VEIP;
			if (!tags && !steered && !filtered)
				continue;
			port_no_offload(desired, port);
		}
	}

	if (services)
		return;
	if (!tcrules_vlan_effective(&desired->uni_vlan) &&
	    !pon_port_tags(desired) && !veip_filtered &&
	    !veip_ports_steered(desired))
		return;

	if (pushed && !veip_filtered && !veip_ports_steered(desired)) {
		for (i = 0; i < desired->n_maps; i++)
			gem_push_set(desired, desired->maps[i].gem_id, &push);
		return;
	}

	for (i = 0; i < desired->n_maps; i++)
		gem_no_offload(desired, desired->maps[i].gem_id);
}

/**
 * model_port_gem_bridged - whether a GEM port of a bridge port joins the bridge
 * @desired: the desired state
 * @port: the bridge port
 * @gem_id: one of its GEM ports
 *
 * Every GEM network device of a bridge port is a Linux bridge port, except
 * on the port of an 802.1p mapper: there the first live GEM port stands for
 * the mapper and the others take their frames from it by P-bit.
 *
 * Return: true when the GEM network device is a Linux bridge port.
 */
bool model_port_gem_bridged(const struct desired *desired,
			    const struct model_bridge_port *port,
			    uint32_t gem_id)
{
	unsigned int i;

	if (port->kind != PORT_MAPPER)
		return true;
	for (i = 0; i < port->n_gems; i++) {
		if (model_gem_find(desired, port->gem_ids[i]))
			return port->gem_ids[i] == gem_id;
	}
	return false;
}

/**
 * model_port_netdev - the network device of a port of a Linux bridge
 * @desired: the desired state
 * @port: a port of the bridge
 *
 * Return: the subscriber device or the GEM network device that joins the
 * bridge for @port, or NULL when none does.
 */
const char *model_port_netdev(const struct desired *desired,
			      const struct model_bridge_port *port)
{
	unsigned int i;

	if (port->kind == PORT_UNI)
		return port->device[0] ? port->device : NULL;
	for (i = 0; i < port->n_gems; i++) {
		const struct model_gem *gem =
			model_gem_find(desired, port->gem_ids[i]);

		if (gem && gem->netdev &&
		    model_port_gem_bridged(desired, port, gem->gem_id))
			return gem->ifname;
	}
	return NULL;
}

/**
 * model_build - derive the desired system state from the MIB
 * @mib: the MIB
 * @cfg: the board profile, for the UNI devices
 * @tc_layer: the TC layer of the PON, for the key rings
 * @out: the result, overwritten
 *
 * The model is a pure function of the managed entities the OLT created;
 * nothing here touches the system. It holds the T-CONTs with an alloc-id.
 * It holds their schedulers, from the priority queues and traffic
 * schedulers. It holds the GEM ports with their T-CONT, encryption, queue
 * and traffic descriptors. It holds the bridges with their ports. It holds
 * the steering rules of the VEIP path, per GEM interworking termination
 * point through its bridge port and VLAN filter and per 802.1p mapper row.
 * It holds the extended VLAN tagging operations of every port.
 *
 * While the ONU is locked only the T-CONTs, schedulers and GEM ports
 * remain.
 */
void model_build(struct mib *mib, const struct omcid_config *cfg,
		 enum omci_tc_layer tc_layer, struct desired *out)
{
	struct mib_inst *inst;
	unsigned int pbit;

	memset(out, 0, sizeof(*out));
	out->n_scopes = 1;
	for (pbit = 0; pbit < MODEL_PBITS; pbit++)
		out->veip_mapper.gem_of_pbit[pbit] = MAPPER_GEM_NONE;
	snprintf(out->veip_device, sizeof(out->veip_device), "%s",
		 cfg->veip_device);
	tconts_collect(mib, out);
	scheds_collect(mib, out);
	gems_collect(mib, tc_layer, out);
	gems_join(out);
	out->onu_locked = model_onu_locked(mib);
	out->veip_locked = model_veip_locked(mib);
	if (out->onu_locked)
		return;
	bridges_collect(mib, cfg, out);
	mcast_subscribers_count(mib, out);
	mcast_profiles_collect(mib, out);
	floods_collect(out);
	bridge_ports_orphan_count(mib, out);
	veip_mcast_collect(out);
	mappers_collect(mib, cfg, out);
	bridges_rates_collect(mib, out);
	rate_limits_collect(mib, out);
	vlans_collect(mib, out);

	mib_for_each_inst(mib, inst) {
		if (inst->class_id == ME_CLASS_GEM_IWTP)
			iwtp_rules(mib, out, inst);
	}
	mib_for_each_inst(mib, inst) {
		if (inst->class_id == ME_CLASS_MAPPER)
			mapper_rules(mib, out, inst);
	}
	veip_ports_place(out);
	veip_ports_shared_check(out);
	veip_ports_check(out);
	offload_mark(out);
}

/**
 * model_map_equal - whether two steering rules are the same rule
 * @first: one rule
 * @second: the other
 *
 * Return: true when every match field, the scope and the GEM agree.
 */
bool model_map_equal(const struct model_map *first,
		     const struct model_map *second)
{
	return first->gem_id == second->gem_id && first->tag == second->tag &&
	       first->vid == second->vid && first->pbit == second->pbit &&
	       first->dscp == second->dscp && first->scope == second->scope;
}

/**
 * model_map_scope - the scope a steering rule sends its frames on to
 * @map: the steering rule
 *
 * Return: the scope of a rule whose GEM port is a MODEL_MAP_SCOPE() value,
 * or MODEL_SCOPE_NONE for a rule that names a GEM port or discards.
 */
uint8_t model_map_scope(const struct model_map *map)
{
	if (map->gem_id < MODEL_MAP_SCOPE_BASE ||
	    map->gem_id >= MODEL_MAP_SCOPE(MODEL_SCOPE_MAX))
		return MODEL_SCOPE_NONE;
	return map->gem_id - MODEL_MAP_SCOPE_BASE;
}
