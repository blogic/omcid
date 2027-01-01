// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: Model tests
 *
 * The model and the tc rule compiler against a MIB built by hand: the
 * VEIP service profile of an HGU with one T-CONT, one GEM port through
 * an 802.1p mapper, a traffic descriptor and an extended VLAN tagging
 * operation on the VEIP.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <libubox/utils.h>

#include "apply/tcrules.h"
#include "model/model.h"
#include "omci/frame.h"
#include "omci/mib.h"
#include "omci/tables.h"
#include "seed.h"
#include "test.h"
#include "test/fixtures.h"

#define T_POP	OA_VLAN_POP
#define T_PUSH	OA_VLAN_PUSH
#define T_MOD	OA_VLAN_MODIFY
#define T_CONTROL_FILTERS	32

/**
 * struct t_ds_row - one tagging rule and the downstream inverse it expects
 * @f_outer_prio: the filter outer priority, 15 for a rule of fewer tags
 * @f_outer_vid: the filter outer VID
 * @f_inner_prio: the filter inner priority, 15 for an untagged rule
 * @f_inner_vid: the filter inner VID
 * @remove: the number of tags to remove
 * @t_outer_prio: the treatment outer priority, 15 for no tag
 * @t_outer_vid: the treatment outer VID
 * @t_inner_prio: the treatment inner priority, 15 for no tag
 * @t_inner_vid: the treatment inner VID
 * @vlans: the number of tags the inverse filter matches
 * @outer_vid: the outer VID the inverse filter matches, or -1
 * @inner_vid: the inner VID the inverse filter matches, or -1
 * @n_ops: the number of VLAN actions of the inverse filter
 * @ops: the kinds of the VLAN actions
 * @op_vid: the VID of each VLAN action, or -1 when the VID is not checked
 */
struct t_ds_row {
	uint8_t f_outer_prio;
	uint16_t f_outer_vid;
	uint8_t f_inner_prio;
	uint16_t f_inner_vid;
	uint8_t remove;
	uint8_t t_outer_prio;
	uint16_t t_outer_vid;
	uint8_t t_inner_prio;
	uint16_t t_inner_vid;
	int8_t vlans;
	int16_t outer_vid;
	int16_t inner_vid;
	uint8_t n_ops;
	uint8_t ops[OA_VLAN_OPS_MAX];
	int16_t op_vid[OA_VLAN_OPS_MAX];
};

static const struct t_ds_row t_ds_rows[] = {
	{ 15, 4096, 15, 4096, 0, 15, 0, 3, 100, 1, 100, -1, 1, { T_POP },
	  { -1 } },
	{ 15, 4096, 15, 4096, 0, 5, 200, 3, 100, 2, 200, 100, 2,
	  { T_POP, T_POP }, { -1, -1 } },
	{ 15, 4096, 8, 20, 0, 15, 0, 3, 100, 2, 100, 20, 1, { T_POP }, { -1 } },
	{ 15, 4096, 8, 20, 0, 5, 200, 3, 100, 3, 200, 100, 2, { T_POP, T_POP },
	  { -1, -1 } },
	{ 15, 4096, 8, 20, 1, 15, 0, 3, 100, 1, 100, -1, 1, { T_MOD }, { 20 } },
	{ 15, 4096, 8, 20, 1, 15, 0, 15, 0, 0, -1, -1, 1, { T_PUSH }, { 20 } },
	{ 15, 4096, 8, 20, 1, 5, 200, 3, 100, 2, 200, 100, 3,
	  { T_POP, T_POP, T_PUSH }, { -1, -1, 20 } },
	{ 8, 10, 8, 20, 0, 15, 0, 3, 100, 3, 100, 10, 1, { T_POP }, { -1 } },
	{ 8, 10, 8, 20, 0, 5, 200, 3, 100, 4, 200, 100, 2, { T_POP, T_POP },
	  { -1, -1 } },
	{ 8, 10, 8, 20, 1, 15, 0, 3, 100, 2, 100, 20, 1, { T_MOD }, { 10 } },
	{ 8, 10, 8, 20, 2, 5, 200, 3, 100, 2, 200, 100, 4,
	  { T_POP, T_POP, T_PUSH, T_PUSH }, { -1, -1, 20, 10 } },
	{ 8, 10, 8, 20, 1, 15, 0, 15, 0, 1, 20, -1, 1, { T_PUSH }, { 10 } },
	{ 8, 10, 8, 20, 2, 15, 0, 15, 0, 0, -1, -1, 2, { T_PUSH, T_PUSH },
	  { 20, 10 } },
};

static struct tc_filters ds_filters;
static struct tc_filters color_before, color_after;
static struct tc_plan plan;

/**
 * struct control_want - what one control frame carries
 * @eth_type: the Ethertype, 0 for any
 * @ppp_proto: the PPP protocol, 0 for any
 * @ip_proto: the IP protocol, 0 for any
 * @src_port: the source port, 0 for any
 * @dst_port: the destination port, 0 for any
 * @icmp_type: the ICMPv6 type, or -1 for any
 * @tcp_flags: the TCP flags that must be set, 0 for any
 * @tcp_flags_clear: the TCP flags that must be clear, 0 for any
 */
struct control_want {
	uint16_t eth_type;
	uint16_t ppp_proto;
	uint8_t ip_proto;
	uint16_t src_port;
	uint16_t dst_port;
	int16_t icmp_type;
	uint8_t tcp_flags;
	uint8_t tcp_flags_clear;
};

#define WANT_L2(eth, ppp)		{ eth, ppp, 0, 0, 0, -1, 0, 0 }
#define WANT_IP(eth, ppp, proto)	{ eth, ppp, proto, 0, 0, -1, 0, 0 }
#define WANT_UDP(eth, ppp, src, dst)	{ eth, ppp, 17, src, dst, -1, 0, 0 }
#define WANT_ICMPV6(eth, ppp, type)	{ eth, ppp, 58, 0, 0, type, 0, 0 }
#define WANT_TCP(eth, ppp, set, clear)	{ eth, ppp, 6, 0, 0, -1, set, clear }

#define WANT_IPV4(eth, ppp)		\
	WANT_UDP(eth, ppp, 68, 67),	\
	WANT_UDP(eth, ppp, 67, 68),	\
	WANT_UDP(eth, ppp, 0, 53),	\
	WANT_IP(eth, ppp, 1),		\
	WANT_IP(eth, ppp, 2),		\
	WANT_TCP(eth, ppp, 0x01, 0),	\
	WANT_TCP(eth, ppp, 0x02, 0x01),	\
	WANT_TCP(eth, ppp, 0x04, 0x03)

#define WANT_IPV6(eth, ppp)		\
	WANT_ICMPV6(eth, ppp, 133),	\
	WANT_ICMPV6(eth, ppp, 134),	\
	WANT_ICMPV6(eth, ppp, 135),	\
	WANT_ICMPV6(eth, ppp, 136),	\
	WANT_UDP(eth, ppp, 547, 546),	\
	WANT_UDP(eth, ppp, 546, 547),	\
	WANT_TCP(eth, ppp, 0x01, 0),	\
	WANT_TCP(eth, ppp, 0x02, 0x01),	\
	WANT_TCP(eth, ppp, 0x04, 0x03)

static const struct control_want control_wants[] = {
	WANT_L2(0x0806, 0),
	WANT_L2(0x8863, 0),
	WANT_L2(0x8864, 0xc021),
	WANT_L2(0x8864, 0x8021),
	WANT_L2(0x8864, 0x8057),
	WANT_L2(0x8864, 0xc223),
	WANT_L2(0x8864, 0xc057),
	WANT_IPV4(0x0800, 0),
	WANT_IPV4(0x8864, 0x0021),
	WANT_IPV6(0x86dd, 0),
	WANT_UDP(0x86dd, 0, 0, 53),
	WANT_IPV6(0x8864, 0x0057),
};

static const uint16_t t_ip_types[][2] = {
	{ ETH_TYPE_IPV4, 0 },
	{ ETH_TYPE_IPV6, 0 },
	{ ETH_TYPE_PPPOE_SESS, PPP_PROTO_IPV4 },
	{ ETH_TYPE_PPPOE_SESS, PPP_PROTO_IPV6 },
};

/**
 * filter_find - a filter by direction, chain and outer tag
 * @fs: the filter set
 * @dir: the direction
 * @chain: the chain
 * @vlans: the number of tags the filter matches
 * @vid: the outer VID the filter matches
 * @pbit: the outer P-bit the filter matches
 *
 * A value of -1 finds the filter that matches any value of that key.
 *
 * Return: the first filter that matches, or NULL.
 */
static const struct oa_filter *filter_find(const struct tc_filters *fs,
					   uint8_t dir, uint8_t chain,
					   int vlans, int vid, int pbit)
{
	unsigned int i;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		if (filter->dir == dir && filter->chain == chain &&
		    filter->match.vlans == vlans &&
		    filter->match.outer_vid == vid &&
		    filter->match.outer_pbit == pbit)
			return filter;
	}
	return NULL;
}

/**
 * filter_at - a filter by direction, chain and priority
 * @fs: the filter set
 * @dir: the direction
 * @chain: the chain
 * @prio: the priority
 *
 * Return: the first filter that matches, or NULL.
 */
static const struct oa_filter *filter_at(const struct tc_filters *fs,
					 uint8_t dir, uint8_t chain,
					 uint16_t prio)
{
	unsigned int i;

	for (i = 0; i < fs->n; i++) {
		if (fs->f[i].dir == dir && fs->f[i].chain == chain &&
		    fs->f[i].prio == prio)
			return &fs->f[i];
	}
	return NULL;
}

/**
 * t_device - the filters of one device of a plan
 * @name: the device
 *
 * Return: the filters, or NULL.
 */
static const struct tc_filters *t_device(const char *name)
{
	unsigned int i;

	for (i = 0; i < plan.n; i++) {
		if (!strcmp(plan.dev[i]->name, name))
			return &plan.dev[i]->filters;
	}
	return NULL;
}

/**
 * test_sched_strict - a strict priority traffic scheduler
 *
 * The control frames have the highest hardware queue. The other queues come
 * in reverse order of their instances, and the last two share the lowest.
 * The priority map follows them and the GEM port takes the queue its
 * traffic management pointer names. The traffic descriptor polices upstream
 * only.
 */
static void test_sched_strict(void)
{
	struct desired des;
	uint8_t priomap[16];
	unsigned int i;

	mib_fill(SCHED_POLICY_STRICT);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);

	CHECK_EQ(des.n_tconts, 1);
	CHECK_EQ(des.tconts[0].index, 1);
	CHECK_EQ(des.n_scheds, 1);
	CHECK_EQ(des.scheds[0].tcont_index, 1);
	CHECK_EQ(des.scheds[0].nstrict, 8);
	CHECK_EQ(des.scheds[0].queue_me[MODEL_QUEUE_CONTROL], 0);
	for (i = 0; i < 7; i++)
		CHECK_EQ(des.scheds[0].queue_me[6 - i], 0x8008 + i);
	CHECK_EQ(des.scheds[0].shared_me, 0x800f);
	CHECK_EQ(des.scheds[0].shared_hwq, 0);
	tcrules_priomap(&des.scheds[0], priomap);
	for (i = 0; i < 8; i++)
		CHECK_EQ(priomap[i], 7 - i);

	CHECK_EQ(des.n_gems, 1);
	CHECK_EQ(des.gems[0].gem_id, 2306);
	CHECK_EQ(des.gems[0].state, GEM_STATE_LIVE);
	CHECK_EQ(des.gems[0].hwq, 2);
	CHECK(des.gems[0].police_us_set);
	CHECK_EQ(des.gems[0].police_us.cir, 100000);
	CHECK(!des.gems[0].police_ds_set);
	CHECK_EQ(des.n_maps, 9);
	mib_clear(fx_mib);
}

/**
 * test_key_ring - the encryption key ring of a GEM port
 *
 * The unicast key rings and the broadcast key ring keep the GEM port live;
 * a value beyond the known ones puts it into the unsupported key ring
 * state.
 */
static void test_key_ring(void)
{
	struct mib_inst *gem;
	struct desired des;

	mib_fill(SCHED_POLICY_STRICT);
	gem = mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.gems[0].key_ring, PON_GEM_KEY_RING_UNICAST);
	CHECK_EQ(des.gems[0].state, GEM_STATE_LIVE);

	attr(gem, 10, PON_GEM_KEY_RING_UNICAST_DOWNSTREAM);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.gems[0].key_ring, PON_GEM_KEY_RING_UNICAST_DOWNSTREAM);
	CHECK_EQ(des.gems[0].state, GEM_STATE_LIVE);

	attr(gem, 10, PON_GEM_KEY_RING_BROADCAST);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.gems[0].key_ring, PON_GEM_KEY_RING_BROADCAST);
	CHECK_EQ(des.gems[0].state, GEM_STATE_LIVE);

	attr(gem, 10, PON_GEM_KEY_RING_UNICAST_DOWNSTREAM + 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.gems[0].state, GEM_STATE_UNSUPPORTED_KEY_RING);
	mib_clear(fx_mib);
}

static void test_key_ring_g984(void)
{
	struct mib_inst *gem;
	struct desired des;
	unsigned int ring;

	mib_fill(SCHED_POLICY_STRICT);
	gem = mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 1);
	for (ring = 0; ring <= PON_GEM_KEY_RING_UNICAST_DOWNSTREAM + 1; ring++) {
		attr(gem, 10, ring);
		model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G984, &des);
		CHECK_EQ(des.gems[0].key_ring, PON_GEM_KEY_RING_NONE);
		CHECK_EQ(des.gems[0].state, GEM_STATE_LIVE);
	}
	mib_clear(fx_mib);
}

/**
 * test_tcont_beyond - a GEM port on a T-CONT the reconciler does not set
 *
 * The reconciler sets no T-CONT at an index of MODEL_TCONT_MAX or above,
 * so an upstream GEM port on one is unsupported and gets no classifier
 * rule. A downstream GEM port names no T-CONT and stays live.
 */
static void test_tcont_beyond(void)
{
	struct mib_inst *gem;
	struct desired des;

	mib_fill(SCHED_POLICY_STRICT);
	attr(inst(ME_CLASS_TCONT, 0x8000 | MODEL_TCONT_MAX), 1, 1100);
	gem = mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 1);
	attr(gem, 2, 0x8000 | MODEL_TCONT_MAX);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.gems[0].tcont_index, MODEL_TCONT_MAX);
	CHECK_EQ(des.gems[0].state, GEM_STATE_UNSUPPORTED_TCONT);
	CHECK_EQ(des.n_maps, 0);

	attr(gem, 3, GEM_DIR_DOWNSTREAM);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.gems[0].state, GEM_STATE_LIVE);
	mib_clear(fx_mib);
}

/**
 * test_sched_wrr - a weighted round robin traffic scheduler
 *
 * The queues keep the order of their instances with their weights as
 * quanta, below the strict queue of the control frames.
 */
static void test_sched_wrr(void)
{
	struct desired des;
	uint8_t priomap[16];
	unsigned int i;

	mib_fill(SCHED_POLICY_WRR);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);

	CHECK_EQ(des.n_scheds, 1);
	CHECK_EQ(des.scheds[0].nstrict, 1);
	for (i = 0; i < 6; i++) {
		CHECK_EQ(des.scheds[0].queue_me[i], 0x8008 + i);
		CHECK_EQ(des.scheds[0].quanta[1 + i], i + 1);
	}
	CHECK_EQ(des.scheds[0].queue_me[6], 0x800e);
	CHECK_EQ(des.scheds[0].shared_me, 0x800f);
	CHECK_EQ(des.scheds[0].shared_hwq, 6);
	tcrules_priomap(&des.scheds[0], priomap);
	CHECK_EQ(priomap[TC_CONTROL_PRIORITY], 0);
	for (i = 0; i < 7; i++)
		CHECK_EQ(priomap[i], i + 1);
	CHECK_EQ(des.gems[0].hwq, 4);
	mib_clear(fx_mib);
}

/**
 * test_sched_tcont_policy - queues without a traffic scheduler
 *
 * A priority queue whose traffic scheduler pointer is null is scheduled by
 * the policy of its T-CONT, ITU-T G.988 clause 9.2.2 attribute 3.
 */
static void test_sched_tcont_policy(void)
{
	struct mib_inst *tcont;
	struct desired des;
	unsigned int i;

	mib_fill(SCHED_POLICY_STRICT);
	tcont = mib_inst_find(fx_mib, ME_CLASS_TCONT, 0x8001);
	attr(tcont, TCONT_POLICY, SCHED_POLICY_WRR);
	for (i = 0; i < 8; i++)
		attr(mib_inst_find(fx_mib, ME_CLASS_PRIORITY_QUEUE, 0x8008 + i),
		     7, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_scheds, 1);
	CHECK_EQ(des.scheds[0].nstrict, 1);

	attr(tcont, TCONT_POLICY, SCHED_POLICY_STRICT);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.scheds[0].nstrict, 8);
	mib_clear(fx_mib);
}

/**
 * test_sched_vendor_seed - the scheduler shape both vendor stacks seed
 *
 * The T-CONT is strict priority, its traffic scheduler weighted round
 * robin and the queues name no scheduler (ITU-T G.988 Appendix II.3.3.1:
 * opposite policies). Strict priority is the effective default; queues an
 * OLT points at the scheduler become weighted. A weight becomes a quantum
 * of that many full frames.
 */
static void test_sched_vendor_seed(void)
{
	struct desired des;
	struct oa_ets ets;
	unsigned int i;

	mib_fill(SCHED_POLICY_WRR);
	attr(mib_inst_find(fx_mib, ME_CLASS_TCONT, 0x8001), TCONT_POLICY,
	     SCHED_POLICY_STRICT);
	for (i = 0; i < 8; i++)
		attr(mib_inst_find(fx_mib, ME_CLASS_PRIORITY_QUEUE, 0x8008 + i),
		     7, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.scheds[0].nstrict, 8);

	for (i = 4; i < 8; i++)
		attr(mib_inst_find(fx_mib, ME_CLASS_PRIORITY_QUEUE, 0x8008 + i),
		     7, 0x8001);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.scheds[0].nstrict, 5);
	tcrules_ets(&des.scheds[0], &ets);
	for (i = 5; i < 7; i++) {
		CHECK_EQ(des.scheds[0].quanta[i], i);
		CHECK_EQ(ets.quanta[i], i * TC_ETS_QUANTUM_PER_WEIGHT);
	}
	mib_clear(fx_mib);
}

static void t_gem_per_queue(unsigned int first, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++) {
		struct mib_inst *ctp;

		ctp = mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 1 + i);
		if (!ctp)
			ctp = inst(ME_CLASS_GEM_CTP, 1 + i);
		attr(ctp, 1, 2306 + i);
		attr(ctp, 2, 0x8001);
		attr(ctp, 3, GEM_DIR_BIDIR);
		attr(ctp, 4, 0x8008 + first + i);
	}
}

static int t_hwq_of_gem(const struct desired *des, uint16_t gem_id)
{
	unsigned int i;

	for (i = 0; i < des->n_gems; i++) {
		if (des->gems[i].gem_id == gem_id)
			return des->gems[i].hwq;
	}
	return -1;
}

static void test_control_queue(void)
{
	static const uint8_t strict_hwq[] = { 6, 5, 4, 3, 2, 1, 0, 0 };
	static const uint8_t wrr_hwq[] = { 0, 1, 2, 3, 4, 5, 6, 6 };
	struct desired des;
	unsigned int i;

	mib_fill(SCHED_POLICY_STRICT);
	t_gem_per_queue(0, 8);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_gems, 8);
	for (i = 0; i < 8; i++)
		CHECK_EQ(t_hwq_of_gem(&des, 2306 + i), strict_hwq[i]);
	CHECK_EQ(des.scheds[0].nstrict, 8);
	CHECK_EQ(des.scheds_unsupported, 1);

	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 1), 4, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(t_hwq_of_gem(&des, 2306), -1);
	mib_clear(fx_mib);

	mib_fill(SCHED_POLICY_WRR);
	t_gem_per_queue(0, 8);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	for (i = 0; i < 8; i++)
		CHECK_EQ(t_hwq_of_gem(&des, 2306 + i), wrr_hwq[i]);
	CHECK_EQ(des.scheds[0].nstrict, 1);
	CHECK_EQ(des.scheds[0].quanta[7], 7 + 8);
	CHECK_EQ(des.scheds_unsupported, 1);

	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 7), 4, 0x8008);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.scheds[0].quanta[7], 8);
	CHECK_EQ(des.scheds_unsupported, 0);

	t_gem_per_queue(0, 8);
	attr(mib_inst_find(fx_mib, ME_CLASS_TCONT, 0x8001), TCONT_POLICY,
	     SCHED_POLICY_STRICT);
	for (i = 0; i < 7; i++)
		attr(mib_inst_find(fx_mib, ME_CLASS_PRIORITY_QUEUE, 0x8008 + i),
		     7, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.scheds[0].nstrict, 8);
	for (i = 0; i < 8; i++)
		CHECK_EQ(t_hwq_of_gem(&des, 2306 + i), strict_hwq[i]);
	CHECK_EQ(des.scheds_unsupported, 1);
	mib_clear(fx_mib);
}

static void t_queue_stable_check(uint8_t policy)
{
	struct desired des;
	unsigned int first, added;

	for (first = 0; first < 8; first++) {
		for (added = 0; added < 8; added++) {
			int hwq;

			if (added == first)
				continue;
			mib_fill(policy);
			t_gem_per_queue(first, 1);
			model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
			CHECK_EQ(des.scheds_unsupported, 0);
			hwq = t_hwq_of_gem(&des, 2306);
			CHECK(hwq >= 0 && hwq < MODEL_QUEUE_CONTROL);

			t_gem_per_queue(first, 2);
			attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 2), 4,
			     0x8008 + added);
			model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
			CHECK_EQ(des.n_gems, 2);
			CHECK_EQ(t_hwq_of_gem(&des, 2306), hwq);
			CHECK_EQ(des.scheds_unsupported,
				 first >= 6 && added >= 6);
			mib_clear(fx_mib);
		}
	}
}

static void test_queue_stable(void)
{
	t_queue_stable_check(SCHED_POLICY_STRICT);
	t_queue_stable_check(SCHED_POLICY_WRR);
}

/**
 * test_vlan_rules - the tagging rules of the VEIP service
 *
 * The extended VLAN tagging operation on the VEIP gives the rules of the
 * UNI chain, the catch-all filters that lead on to the next chain and the
 * downstream inverses of the rules.
 */
static void test_vlan_rules(void)
{
	struct desired des;
	struct tc_filters fs;
	const struct oa_filter *filter;

	mib_fill(SCHED_POLICY_STRICT);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);

	CHECK(des.uni_vlan.present);
	CHECK_EQ(des.uni_vlan.me_id, 0x0201);
	CHECK_EQ(des.uni_vlan.n_rules, 2);
	CHECK_EQ(des.uni_vlan.rules[0].f_outer_prio, 15);
	CHECK_EQ(des.uni_vlan.rules[0].f_inner_prio, 8);
	CHECK_EQ(des.uni_vlan.rules[0].f_inner_vid, 200);
	CHECK_EQ(des.uni_vlan.rules[1].f_outer_prio, 15);
	CHECK_EQ(des.uni_vlan.rules[1].f_inner_prio, 15);
	CHECK_EQ(des.uni_vlan.rules[1].t_inner_vid, 100);

	tcrules_compile(&des, &fs);
	CHECK_EQ(fs.unsupported, 0);
	CHECK_EQ(fs.dropped, 0);

	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_UNI, 0, -1, -1);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_PUSH);
		CHECK_EQ(filter->vlan_ops[0].vid, 100);
		CHECK_EQ(filter->vlan_ops[0].pbit, 0);
		CHECK_EQ(filter->vlan_ops[0].tpid, 0x8100);
		CHECK_EQ(filter->control, OA_CTL_GOTO_CHAIN);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_ANI);
	}

	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_UNI, 1, 200, -1);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->prio, TC_PRIO_RULES);
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_MODIFY);
		CHECK_EQ(filter->vlan_ops[0].vid, 300);
		CHECK_EQ(filter->vlan_ops[0].pbit, 5);
		CHECK_EQ(filter->vlan_ops[0].tpid, 0x88a8);
	}

	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_UNI, 0, -1, -1);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->prio, TC_PRIO_RULES + 1);
	CHECK(!filter_find(&fs, OA_EGRESS, TC_CHAIN_UNI, 1, -1, -1));

	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_UNI, -1, -1, -1);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->prio, TC_PRIO_CATCH_ALL);
		CHECK_EQ(filter->control, OA_CTL_GOTO_CHAIN);
	}

	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_ANI, -1, -1, -1);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->goto_chain, TC_CHAIN_QUEUE);

	filter = filter_find(&fs, OA_INGRESS, TC_CHAIN_DS_UNI, 1, 100, 0);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_POP);
		CHECK_EQ(filter->control, OA_CTL_PASS);
	}

	filter = filter_find(&fs, OA_INGRESS, TC_CHAIN_DS_UNI, 1, 300, 5);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_MODIFY);
		CHECK_EQ(filter->vlan_ops[0].vid, 200);
		CHECK_EQ(filter->vlan_ops[0].pbit, -1);
	}

	filter = filter_find(&fs, OA_INGRESS, TC_CHAIN_DS_ANI, -1, -1, -1);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->control, OA_CTL_GOTO_CHAIN);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_DS_UNI);
	}
	mib_clear(fx_mib);
}

/**
 * test_queue_rules - the queue filters of the VEIP service
 *
 * The eight P-bits of the mapper take one queue filter for frames of one
 * tag and one for frames of two, of any TPID; the untagged frames take
 * one. Each sets the queue and leads to the chain of GEM port 2306, whose
 * one filter carries the policer of the traffic descriptor (ITU-T G.988
 * clause 9.2.3: one traffic descriptor per GEM port), then leads on to the
 * control frames. A frame no queue filter takes is dropped. Every filter
 * has a handle; no two filters are the same.
 */
static void test_queue_rules(void)
{
	struct desired des;
	struct tc_filters fs;
	const struct oa_filter *filter;
	unsigned int i, queue_filters = 0, policers = 0;
	int vlans;

	mib_fill(SCHED_POLICY_STRICT);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);

	for (i = 0; i < fs.n; i++) {
		if (fs.f[i].dir == OA_EGRESS && fs.f[i].police_set)
			policers++;
		if (fs.f[i].dir != OA_EGRESS ||
		    fs.f[i].chain != TC_CHAIN_QUEUE ||
		    fs.f[i].prio < TC_PRIO_RULES ||
		    fs.f[i].prio == TC_PRIO_CATCH_ALL)
			continue;
		queue_filters++;
		CHECK(!fs.f[i].police_set);
		CHECK_EQ(fs.f[i].priority, 2);
		CHECK_EQ(fs.f[i].control, OA_CTL_GOTO_CHAIN);
		CHECK_EQ(fs.f[i].goto_chain, TC_CHAIN_GEM_BASE);
	}
	CHECK_EQ(queue_filters, 17);
	CHECK_EQ(policers, 1);

	for (vlans = 1; vlans <= 2; vlans++) {
		filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, vlans, -1,
				     5);
		CHECK(filter);
		if (!filter)
			continue;
		CHECK_EQ(filter->match.tagged, -1);
		CHECK_EQ(filter->match.outer_tpid, 0);
	}
	CHECK(filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 0, -1, -1));
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_GEM_BASE,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->priority, -1);
		CHECK(filter->police_set);
		CHECK_EQ(filter->police.cir, 100000);
		CHECK_EQ(filter->police.pbs, 40000);
		CHECK_EQ(filter->control, OA_CTL_GOTO_CHAIN);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_CONTROL);
	}
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_QUEUE, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->control, OA_CTL_DROP);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_CONTROL, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->control == OA_CTL_PASS);

	for (i = 0; i < fs.n; i++) {
		unsigned int j;

		CHECK(fs.f[i].handle != 0);
		for (j = i + 1; j < fs.n; j++)
			CHECK(!tcrules_filter_same(&fs.f[i], &fs.f[j]));
	}
	mib_clear(fx_mib);
}

/**
 * struct t_frame - what cls_flower reads from a frame
 * @vlans: the number of tags
 * @eth_type: the Ethertype behind the tags
 * @ppp_proto: the PPP protocol of a PPPoE session, 0 outside one
 * @ip_proto: the IP protocol, 0 without an IP header
 * @src_port: the source port
 * @dst_port: the destination port
 * @icmp_type: the ICMP type
 * @tcp_flags: the TCP flags
 */
struct t_frame {
	int vlans;
	uint16_t eth_type;
	uint16_t ppp_proto;
	uint8_t ip_proto;
	uint16_t src_port;
	uint16_t dst_port;
	uint8_t icmp_type;
	uint8_t tcp_flags;
};

/**
 * t_inner_type - the Ethertype a PPP protocol stands for
 * @eth_type: the Ethertype behind the tags
 * @ppp_proto: the PPP protocol, 0 outside a PPPoE session
 *
 * The flow dissector goes on into the IP packet of a PPPoE session and
 * reports its Ethertype.
 *
 * Return: the Ethertype cls_flower keys as the last one.
 */
static uint16_t t_inner_type(uint16_t eth_type, uint16_t ppp_proto)
{
	if (eth_type != ETH_TYPE_PPPOE_SESS)
		return eth_type;
	if (ppp_proto == PPP_PROTO_IPV4)
		return ETH_TYPE_IPV4;
	if (ppp_proto == PPP_PROTO_IPV6)
		return ETH_TYPE_IPV6;
	return eth_type;
}

/**
 * t_type_hit - whether the Ethertype keys of a filter take a frame
 * @match: the keys
 * @frame: the frame
 *
 * A filter with a number of tags of 1 or 2 also keys the Ethertype behind
 * the tags; one without keys the last Ethertype only.
 *
 * Return: true when they do.
 */
static bool t_type_hit(const struct oa_match *match,
		       const struct t_frame *frame)
{
	if (!match->eth_type)
		return true;
	if (t_inner_type(match->eth_type, match->ppp_proto) !=
	    t_inner_type(frame->eth_type, frame->ppp_proto))
		return false;
	if (match->vlans > 0 && match->eth_type != frame->eth_type)
		return false;
	return !match->ppp_proto || match->ppp_proto == frame->ppp_proto;
}

/**
 * t_filter_hit - whether a filter of the control chains takes a frame
 * @match: the keys of the filter
 * @frame: the frame
 *
 * Return: true when it does.
 */
static bool t_filter_hit(const struct oa_match *match,
			 const struct t_frame *frame)
{
	uint8_t flags = match->tcp_flags | match->tcp_flags_clear;

	return (match->vlans < 0 || match->vlans == frame->vlans) &&
	       t_type_hit(match, frame) &&
	       (!match->ip_proto || match->ip_proto == frame->ip_proto) &&
	       (!match->src_port || match->src_port == frame->src_port) &&
	       (!match->dst_port || match->dst_port == frame->dst_port) &&
	       (match->icmp_type < 0 || match->icmp_type == frame->icmp_type) &&
	       (frame->tcp_flags & flags) == match->tcp_flags;
}

/**
 * t_mask - the set of keys of a filter as a number
 * @match: the keys
 *
 * The Ethertype behind one or two tags is a key of its own.
 *
 * Return: a number that two filters share when they use the same keys.
 */
static uint32_t t_mask(const struct oa_match *match)
{
	int depth = match->eth_type ? match->vlans : 0;

	return (match->vlans >= 0) | (depth > 0) << 1 | (depth > 1) << 2 |
	       !!match->eth_type << 3 |
	       !!match->ppp_proto << 4 | !!match->ip_proto << 5 |
	       !!match->src_port << 6 | !!match->dst_port << 7 |
	       (match->icmp_type >= 0) << 8 |
	       (match->tcp_flags | match->tcp_flags_clear) << 16;
}

/**
 * t_prio_next - the next priority of an egress chain
 * @fs: the filters
 * @chain: the chain
 * @after: the priority before, 0 for the first
 *
 * Return: the priority, 0 when the chain ends.
 */
static uint32_t t_prio_next(const struct tc_filters *fs, uint8_t chain,
			    uint32_t after)
{
	uint32_t next = 0;
	unsigned int i;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		if (filter->dir != OA_EGRESS || filter->chain != chain ||
		    filter->prio <= after)
			continue;
		if (!next || filter->prio < next)
			next = filter->prio;
	}
	return next;
}

/**
 * t_prio_walk - look a frame up at one priority as cls_flower does
 * @fs: the filters
 * @chain: the chain
 * @prio: the priority
 * @frame: the frame
 * @lookups: the lookups so far, one per set of keys, counted up
 *
 * Return: the filter that takes the frame, or NULL.
 */
static const struct oa_filter *t_prio_walk(const struct tc_filters *fs,
					   uint8_t chain, uint32_t prio,
					   const struct t_frame *frame,
					   unsigned int *lookups)
{
	const struct oa_filter *hit = NULL;
	uint32_t masks[16], mask;
	unsigned int i, j, n = 0;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		if (filter->dir != OA_EGRESS || filter->chain != chain ||
		    filter->prio != prio)
			continue;
		mask = t_mask(&filter->match);
		for (j = 0; j < n && masks[j] != mask; j++)
			;
		if (j == n && !hit && n < ARRAY_SIZE(masks))
			masks[n++] = mask;
		if (!hit && t_filter_hit(&filter->match, frame))
			hit = filter;
	}
	*lookups += n;
	return hit;
}

/**
 * t_control_walk - run a frame through the control chains
 * @fs: the filters
 * @frame: the frame
 * @lookups: the lookups the frame takes
 *
 * Return: the skb priority the frame gets, -1 when it keeps its own.
 */
static int t_control_walk(const struct tc_filters *fs,
			  const struct t_frame *frame, unsigned int *lookups)
{
	uint8_t chain = TC_CHAIN_CONTROL;
	uint32_t prio = 0;

	*lookups = 0;
	while ((prio = t_prio_next(fs, chain, prio))) {
		const struct oa_filter *hit =
			t_prio_walk(fs, chain, prio, frame, lookups);

		if (!hit)
			continue;
		if (hit->control != OA_CTL_GOTO_CHAIN)
			return hit->priority;
		chain = hit->goto_chain;
		prio = 0;
	}
	return -1;
}

/**
 * t_control_wanted - the priority the list of control frames asks for
 * @frame: the frame
 * @vlans_min: the fewest tags of a control frame
 *
 * Each entry of control_wants stands for one filter per number of tags.
 *
 * Return: TC_CONTROL_PRIORITY for a control frame, else -1.
 */
static int t_control_wanted(const struct t_frame *frame, int vlans_min)
{
	unsigned int i;

	if (frame->vlans < vlans_min || frame->vlans > 2)
		return -1;
	for (i = 0; i < ARRAY_SIZE(control_wants); i++) {
		const struct control_want *want = &control_wants[i];
		const struct oa_match match = {
			.vlans = frame->vlans,
			.eth_type = want->eth_type,
			.ppp_proto = want->ppp_proto,
			.ip_proto = want->ip_proto,
			.src_port = want->src_port,
			.dst_port = want->dst_port,
			.icmp_type = want->icmp_type,
			.tcp_flags = want->tcp_flags,
			.tcp_flags_clear = want->tcp_flags_clear,
		};

		if (t_filter_hit(&match, frame))
			return TC_CONTROL_PRIORITY;
	}
	return -1;
}

/**
 * t_control_same - a frame gets the priority the list asks for
 * @fs: the filters
 * @frame: the frame
 * @vlans_min: the fewest tags of a control frame
 *
 * Return: true when it does.
 */
static bool t_control_same(const struct tc_filters *fs,
			   const struct t_frame *frame, int vlans_min)
{
	unsigned int lookups;
	int got = t_control_walk(fs, frame, &lookups);
	int want = t_control_wanted(frame, vlans_min);

	if (got == want)
		return true;
	fprintf(stderr,
		"control: %d tags %#x ppp %#x ip %u ports %u %u icmp %u flags %#x: %d, not %d\n",
		frame->vlans, frame->eth_type, frame->ppp_proto,
		frame->ip_proto, frame->src_port, frame->dst_port,
		frame->icmp_type, frame->tcp_flags, got, want);
	return false;
}

/**
 * t_control_ip_check - the IP frames of one Ethertype and number of tags
 * @fs: the filters
 * @base: the frame without its IP fields
 * @vlans_min: the fewest tags of a control frame
 *
 * Return: the number of frames with a wrong priority.
 */
static unsigned int t_control_ip_check(const struct tc_filters *fs,
				       const struct t_frame *base,
				       int vlans_min)
{
	static const uint16_t ports[] = {
		0, 52, 53, 54, 66, 67, 68, 69, 443, 545, 546, 547, 548, 40000,
	};
	unsigned int i, bad = 0;

	for (i = 0; i < 256; i++) {
		struct t_frame frame = *base;

		frame.ip_proto = i;
		bad += !t_control_same(fs, &frame, vlans_min);
		frame.ip_proto = IP_PROTO_TCP;
		frame.src_port = 443;
		frame.dst_port = 53;
		frame.tcp_flags = i;
		bad += !t_control_same(fs, &frame, vlans_min);
		frame = *base;
		frame.ip_proto = IP_PROTO_ICMP;
		frame.icmp_type = i;
		bad += !t_control_same(fs, &frame, vlans_min);
		frame.ip_proto = IP_PROTO_ICMPV6;
		bad += !t_control_same(fs, &frame, vlans_min);
	}
	for (i = 0; i < ARRAY_SIZE(ports) * ARRAY_SIZE(ports); i++) {
		struct t_frame frame = *base;

		frame.ip_proto = IP_PROTO_UDP;
		frame.src_port = ports[i / ARRAY_SIZE(ports)];
		frame.dst_port = ports[i % ARRAY_SIZE(ports)];
		bad += !t_control_same(fs, &frame, vlans_min);
	}
	return bad;
}

/**
 * t_control_check - every kind of frame gets the priority the list asks for
 * @fs: the filters
 * @vlans_min: the fewest tags of a control frame
 *
 * The frames have 0 to 3 tags and each Ethertype and PPP protocol of the
 * list, and one of each beside it. The IP frames go through every IP
 * protocol, every set of TCP flags, every ICMP type and the pairs of the
 * ports of the list and their neighbors.
 */
static void t_control_check(const struct tc_filters *fs, int vlans_min)
{
	static const uint16_t eth_types[] = {
		0x0800, 0x86dd, 0x0806, 0x8863, 0x88cc, 0x8864,
	};
	static const uint16_t ppp_protos[] = {
		0x0021, 0x0057, 0xc021, 0x8021, 0x8057, 0xc223, 0xc057, 0xc023,
	};
	const unsigned int kinds =
		ARRAY_SIZE(eth_types) + ARRAY_SIZE(ppp_protos) - 1;
	unsigned int i, bad = 0;

	for (i = 0; i < 4 * kinds; i++) {
		unsigned int kind = i % kinds;
		struct t_frame frame = { .vlans = i / kinds };
		uint16_t inner;

		if (kind < ARRAY_SIZE(eth_types) - 1) {
			frame.eth_type = eth_types[kind];
		} else {
			frame.eth_type = ETH_TYPE_PPPOE_SESS;
			frame.ppp_proto =
				ppp_protos[kind - ARRAY_SIZE(eth_types) + 1];
		}
		bad += !t_control_same(fs, &frame, vlans_min);
		inner = t_inner_type(frame.eth_type, frame.ppp_proto);
		if (inner == ETH_TYPE_IPV4 || inner == ETH_TYPE_IPV6)
			bad += t_control_ip_check(fs, &frame, vlans_min);
	}
	CHECK_EQ(bad, 0);
}

/**
 * t_control_entries_check - each entry of the list takes the control queue
 * @fs: the filters
 *
 * One frame per entry and number of tags; a frame of three tags keeps its
 * queue.
 */
static void t_control_entries_check(const struct tc_filters *fs)
{
	unsigned int i, lookups;

	for (i = 0; i < 4 * ARRAY_SIZE(control_wants); i++) {
		const struct control_want *want =
			&control_wants[i % ARRAY_SIZE(control_wants)];
		const struct t_frame frame = {
			.vlans = i / ARRAY_SIZE(control_wants),
			.eth_type = want->eth_type,
			.ppp_proto = want->ppp_proto,
			.ip_proto = want->ip_proto,
			.src_port = want->src_port,
			.dst_port = want->dst_port,
			.icmp_type = want->icmp_type < 0 ? 0 : want->icmp_type,
			.tcp_flags = want->tcp_flags,
		};

		CHECK_EQ(t_control_walk(fs, &frame, &lookups),
			 frame.vlans > 2 ? -1 : TC_CONTROL_PRIORITY);
	}
}

/**
 * t_control_cost_check - the lookups of a data frame in the control chains
 * @fs: the filters
 *
 * A TCP segment with ACK and PSH takes one lookup at any number of tags, in
 * a PPPoE session and outside one; a UDP frame takes five.
 */
static void t_control_cost_check(const struct tc_filters *fs)
{
	unsigned int i, lookups;

	for (i = 0; i < 4 * ARRAY_SIZE(t_ip_types); i++) {
		struct t_frame frame = {
			.vlans = i / ARRAY_SIZE(t_ip_types),
			.eth_type = t_ip_types[i % ARRAY_SIZE(t_ip_types)][0],
			.ppp_proto = t_ip_types[i % ARRAY_SIZE(t_ip_types)][1],
			.ip_proto = IP_PROTO_TCP,
			.src_port = 40000,
			.dst_port = 443,
			.tcp_flags = 0x18,
		};

		CHECK_EQ(t_control_walk(fs, &frame, &lookups), -1);
		CHECK_EQ(lookups, 1);
		if (frame.vlans > 2)
			continue;
		frame.ip_proto = IP_PROTO_UDP;
		frame.tcp_flags = 0;
		CHECK_EQ(t_control_walk(fs, &frame, &lookups), -1);
		CHECK_EQ(lookups, 5);
	}
}

/**
 * t_control_chain - whether a chain belongs to the control frames
 * @chain: the chain
 *
 * Return: true for the four chains of the control frames.
 */
static bool t_control_chain(uint8_t chain)
{
	return chain == TC_CHAIN_CONTROL || chain == TC_CHAIN_CONTROL_TYPE ||
	       chain == TC_CHAIN_CONTROL_UDP || chain == TC_CHAIN_CONTROL_DNS6;
}

/**
 * control_filters - the control frame filters of a filter set
 * @fs: the filter set
 *
 * A filter outside the control chains must not set the control queue; one
 * inside them neither polices nor changes nor mirrors the frame.
 *
 * Return: the number of egress filters in the control chains.
 */
static unsigned int control_filters(const struct tc_filters *fs)
{
	unsigned int i, n = 0;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		if (filter->dir != OA_EGRESS)
			continue;
		if (!t_control_chain(filter->chain)) {
			CHECK(filter->priority != TC_CONTROL_PRIORITY);
			continue;
		}
		CHECK(!filter->police_set);
		CHECK_EQ(filter->n_vlan_ops, 0);
		CHECK_EQ(filter->mirred, OA_MIRRED_NONE);
		n++;
	}
	return n;
}

/**
 * test_control_frames - control frames go to a high priority queue
 *
 * The VEIP service gives each control frame with 0, 1 or 2 tags priority 7
 * and leaves every other frame alone. The SFU bridge gets no control
 * filters; the VEIP bridge with a flood GEM port gets all of them. The
 * control frames take their queue in chains of their own that the frames
 * reach only after the policer of their GEM port, so no filter of the queue
 * chain sets their queue.
 */
static void test_control_frames(void)
{
	struct tc_filters fs;
	struct desired des;

	CHECK_EQ(ARRAY_SIZE(control_wants), 42);
	CHECK(TC_PRIO_MCAST < TC_PRIO_CONTROL);
	CHECK(TC_PRIO_CONTROL + 1 < TC_PRIO_RULES);

	mib_fill(SCHED_POLICY_STRICT);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK_EQ(fs.dropped, 0);
	CHECK_EQ(control_filters(&fs), T_CONTROL_FILTERS);
	t_control_entries_check(&fs);
	t_control_check(&fs, 0);
	t_control_cost_check(&fs);
	mib_clear(fx_mib);

	sfu_fill();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK_EQ(des.n_maps, 0);
	CHECK_EQ(control_filters(&fs), 0);
	mib_clear(fx_mib);

	veip_mcast_fill(1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK_EQ(control_filters(&fs), T_CONTROL_FILTERS);
	t_control_check(&fs, 0);
	mib_clear(fx_mib);
}

/**
 * test_color_marking - drop precedence color marking is counted only
 *
 * Color marking on the priority queues of a GEM port is counted as
 * unsupported; the filters stay the same. A queue whose related port names
 * no T-CONT of the MIB is not counted.
 */
static void test_color_marking(void)
{
	uint8_t related[4] = { 0x80, 0x05, 0, 0 };
	struct mib_inst *queue;
	struct desired des;

	mib_fill(SCHED_POLICY_STRICT);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.colors_unsupported, 0);
	tcrules_compile(&des, &color_before);

	attr(mib_inst_find(fx_mib, ME_CLASS_PRIORITY_QUEUE, 0x800c), 16, 2);
	attr(mib_inst_find(fx_mib, ME_CLASS_PRIORITY_QUEUE, 0x8008), 16, 4);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.colors_unsupported, 2);
	CHECK_EQ(des.gems[0].hwq, 2);
	tcrules_compile(&des, &color_after);
	CHECK_EQ(color_after.n, color_before.n);
	CHECK_MEM(color_after.f, color_before.f, sizeof(color_before.f));
	mib_clear(fx_mib);

	sfu_fill();
	queue = inst(ME_CLASS_PRIORITY_QUEUE, 0x8010);
	mib_attr_set(queue, 6, related);
	attr(queue, 16, 2);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.colors_unsupported, 0);
	mib_clear(fx_mib);
}

/**
 * test_row_decode - one row of the received frame tagging table
 */
static void test_row_decode(void)
{
	struct model_vlan_rule rule;
	uint8_t row[16];

	omci_set_u32(row, 0xf8000000u);
	omci_set_u32(row + 4, 0xe8000000u | 0x00000004u);
	omci_set_u32(row + 8, 0x40000000u | 0x000f0000u);
	omci_set_u32(row + 12, 0x00030000u | (7 << 3) | 4);
	model_vlan_rule_decode(row, &rule);
	CHECK_EQ(rule.f_outer_prio, 15);
	CHECK_EQ(rule.f_outer_vid, 4096);
	CHECK_EQ(rule.f_inner_prio, 14);
	CHECK_EQ(rule.f_inner_vid, 4096);
	CHECK_EQ(rule.f_ethertype, 4);
	CHECK_EQ(rule.t_remove, 1);
	CHECK_EQ(rule.t_outer_prio, 15);
	CHECK_EQ(rule.t_inner_prio, 3);
	CHECK_EQ(rule.t_inner_vid, 7);
	CHECK_EQ(rule.t_inner_tpid, 4);
}

/**
 * test_sfu - the SFU bridge
 *
 * The bridge holds the UNI and the GEM port; the GEM port has a network
 * device of its own. The PON data interface has no queue filter at
 * priority 1. The UNI device tags and filters by VID 100; the GEM device
 * polices downstream with the downstream traffic descriptor.
 */
static void test_sfu(void)
{
	struct desired des;
	struct tc_filters fs;
	const struct tc_filters *uni, *gem;
	const struct oa_filter *filter;

	sfu_fill();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);

	CHECK_EQ(des.n_bridges, 1);
	CHECK(des.bridges[0].sfu);
	CHECK(!strcmp(des.bridges[0].device, "br-sfu1"));
	CHECK_EQ(des.bridges[0].n_ports, 2);
	CHECK_EQ(des.bridges[0].ports[0].kind, PORT_UNI);
	CHECK(!strcmp(des.bridges[0].ports[0].device, "lan1"));
	CHECK(des.bridges[0].ports[0].filter.present);
	CHECK(des.bridges[0].ports[0].vlan.present);
	CHECK_EQ(des.bridges[0].ports[1].kind, PORT_GEM);
	CHECK_EQ(des.bridges[0].ports[1].n_gems, 1);
	CHECK_EQ(des.n_gems, 1);
	CHECK(des.gems[0].netdev);
	CHECK(!strcmp(des.gems[0].ifname, "gem3000"));
	CHECK_EQ(des.n_maps, 0);
	CHECK(!des.uni_vlan.present);

	tcrules_compile(&des, &fs);
	CHECK(!filter_at(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 1));

	tcrules_devices_compile(&des, &plan);
	CHECK_EQ(plan.n, 2);
	CHECK(!strcmp(plan.dev[0]->name, "lan1"));
	CHECK(!strcmp(plan.dev[1]->name, "gem3000"));
	uni = &plan.dev[0]->filters;
	gem = &plan.dev[1]->filters;
	CHECK_EQ(uni->unsupported, 0);

	filter = filter_at(uni, OA_INGRESS, TC_CHAIN_STEP1, TC_PRIO_RULES);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.vlans, 0);
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_PUSH);
		CHECK_EQ(filter->vlan_ops[0].vid, 100);
		CHECK_EQ(filter->control, OA_CTL_GOTO_CHAIN);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP2);
	}
	filter = filter_at(uni, OA_INGRESS, TC_CHAIN_STEP2, 1);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->control, OA_CTL_DROP);
	filter = filter_at(uni, OA_INGRESS, TC_CHAIN_STEP2, 2);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.tagged, -1);
		CHECK_EQ(filter->match.vlans, 1);
		CHECK_EQ(filter->match.outer_tpid, 0);
		CHECK_EQ(filter->match.outer_vid, 100);
		CHECK_EQ(filter->control, OA_CTL_PASS);
	}
	CHECK(filter_find(uni, OA_INGRESS, TC_CHAIN_STEP2, 2, 100, -1));
	filter = filter_at(uni, OA_INGRESS, TC_CHAIN_STEP2, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->control, OA_CTL_DROP);
	filter = filter_at(uni, OA_EGRESS, TC_CHAIN_STEP1, 2);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->control, OA_CTL_GOTO_CHAIN);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP2);
	}
	filter = filter_at(uni, OA_EGRESS, TC_CHAIN_STEP2, TC_PRIO_DS_RULES);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.outer_vid, 100);
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_POP);
	}

	filter = filter_at(gem, OA_EGRESS, TC_CHAIN_STEP1, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP2);
	filter = filter_at(gem, OA_EGRESS, TC_CHAIN_STEP2, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP3);
	filter = filter_at(gem, OA_EGRESS, TC_CHAIN_STEP3, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->control, OA_CTL_PASS);
	filter = filter_at(gem, OA_INGRESS, TC_CHAIN_STEP1, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter) {
		CHECK(!filter->police_set);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP2);
	}
	filter = filter_at(gem, OA_INGRESS, TC_CHAIN_STEP2, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter) {
		CHECK(!filter->police_set);
		CHECK_EQ(filter->control, OA_CTL_GOTO_CHAIN);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP3);
	}
	filter = filter_at(gem, OA_INGRESS, TC_CHAIN_STEP3, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter) {
		CHECK(filter->police_set);
		CHECK_EQ(filter->police.cir, 500000);
		CHECK_EQ(filter->control, OA_CTL_PASS);
	}
	mib_clear(fx_mib);
}

/**
 * vid_filter_add - a VLAN tagging filter for one VID
 * @port_me: the bridge port the filter belongs to
 * @vid: the VID
 *
 * The filter has forward operation 0x10. A filter the port has already
 * takes these values.
 */
static void vid_filter_add(uint16_t port_me, uint16_t vid)
{
	struct mib_inst *vf = mib_inst_find(fx_mib, ME_CLASS_VLAN_FILTER,
					    port_me);
	uint8_t list[24] = { 0 };

	if (!vf)
		vf = inst(ME_CLASS_VLAN_FILTER, port_me);
	omci_set_u16(list, vid);
	mib_attr_set(vf, 1, list);
	attr(vf, 2, 0x10);
	attr(vf, 3, 1);
}

static bool path_complete(void)
{
	static struct desired des;

	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	return model_path_complete(&des);
}

static void test_path_complete(void)
{
	struct mib_inst *gem, *tcont;

	iphost_fill(false);
	gem = mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 3);
	tcont = mib_inst_find(fx_mib, ME_CLASS_TCONT, 0x8002);
	CHECK(path_complete());

	attr(gem, 3, GEM_DIR_DOWNSTREAM);
	CHECK(!path_complete());
	attr(gem, 3, GEM_DIR_BIDIR);
	attr(tcont, 1, TCONT_ALLOC_UNASSIGNED);
	CHECK(!path_complete());
	attr(tcont, 1, 1283);
	CHECK(path_complete());
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      0x0202));
	CHECK(!path_complete());
	mib_clear(fx_mib);
}

/**
 * test_iphost - the IP host service
 *
 * An IP host on a bridge without a UNI gets the GEM network device with the
 * MAC address of the IP host. Its filters tag untagged frames with VID 7 on
 * egress and remove the tag on ingress. A VLAN tagging filter on the GEM
 * port adds a VID check. With a UNI on the bridge the IP host runs on the
 * bridge device instead.
 */
static void test_iphost(void)
{
	static const uint8_t mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x03 };
	const struct model_bridge *bridge;
	const struct tc_filters *fs;
	const struct oa_filter *filter;
	struct desired des;

	iphost_fill(false);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);

	CHECK_EQ(des.n_bridges, 1);
	bridge = &des.bridges[0];
	CHECK(bridge->sfu);
	CHECK(!bridge->bridged);
	CHECK(bridge->iphost_set);
	CHECK(bridge->iphost.enabled);
	CHECK(bridge->iphost.dhcp);
	CHECK(!strcmp(bridge->iphost.device, "iphost0"));
	CHECK(bridge->ports[0].vlan.present);
	CHECK_EQ(des.n_gems, 1);
	CHECK(des.gems[0].netdev);
	CHECK(!strcmp(des.gems[0].ifname, "iphost0"));
	CHECK(des.gems[0].mac_set);
	CHECK(!memcmp(des.gems[0].mac, mac, 6));

	tcrules_devices_compile(&des, &plan);
	CHECK_EQ(plan.n, 1);
	CHECK(!strcmp(plan.dev[0]->name, "iphost0"));
	fs = &plan.dev[0]->filters;
	CHECK_EQ(fs->unsupported, 0);

	filter = filter_at(fs, OA_EGRESS, TC_CHAIN_STEP1, TC_PRIO_RULES);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.vlans, 0);
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_PUSH);
		CHECK_EQ(filter->vlan_ops[0].vid, 7);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP2);
	}
	filter = filter_at(fs, OA_EGRESS, TC_CHAIN_STEP2, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP3);
	filter = filter_at(fs, OA_EGRESS, TC_CHAIN_STEP3, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP4);
	filter = filter_at(fs, OA_EGRESS, TC_CHAIN_STEP4, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP5);
	filter = filter_at(fs, OA_EGRESS, TC_CHAIN_STEP5, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->control, OA_CTL_PASS);
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_STEP1, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP2);
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_STEP3, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP4);
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_STEP4, TC_PRIO_DS_RULES);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.outer_vid, 7);
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_POP);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP5);
	}
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_STEP4, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP5);
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_STEP5, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter) {
		CHECK(filter->police_set);
		CHECK_EQ(filter->police.cir, 250000);
		CHECK_EQ(filter->control, OA_CTL_PASS);
	}
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_STEP1, TC_PRIO_CATCH_ALL);
	CHECK(filter && !filter->police_set);
	mib_clear(fx_mib);

	iphost_fill(false);
	vid_filter_add(0x0202, 7);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_devices_compile(&des, &plan);
	fs = &plan.dev[0]->filters;
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_STEP1, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_STEP2);
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_STEP2, 2);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.outer_vid, 7);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP3);
	}
	mib_clear(fx_mib);

	iphost_fill(true);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	bridge = &des.bridges[0];
	CHECK(bridge->bridged);
	CHECK(!strcmp(bridge->iphost.device, "br-sfu2"));
	CHECK(!strcmp(des.gems[0].ifname, "gem2309"));
	CHECK(!des.gems[0].mac_set);
	tcrules_devices_compile(&des, &plan);
	fs = t_device("br-sfu2");
	CHECK(fs);
	filter = fs ? filter_at(fs, OA_EGRESS, TC_CHAIN_STEP1, TC_PRIO_RULES) :
		      NULL;
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.vlans, 0);
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_PUSH);
		CHECK_EQ(filter->vlan_ops[0].vid, 7);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP2);
	}
	filter = fs ? filter_find(fs, OA_INGRESS, TC_CHAIN_STEP2, 1, 7, 0) :
		      NULL;
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_POP);
	}
	mib_clear(fx_mib);
}

/**
 * port_of - a port of a bridge of the model
 * @bridge: the bridge
 * @me_id: the managed entity instance of the bridge port
 *
 * Return: the port, or NULL.
 */
static const struct model_bridge_port *
port_of(const struct model_bridge *bridge, uint16_t me_id)
{
	unsigned int i;

	for (i = 0; i < bridge->n_ports; i++)
		if (bridge->ports[i].me_id == me_id)
			return &bridge->ports[i];
	return NULL;
}

/**
 * t_mcast_ds_filter - the first downstream multicast tag filter of a depth
 * @fs: the filters of the UNI device
 * @vlans: the number of tags
 *
 * Return: the filter at egress chain 1, priority TC_PRIO_MCAST, or NULL.
 */
static const struct oa_filter *t_mcast_ds_filter(const struct tc_filters *fs,
						 int vlans)
{
	unsigned int i;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		if (filter->dir == OA_EGRESS &&
		    filter->chain == TC_CHAIN_STEP2 &&
		    filter->prio == TC_PRIO_MCAST &&
		    filter->match.vlans == vlans)
			return filter;
	}
	return NULL;
}

/**
 * test_mcast - the multicast service of the SFU bridge
 *
 * The multicast operations profile sets the IGMP version, the counts and
 * the intervals of the bridge; the subscriber config sets the group limit
 * of the UNI port. The UNI device rewrites multicast downstream of one tag
 * and of two, with an outer tag of any TPID, with the downstream TCI. The
 * SFU bridge without a profile runs IGMPv2.
 */
static void test_mcast(void)
{
	static const uint8_t v4_mac[6] = { 0x01, 0x00, 0x5e, 0, 0, 0 };
	const struct model_bridge_port *port;
	const struct model_bridge *bridge;
	const struct tc_filters *uni;
	const struct oa_filter *filter;
	struct desired des;
	int vlans;

	mcast_fill();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_bridges, 1);
	bridge = &des.bridges[0];
	CHECK(bridge->bridged);
	CHECK_EQ(bridge->mcast.igmp_version, 3);
	CHECK_EQ(bridge->mcast.last_member_count, 3);
	CHECK_EQ(bridge->mcast.query_interval, 6000);
	CHECK_EQ(bridge->mcast.query_response_interval, 500);
	CHECK_EQ(bridge->mcast.last_member_interval, 200);
	CHECK_EQ(bridge->mcast.membership_interval, 18500);
	CHECK_EQ(bridge->mcast_unsupported, 0);

	port = port_of(bridge, 0x0101);
	CHECK(port);
	if (port) {
		CHECK(port->brport.fast_leave);
		CHECK_EQ(port->brport.mcast_max_groups, 8);
		CHECK_EQ(port->brport.mcast_router, BRPORT_ROUTER_LEARN);
		CHECK(!port->brport.isolated);
		CHECK_EQ(port->mcast.ds_control, MCAST_DS_REPLACE);
	}
	port = port_of(bridge, 0x0102);
	CHECK(port &&
	      port->brport.mcast_router == BRPORT_ROUTER_PERMANENT);
	CHECK(port && port->brport.isolated);
	port = port_of(bridge, 0x0103);
	CHECK(port);
	if (port) {
		CHECK_EQ(port->kind, PORT_MCAST);
		CHECK(!port->brport.learning);
		CHECK(!port->brport.mcast_flood);
		CHECK(!port->brport.bcast_flood);
		CHECK_EQ(port->brport.mcast_router, BRPORT_ROUTER_DISABLED);
		CHECK(port->brport.isolated);
	}
	CHECK(model_gem_find(&des, 4000) &&
	      model_gem_find(&des, 4000)->netdev);

	tcrules_devices_compile(&des, &plan);
	CHECK_EQ(plan.n, 3);
	uni = &plan.dev[0]->filters;
	CHECK(!strcmp(plan.dev[0]->name, "lan1"));

	for (vlans = 1; vlans <= 2; vlans++) {
		filter = t_mcast_ds_filter(uni, vlans);
		CHECK(filter);
		if (!filter)
			continue;
		CHECK_MEM(filter->match.dst, v4_mac, 6);
		CHECK_EQ(filter->match.tagged, -1);
		CHECK_EQ(filter->match.outer_tpid, 0);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_MODIFY);
		CHECK_EQ(filter->vlan_ops[0].vid, 400);
		CHECK_EQ(filter->vlan_ops[0].pbit, 4);
		CHECK_EQ(filter->control, OA_CTL_PASS);
	}
	filter = filter_at(uni, OA_EGRESS, TC_CHAIN_STEP2, TC_PRIO_MCAST + 1);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->n_vlan_ops, 0);
		CHECK_EQ(filter->control, OA_CTL_PASS);
	}
	CHECK(filter_at(uni, OA_EGRESS, TC_CHAIN_STEP2,
			TC_PRIO_MCAST + 3));
	mib_clear(fx_mib);

	sfu_fill();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	bridge = &des.bridges[0];
	CHECK_EQ(bridge->mcast.igmp_version, MCAST_IGMP_V2);
	CHECK_EQ(bridge->mcast.membership_interval, 26000);
	CHECK_EQ(bridge->mcast_unsupported, 0);
	tcrules_devices_compile(&des, &plan);
	CHECK(!filter_at(&plan.dev[0]->filters, OA_INGRESS, TC_CHAIN_STEP1,
			 TC_PRIO_MCAST));
	mib_clear(fx_mib);
}

/**
 * maps_of - the maps to one GEM port
 * @des: the desired state
 * @gem_id: the GEM port ID
 *
 * Return: the number of maps whose target is the GEM port.
 */
static unsigned int maps_of(const struct desired *des, uint32_t gem_id)
{
	unsigned int i, n = 0;

	for (i = 0; i < des->n_maps; i++)
		n += des->maps[i].gem_id == gem_id;
	return n;
}

/**
 * test_veip_flood - a flood GEM port of the VEIP bridge
 *
 * A GEM port whose VLAN tagging filter has forward operation 1 gets a
 * network device and no map. The PON data interface mirrors multicast to
 * it; it redirects what it receives to the PON data interface. With
 * forward operation 0 the GEM port is a second port with steering rules,
 * which its own network device serves.
 */
static void test_veip_flood(void)
{
	static const uint8_t group[6] = { 0x01 };
	const struct model_gem *data, *igmp, *mcast;
	const struct tc_filters *fs;
	const struct oa_filter *filter;
	struct tc_filters pon;
	struct desired des;
	unsigned int i, redirects = 0;

	veip_mcast_fill(1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	data = model_gem_find(&des, 2306);
	igmp = model_gem_find(&des, 2310);
	mcast = model_gem_find(&des, 4095);
	CHECK(data && igmp && mcast);
	if (!data || !igmp || !mcast)
		return;
	CHECK(!data->netdev);
	CHECK(igmp->flood);
	CHECK(igmp->netdev);
	CHECK(!strcmp(igmp->ifname, "gem2310"));
	CHECK(mcast->netdev && mcast->veip_mcast);
	CHECK(maps_of(&des, 2306) > 0);
	CHECK_EQ(maps_of(&des, 2310), 0);

	tcrules_compile(&des, &pon);
	filter = filter_at(&pon, OA_EGRESS, TC_CHAIN_QUEUE, TC_PRIO_MCAST);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->mirred, OA_MIRRED_EGRESS_MIRROR);
		CHECK(!strcmp(filter->mirred_dev, "gem2310"));
		CHECK_MEM(filter->match.dst, group, 6);
		CHECK_MEM(filter->match.dst_mask, group, 6);
		CHECK_EQ(filter->control, OA_CTL_CONTINUE);
	}

	tcrules_devices_compile(&des, &plan);
	CHECK_EQ(plan.n, 2);
	CHECK(!strcmp(plan.dev[0]->name, "gem2310"));
	fs = &plan.dev[0]->filters;
	for (i = 0; i < fs->n; i++) {
		if (fs->f[i].dir != OA_INGRESS ||
		    fs->f[i].control != OA_CTL_PASS)
			continue;
		CHECK_EQ(fs->f[i].mirred, OA_MIRRED_INGRESS_REDIRECT);
		CHECK(!strcmp(fs->f[i].mirred_dev, "pon0"));
		redirects++;
	}
	CHECK(redirects > 0);
	mib_clear(fx_mib);

	veip_mcast_fill(0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	igmp = model_gem_find(&des, 2310);
	CHECK(igmp && !igmp->flood && igmp->netdev && igmp->steered);
	CHECK(maps_of(&des, 2310) > 0);
	tcrules_compile(&des, &pon);
	CHECK(!filter_at(&pon, OA_EGRESS, TC_CHAIN_QUEUE,
			 TC_PRIO_MCAST));
	mib_clear(fx_mib);
}

static void test_veip_mcast(void)
{
	const struct oa_filter *filter;
	const struct tc_filters *fs;
	struct tc_filters alone;
	struct mib_inst *me;
	struct desired des;
	unsigned int i;

	veip_mcast_fill(1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!model_gem_find(&des, 4095)->no_offload);
	tcrules_devices_compile(&des, &plan);
	fs = t_device("gem4095");
	CHECK(fs && fs->n == 1);
	filter = filter_at(fs, OA_INGRESS, 0, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->mirred == OA_MIRRED_INGRESS_REDIRECT &&
	      !strcmp(filter->mirred_dev, "pon0"));
	mib_clear(fx_mib);

	mcast_fill();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_devices_compile(&des, &plan);
	alone = *t_device("gem4000");
	inst(ME_CLASS_VEIP, 0x0201);
	inst(ME_CLASS_BRIDGE, 512);
	me = inst(ME_CLASS_BRIDGE_PORT, 513);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 512);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_VEIP);
	attr(me, BRIDGE_PORT_TP_POINTER, 0x0201);
	me = inst(ME_CLASS_BRIDGE_PORT, 515);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 512);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_MCAST_IWTP);
	attr(me, BRIDGE_PORT_TP_POINTER, 4);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(model_gem_find(&des, 4000)->bridge_me, 1);
	tcrules_devices_compile(&des, &plan);
	fs = t_device("gem4000");
	CHECK(fs && fs->n == alone.n + 1);
	filter = filter_at(fs, OA_INGRESS, 0, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->mirred == OA_MIRRED_INGRESS_MIRROR &&
	      !strcmp(filter->mirred_dev, "pon0") &&
	      filter->control == OA_CTL_GOTO_CHAIN &&
	      filter->goto_chain == TC_CHAIN_BRIDGED);
	for (i = 0; fs && i < alone.n; i++) {
		if (alone.f[i].dir == OA_INGRESS && !alone.f[i].chain)
			alone.f[i].chain = TC_CHAIN_BRIDGED;
		CHECK(tcrules_filter_same(&fs->f[i], &alone.f[i]));
	}
	mib_clear(fx_mib);
}

static void veip_port_mapper_set(uint16_t port_me, uint16_t iwtp)
{
	struct mib_inst *port = mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      port_me);
	struct mib_inst *mapper = inst(ME_CLASS_MAPPER, port_me);
	unsigned int pbit;

	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_IWTP, iwtp), 2,
	     IWTP_OPTION_MAPPER);
	for (pbit = 0; pbit < MODEL_PBITS; pbit++)
		attr(mapper, 2 + pbit, iwtp);
	attr(mapper, 10, MAPPER_UNMARKED_DEFAULT_PBIT);
	attr(port, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_MAPPER);
	attr(port, BRIDGE_PORT_TP_POINTER, port_me);
}

/**
 * test_veip_flood_mapper - a flood GEM port behind an 802.1p mapper
 *
 * Each of the two GEM ports has a mapper that sends every P-bit to it. With
 * equal VLAN tagging filters the second one is a flood GEM port, no steering
 * rule names it, and the flows of the first one may be offloaded. With a VID
 * of its own it gets steering rules and a gem-mapper network device.
 */
static void test_veip_flood_mapper(void)
{
	const struct model_gem *data, *igmp;
	const struct oa_filter *filter;
	const struct tc_filters *fs;
	struct tc_filters pon;
	struct desired des;
	unsigned int i, pbit, redirects = 0;

	veip_mcast_fill(1);
	veip_port_mapper_set(2306, 1);
	veip_port_mapper_set(2310, 2);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G984, &des);
	data = model_gem_find(&des, 2306);
	igmp = model_gem_find(&des, 2310);
	CHECK(data && igmp);
	if (!data || !igmp)
		return;
	CHECK(!data->netdev && !data->no_offload);
	CHECK(igmp->flood && igmp->netdev && !igmp->mapper[0]);
	CHECK_EQ(des.n_mapdevs, 0);
	CHECK_EQ(maps_of(&des, 2310), 0);
	for (pbit = 0; pbit < MODEL_PBITS; pbit++)
		CHECK_EQ(des.veip_mapper.gem_of_pbit[pbit], 2306);

	tcrules_compile(&des, &pon);
	filter = filter_at(&pon, OA_EGRESS, TC_CHAIN_QUEUE, TC_PRIO_MCAST);
	CHECK(filter && filter->mirred == OA_MIRRED_EGRESS_MIRROR);
	CHECK(filter && !strcmp(filter->mirred_dev, "gem2310"));

	tcrules_devices_compile(&des, &plan);
	fs = t_device("gem2310");
	CHECK(fs);
	for (i = 0; fs && i < fs->n; i++) {
		if (fs->f[i].dir == OA_EGRESS)
			CHECK(!fs->f[i].mirred_dev[0]);
		else
			redirects += !strcmp(fs->f[i].mirred_dev, "pon0");
	}
	CHECK(redirects > 0);

	vid_filter_add(2310, 200);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G984, &des);
	CHECK_EQ(des.n_mapdevs, 1);
	CHECK(!model_gem_find(&des, 2310)->flood);
	CHECK(!model_gem_find(&des, 2306)->no_offload);
	CHECK_EQ(model_gem_find(&des, 2306)->flow_vid, 0);
	CHECK_EQ(model_gem_find(&des, 2310)->flow_vid, 200);
	mib_clear(fx_mib);
}

static void test_flood_mapper_vlan(void)
{
	struct mib_inst *me;
	struct desired des;
	unsigned int i;

	veip_mcast_fill(1);
	veip_port_mapper_set(2306, 1);
	veip_port_mapper_set(2310, 2);
	me = inst(ME_CLASS_EVTOCD, 0x0902);
	attr(me, 1, EVTOCD_ASSOC_MAPPER);
	attr(me, 3, 0x8100);
	attr(me, 7, 2310);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G984, &des);
	CHECK(model_gem_find(&des, 2310)->flood);
	CHECK_EQ(port_of(&des.bridges[0], 2310)->vlan.me_id, 0x0902);
	CHECK_EQ(des.n_scopes, 1);
	for (i = 0; i < des.n_maps; i++)
		CHECK_EQ(des.maps[i].gem_id, 2306);
	mib_clear(fx_mib);
}

/**
 * test_offload_mark - GEM ports under a tagging rule
 *
 * A forwarding engine never runs the filters that carry an extended VLAN
 * tagging operation. The operation of the fixture's VEIP service adds one
 * fixed tag, so every GEM port its classifier can reach takes that tag. With
 * a P-bit from the DSCP, every such port stays in software. Every other GEM
 * port has neither.
 */
static void test_offload_mark(void)
{
	struct mib_inst *evtocd;
	struct desired des;
	unsigned int i, j;

	mib_fill(SCHED_POLICY_STRICT);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);

	CHECK(des.uni_vlan.present);
	CHECK(des.n_maps > 0);
	for (i = 0; i < des.n_gems; i++) {
		bool mapped = false;

		for (j = 0; j < des.n_maps; j++)
			mapped |= des.maps[j].gem_id == des.gems[i].gem_id;
		CHECK_EQ(des.gems[i].push.set, mapped);
		CHECK(!des.gems[i].no_offload);
	}

	evtocd = mib_inst_find(fx_mib, ME_CLASS_EVTOCD, 0x0201);
	mib_rows_clear(evtocd, EVTOCD_ATTR_ROWS);
	vlan_row(evtocd, 15, 4096, 15, 4096, 0, 0, 0, 15, 0, 0,
		 EVTOCD_PRIO_FROM_DSCP, 100, EVTOCD_TPID_8100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	for (i = 0; i < des.n_gems; i++) {
		CHECK_EQ(des.gems[i].no_offload,
			 model_gem_mapped(&des, des.gems[i].gem_id));
		CHECK(!des.gems[i].push.set);
	}
	mib_clear(fx_mib);
}

static unsigned int t_maps_marked(const struct desired *des)
{
	unsigned int i, n = 0;

	for (i = 0; i < des->n_gems; i++)
		n += model_gem_mapped(des, des->gems[i].gem_id) &&
		     des->gems[i].no_offload;
	return n;
}

static void test_offload_mark_ports(void)
{
	struct desired des;

	veip_mcast_fill(1);
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      2310));
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(model_gem_mapped(&des, 2306));
	CHECK_EQ(t_maps_marked(&des), 0);

	veip_mapper_port_add();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_mapdevs, 1);
	CHECK_EQ(t_maps_marked(&des), 3);
	CHECK(model_gem_find(&des, 2306)->no_offload);
	CHECK(model_gem_find(&des, 2331)->no_offload);
	mib_clear(fx_mib);

	veip_mcast_fill(1);
	vid_filter_add(2310, 200);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_mapdevs, 0);
	CHECK(model_gem_find(&des, 2310)->steered);
	CHECK_EQ(t_maps_marked(&des), 0);
	CHECK_EQ(model_gem_find(&des, 2310)->flow_vid, 200);
	CHECK(!model_gem_find(&des, 4095)->no_offload);
	mib_clear(fx_mib);
}

static void t_mac_row(uint16_t port_me, uint8_t key, uint8_t flags,
		      uint8_t last);

static struct mib_inst *t_services_fill(uint8_t ds_mode)
{
	struct mib_inst *evtocd;

	veip_mcast_fill(1);
	veip_port_mapper_set(2306, 1);
	veip_port_mapper_set(2310, 2);
	vid_filter_add(2310, 60);
	evtocd = inst(ME_CLASS_EVTOCD, 0x0201);
	attr(evtocd, 1, EVTOCD_ASSOC_VEIP);
	attr(evtocd, 3, 0x8100);
	attr(evtocd, 4, 0x8100);
	attr(evtocd, 5, ds_mode);
	attr(evtocd, 7, 0x0201);
	return evtocd;
}

static void t_tag_row(struct mib_inst *evtocd, uint16_t vid, uint8_t pbit,
		      uint16_t new_vid)
{
	vlan_row(evtocd, 15, 4096, 8, vid, 0, 0, 1, 15, 0, 0, pbit, new_vid,
		 EVTOCD_TPID_8100);
}

static void t_service_expect(const struct desired *des, uint32_t gem_id,
			     bool no_offload, uint16_t flow_vid,
			     uint16_t push_vid, uint8_t push_pbit)
{
	const struct model_gem *gem = model_gem_find(des, gem_id);

	CHECK(gem);
	if (!gem)
		return;
	CHECK_EQ(gem->no_offload, no_offload);
	CHECK_EQ(gem->flow_vid, flow_vid);
	CHECK_EQ(gem->push.set, !!push_vid);
	CHECK_EQ(gem->push.vid, push_vid);
	CHECK_EQ(gem->push.pbit, push_pbit);
}

static void t_services_build(struct desired *des)
{
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G984, des);
	mib_clear(fx_mib);
}

/**
 * test_offload_services - the marks of two services on one VEIP
 *
 * GEM port 2306 carries the untagged frames and GEM port 2310, on its own
 * gem-mapper network device, those of VID 60.
 */
static void test_offload_services(void)
{
	struct mib_inst *evtocd;
	struct desired des;

	evtocd = t_services_fill(EVTOCD_DS_INVERSE);
	omci_table_defaults(evtocd);
	t_tag_row(evtocd, 60, 0, 60);
	t_services_build(&des);
	CHECK_EQ(des.n_mapdevs, 1);
	t_service_expect(&des, 2306, false, 0, 0, 0);
	t_service_expect(&des, 2310, false, 60, 0, 0);

	evtocd = t_services_fill(EVTOCD_DS_INVERSE);
	t_tag_row(evtocd, 60, EVTOCD_PRIO_COPY_INNER, 60);
	t_services_build(&des);
	t_service_expect(&des, 2310, false, 60, 0, 0);

	evtocd = t_services_fill(EVTOCD_DS_INVERSE);
	t_tag_row(evtocd, 60, 5, 60);
	t_services_build(&des);
	t_service_expect(&des, 2310, false, 60, 60, 5);

	evtocd = t_services_fill(EVTOCD_DS_VID);
	t_tag_row(evtocd, 70, 3, 60);
	t_services_build(&des);
	t_service_expect(&des, 2306, false, 0, 0, 0);
	t_service_expect(&des, 2310, false, 70, 60, 3);
}

/**
 * test_offload_services_refused - a service that stays in software alone
 *
 * The VID of its flows still goes to the kernel, which would otherwise send
 * them through the mapper of the data interface.
 */
static void test_offload_services_refused(void)
{
	struct mib_inst *evtocd;
	struct desired des;

	evtocd = t_services_fill(EVTOCD_DS_FORWARD);
	t_tag_row(evtocd, 70, 0, 60);
	t_tag_row(evtocd, 60, 0, 80);
	t_services_build(&des);
	t_service_expect(&des, 2306, false, 0, 0, 0);
	t_service_expect(&des, 2310, true, 70, 0, 0);

	evtocd = t_services_fill(EVTOCD_DS_INVERSE);
	t_tag_row(evtocd, 70, 0, 60);
	t_tag_row(evtocd, 80, 0, 60);
	t_tag_row(evtocd, 60, 0, 90);
	t_services_build(&des);
	t_service_expect(&des, 2310, false, 70, 60, 0);

	t_services_fill(EVTOCD_DS_INVERSE);
	t_mac_row(2310, 1, PORT_FILTER_ROW_FILTER, 0x07);
	t_services_build(&des);
	t_service_expect(&des, 2306, false, 0, 0, 0);
	t_service_expect(&des, 2310, true, 60, 0, 0);

	t_services_fill(EVTOCD_DS_INVERSE);
	attr(mib_inst_find(fx_mib, ME_CLASS_MAPPER, 2310), 2 + 4, 1);
	t_services_build(&des);
	CHECK(model_gem_find(&des, 2306)->no_offload);
	t_service_expect(&des, 2310, true, 60, 0, 0);

	t_services_fill(EVTOCD_DS_INVERSE);
	t_mac_row(513, 1, PORT_FILTER_ROW_FILTER, 0x07);
	t_services_build(&des);
	t_service_expect(&des, 2306, true, 0, 0, 0);
	t_service_expect(&des, 2310, true, 0, 0, 0);

	t_services_fill(EVTOCD_DS_INVERSE);
	vid_filter_add(513, 60);
	t_services_build(&des);
	t_service_expect(&des, 2306, true, 0, 0, 0);
	t_service_expect(&des, 2310, false, 60, 0, 0);

	evtocd = t_services_fill(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 8, 60, 0, EVTOCD_ETHERTYPE_IPV4, 1, 15, 0, 0,
		 4, 60, EVTOCD_TPID_8100);
	t_services_build(&des);
	t_service_expect(&des, 2306, true, 0, 0, 0);
	t_service_expect(&des, 2310, true, 0, 0, 0);
}

/**
 * test_offload_services_pon - the service with a VID has the data interface
 *
 * The untagged flows of the router leave by another network device then, and
 * the kernel cannot resolve them.
 */
static void test_offload_services_pon(void)
{
	struct desired des;
	uint8_t none[24] = { 0 };
	struct mib_inst *vf;

	t_services_fill(EVTOCD_DS_INVERSE);
	vid_filter_add(2306, 60);
	vf = mib_inst_find(fx_mib, ME_CLASS_VLAN_FILTER, 2310);
	mib_attr_set(vf, 1, none);
	attr(vf, 2, 1);
	attr(vf, 3, 0);
	t_services_build(&des);
	CHECK(model_pon_port(&des) && model_pon_port(&des)->me_id == 2306);
	t_service_expect(&des, 2306, false, 60, 0, 0);
	t_service_expect(&des, 2310, true, 0, 0, 0);
}

static void test_offload_mark_filter(void)
{
	struct desired des;

	veip_mcast_fill(1);
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      2310));
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(port_of(&des.bridges[0], 2306)->filter.present);
	CHECK(model_gem_mapped(&des, 2306));
	CHECK_EQ(t_maps_marked(&des), 0);

	vid_filter_add(2306, 200);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(model_gem_find(&des, 2306)->no_offload);
	CHECK(!model_gem_find(&des, 2310)->no_offload);
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_VLAN_FILTER,
					      2306));

	vid_filter_add(513, 200);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(model_gem_find(&des, 2306)->no_offload);
	mib_clear(fx_mib);

	sfu_fill();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!model_gem_find(&des, 3000)->no_offload);
	vid_filter_add(0x0102, 100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(model_gem_find(&des, 3000)->no_offload);
	mib_clear(fx_mib);
}

/**
 * test_mapper_downstream_gem - a downstream GEM port on a mapper
 *
 * ITU-T G.988 clause 9.2.3 direction 2 carries ANI to UNI traffic only, so
 * the classifier sends nothing upstream to it.
 */
static void test_mapper_downstream_gem(void)
{
	struct mib_inst *gem;
	struct desired des;

	mib_fill(SCHED_POLICY_STRICT);
	gem = mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 1);
	attr(gem, 3, GEM_DIR_DOWNSTREAM);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.gems[0].state, GEM_STATE_LIVE);
	CHECK_EQ(maps_of(&des, 2306), 0);
	mib_clear(fx_mib);
}

/**
 * t_dscp_map_fill - a DSCP to P-bit map by IP precedence
 * @map: the 24 bytes of ITU-T G.988 clause 9.3.10 attribute 11
 */
static void t_dscp_map_fill(uint8_t *map)
{
	unsigned int dscp, bit;

	memset(map, 0, 24);
	for (dscp = 0; dscp < 64; dscp++) {
		for (bit = 0; bit < 3; bit++) {
			unsigned int pos = dscp * 3 + bit;

			if ((dscp >> 3) & (4 >> bit))
				map[pos / 8] |= 0x80 >> (pos % 8);
		}
	}
}

/**
 * t_drop_find - the drop filter of chain 2 that matches a P-bit or a DSCP
 * @fs: the filters of the PON data interface
 * @vlans: the number of tags
 * @pbit: the P-bit, or -1
 * @dscp: the DSCP, or -1
 *
 * Return: the filter, or NULL.
 */
static const struct oa_filter *t_drop_find(const struct tc_filters *fs,
					   int vlans, int pbit, int dscp)
{
	unsigned int i;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		if (filter->dir != OA_EGRESS ||
		    filter->chain != TC_CHAIN_QUEUE ||
		    filter->control != OA_CTL_DROP ||
		    filter->match.vlans != vlans ||
		    filter->match.outer_pbit != pbit ||
		    filter->match.dscp != dscp)
			continue;
		return filter;
	}
	return NULL;
}

/**
 * test_mapper_null_pointer - a mapper P-bit without a GEM port
 *
 * ITU-T G.988 clause 9.3.10: "The null pointer 0xFFFF specifies that frames
 * with the associated priority are to be discarded." The discard covers the
 * tagged frames of that P-bit and the untagged frames whose DSCP maps to
 * it; it sits ahead of the queue rules. A GEM port that is not live yet
 * gets no discard.
 */
static void test_mapper_null_pointer(void)
{
	const struct oa_filter *drop, *map;
	struct mib_inst *mapper;
	struct tc_filters fs;
	uint8_t dscp_map[24];
	struct desired des;
	unsigned int i;

	mib_fill(SCHED_POLICY_STRICT);
	mapper = mib_inst_find(fx_mib, ME_CLASS_MAPPER, 1);
	attr(mapper, 2 + 3, MAPPER_POINTER_NULL);
	attr(mapper, 10, MAPPER_UNMARKED_DSCP);
	t_dscp_map_fill(dscp_map);
	mib_attr_set(mapper, 11, dscp_map);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.maps_dropped, 0);
	CHECK_EQ(des.n_drops, 9);
	for (i = 0; i < des.n_maps; i++) {
		CHECK(des.maps[i].pbit != 3);
		CHECK(des.maps[i].dscp < 24 || des.maps[i].dscp > 31);
	}

	tcrules_compile(&des, &fs);
	CHECK(t_drop_find(&fs, 1, 3, -1));
	CHECK(t_drop_find(&fs, 2, 3, -1));
	drop = t_drop_find(&fs, 0, -1, 26);
	CHECK(drop);
	map = filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 1, -1, 5);
	CHECK(map);
	if (drop && map)
		CHECK(drop->prio < map->prio);
	CHECK(!t_drop_find(&fs, 0, -1, -1));
	mib_clear(fx_mib);

	mib_fill(SCHED_POLICY_STRICT);
	mapper = mib_inst_find(fx_mib, ME_CLASS_MAPPER, 1);
	attr(mapper, 12, 3);
	attr(mapper, 2 + 3, MAPPER_POINTER_NULL);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK(t_drop_find(&fs, 0, -1, -1));
	CHECK(t_drop_find(&fs, 1, 3, -1));
	mib_clear(fx_mib);

	mib_fill(SCHED_POLICY_STRICT);
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 1), 2, 0x8002);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.gems[0].state, GEM_STATE_NO_TCONT);
	CHECK_EQ(des.n_maps, 0);
	CHECK_EQ(des.n_drops, 0);
	mib_clear(fx_mib);
}

/**
 * t_veip_evtocd - the VEIP service with an empty tagging operation table
 * @ds_mode: the downstream mode, ITU-T G.988 clause 9.3.13 attribute 5
 *
 * Return: the extended VLAN tagging operation of the VEIP.
 */
static struct mib_inst *t_veip_evtocd(uint8_t ds_mode)
{
	struct mib_inst *evtocd;

	mib_fill(SCHED_POLICY_STRICT);
	evtocd = mib_inst_find(fx_mib, ME_CLASS_EVTOCD, 0x0201);
	mib_rows_clear(evtocd, EVTOCD_ATTR_ROWS);
	attr(evtocd, 5, ds_mode);
	return evtocd;
}

static void t_tpid_rule(uint8_t f_prio, uint8_t f_tpid, uint8_t t_tpid)
{
	struct mib_inst *evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);

	vlan_row(evtocd, 15, 4096, f_prio, 200, f_tpid, 0, 1, 15, 0, 0,
		 f_prio == 8 ? EVTOCD_PRIO_COPY_INNER : f_prio, 200, t_tpid);
}

static bool t_evtocd_marks(void)
{
	struct desired des;
	unsigned int i, mapped = 0, marked;

	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	for (i = 0; i < des.n_gems; i++)
		mapped += model_gem_mapped(&des, des.gems[i].gem_id);
	marked = t_maps_marked(&des);
	CHECK(des.uni_vlan.present);
	CHECK(mapped > 0);
	CHECK(marked == 0 || marked == mapped);
	mib_clear(fx_mib);
	return marked > 0;
}

static void test_offload_mark_evtocd(void)
{
	static const uint8_t lab_row[EVTOCD_ROW_SIZE] = {
		0xf0, 0, 0, 0, 0xf0, 0, 0, 0, 0, 0x0f, 0, 0, 0, 0x0f, 0, 0,
	};
	struct mib_inst *evtocd;
	unsigned int i;
	uint8_t mode;

	for (mode = EVTOCD_DS_INVERSE; mode <= EVTOCD_DS_DISCARD; mode++) {
		evtocd = t_veip_evtocd(mode);
		omci_table_defaults(evtocd);
		mib_row_add(evtocd, EVTOCD_ATTR_ROWS, lab_row,
			    sizeof(lab_row));
		CHECK_EQ(t_evtocd_marks(), mode >= EVTOCD_DS_VID_PBIT_DISCARD);
	}

	t_veip_evtocd(EVTOCD_DS_INVERSE);
	CHECK(!t_evtocd_marks());

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 8, 200, 0, 0, 1, 15, 0, 0,
		 EVTOCD_PRIO_COPY_INNER, EVTOCD_VID_COPY_INNER,
		 EVTOCD_TPID_COPY_INNER);
	CHECK(!t_evtocd_marks());

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 3, 200, EVTOCD_TPID_FILTER_8100, 0, 1, 15, 0,
		 0, 3, 200, EVTOCD_TPID_8100);
	CHECK(!t_evtocd_marks());

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 8, 200, 0, 0, 1, 15, 0, 0,
		 EVTOCD_PRIO_COPY_INNER, 300, EVTOCD_TPID_8100);
	CHECK(t_evtocd_marks());

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 8, 200, 0, 0, 1, 15, 0, 0, 15, 0, 0);
	CHECK(t_evtocd_marks());

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 3, 200, EVTOCD_TPID_FILTER_8100, 0, 1, 15, 0,
		 0, 5, 200, EVTOCD_TPID_8100);
	CHECK(t_evtocd_marks());

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 3, 200, EVTOCD_TPID_FILTER_8100, 0, 1, 15, 0,
		 0, 3, 200, EVTOCD_TPID_OUTPUT_DEI0);
	CHECK(t_evtocd_marks());

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 8, 200, 0, 0, EVTOCD_REMOVE_DISCARD, 15, 0,
		 0, 15, 0, 0);
	CHECK(t_evtocd_marks());

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 14, 4096, 0, 0, EVTOCD_REMOVE_DISCARD, 15, 0,
		 0, 15, 0, 0);
	CHECK(t_evtocd_marks());

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 8, 200, EVTOCD_TPID_FILTER_INPUT_DEI1, 0, 0,
		 15, 0, 0, 15, 0, 0);
	CHECK(t_evtocd_marks());

	t_tpid_rule(3, EVTOCD_TPID_FILTER_ANY, EVTOCD_TPID_OUTPUT_DEI0);
	CHECK(t_evtocd_marks());
	t_tpid_rule(3, EVTOCD_TPID_FILTER_ANY, EVTOCD_TPID_COPY_INNER);
	CHECK(!t_evtocd_marks());

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	for (i = 0; i <= MODEL_VLAN_RULES_MAX; i++)
		vlan_row(evtocd, 15, 4096, 8, 100 + i, 0, 0, 0, 15, 0, 0, 15, 0,
			 0);
	CHECK(t_evtocd_marks());
}

static void t_untagged_row(struct mib_inst *evtocd, uint8_t eth_type,
			   uint8_t pbit, uint16_t vid)
{
	vlan_row(evtocd, 15, 4096, 15, 4096, 0, eth_type, 0, 15, 0, 0, pbit,
		 vid, EVTOCD_TPID_8100);
}

static void t_push_check(uint16_t tpid, uint16_t vid, uint8_t pbit)
{
	struct desired des;
	unsigned int i, mapped = 0;

	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	for (i = 0; i < des.n_gems; i++) {
		const struct model_gem *gem = &des.gems[i];

		if (!model_gem_mapped(&des, gem->gem_id))
			continue;
		mapped++;
		CHECK_EQ(gem->no_offload, !tpid);
		CHECK_EQ(gem->push.set, !!tpid);
		CHECK_EQ(gem->push.tpid, tpid);
		CHECK_EQ(gem->push.vid, vid);
		CHECK_EQ(gem->push.pbit, pbit);
	}
	CHECK(mapped > 0);
	mib_clear(fx_mib);
}

static void test_offload_push(void)
{
	struct mib_inst *evtocd;
	uint8_t mode;

	for (mode = EVTOCD_DS_INVERSE; mode <= EVTOCD_DS_DISCARD; mode++) {
		evtocd = t_veip_evtocd(mode);
		t_untagged_row(evtocd, EVTOCD_ETHERTYPE_ANY, 5, 60);
		t_push_check(0x8100, 60, 5);
	}

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	attr(evtocd, 4, 0x88a8);
	vlan_row(evtocd, 15, 4096, 15, 4096, 0, 0, 0, 15, 0, 0, 3, 4094,
		 EVTOCD_TPID_OUTPUT_DEI0);
	t_push_check(0x88a8, 4094, 3);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 15, 4096, 0, 0, 0, 1, 70, EVTOCD_TPID_8100,
		 15, 0, 0);
	t_push_check(0x8100, 70, 1);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_ANY, 0, 60);
	vlan_row(evtocd, 15, 4096, 8, 200, 0, 0, 1, 15, 0, 0,
		 EVTOCD_PRIO_COPY_INNER, 300, EVTOCD_TPID_8100);
	t_push_check(0x8100, 60, 0);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_IPV4, 2, 60);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_IPV6, 2, 60);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_PPPOE, 2, 60);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_ARP, 7, 61);
	t_push_check(0x8100, 60, 2);
}

static void test_offload_push_refused(void)
{
	struct mib_inst *evtocd;
	unsigned int i;

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_IPV4, 0, 60);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_IPV6, 0, 60);
	t_push_check(0, 0, 0);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_IPV4, 0, 60);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_IPV6, 0, 60);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_PPPOE, 0, 61);
	t_push_check(0, 0, 0);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_IPV4, 0, 60);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_IPV6, 1, 60);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_PPPOE, 0, 60);
	t_push_check(0, 0, 0);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_ANY, EVTOCD_PRIO_FROM_DSCP, 60);
	t_push_check(0, 0, 0);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 15, 4096, 0, 0, 0, 0, 70, EVTOCD_TPID_8100,
		 0, 60, EVTOCD_TPID_8100);
	t_push_check(0, 0, 0);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_ANY, 0, 60);
	vlan_row(evtocd, 15, 4096, 8, 200, EVTOCD_TPID_FILTER_INPUT_DEI1, 0, 0,
		 15, 0, 0, 15, 0, 0);
	t_push_check(0, 0, 0);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 8, 200, 0, 0, 1, 15, 0, 0,
		 EVTOCD_PRIO_COPY_INNER, 300, EVTOCD_TPID_8100);
	t_push_check(0, 0, 0);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 15, 4096, 0, EVTOCD_ETHERTYPE_IPV4, 0, 15, 0,
		 0, 15, 0, 0);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_ANY, 0, 60);
	t_push_check(0, 0, 0);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	attr(evtocd, 4, 0x88a8);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_IPV4, 0, 60);
	vlan_row(evtocd, 15, 4096, 15, 4096, 0, EVTOCD_ETHERTYPE_ANY, 0, 15, 0,
		 0, 0, 60, EVTOCD_TPID_OUTPUT_DEI0);
	t_push_check(0, 0, 0);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	t_untagged_row(evtocd, EVTOCD_ETHERTYPE_ANY, 0, 60);
	for (i = 0; i <= MODEL_VLAN_RULES_MAX; i++)
		vlan_row(evtocd, 15, 4096, 8, 100 + i, 0, 0, 0, 15, 0, 0, 15, 0,
			 0);
	t_push_check(0, 0, 0);
}

static void t_evtocd_add(uint8_t assoc, uint16_t pointer, uint16_t vid)
{
	struct mib_inst *me = mib_inst_find(fx_mib, ME_CLASS_EVTOCD, 0x0901);

	if (!me)
		me = inst(ME_CLASS_EVTOCD, 0x0901);
	attr(me, 1, assoc);
	attr(me, 3, 0x8100);
	attr(me, 4, 0x8100);
	attr(me, 7, pointer);
	mib_rows_clear(me, EVTOCD_ATTR_ROWS);
	vlan_row(me, 15, 4096, 15, 4096, 0, EVTOCD_ETHERTYPE_IPV4, 0, 15, 0, 0,
		 vid ? 0 : 15, vid, EVTOCD_TPID_8100);
}

static void t_push_bridge(uint8_t assoc, uint16_t pointer)
{
	struct mib_inst *me;

	veip_mcast_fill(1);
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      2310));
	attr(mib_inst_find(fx_mib, ME_CLASS_VLAN_FILTER, 2306), 2, 0);
	me = inst(ME_CLASS_EVTOCD, 0x0a01);
	attr(me, 1, assoc);
	attr(me, 3, 0x8100);
	attr(me, 4, 0x8100);
	attr(me, 7, pointer);
	t_untagged_row(me, EVTOCD_ETHERTYPE_ANY, 5, 60);
}

static void t_vlan_filter_op(uint16_t port_me, uint8_t op)
{
	struct mib_inst *vf = mib_inst_find(fx_mib, ME_CLASS_VLAN_FILTER,
					    port_me);

	if (!vf)
		vf = inst(ME_CLASS_VLAN_FILTER, port_me);
	attr(vf, 2, op);
}

static void test_offload_push_bridge(void)
{
	t_push_bridge(EVTOCD_ASSOC_VEIP, 0x0201);
	t_push_check(0x8100, 60, 5);
	t_push_bridge(EVTOCD_ASSOC_GEM_IWTP, 1);
	t_push_check(0x8100, 60, 5);

	t_push_bridge(EVTOCD_ASSOC_VEIP, 0x0201);
	attr(inst(ME_CLASS_PORT_FILTER_PREASSIGN, 513), 3, 1);
	t_push_check(0, 0, 0);

	t_push_bridge(EVTOCD_ASSOC_VEIP, 0x0201);
	t_evtocd_add(EVTOCD_ASSOC_GEM_IWTP, 1, 100);
	t_push_check(0, 0, 0);

	t_push_bridge(EVTOCD_ASSOC_VEIP, 0x0201);
	veip_mapper_port_add();
	t_push_check(0, 0, 0);
}

static void test_offload_filter_op_other(void)
{
	struct desired des;

	t_push_bridge(EVTOCD_ASSOC_VEIP, 0x0201);
	t_vlan_filter_op(4095, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!model_gem_find(&des, 4095)->no_offload);
	CHECK(!model_gem_find(&des, 2306)->no_offload);
	mib_clear(fx_mib);

	sfu_fill();
	t_vlan_filter_op(0x0102, 2);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!model_gem_find(&des, 3000)->no_offload);
	mib_clear(fx_mib);
}

static void test_offload_push_filter_op(void)
{
	t_push_bridge(EVTOCD_ASSOC_VEIP, 0x0201);
	t_vlan_filter_op(513, 1);
	t_push_check(0, 0, 0);
	t_push_bridge(EVTOCD_ASSOC_VEIP, 0x0201);
	t_vlan_filter_op(2306, 1);
	t_push_check(0, 0, 0);
	t_push_bridge(EVTOCD_ASSOC_VEIP, 0x0201);
	t_vlan_filter_op(513, 2);
	t_vlan_filter_op(2306, 2);
	t_push_check(0x8100, 60, 5);

	t_push_bridge(EVTOCD_ASSOC_GEM_IWTP, 1);
	t_vlan_filter_op(513, 1);
	t_push_check(0x8100, 60, 5);
	t_push_bridge(EVTOCD_ASSOC_GEM_IWTP, 1);
	t_vlan_filter_op(513, 2);
	t_push_check(0, 0, 0);
	t_push_bridge(EVTOCD_ASSOC_GEM_IWTP, 1);
	t_vlan_filter_op(2306, 1);
	t_push_check(0x8100, 60, 5);
	t_push_bridge(EVTOCD_ASSOC_GEM_IWTP, 1);
	t_vlan_filter_op(2306, 2);
	t_push_check(0, 0, 0);
}

static void t_push_list(uint16_t port_me, uint16_t vid, uint8_t op)
{
	t_push_bridge(EVTOCD_ASSOC_VEIP, 0x0201);
	vid_filter_add(port_me, vid);
	t_vlan_filter_op(port_me, op);
}

static void t_list_entry_add(uint16_t port_me, uint16_t tci)
{
	struct mib_inst *vf = mib_inst_find(fx_mib, ME_CLASS_VLAN_FILTER,
					    port_me);
	uint8_t list[24];

	memcpy(list, mib_attr_ptr(vf, 1), sizeof(list));
	omci_set_u16(list + 2, tci);
	mib_attr_set(vf, 1, list);
	attr(vf, 3, 2);
}

static void test_offload_push_list_op(uint16_t port_me)
{
	static const uint8_t passes[] = {
		0x00, 0x02, 0x03, 0x04, 0x0f, 0x10, 0x15, 0x1c, 0x1d,
	};
	unsigned int op, i;

	for (op = 0; op <= 0xff; op++) {
		bool pass = false;

		for (i = 0; i < ARRAY_SIZE(passes); i++)
			pass |= passes[i] == op;
		t_push_list(port_me, 60, op);
		t_push_check(pass ? 0x8100 : 0, pass ? 60 : 0, pass ? 5 : 0);
	}
}

static void test_offload_push_list(uint16_t port_me)
{
	t_push_list(port_me, 61, 0x10);
	t_push_check(0, 0, 0);

	t_push_list(port_me, 0xa000 | 60, 0x10);
	t_push_check(0x8100, 60, 5);

	t_push_list(port_me, 60, 0x10);
	t_list_entry_add(port_me, 61);
	t_push_check(0, 0, 0);

	t_push_list(port_me, 61, 0x10);
	t_list_entry_add(port_me, 60);
	t_push_check(0, 0, 0);

	t_push_list(port_me, 60, 0x10);
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_EVTOCD,
					      0x0a01));
	t_push_check(0, 0, 0);

	t_push_list(port_me, 60, 0x10);
	attr(inst(ME_CLASS_PORT_FILTER_PREASSIGN, port_me), 3, 1);
	t_push_check(0, 0, 0);

	t_push_bridge(EVTOCD_ASSOC_GEM_IWTP, 1);
	vid_filter_add(port_me, 60);
	t_push_check(0, 0, 0);
}

static void t_sfu_bridge_add(void)
{
	struct mib_inst *me;

	me = inst(ME_CLASS_GEM_CTP, 0x0b01);
	attr(me, 1, 3000);
	attr(me, 2, 0x8001);
	attr(me, 3, GEM_DIR_BIDIR);
	me = inst(ME_CLASS_GEM_IWTP, 0x0b01);
	attr(me, 1, 0x0b01);
	attr(me, 2, IWTP_OPTION_BRIDGE);
	inst(ME_CLASS_BRIDGE, 0x0b01);
	me = inst(ME_CLASS_BRIDGE_PORT, 0x0b01);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 0x0b01);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_PPTP_UNI);
	attr(me, BRIDGE_PORT_TP_POINTER, seed_uni_instance(0));
	me = inst(ME_CLASS_BRIDGE_PORT, 0x0b02);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 0x0b01);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
	attr(me, BRIDGE_PORT_TP_POINTER, 0x0b01);
}

static void test_offload_push_list_other(void)
{
	struct desired des;

	t_push_list(513, 60, 0x10);
	vid_filter_add(2306, 60);
	t_push_check(0x8100, 60, 5);
	t_push_list(513, 60, 0x10);
	vid_filter_add(2306, 61);
	t_push_check(0, 0, 0);

	t_push_list(4095, 60, 0x10);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(model_gem_find(&des, 4095)->no_offload);
	CHECK(!model_gem_find(&des, 4095)->push.set);
	CHECK(model_gem_find(&des, 2306)->push.set);
	mib_clear(fx_mib);

	t_push_bridge(EVTOCD_ASSOC_VEIP, 0x0201);
	t_sfu_bridge_add();
	vid_filter_add(0x0b02, 60);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(model_gem_find(&des, 3000));
	CHECK(model_gem_find(&des, 3000)->no_offload);
	CHECK(model_gem_find(&des, 2306)->push.set);
	mib_clear(fx_mib);
}

static void test_offload_mark_ani(void)
{
	struct desired des;

	sfu_fill();
	t_evtocd_add(EVTOCD_ASSOC_GEM_IWTP, 2, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(port_of(&des.bridges[0], 0x0102)->vlan.present);
	CHECK(!model_gem_find(&des, 3000)->no_offload);
	t_evtocd_add(EVTOCD_ASSOC_GEM_IWTP, 2, 100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(model_gem_find(&des, 3000)->no_offload);
	mib_clear(fx_mib);

	veip_mcast_fill(1);
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      2310));
	t_evtocd_add(EVTOCD_ASSOC_GEM_IWTP, 1, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(port_of(&des.bridges[0], 2306)->vlan.present);
	CHECK(!des.uni_vlan.present);
	CHECK_EQ(t_maps_marked(&des), 0);
	t_evtocd_add(EVTOCD_ASSOC_GEM_IWTP, 1, 100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(model_gem_find(&des, 2306)->no_offload);
	mib_clear(fx_mib);
}

/**
 * t_rule_unsupported - how many rules of one row tc cannot carry
 * @f_prio: the filter inner priority of a single-tag rule
 * @f_vid: the filter inner VID
 * @f_tpid: the filter TPID/DEI code
 * @t_tpid: the treatment TPID/DEI code of the tag the rule adds
 *
 * Return: the unsupported count of the PON data interface.
 */
static unsigned int t_rule_unsupported(uint8_t f_prio, uint16_t f_vid,
				       uint8_t f_tpid, uint8_t t_tpid)
{
	struct mib_inst *evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	struct tc_filters fs;
	struct desired des;

	vlan_row(evtocd, 15, 4096, f_prio, f_vid, f_tpid, 0, 0, 15, 0, 0, 0,
		 300, t_tpid);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	mib_clear(fx_mib);
	return fs.unsupported;
}

/**
 * test_filter_reserved - reserved filter values refuse the rule
 *
 * ITU-T G.988 clause 9.3.13 calls filter priorities 9 to 13 and filter
 * VIDs 4095 and above 4096 reserved. They must not act as "any".
 */
static void test_filter_reserved(void)
{
	CHECK_EQ(t_rule_unsupported(0, 200, 0, EVTOCD_TPID_8100), 0);
	CHECK_EQ(t_rule_unsupported(8, 4096, 0, EVTOCD_TPID_8100), 0);
	CHECK_EQ(t_rule_unsupported(14, 4096, 0, EVTOCD_TPID_8100), 0);
	CHECK_EQ(t_rule_unsupported(9, 200, 0, EVTOCD_TPID_8100), 1);
	CHECK_EQ(t_rule_unsupported(13, 200, 0, EVTOCD_TPID_8100), 1);
	CHECK_EQ(t_rule_unsupported(8, 4095, 0, EVTOCD_TPID_8100), 1);
	CHECK_EQ(t_rule_unsupported(8, 4097, 0, EVTOCD_TPID_8100), 1);
}

/**
 * test_dei_refused - rules on the DEI bit are refused
 *
 * ITU-T G.988 clause 9.3.13 filter codes 6 and 7 match the DEI bit and
 * treatment code 7 sets it. Flower has no DEI key and the vlan action
 * writes DEI 0, so each such rule is counted as unsupported instead of
 * matching or tagging as if the DEI did not exist.
 */
static void test_dei_refused(void)
{
	uint8_t t_tpid = EVTOCD_TPID_OUTPUT_DEI0;

	CHECK_EQ(t_rule_unsupported(0, 200, EVTOCD_TPID_FILTER_INPUT,
				    EVTOCD_TPID_8100), 0);
	CHECK_EQ(t_rule_unsupported(0, 200, EVTOCD_TPID_FILTER_INPUT_DEI0,
				    EVTOCD_TPID_8100), 1);
	CHECK_EQ(t_rule_unsupported(0, 200, EVTOCD_TPID_FILTER_INPUT_DEI1,
				    EVTOCD_TPID_8100), 1);
	CHECK_EQ(t_rule_unsupported(0, 200, 0, t_tpid), 0);
	CHECK_EQ(t_rule_unsupported(0, 200, 0, EVTOCD_TPID_OUTPUT_DEI1), 1);
}

/**
 * t_ds_rule - the downstream inverse of one VEIP tagging rule
 * @fs: the filters of the PON data interface, overwritten
 * @ds_mode: the downstream mode
 * @f_outer_prio: the filter outer priority, 15 for a rule of fewer tags
 * @f_outer_vid: the filter outer VID
 * @f_inner_prio: the filter inner priority, 15 for an untagged rule
 * @f_inner_vid: the filter inner VID
 * @remove: the tags to remove
 * @t_outer_prio: the treatment outer priority, 15 for no tag
 * @t_outer_vid: the treatment outer VID
 * @t_inner_prio: the treatment inner priority, 15 for no tag
 * @t_inner_vid: the treatment inner VID
 *
 * Return: the first inverse filter, or NULL when the rule has none.
 */
static const struct oa_filter *t_ds_rule(struct tc_filters *fs, uint8_t ds_mode,
					 uint8_t f_outer_prio,
					 uint16_t f_outer_vid,
					 uint8_t f_inner_prio,
					 uint16_t f_inner_vid, uint8_t remove,
					 uint8_t t_outer_prio,
					 uint16_t t_outer_vid,
					 uint8_t t_inner_prio,
					 uint16_t t_inner_vid)
{
	struct mib_inst *evtocd = t_veip_evtocd(ds_mode);
	struct desired des;

	vlan_row(evtocd, f_outer_prio, f_outer_vid, f_inner_prio, f_inner_vid,
		 0, 0, remove, t_outer_prio, t_outer_vid, EVTOCD_TPID_8100,
		 t_inner_prio, t_inner_vid, EVTOCD_TPID_8100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, fs);
	mib_clear(fx_mib);
	return filter_at(fs, OA_INGRESS, TC_CHAIN_DS_UNI, TC_PRIO_DS_RULES);
}

/**
 * test_downstream_remove - inverses of rules that only remove tags
 *
 * ITU-T G.988 Table 9.3.13-2: "Remove outer tag: S-C-F→C-F" matches the
 * single tag C downstream and adds S with P-bit 0; "Remove tag" and
 * "Remove both tags" match untagged frames and add the tags back.
 */
static void test_downstream_remove(void)
{
	const struct oa_filter *filter;

	filter = t_ds_rule(&ds_filters, EVTOCD_DS_VID_PBIT, 8, 10, 8, 20, 1, 15,
			   0, 15, 0);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.vlans, 1);
		CHECK_EQ(filter->match.outer_vid, 20);
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_PUSH);
		CHECK_EQ(filter->vlan_ops[0].vid, 10);
		CHECK_EQ(filter->vlan_ops[0].pbit, 0);
	}

	filter = t_ds_rule(&ds_filters, EVTOCD_DS_VID_PBIT, 15, 4096, 8, 20, 1,
			   15, 0, 15, 0);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.vlans, 0);
		CHECK_EQ(filter->match.outer_vid, -1);
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_PUSH);
		CHECK_EQ(filter->vlan_ops[0].vid, 20);
	}

	filter = t_ds_rule(&ds_filters, EVTOCD_DS_VID_PBIT, 8, 10, 8, 20, 2, 15,
			   0, 15, 0);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.vlans, 0);
		CHECK_EQ(filter->match.outer_vid, -1);
		CHECK_EQ(filter->n_vlan_ops, 2);
		CHECK_EQ(filter->vlan_ops[0].vid, 20);
		CHECK_EQ(filter->vlan_ops[1].vid, 10);
	}
}

/**
 * test_downstream_pbit_only - downstream modes 4 and 7
 *
 * ITU-T G.988 clause 9.3.13: "Filter on P-bit only. On a match, perform
 * the inverse P-bit operation only; pass the VID through." The inverse of
 * "C=200 to X=300 P 5" puts P-bit 3 back on a frame of X and P 5 and
 * never writes VID 200; a frame of P 5 with another VID passes.
 */
static void test_downstream_pbit_only(void)
{
	static const uint8_t modes[] = {
		EVTOCD_DS_PBIT, EVTOCD_DS_PBIT_DISCARD,
	};
	const struct oa_filter *filter;
	unsigned int i, j;

	for (i = 0; i < ARRAY_SIZE(modes); i++) {
		filter = t_ds_rule(&ds_filters, modes[i], 15, 4096, 3, 200, 1,
				   15, 0, 5, 300);
		CHECK(filter);
		if (!filter)
			continue;
		CHECK_EQ(filter->match.vlans, 1);
		CHECK_EQ(filter->match.outer_pbit, 5);
		CHECK_EQ(filter->match.outer_vid, 300);
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_MODIFY);
		CHECK_EQ(filter->vlan_ops[0].vid, 300);
		CHECK_EQ(filter->vlan_ops[0].pbit, 3);
		filter = filter_at(&ds_filters, OA_INGRESS, TC_CHAIN_DS_UNI,
				   TC_PRIO_DS_RULES + 1);
		CHECK(filter);
		if (filter) {
			CHECK_EQ(filter->match.outer_pbit, 5);
			CHECK_EQ(filter->match.outer_vid, -1);
			CHECK_EQ(filter->n_vlan_ops, 0);
			CHECK_EQ(filter->control, OA_CTL_PASS);
		}
		for (j = 0; j < ds_filters.n; j++) {
			filter = &ds_filters.f[j];
			if (filter->dir != OA_INGRESS ||
			    filter->chain != TC_CHAIN_DS_UNI)
				continue;
			CHECK(!filter->n_vlan_ops ||
			      filter->vlan_ops[0].vid != 200);
		}
	}

	filter = t_ds_rule(&ds_filters, EVTOCD_DS_PBIT, 15, 4096, 8, 200, 1, 15,
			   0, 5, 300);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.outer_vid, -1);
		CHECK_EQ(filter->n_vlan_ops, 0);
	}

	filter = t_ds_rule(&ds_filters, EVTOCD_DS_PBIT, 15, 4096, 15, 4096, 0,
			   15, 0, 5, 300);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.outer_pbit, 5);
		CHECK_EQ(filter->match.outer_vid, -1);
		CHECK_EQ(filter->n_vlan_ops, 0);
	}
}

/**
 * test_downstream_copy_back - the inverse of "insert a tag, copy priority"
 *
 * ITU-T G.988 Table 9.3.13-2: "Insert 1 tag (X), copy priority:
 * C-F→X-C-F" is undone by "Strip outer tag (X), copy priority onto
 * remaining tag (C)": one filter per P-bit of X on X and C, each popping X
 * and writing its P-bit onto C. In mode 3 (VID only) the P-bits pass.
 */
static void test_downstream_copy_back(void)
{
	const struct oa_filter *filter;
	unsigned int i, n = 0;

	filter = t_ds_rule(&ds_filters, EVTOCD_DS_VID_PBIT, 15, 4096, 8, 20, 0,
			   15, 0, 8, 100);
	CHECK(filter);
	for (i = 0; i < ds_filters.n; i++) {
		filter = &ds_filters.f[i];
		if (filter->dir != OA_INGRESS ||
		    filter->chain != TC_CHAIN_DS_UNI ||
		    filter->prio != TC_PRIO_DS_RULES)
			continue;
		n++;
		CHECK_EQ(filter->match.vlans, 2);
		CHECK_EQ(filter->match.outer_vid, 100);
		CHECK_EQ(filter->match.inner_vid, 20);
		CHECK(filter->match.outer_pbit >= 0);
		CHECK_EQ(filter->n_vlan_ops, 2);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_POP);
		CHECK_EQ(filter->vlan_ops[1].kind, OA_VLAN_MODIFY);
		CHECK_EQ(filter->vlan_ops[1].vid, 20);
		CHECK_EQ(filter->vlan_ops[1].pbit, filter->match.outer_pbit);
	}
	CHECK_EQ(n, 8);

	filter = t_ds_rule(&ds_filters, EVTOCD_DS_VID, 15, 4096, 8, 20, 0, 15,
			   0, 8, 100);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->match.outer_pbit, -1);
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_POP);
	}
}

/**
 * t_field_apart - whether two exact-or-any fields exclude each other
 * @one: one value, @any for any
 * @other: the other value
 * @any: the value that stands for any
 *
 * Return: true when both are exact and they differ.
 */
static bool t_field_apart(long one, long other, long any)
{
	return one != any && other != any && one != other;
}

/**
 * t_match_apart - whether no frame can match two flower matches
 * @one: one match
 * @other: the other
 *
 * Return: true when some key keeps the two apart.
 */
static bool t_match_apart(const struct oa_match *one,
			  const struct oa_match *other)
{
	unsigned int i;

	if (t_field_apart(one->vlans, other->vlans, -1) ||
	    (one->vlans == 0 && other->tagged == 1) ||
	    (other->vlans == 0 && one->tagged == 1) ||
	    t_field_apart(one->outer_vid, other->outer_vid, -1) ||
	    t_field_apart(one->outer_pbit, other->outer_pbit, -1) ||
	    t_field_apart(one->outer_tpid, other->outer_tpid, 0) ||
	    t_field_apart(one->inner_vid, other->inner_vid, -1) ||
	    t_field_apart(one->inner_pbit, other->inner_pbit, -1) ||
	    t_field_apart(one->inner_tpid, other->inner_tpid, 0) ||
	    t_field_apart(one->eth_type, other->eth_type, 0) ||
	    t_field_apart(one->ppp_proto, other->ppp_proto, 0) ||
	    t_field_apart(one->ip_proto, other->ip_proto, 0) ||
	    t_field_apart(one->src_port, other->src_port, 0) ||
	    t_field_apart(one->dst_port, other->dst_port, 0) ||
	    t_field_apart(one->icmp_type, other->icmp_type, -1))
		return true;
	if (one->indev[0] && other->indev[0] &&
	    strcmp(one->indev, other->indev))
		return true;
	if (one->dscp >= 0 && other->dscp >= 0 &&
	    ((one->dscp ^ other->dscp) & one->dscp_mask & other->dscp_mask))
		return true;
	if ((one->tcp_flags ^ other->tcp_flags) &
	    (one->tcp_flags | one->tcp_flags_clear) &
	    (other->tcp_flags | other->tcp_flags_clear))
		return true;
	for (i = 0; i < 6; i++) {
		if ((one->dst[i] ^ other->dst[i]) & one->dst_mask[i] &
		    other->dst_mask[i])
			return true;
		if ((one->src[i] ^ other->src[i]) & one->src_mask[i] &
		    other->src_mask[i])
			return true;
	}
	return false;
}

/**
 * t_prio_groups_check - no order dependence inside one priority
 * @fs: a filter set
 *
 * Flower visits the masks of one priority in the order they were
 * installed, so no frame may match two filters of one direction, chain
 * and priority, even two that do the same to it.
 */
static void t_prio_groups_check(const struct tc_filters *fs)
{
	unsigned int i, j;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *one = &fs->f[i];

		for (j = i + 1; j < fs->n; j++) {
			const struct oa_filter *other = &fs->f[j];

			if (one->dir != other->dir ||
			    one->chain != other->chain ||
			    one->prio != other->prio)
				continue;
			if (t_match_apart(&one->match, &other->match))
				continue;
			fprintf(stderr, "overlap: dir %u chain %u prio %#x\n",
				one->dir, one->chain, one->prio);
			CHECK(false);
		}
	}
}

/**
 * t_desired_check - the priority rule on every filter set of a state
 * @des: the desired state
 */
static void t_desired_check(const struct desired *des)
{
	static struct tc_filters fs;
	unsigned int i;

	tcrules_compile(des, &fs);
	t_prio_groups_check(&fs);
	tcrules_devices_compile(des, &plan);
	for (i = 0; i < plan.n; i++)
		t_prio_groups_check(&plan.dev[i]->filters);
}

/**
 * test_dscp_fallback - a P-bit from the DSCP tags non-IP frames as well
 *
 * ITU-T G.988 clause 9.3.13 treatment inner priority 10 adds an inner tag
 * with P bits derived from the DSCP field of the incoming frame. The tag
 * goes on every frame the rule filters; a frame without a DSCP, ARP for
 * example, gets the P-bit of DSCP 0 from a filter at a later priority.
 */
static void test_dscp_fallback(void)
{
	struct mib_inst *evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	const struct oa_filter *filter = NULL, *last = NULL;
	struct tc_filters fs;
	uint8_t dscp_map[24];
	struct desired des;
	unsigned int i;

	t_dscp_map_fill(dscp_map);
	dscp_map[0] |= 0xa0;
	mib_attr_set(evtocd, 8, dscp_map);
	vlan_row(evtocd, 15, 4096, 15, 4096, 0, 0, 0, 15, 0, 0, 10, 100,
		 EVTOCD_TPID_8100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK_EQ(fs.unsupported, 0);
	for (i = 0; i < fs.n; i++) {
		const struct oa_filter *candidate = &fs.f[i];

		if (candidate->dir != OA_EGRESS ||
		    candidate->chain != TC_CHAIN_UNI ||
		    candidate->match.vlans != 0)
			continue;
		if (candidate->match.dscp >= 0)
			last = candidate;
		else if (!candidate->match.eth_type)
			filter = candidate;
	}
	CHECK(filter);
	CHECK(last);
	if (filter && last) {
		CHECK_EQ(filter->match.eth_type, 0);
		CHECK_EQ(filter->match.dscp, -1);
		CHECK(filter->prio > last->prio);
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_PUSH);
		CHECK_EQ(filter->vlan_ops[0].vid, 100);
		CHECK_EQ(filter->vlan_ops[0].pbit, 5);
	}
	mib_clear(fx_mib);
}

static const struct tc_filters *t_mcast_us_build(uint8_t version,
						 uint8_t control, uint32_t rate)
{
	struct mib_inst *ops;
	struct desired des;

	mib_clear(fx_mib);
	mcast_fill();
	ops = mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 1);
	attr(ops, MCAST_OPS_VERSION, version);
	attr(ops, MCAST_OPS_US_TAG_CONTROL, control);
	attr(ops, MCAST_OPS_US_RATE, rate);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	t_desired_check(&des);
	return t_device("lan1");
}

static void t_mcast_us_classify_check(const struct tc_filters *fs)
{
	static const int types[] = { 130, 131, 132, 143 };
	unsigned int i, igmp = 0, mld = 0, policers = 0;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		if (filter->dir != OA_INGRESS)
			continue;
		policers += filter->police_set;
		if (filter->chain != TC_CHAIN_UPSTREAM ||
		    filter->prio != TC_PRIO_MCAST)
			continue;
		CHECK_EQ(filter->match.vlans, -1);
		CHECK_EQ(filter->match.tagged, -1);
		CHECK_EQ(filter->control, OA_CTL_GOTO_CHAIN);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_MCAST_US);
		if (filter->match.eth_type == ETH_TYPE_IPV4) {
			CHECK_EQ(filter->match.ip_proto, IP_PROTO_IGMP);
			igmp++;
			continue;
		}
		CHECK_EQ(filter->match.eth_type, ETH_TYPE_IPV6);
		CHECK_EQ(filter->match.ip_proto, IP_PROTO_ICMPV6);
		CHECK(mld < 4 && filter->match.icmp_type == types[mld]);
		mld++;
	}
	CHECK_EQ(igmp, 1);
	CHECK_EQ(mld, 4);
	CHECK(policers <= 1);
}

static void test_mcast_upstream(void)
{
	static const uint8_t versions[] = { MCAST_IGMP_V3, MCAST_MLD_V1,
					    MCAST_MLD_V2 };
	const struct oa_filter *filter;
	const struct tc_filters *uni;
	unsigned int i;

	for (i = 0; i < sizeof(versions); i++) {
		uni = t_mcast_us_build(versions[i], MCAST_US_REPLACE, 10);
		t_mcast_us_classify_check(uni);
		filter = filter_at(uni, OA_INGRESS, TC_CHAIN_MCAST_US,
				   TC_PRIO_MCAST);
		CHECK(filter && filter->police_set);
		CHECK(filter && filter->police.pps == 10);
		CHECK(filter && filter->control == OA_CTL_CONTINUE);
		CHECK(filter && filter->match.vlans == -1);
		filter = filter_at(uni, OA_INGRESS, TC_CHAIN_MCAST_US,
				   TC_PRIO_MCAST + 1);
		CHECK(filter && filter->match.vlans == 0);
		CHECK(filter && filter->vlan_ops[0].kind == OA_VLAN_PUSH);
		CHECK(filter && filter->vlan_ops[0].vid == 300);
		CHECK(filter && filter->vlan_ops[0].pbit == 5);
		CHECK(filter && filter->goto_chain == TC_CHAIN_STEP2);
		filter = filter_at(uni, OA_INGRESS, TC_CHAIN_MCAST_US,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->match.vlans == -1);
		CHECK(filter && filter->vlan_ops[0].kind == OA_VLAN_MODIFY);
		CHECK(filter && filter->vlan_ops[0].vid == 300);
		CHECK(filter && filter->vlan_ops[0].pbit == 5);
		CHECK(filter && filter->goto_chain == TC_CHAIN_STEP2);
	}
	filter = filter_at(uni, OA_INGRESS, TC_CHAIN_UPSTREAM,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_STEP3);
	filter = filter_at(uni, OA_INGRESS, TC_CHAIN_STEP3, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_STEP2);

	uni = t_mcast_us_build(MCAST_IGMP_V3, MCAST_US_REPLACE_VID, 0);
	t_mcast_us_classify_check(uni);
	CHECK(!filter_at(uni, OA_INGRESS, TC_CHAIN_MCAST_US, TC_PRIO_MCAST));
	filter = filter_at(uni, OA_INGRESS, TC_CHAIN_MCAST_US,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->vlan_ops[0].kind == OA_VLAN_MODIFY);
	CHECK(filter && filter->vlan_ops[0].pbit == -1);

	uni = t_mcast_us_build(MCAST_IGMP_V3, MCAST_US_ADD, 0);
	t_mcast_us_classify_check(uni);
	filter = filter_at(uni, OA_INGRESS, TC_CHAIN_MCAST_US,
			   TC_PRIO_MCAST + 1);
	CHECK(filter && filter->match.vlans == -1);
	CHECK(filter && filter->vlan_ops[0].kind == OA_VLAN_PUSH);
	CHECK(!filter_at(uni, OA_INGRESS, TC_CHAIN_MCAST_US,
			 TC_PRIO_CATCH_ALL));

	uni = t_mcast_us_build(MCAST_IGMP_V3, MCAST_US_PASS, 10);
	t_mcast_us_classify_check(uni);
	filter = filter_at(uni, OA_INGRESS, TC_CHAIN_MCAST_US,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && !filter->n_vlan_ops);
	CHECK(filter && filter->goto_chain == TC_CHAIN_STEP3);

	uni = t_mcast_us_build(MCAST_IGMP_V3, MCAST_US_PASS, 0);
	filter = filter_at(uni, OA_INGRESS, TC_CHAIN_UPSTREAM, TC_PRIO_MCAST);
	CHECK(!filter || filter->goto_chain != TC_CHAIN_MCAST_US);
	CHECK(!filter_at(uni, OA_INGRESS, TC_CHAIN_STEP3, TC_PRIO_CATCH_ALL));
	mib_clear(fx_mib);
}

static void test_mcast_subscribers(void)
{
	struct mib_inst *me;
	struct desired des;

	veip_mcast_fill(1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.bridges[0].sfu);
	CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	CHECK_EQ(des.mcast_subscribers_unsupported, 0);

	me = inst(ME_CLASS_MCAST_SUBSCR_CFG, 513);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	attr(me, MCAST_SUBSCR_MAX_GROUPS, 4);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	CHECK_EQ(des.mcast_subscribers_unsupported, 0);

	inst(ME_CLASS_MCAST_SUBSCR_CFG, 4095);
	inst(ME_CLASS_MCAST_SUBSCR_CFG, 9);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	CHECK_EQ(des.mcast_subscribers_unsupported, 2);
	mib_clear(fx_mib);

	mcast_fill();
	inst(ME_CLASS_MCAST_SUBSCR_CFG, 9);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	CHECK_EQ(des.mcast_subscribers_unsupported, 1);
	mib_clear(fx_mib);
}

static void t_mcast_row(uint16_t me_id, uint8_t attr_num, uint16_t gem_port,
			uint32_t first, uint32_t last)
{
	static uint16_t key;
	uint8_t row[24] = { 0 };

	omci_set_u16(row, gem_port);
	omci_set_u16(row + 2, key++);
	omci_set_u32(row + MCAST_IWTP_ROW_FIRST, first);
	omci_set_u32(row + MCAST_IWTP_ROW_LAST, last);
	row[12] = 0xff;
	row[13] = 0x0e;
	mib_row_add(mib_inst_find(fx_mib, ME_CLASS_MCAST_GEM_IWTP, me_id),
		    attr_num, row, attr_num == MCAST_IWTP_ATTR_IPV4 ? 12 : 24);
}

static const struct tc_filters *t_group_build(void)
{
	struct desired des;

	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	t_desired_check(&des);
	return t_device("gem4000");
}

#define T_FRAME_TAGS	4
#define T_FRAME_COPIES	4

/**
 * struct t_mframe - a multicast frame on its way through the filters
 * @ipv6: whether it is an IPv6 frame
 * @ip_proto: its IP protocol, 0 for another one than those of the filters
 * @icmp_type: its ICMP type
 * @ip_dst: the group address, an IPv4 address in the first four bytes
 * @ip_src: the source address, as @ip_dst
 * @indev: the device it came in on, or NULL
 * @n_tags: the number of tags in @tci
 * @tci: the tags, the outer one last
 * @dropped: whether a filter dropped it, written
 * @n_copies: the number of copies in @copy and @copy_tags, written
 * @copy: the device of each copy or redirect, written
 * @copy_tags: the number of tags of each copy, written
 */
struct t_mframe {
	bool ipv6;
	uint8_t ip_proto;
	int icmp_type;
	uint8_t ip_dst[OA_IP_LEN];
	uint8_t ip_src[OA_IP_LEN];
	const char *indev;
	unsigned int n_tags;
	uint16_t tci[T_FRAME_TAGS];
	bool dropped;
	unsigned int n_copies;
	const char *copy[T_FRAME_COPIES];
	unsigned int copy_tags[T_FRAME_COPIES];
};

static void t_mframe_group(struct t_mframe *frame, uint16_t lead, uint32_t low)
{
	memset(frame, 0, sizeof(*frame));
	frame->ipv6 = lead;
	frame->icmp_type = -1;
	omci_set_u16(frame->ip_dst, lead);
	omci_set_u32(frame->ip_dst + (lead ? OA_IP_LEN - 4 : 0), low);
	omci_set_u32(frame->ip_src + (lead ? OA_IP_LEN - 4 : 0), 0x0a000001);
}

static bool t_bits_match(const uint8_t *bytes, const uint8_t *value,
			 const uint8_t *mask, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		if ((bytes[i] ^ value[i]) & mask[i])
			return false;
	return true;
}

static bool t_mframe_matches(const struct t_mframe *frame,
			    const struct oa_match *match)
{
	uint16_t outer = frame->n_tags ? frame->tci[frame->n_tags - 1] : 0;
	uint8_t mac[6] = { 0x33, 0x33 };

	if (frame->ipv6) {
		memcpy(mac + 2, frame->ip_dst + OA_IP_LEN - 4, 4);
	} else {
		omci_set_u32(mac, 0x01005e00 | (frame->ip_dst[1] & 0x7f));
		memcpy(mac + 3, frame->ip_dst + 1, 3);
		mac[3] &= 0x7f;
		mac[2] = 0x5e;
	}
	if (match->vlans >= 0 && (unsigned int)match->vlans != frame->n_tags)
		return false;
	if (match->vlans < 0 && match->tagged == 1 && !frame->n_tags)
		return false;
	if (match->outer_vid >= 0 && match->outer_vid != (outer & 0xfff))
		return false;
	if (match->outer_pbit >= 0 && match->outer_pbit != outer >> 13)
		return false;
	if (match->eth_type &&
	    match->eth_type != (frame->ipv6 ? ETH_TYPE_IPV6 : ETH_TYPE_IPV4))
		return false;
	if (match->ip_proto && match->ip_proto != frame->ip_proto)
		return false;
	if (match->icmp_type >= 0 && match->icmp_type != frame->icmp_type)
		return false;
	if (match->indev[0] &&
	    (!frame->indev || strcmp(match->indev, frame->indev)))
		return false;
	return t_bits_match(mac, match->dst, match->dst_mask, 6) &&
	       t_bits_match(frame->ip_dst, match->ip_dst, match->ip_dst_mask,
			    OA_IP_LEN) &&
	       t_bits_match(frame->ip_src, match->ip_src, match->ip_src_mask,
			    OA_IP_LEN);
}

static void t_mframe_act(struct t_mframe *frame, const struct oa_filter *filter)
{
	unsigned int i;

	for (i = 0; i < filter->n_vlan_ops; i++) {
		const struct oa_vlan_op *op = &filter->vlan_ops[i];
		uint16_t tci = op->vid | (op->pbit > 0 ? op->pbit << 13 : 0);

		CHECK(op->kind == OA_VLAN_PUSH || frame->n_tags);
		if (op->kind == OA_VLAN_POP)
			frame->n_tags--;
		else if (op->kind == OA_VLAN_PUSH)
			frame->tci[frame->n_tags++] = tci;
		else
			frame->tci[frame->n_tags - 1] = tci;
	}
	if (!filter->mirred)
		return;
	CHECK(frame->n_copies < T_FRAME_COPIES);
	frame->copy_tags[frame->n_copies] = frame->n_tags;
	frame->copy[frame->n_copies++] = filter->mirred_dev;
}

static bool t_mframe_run(const struct tc_filters *fs, uint8_t dir,
			struct t_mframe *frame)
{
	unsigned int i, steps;
	uint32_t chain = 0;
	int prio = -1;

	for (steps = 0; steps < 64; steps++) {
		const struct oa_filter *hit = NULL;

		for (i = 0; i < fs->n; i++) {
			const struct oa_filter *filter = &fs->f[i];

			if (filter->dir == dir && filter->chain == chain &&
			    filter->prio > prio &&
			    (!hit || filter->prio < hit->prio) &&
			    t_mframe_matches(frame, &filter->match))
				hit = filter;
		}
		if (!hit)
			return true;
		t_mframe_act(frame, hit);
		if (hit->mirred == OA_MIRRED_EGRESS_REDIRECT ||
		    hit->mirred == OA_MIRRED_INGRESS_REDIRECT)
			return false;
		if (hit->control == OA_CTL_DROP) {
			frame->dropped = true;
			return false;
		}
		if (hit->control == OA_CTL_PASS)
			return true;
		prio = hit->control == OA_CTL_CONTINUE ? hit->prio : -1;
		if (hit->control == OA_CTL_GOTO_CHAIN)
			chain = hit->goto_chain;
	}
	CHECK(false);
	return false;
}

static bool t_group_admits(const struct tc_filters *fs, bool ipv6,
			   uint32_t low)
{
	struct t_mframe frame;

	t_mframe_group(&frame, ipv6 ? 0xff0e : 0, low);
	t_mframe_run(fs, OA_INGRESS, &frame);
	return !frame.dropped;
}

static void test_mcast_groups(void)
{
	static const uint32_t v4 = 0xe8000000;
	const struct oa_filter *filter;
	const struct tc_filters *fs;
	struct t_mframe frame;
	struct desired des;
	unsigned int i;

	mcast_fill();
	t_mcast_row(4, MCAST_IWTP_ATTR_IPV4, 4000, 0xe0000000, 0xefffffff);
	t_mcast_row(4, MCAST_IWTP_ATTR_IPV6, 4000, 0, 0xffffffff);
	fs = t_group_build();
	CHECK(!filter_at(fs, OA_INGRESS, TC_CHAIN_STEP1, TC_PRIO_MCAST));
	CHECK(!filter_at(fs, OA_INGRESS, TC_CHAIN_STEP4, TC_PRIO_CATCH_ALL));
	mib_clear(fx_mib);

	mcast_fill();
	t_mcast_row(4, MCAST_IWTP_ATTR_IPV4, 4000, 0xe8010103, 0xe8010209);
	fs = t_group_build();
	CHECK_EQ(fs->dropped, 0);
	CHECK(!t_group_admits(fs, false, v4 | 0x010102));
	for (i = 0x010103; i <= 0x010209; i++)
		CHECK(t_group_admits(fs, false, v4 | i));
	CHECK(!t_group_admits(fs, false, v4 | 0x01020a));
	CHECK(!t_group_admits(fs, false, v4 | 0x7fffff));
	CHECK(!t_group_admits(fs, false, v4 | 0x000001));
	CHECK(t_group_admits(fs, false, 0xe0000001));
	CHECK(t_group_admits(fs, true, 0x12345678));
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_STEP1, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_STEP4);
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_STEP4, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_STEP2);

	t_mcast_row(4, MCAST_IWTP_ATTR_IPV4, 4000, 0xe801020a, 0xe80102ff);
	t_mcast_row(4, MCAST_IWTP_ATTR_IPV4, 4000, 0xe87fffff, 0xe8800005);
	t_mcast_row(4, MCAST_IWTP_ATTR_IPV6, 4000, 0xfffffff0, 0xffffffff);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(port_of(&des.bridges[0], 0x0103)->groups[0].n_ranges, 3);
	fs = t_group_build();
	CHECK(t_group_admits(fs, false, v4 | 0x0102ff));
	CHECK(!t_group_admits(fs, false, v4 | 0x010300));
	CHECK(t_group_admits(fs, false, v4 | 0x7fffff));
	CHECK(!t_group_admits(fs, false, v4 | 0x7ffffe));
	CHECK(!t_group_admits(fs, false, v4 | 0x000100));
	CHECK(!t_group_admits(fs, true, 0x00000016));
	t_mframe_group(&frame, 0xff02, 0x00000016);
	t_mframe_run(fs, OA_INGRESS, &frame);
	CHECK(!frame.dropped);
	CHECK(t_group_admits(fs, true, 0xfffffff0));
	CHECK(t_group_admits(fs, true, 0xffffffff));
	CHECK(!t_group_admits(fs, true, 0xffffffef));
	mib_clear(fx_mib);

	mcast_fill();
	for (i = 0; i < 8; i++)
		t_mcast_row(4, MCAST_IWTP_ATTR_IPV4, 4000,
			    0xe0010001 + i * 0x20000, 0xe001fffe + i * 0x20000);
	fs = t_group_build();
	CHECK(fs->dropped > TC_GROUP_PREFIXES_MAX);
	CHECK(t_group_admits(fs, false, v4 | 0x7fffff));
	mib_clear(fx_mib);

	mcast_fill();
	t_mcast_row(4, MCAST_IWTP_ATTR_IPV4, 4001, 0xe0010101, 0xe0010101);
	fs = t_group_build();
	CHECK(!filter_at(fs, OA_INGRESS, TC_CHAIN_STEP1, TC_PRIO_MCAST));
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges[0].mcast_unsupported,
		 MCAST_UNSUP_GEM_PORTS);
	mib_clear(fx_mib);

	veip_mcast_fill(1);
	t_mcast_row(3, MCAST_IWTP_ATTR_IPV4, 4095, 0xe0000000, 0xefffffff);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	t_mcast_row(3, MCAST_IWTP_ATTR_IPV6, 4095, 0x100, 0x1ff);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	tcrules_devices_compile(&des, &plan);
	fs = t_device("gem4095");
	CHECK(t_group_admits(fs, true, 0x180));
	CHECK(!t_group_admits(fs, true, 0x200));
	CHECK(t_group_admits(fs, false, 0xe8010203));
	mib_clear(fx_mib);
}

static void t_acl_row(uint8_t list, uint16_t key, uint16_t gem_port,
		      uint16_t vlan, uint32_t source, uint32_t first,
		      uint32_t last)
{
	uint8_t row[24] = { 0 };

	omci_set_u16(row, key);
	omci_set_u16(row + 2, gem_port);
	omci_set_u16(row + 4, vlan);
	omci_set_u32(row + 6, source);
	omci_set_u32(row + 10, first);
	omci_set_u32(row + 14, last);
	mib_row_add(mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 9), list, row,
		    sizeof(row));
}

static void t_veip_gate_fill(void)
{
	struct mib_inst *me;

	veip_mcast_fill(1);
	inst(ME_CLASS_MCAST_OPS, 9);
	me = inst(ME_CLASS_MCAST_SUBSCR_CFG, 513);
	attr(me, MCAST_SUBSCR_PROFILE, 9);
}

static bool t_veip_gate_run(struct t_mframe *frame, struct desired *des)
{
	const struct tc_filters *fs;

	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, des);
	tcrules_devices_compile(des, &plan);
	fs = t_device("gem4095");
	CHECK(fs && !fs->dropped);
	CHECK(fs && !t_mframe_run(fs, OA_INGRESS, frame));
	return frame->n_copies == 1 && !strcmp(frame->copy[0], "pon0");
}

static bool t_veip_gate_takes(uint16_t lead, uint32_t low, uint16_t tci)
{
	struct t_mframe frame;
	struct desired des;

	t_mframe_group(&frame, lead, low);
	frame.n_tags = !!tci;
	frame.tci[0] = tci;
	return t_veip_gate_run(&frame, &des);
}

static bool t_veip_gate_asks(uint16_t lead, uint32_t low, uint8_t icmp_type)
{
	struct t_mframe frame;
	struct desired des;

	t_mframe_group(&frame, lead, low);
	frame.ip_proto = lead ? IP_PROTO_ICMPV6 : IP_PROTO_IGMP;
	if (lead)
		frame.icmp_type = icmp_type;
	return t_veip_gate_run(&frame, &des);
}

static void test_veip_gate_lists(void)
{
	struct t_mframe frame;
	struct desired des;
	uint8_t part[24] = { 0 };

	veip_mcast_fill(1);
	CHECK(t_veip_gate_takes(0, 0xe8010203, 0));
	mib_clear(fx_mib);

	t_veip_gate_fill();
	CHECK(!t_veip_gate_takes(0, 0xe8010203, 0));
	CHECK(!t_veip_gate_takes(0xff0e, 5, 0));
	CHECK(t_veip_gate_takes(0, 0xe0000001, 0));
	CHECK(t_veip_gate_takes(0xff02, 0x16, 0));
	CHECK(t_veip_gate_asks(0, 0xe8010203, 0));
	CHECK(t_veip_gate_asks(0xff0e, 5, ICMPV6_TYPE_MLD_QUERY));
	CHECK(!t_veip_gate_asks(0xff0e, 5, ICMPV6_TYPE_MLD_REPORT));

	t_acl_row(MCAST_OPS_STATIC_ACL, 1, 4095, ACL_VLAN_UNTAGGED, 0,
		  0xe8010203, 0xe8010205);
	t_acl_row(MCAST_OPS_DYNAMIC_ACL, 1, 4095, 8, 0, 0xef000001,
		  0xefffffff);
	t_acl_row(MCAST_OPS_DYNAMIC_ACL, 2, 4094, ACL_VLAN_ANY, 0, 0xe9000000,
		  0xe9ffffff);
	t_acl_row(MCAST_OPS_DYNAMIC_ACL, 3, 4095, ACL_VLAN_TAGGED, 0x0a000002,
		  0xea000001, 0xea000001);
	t_acl_row(MCAST_OPS_DYNAMIC_ACL, 4, 4095, ACL_VLAN_ANY, 0, 0x10, 0x1f);
	omci_set_u16(part, 4 | 0x1000);
	part[2] = 0xff;
	part[3] = 0x0e;
	mib_row_add(mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 9),
		    MCAST_OPS_DYNAMIC_ACL, part, sizeof(part));
	CHECK(!t_veip_gate_takes(0, 0xe8010202, 0));
	CHECK(t_veip_gate_takes(0, 0xe8010203, 0));
	CHECK(t_veip_gate_takes(0, 0xe8010205, 0));
	CHECK(!t_veip_gate_takes(0, 0xe8010206, 0));
	CHECK(!t_veip_gate_takes(0, 0xe8010203, 8));
	CHECK(!t_veip_gate_takes(0, 0xef000001, 0));
	CHECK(t_veip_gate_takes(0, 0xef000001, 8));
	CHECK(!t_veip_gate_takes(0, 0xef000001, 9));
	CHECK(!t_veip_gate_takes(0, 0xe9000001, 0));
	CHECK(!t_veip_gate_takes(0, 0xea000001, 7));
	CHECK(t_veip_gate_takes(0xff0e, 0x10, 0));
	CHECK(t_veip_gate_takes(0xff0e, 0x1f, 12));
	CHECK(!t_veip_gate_takes(0xff0e, 0x20, 0));
	CHECK(!t_veip_gate_takes(0xff05, 0x10, 0));

	t_mframe_group(&frame, 0, 0xea000001);
	omci_set_u32(frame.ip_src, 0x0a000002);
	frame.n_tags = 2;
	CHECK(t_veip_gate_run(&frame, &des));
	CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	CHECK_EQ(des.n_mcast_profiles, 1);
	mib_clear(fx_mib);
}

static void test_veip_gate_tag(void)
{
	static const struct {
		uint8_t control;
		uint8_t untagged;
		uint8_t tagged;
	} cases[] = {
		{ MCAST_DS_PASS, 0, 1 },
		{ MCAST_DS_STRIP, 0, 0 },
		{ MCAST_DS_ADD, 1, 2 },
		{ MCAST_DS_REPLACE, 0, 1 },
		{ MCAST_DS_REPLACE_VID, 0, 1 },
	};
	uint8_t ds_tci[3] = { 0, 0x80, 60 };
	struct t_mframe frame;
	struct desired des;
	unsigned int i;

	t_veip_gate_fill();
	t_acl_row(MCAST_OPS_DYNAMIC_ACL, 1, 4095, ACL_VLAN_ANY, 0, 0xef000001,
		  0xefffffff);
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		ds_tci[0] = cases[i].control;
		mib_attr_set(mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 9),
			     MCAST_OPS_DS_TCI, ds_tci);
		t_mframe_group(&frame, 0, 0xef000001);
		CHECK(t_veip_gate_run(&frame, &des));
		CHECK_EQ(frame.copy_tags[0], cases[i].untagged);
		t_mframe_group(&frame, 0, 0xef000001);
		frame.n_tags = 1;
		frame.tci[0] = 5 << 13 | 8;
		CHECK(t_veip_gate_run(&frame, &des));
		CHECK_EQ(frame.copy_tags[0], cases[i].tagged);
		if (cases[i].control >= MCAST_DS_ADD)
			CHECK_EQ(frame.tci[frame.n_tags - 1] & 0xfff, 60);
		CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	}
	mib_clear(fx_mib);
}

/**
 * test_prio_groups - overlapping filters never share a priority
 *
 * Every fixture compiles to filter sets that do not depend on install
 * order; so does the VEIP service with a rule that derives its P-bit from
 * the DSCP.
 */
static void test_prio_groups(void)
{
	struct mib_inst *evtocd;
	uint8_t dscp_map[24];
	struct desired des;

	mib_fill(SCHED_POLICY_STRICT);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	t_desired_check(&des);
	mib_clear(fx_mib);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	t_dscp_map_fill(dscp_map);
	mib_attr_set(evtocd, 8, dscp_map);
	vlan_row(evtocd, 15, 4096, 15, 4096, 0, 0, 0, 15, 0, 0, 10, 100,
		 EVTOCD_TPID_8100);
	vlan_row(evtocd, 15, 4096, 8, 4096, 0, 0, 1, 15, 0, 0, 10, 200,
		 EVTOCD_TPID_8100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	t_desired_check(&des);
	mib_clear(fx_mib);

	sfu_fill();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	t_desired_check(&des);
	mib_clear(fx_mib);

	iphost_fill(false);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	t_desired_check(&des);
	mib_clear(fx_mib);

	mcast_fill();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	t_desired_check(&des);
	mib_clear(fx_mib);

	veip_mcast_fill(1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	t_desired_check(&des);
	mib_clear(fx_mib);
}

/**
 * t_drops - the drop filters of one chain of one device
 * @fs: the filters of the device
 * @dir: the direction
 * @chain: the chain
 * @tagged: true for the filters that drop tagged frames, false for those
 *	    that drop untagged ones
 *
 * Return: how many there are.
 */
static unsigned int t_drops(const struct tc_filters *fs, uint8_t dir,
			    uint8_t chain, bool tagged)
{
	unsigned int i, n = 0;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		if (filter->dir != dir || filter->chain != chain ||
		    filter->control != OA_CTL_DROP)
			continue;
		n += tagged ? filter->match.vlans != 0 :
		     filter->match.vlans == 0;
	}
	return n;
}

/**
 * t_forward_op_check - the directions of one VLAN filter on one device
 * @vf: the decoded VLAN tagging filter
 * @fs: the filters of the device
 * @in_dir: the direction of the frames that enter the bridge
 * @in_chain: the chain of the filter for them
 * @out_dir: the direction of the frames that leave the bridge
 * @out_chain: the chain of the filter for them
 */
static void t_forward_op_check(const struct model_vlan_filter *vf,
			       const struct tc_filters *fs, uint8_t in_dir,
			       uint8_t in_chain, uint8_t out_dir,
			       uint8_t out_chain)
{
	bool in = vf->tagged == FILTER_DISCARD || vf->tagged == FILTER_POSITIVE;
	bool out = in || vf->tagged == FILTER_NEGATIVE ||
		   vf->tagged == FILTER_POSITIVE_DA;
	bool untagged = vf->untagged == FILTER_DISCARD;

	CHECK_EQ(t_drops(fs, in_dir, in_chain, true) > 0, in);
	CHECK_EQ(t_drops(fs, out_dir, out_chain, true) > 0, out);
	CHECK_EQ(t_drops(fs, in_dir, in_chain, false) > 0, untagged);
	CHECK_EQ(t_drops(fs, out_dir, out_chain, false) > 0, untagged);
}

/**
 * test_forward_ops - every forward operation on a UNI and a GEM port
 *
 * ITU-T G.988 clause 9.3.11: (c) discards "Frames in both directions";
 * (h) filters both ingress and egress frames; (g) and (j) admit every
 * frame into the bridge and filter only the candidate egress frames. A
 * (j) port, operations 0x16 to 0x1B, takes no flooded frame.
 */
static void test_forward_ops(void)
{
	const struct model_bridge_port *uni, *gem;
	const uint8_t *list;
	struct mib_inst *vf;
	struct desired des;
	unsigned int op;

	for (op = 0; op <= 0x21; op++) {
		sfu_fill();
		vf = mib_inst_find(fx_mib, ME_CLASS_VLAN_FILTER, 0x0101);
		attr(vf, 2, op);
		list = mib_attr_ptr(vf, 1);
		vf = inst(ME_CLASS_VLAN_FILTER, 0x0102);
		mib_attr_set(vf, 1, list);
		attr(vf, 2, op);
		attr(vf, 3, 1);
		model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
		uni = port_of(&des.bridges[0], 0x0101);
		gem = port_of(&des.bridges[0], 0x0102);
		tcrules_devices_compile(&des, &plan);
		CHECK(uni && gem && t_device("lan1") && t_device("gem3000"));
		if (uni && gem) {
			bool action_j = op >= 0x16 && op <= 0x1b;

			CHECK_EQ(uni->filter.tagged == FILTER_POSITIVE_DA,
				 action_j);
			CHECK_EQ(uni->brport.bcast_flood, !action_j);
			CHECK_EQ(uni->brport.mcast_flood, !action_j);
			CHECK_EQ(uni->brport.unicast_flood, !action_j);
			CHECK_EQ(gem->brport.bcast_flood, !action_j);
		}
		if (uni && gem && t_device("lan1") && t_device("gem3000")) {
			t_forward_op_check(&uni->filter, t_device("lan1"),
					   OA_INGRESS, TC_CHAIN_STEP2,
					   OA_EGRESS, TC_CHAIN_STEP1);
			t_forward_op_check(&gem->filter, t_device("gem3000"),
					   OA_INGRESS, TC_CHAIN_STEP2,
					   OA_EGRESS, TC_CHAIN_STEP1);
		}
		mib_clear(fx_mib);
	}
}

/**
 * t_mapper_filter - the steering filter of one P-bit of a mapper device
 * @fs: the filters of the device
 * @vlans: the number of tags, 0 for untagged
 * @pbit: the outer P-bit, or -1
 *
 * Return: the filter in chain 2 of egress, or NULL.
 */
static const struct oa_filter *t_mapper_filter(const struct tc_filters *fs,
					       int vlans, int pbit)
{
	unsigned int i;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		if (filter->dir == OA_EGRESS &&
		    filter->chain == TC_CHAIN_STEP3 &&
		    filter->match.vlans == vlans &&
		    filter->match.outer_pbit == pbit && filter->match.dscp < 0)
			return filter;
	}
	return NULL;
}

/**
 * test_sfu_mapper - an 802.1p mapper on an SFU bridge
 *
 * ITU-T G.988 clause 9.3.10: "This ME directs upstream traffic to the
 * designated GEM ports." and "Downstream traffic arriving on any of the
 * IEEE 802.1p mapper's GEM ports is directed to the mapper's root TP."
 * One GEM network device is the bridge port of the mapper; its last egress
 * chain queues the P-bits of its own GEM port, redirects the others to
 * the second GEM network device and drops the P-bit whose pointer is null.
 * The second device hands what it receives to the first.
 */
static void test_sfu_mapper(void)
{
	const struct model_bridge_port *port;
	const struct tc_filters *root, *member;
	const struct oa_filter *filter;
	struct desired des;
	unsigned int pbit, i;

	sfu_mapper_fill();
	attr(mib_inst_find(fx_mib, ME_CLASS_MAPPER, 7), 2 + 6,
	     MAPPER_POINTER_NULL);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_maps, 0);
	CHECK_EQ(des.n_drops, 0);
	port = port_of(&des.bridges[0], 0x0102);
	CHECK(port);
	if (!port) {
		mib_clear(fx_mib);
		return;
	}
	CHECK_EQ(port->kind, PORT_MAPPER);
	CHECK_EQ(port->n_gems, 2);
	CHECK(port->mapper.present);
	CHECK(model_port_gem_bridged(&des, port, 3000));
	CHECK(!model_port_gem_bridged(&des, port, 3001));
	CHECK(model_gem_find(&des, 3001) && model_gem_find(&des, 3001)->netdev);
	CHECK(model_gem_find(&des, 3000)->no_offload);
	CHECK(model_gem_find(&des, 3001)->no_offload);

	tcrules_devices_compile(&des, &plan);
	root = t_device("gem3000");
	member = t_device("gem3001");
	CHECK(root && member);
	if (!root || !member) {
		mib_clear(fx_mib);
		return;
	}
	for (pbit = 0; pbit < 8; pbit++) {
		filter = t_mapper_filter(root, 1, pbit);
		CHECK(filter);
		if (!filter)
			continue;
		CHECK(t_mapper_filter(root, 2, pbit));
		if (pbit < 4) {
			CHECK_EQ(filter->mirred, OA_MIRRED_NONE);
			CHECK(!filter->police_set);
			CHECK_EQ(filter->control, OA_CTL_GOTO_CHAIN);
			CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP4);
		} else if (pbit == 6) {
			CHECK_EQ(filter->control, OA_CTL_DROP);
		} else {
			CHECK_EQ(filter->mirred, OA_MIRRED_EGRESS_REDIRECT);
			CHECK(!strcmp(filter->mirred_dev, "gem3001"));
		}
	}
	filter = t_mapper_filter(root, 0, -1);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->mirred, OA_MIRRED_NONE);
	filter = filter_at(root, OA_EGRESS, TC_CHAIN_STEP3, TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->control, OA_CTL_DROP);

	filter = filter_at(member, OA_EGRESS, TC_CHAIN_STEP1,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->control, OA_CTL_PASS);
	for (i = 0, pbit = 0; i < member->n; i++) {
		filter = &member->f[i];
		if (filter->dir != OA_INGRESS)
			continue;
		CHECK_EQ(filter->mirred, OA_MIRRED_INGRESS_REDIRECT);
		CHECK(!strcmp(filter->mirred_dev, "gem3000"));
		pbit++;
	}
	CHECK(pbit > 0);
	t_desired_check(&des);
	mib_clear(fx_mib);
}

/**
 * t_dscp_filter - the steering filter of one DSCP of a mapper device
 * @fs: the filters of the device
 * @dscp: the DSCP
 *
 * Return: the first filter in chain 2 of egress that matches @dscp, or
 * NULL.
 */
static const struct oa_filter *t_dscp_filter(const struct tc_filters *fs,
					     int dscp)
{
	unsigned int i;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		if (filter->dir == OA_EGRESS &&
		    filter->chain == TC_CHAIN_STEP3 &&
		    filter->match.dscp == dscp)
			return filter;
	}
	return NULL;
}

/**
 * test_mapper_dscp_not_live - a DSCP whose GEM port is not live yet
 *
 * ITU-T G.988 clause 9.3.10: the P-bit of an untagged frame comes from its
 * DSCP and "The unmarked frame is then directed to the GEM IW TP indicated
 * by the interwork TP pointer mappings." P-bits 4 to 7 point at a GEM port
 * without a T-CONT. Their DSCP values are discarded on the VEIP path and
 * on the SFU path, so that the rule for the other untagged frames does not
 * send them to the live GEM port.
 */
static void test_mapper_dscp_not_live(void)
{
	const struct oa_filter *filter;
	const struct tc_filters *root;
	struct mib_inst *mapper, *me;
	uint8_t dscp_map[24];
	struct tc_filters fs;
	struct desired des;
	unsigned int pbit;

	t_dscp_map_fill(dscp_map);
	mib_fill(SCHED_POLICY_STRICT);
	me = inst(ME_CLASS_GEM_CTP, 2);
	attr(me, 1, 2307);
	attr(me, 2, 0x8002);
	attr(me, 3, GEM_DIR_BIDIR);
	me = inst(ME_CLASS_GEM_IWTP, 2);
	attr(me, 1, 2);
	attr(me, 2, IWTP_OPTION_MAPPER);
	mapper = mib_inst_find(fx_mib, ME_CLASS_MAPPER, 1);
	for (pbit = 4; pbit < 8; pbit++)
		attr(mapper, 2 + pbit, 2);
	attr(mapper, 10, MAPPER_UNMARKED_DSCP);
	mib_attr_set(mapper, 11, dscp_map);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_drops, 32);
	tcrules_compile(&des, &fs);
	CHECK(t_drop_find(&fs, 0, -1, 40));
	CHECK(!t_drop_find(&fs, 0, -1, 8));
	CHECK(!t_drop_find(&fs, 1, 5, -1));
	t_desired_check(&des);
	mib_clear(fx_mib);

	sfu_mapper_fill();
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 5), 2, 0x8002);
	mapper = mib_inst_find(fx_mib, ME_CLASS_MAPPER, 7);
	attr(mapper, 10, MAPPER_UNMARKED_DSCP);
	mib_attr_set(mapper, 11, dscp_map);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_devices_compile(&des, &plan);
	root = t_device("gem3000");
	CHECK(root);
	filter = root ? t_dscp_filter(root, 40) : NULL;
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->control, OA_CTL_DROP);
	filter = root ? t_dscp_filter(root, 8) : NULL;
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->control, OA_CTL_GOTO_CHAIN);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_STEP4);
	}
	t_desired_check(&des);
	mib_clear(fx_mib);
}

/**
 * test_veip_port_filter - the VLAN tagging filter of the VEIP bridge port
 *
 * ITU-T G.988 clause 9.3.11 action (h) on the VEIP port filters frames in
 * both directions. The PON data interface applies it between the UNI-side
 * and the ANI-side tagging rules: chain 3 of egress and of ingress.
 */
static void test_veip_port_filter(void)
{
	static struct tc_filters fs;
	const struct oa_filter *filter;
	struct desired des;
	uint8_t dir;

	veip_mcast_fill(1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_UNI, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_ANI);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_VEIP, TC_PRIO_CATCH_ALL);
	CHECK(!filter);
	mib_clear(fx_mib);

	veip_mcast_fill(1);
	vid_filter_add(513, 100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_UNI, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_VEIP);
	filter = filter_at(&fs, OA_INGRESS, TC_CHAIN_DS_ANI, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_VEIP);
	for (dir = OA_EGRESS; dir <= OA_INGRESS; dir++) {
		uint8_t next = TC_CHAIN_ANI;

		if (dir == OA_INGRESS)
			next = TC_CHAIN_DS_UNI;

		filter = filter_find(&fs, dir, TC_CHAIN_VEIP, 1, 100, -1);
		CHECK(filter);
		if (filter) {
			CHECK_EQ(filter->control, OA_CTL_GOTO_CHAIN);
			CHECK_EQ(filter->goto_chain, next);
		}
		filter = filter_find(&fs, dir, TC_CHAIN_VEIP, 0, -1, -1);
		CHECK(filter && filter->control == OA_CTL_DROP);
		filter = filter_at(&fs, dir, TC_CHAIN_VEIP, TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->control == OA_CTL_DROP);
	}
	t_prio_groups_check(&fs);
	mib_clear(fx_mib);
}

/**
 * test_flood_limit - more flood GEM ports than mirror priorities
 *
 * Two VEIP bridges with seven GEM ports each that share one VLAN filter
 * give twelve flood GEM ports. Eleven priorities hold mirrors; the
 * twelfth GEM port is counted as dropped instead of being lost silently.
 */
static void test_flood_limit(void)
{
	static struct tc_filters fs;
	struct mib_inst *me;
	unsigned int i, j, floods = 0, mirrors = 0;
	struct desired des;

	mib_init(fx_mib);
	attr(inst(ME_CLASS_TCONT, 0x8001), 1, 1027);
	inst(ME_CLASS_VEIP, 0x0201);
	for (i = 0; i < 2; i++) {
		inst(ME_CLASS_BRIDGE, 700 + i);
		me = inst(ME_CLASS_BRIDGE_PORT, 800 + i * 16);
		attr(me, BRIDGE_PORT_BRIDGE_ID, 700 + i);
		attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_VEIP);
		attr(me, BRIDGE_PORT_TP_POINTER, 0x0201);
		for (j = 0; j < 7; j++) {
			uint16_t me_id = 100 + i * 7 + j;

			me = inst(ME_CLASS_GEM_CTP, me_id);
			attr(me, 1, 3100 + me_id);
			attr(me, 2, 0x8001);
			attr(me, 3, GEM_DIR_BIDIR);
			me = inst(ME_CLASS_GEM_IWTP, me_id);
			attr(me, 1, me_id);
			attr(me, 2, IWTP_OPTION_BRIDGE);
			me = inst(ME_CLASS_BRIDGE_PORT, 801 + i * 16 + j);
			attr(me, BRIDGE_PORT_BRIDGE_ID, 700 + i);
			attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
			attr(me, BRIDGE_PORT_TP_POINTER, me_id);
			me = inst(ME_CLASS_VLAN_FILTER, 801 + i * 16 + j);
			attr(me, 2, 1);
		}
	}
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	for (j = 0; j < des.n_gems; j++)
		floods += des.gems[j].flood;
	CHECK_EQ(floods, 12);
	tcrules_compile(&des, &fs);
	for (j = 0; j < fs.n; j++)
		mirrors += fs.f[j].mirred == OA_MIRRED_EGRESS_MIRROR;
	CHECK_EQ(mirrors, TC_PRIO_CONTROL - TC_PRIO_MCAST);
	CHECK_EQ(fs.dropped, floods - mirrors);
	mib_clear(fx_mib);
}

static void test_vlan_per_port(void)
{
	struct mib_inst *me;
	struct desired des;
	unsigned int unsupported;

	veip_mcast_fill(1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	unsupported = des.bridges_unsupported;
	me = inst(ME_CLASS_EVTOCD, 0x0901);
	attr(me, 1, EVTOCD_ASSOC_GEM_IWTP);
	attr(me, 3, 0x8100);
	attr(me, 7, 1);
	me = inst(ME_CLASS_EVTOCD, 0x0902);
	attr(me, 1, EVTOCD_ASSOC_GEM_IWTP);
	attr(me, 3, 0x8100);
	attr(me, 7, 2);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(port_of(&des.bridges[0], 2306)->vlan.me_id, 0x0901);
	CHECK_EQ(port_of(&des.bridges[0], 2310)->vlan.me_id, 0x0902);
	CHECK_EQ(des.bridges_unsupported, unsupported);
	mib_clear(fx_mib);
}

static unsigned int t_dir_filters(const struct tc_filters *fs, uint8_t dir)
{
	unsigned int i, n = 0;

	for (i = 0; i < fs->n; i++)
		n += fs->f[i].dir == dir;
	return n;
}

static const struct oa_filter *t_op_filter(const struct tc_filters *fs,
					   uint8_t dir, uint8_t chain,
					   uint8_t kind)
{
	unsigned int i;

	for (i = 0; i < fs->n; i++) {
		if (fs->f[i].dir == dir && fs->f[i].chain == chain &&
		    fs->f[i].n_vlan_ops && fs->f[i].vlan_ops[0].kind == kind)
			return &fs->f[i];
	}
	return NULL;
}

static void test_ani_vlan_scope(void)
{
	static struct tc_filters fs;
	const struct oa_filter *filter;
	const struct tc_filters *dev;
	struct mib_inst *me;
	struct desired des;
	uint8_t tag_chain = TC_CHAIN_SCOPE_BASE;

	veip_mcast_fill(2);
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      2310));
	t_evtocd_add(EVTOCD_ASSOC_GEM_IWTP, 1, 100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 1);
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      4095));
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_scopes, 2);
	CHECK(des.scopes[1].tagging);
	CHECK_EQ(des.n_maps, 2);
	CHECK_EQ(des.maps[0].gem_id, MODEL_MAP_SCOPE(1));
	CHECK_EQ(des.maps[0].scope, MODEL_SCOPE_ROOT);
	CHECK_EQ(des.maps[0].tag, 0);
	CHECK_EQ(des.maps[1].gem_id, 2306);
	CHECK_EQ(des.maps[1].scope, 1);
	CHECK_EQ(des.maps[1].tag, -1);
	CHECK_EQ(des.bridges_unsupported, 0);
	tcrules_compile(&des, &fs);
	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 0, -1, -1);
	CHECK(filter && filter->control == OA_CTL_GOTO_CHAIN &&
	      filter->goto_chain == tag_chain && filter->priority < 0);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_QUEUE, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->control == OA_CTL_DROP);
	filter = t_op_filter(&fs, OA_EGRESS, tag_chain, OA_VLAN_PUSH);
	CHECK(filter && filter->vlan_ops[0].vid == 100 &&
	      filter->goto_chain == tag_chain + 1);
	filter = filter_at(&fs, OA_EGRESS, tag_chain, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == tag_chain + 1);
	filter = filter_at(&fs, OA_EGRESS, tag_chain + 1, TC_PRIO_RULES);
	CHECK(filter && filter->match.vlans < 0 &&
	      filter->priority == model_gem_find(&des, 2306)->hwq);
	filter = filter_at(&fs, OA_EGRESS, tag_chain + 1, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->control == OA_CTL_DROP);
	CHECK(!t_op_filter(&fs, OA_EGRESS, TC_CHAIN_ANI, OA_VLAN_PUSH));
	filter = t_op_filter(&fs, OA_INGRESS, TC_CHAIN_DS_ANI, OA_VLAN_POP);
	CHECK(filter && filter->match.outer_vid == 100);
	mib_clear(fx_mib);

	veip_mcast_fill(2);
	t_evtocd_add(EVTOCD_ASSOC_GEM_IWTP, 2, 100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(port_of(&des.bridges[0], 2306)->place, PORT_PLACE_PON);
	CHECK_EQ(port_of(&des.bridges[0], 2310)->place, PORT_PLACE_DEVICE);
	CHECK(!port_of(&des.bridges[0], 2306)->vlan.present);
	CHECK(port_of(&des.bridges[0], 2310)->vlan.present);
	CHECK_EQ(des.bridges_unsupported, 0);
	tcrules_compile(&des, &fs);
	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 0, -1, -1);
	CHECK(filter && filter->goto_chain != tag_chain &&
	      filter->priority == model_gem_find(&des, 2306)->hwq);
	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 1, -1, -1);
	CHECK(filter && filter->goto_chain == tag_chain);
	CHECK(t_op_filter(&fs, OA_EGRESS, tag_chain, OA_VLAN_PUSH));
	CHECK(!t_op_filter(&fs, OA_INGRESS, TC_CHAIN_DS_ANI, OA_VLAN_POP));
	filter = filter_at(&fs, OA_INGRESS, TC_CHAIN_DS_ANI,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->control == OA_CTL_GOTO_CHAIN);
	tcrules_devices_compile(&des, &plan);
	dev = t_device("gem2310");
	CHECK(dev != NULL);
	if (dev) {
		filter = filter_at(dev, OA_INGRESS, TC_CHAIN_DS_POLICE,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->goto_chain == TC_CHAIN_DS_ANI);
		filter = t_op_filter(dev, OA_INGRESS, TC_CHAIN_DS_ANI,
				     OA_VLAN_POP);
		CHECK(filter && filter->match.outer_vid == 100 &&
		      filter->goto_chain == TC_CHAIN_DS_PORT &&
		      filter->mirred == OA_MIRRED_NONE);
		filter = filter_at(dev, OA_INGRESS, TC_CHAIN_DS_PORT, 1);
		CHECK(filter && filter->match.vlans == 0 &&
		      filter->control == OA_CTL_DROP);
		filter = filter_at(dev, OA_INGRESS, TC_CHAIN_DS_PORT,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->goto_chain == TC_CHAIN_DS_UNI);
		filter = filter_at(dev, OA_INGRESS, TC_CHAIN_DS_UNI,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->control == OA_CTL_PASS &&
		      filter->mirred == OA_MIRRED_INGRESS_REDIRECT);
		CHECK_EQ(t_dir_filters(dev, OA_EGRESS), 0);
	}
	mib_clear(fx_mib);

	veip_mcast_fill(2);
	t_evtocd_add(EVTOCD_ASSOC_MCAST_IWTP, 3, 100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_scopes, 1);
	CHECK_EQ(des.bridges_unsupported, 0);
	tcrules_compile(&des, &fs);
	CHECK(!t_op_filter(&fs, OA_EGRESS, TC_CHAIN_ANI, OA_VLAN_PUSH));
	filter = t_op_filter(&fs, OA_INGRESS, TC_CHAIN_DS_ANI, OA_VLAN_POP);
	CHECK(filter && filter->match.outer_vid == 100);
	me = inst(ME_CLASS_EVTOCD, 0x0902);
	attr(me, 1, EVTOCD_ASSOC_GEM_IWTP);
	attr(me, 7, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 1);
	mib_clear(fx_mib);
}

static void test_ani_filter_downstream(void)
{
	static struct tc_filters fs;
	const struct oa_filter *filter;
	struct desired des;

	veip_mcast_fill(2);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK(!filter_at(&fs, OA_INGRESS, TC_CHAIN_DS_PORT, 1));
	filter = filter_at(&fs, OA_INGRESS, TC_CHAIN_DS_ANI,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_DS_UNI);

	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      4095));
	vid_filter_add(2310, 60);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	filter = filter_at(&fs, OA_INGRESS, TC_CHAIN_DS_ANI,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_DS_PORT);
	filter = filter_at(&fs, OA_INGRESS, TC_CHAIN_DS_PORT, 1);
	CHECK(filter && filter->match.vlans == 0 &&
	      filter->control == OA_CTL_GOTO_CHAIN &&
	      filter->goto_chain == TC_CHAIN_DS_UNI);
	filter = filter_find(&fs, OA_INGRESS, TC_CHAIN_DS_PORT, 1, 60, -1);
	CHECK(filter && filter->goto_chain == TC_CHAIN_DS_UNI);
	CHECK(filter_find(&fs, OA_INGRESS, TC_CHAIN_DS_PORT, 2, 60, -1));
	filter = filter_at(&fs, OA_INGRESS, TC_CHAIN_DS_PORT,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->control == OA_CTL_DROP);
	mib_clear(fx_mib);
}

static void test_filter_negative(void)
{
	static struct tc_filters fs;
	const struct oa_filter *filter;
	unsigned int i, listed = 0, rest = 0;
	uint32_t first, second;
	struct desired des;

	veip_mcast_fill(2);
	vid_filter_add(2306, 60);
	attr(mib_inst_find(fx_mib, ME_CLASS_VLAN_FILTER, 2306), 2, 0x05);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 0);
	CHECK_EQ(des.n_scopes, 2);
	CHECK(des.scopes[1].rest && !des.scopes[1].tagging);
	first = port_of(&des.bridges[0], 2306)->gem_ids[0];
	second = port_of(&des.bridges[0], 2310)->gem_ids[0];
	for (i = 0; i < des.n_maps; i++) {
		const struct model_map *map = &des.maps[i];

		if (map->gem_id == first) {
			CHECK_EQ(map->scope, MODEL_SCOPE_ROOT);
			CHECK_EQ(listed, 1);
			CHECK_EQ(rest, 0);
		}
		if (map->gem_id == second)
			CHECK_EQ(map->scope, 1);
		if (map->gem_id != MODEL_MAP_SCOPE(1))
			continue;
		CHECK_EQ(map->scope, MODEL_SCOPE_ROOT);
		listed += map->tag == 1 && map->vid == 60;
		rest += map->tag == -1;
	}
	CHECK_EQ(listed, 1);
	CHECK_EQ(rest, 1);
	tcrules_compile(&des, &fs);
	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 1, 60, -1);
	CHECK(filter && filter->control == OA_CTL_GOTO_CHAIN &&
	      filter->goto_chain == TC_CHAIN_SCOPE_BASE + 1);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_SCOPE_BASE + 1,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->control == OA_CTL_DROP);
	mib_clear(fx_mib);
}

static void test_veip_unknown_discard(void)
{
	struct desired des;

	veip_mcast_fill(1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 0);
	attr(mib_inst_find(fx_mib, ME_CLASS_BRIDGE, 512),
	     BRIDGE_UNKNOWN_DISCARD, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 1);
	mib_clear(fx_mib);
}

static void test_stp_unapplied(void)
{
	static struct desired des;
	struct mib_inst *bridge, *uni;

	sfu_fill();
	bridge = mib_inst_find(fx_mib, ME_CLASS_BRIDGE, 1);
	uni = mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT, 0x0101);
	attr(uni, BRIDGE_PORT_PATH_COST, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 0);
	attr(bridge, BRIDGE_STP, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(des.bridges[0].stp.enabled);
	CHECK_EQ(des.bridges_unsupported, 2);
	attr(uni, BRIDGE_PORT_STP, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(des.bridges[0].stp.enabled);
	CHECK_EQ(des.bridges_unsupported, 2);
	attr(uni, BRIDGE_PORT_PATH_COST, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 1);
	mib_clear(fx_mib);
}

static void test_veip_uni_count(void)
{
	struct mib_inst *me;
	struct desired des;

	veip_mcast_fill(1);
	me = inst(ME_CLASS_BRIDGE_PORT, 514);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 512);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_PPTP_UNI);
	attr(me, BRIDGE_PORT_TP_POINTER, 0x0101);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.bridges[0].sfu);
	CHECK_EQ(des.bridges_unsupported, 1);
	mib_clear(fx_mib);
}

static void test_vlan_veip_bridge_uni(void)
{
	struct mib_inst *me;
	struct desired des;
	unsigned int unsupported;

	veip_mcast_fill(1);
	me = inst(ME_CLASS_BRIDGE_PORT, 0x0b01);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 512);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_PPTP_UNI);
	attr(me, BRIDGE_PORT_TP_POINTER, seed_uni_instance(0));
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	unsupported = des.bridges_unsupported;
	t_evtocd_add(EVTOCD_ASSOC_PPTP_ETH_UNI, seed_uni_instance(0), 100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.uni_vlan.present);
	CHECK_EQ(des.bridges_unsupported, unsupported + 1);
	mib_clear(fx_mib);
}

/**
 * t_mcast_package - a multicast subscriber port with one service package
 * @vid: the VID (UNI) of the package row
 * @max_groups: the max simultaneous groups of the package row
 * @ds_control: the downstream IGMP and multicast TCI control
 * @des: the desired state, overwritten
 *
 * Return: the UNI bridge port, or NULL.
 */
static const struct model_bridge_port *t_mcast_package(uint16_t vid,
						       uint16_t max_groups,
						       uint8_t ds_control,
						       struct desired *des)
{
	uint8_t ds_tci[3] = { ds_control, 0x81, 0x90 };
	uint8_t row[MCAST_PACKAGE_ROW] = { 0 };
	struct mib_inst *cfg;

	mcast_fill();
	mib_attr_set(mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 1),
		     MCAST_OPS_DS_TCI, ds_tci);
	cfg = mib_inst_find(fx_mib, ME_CLASS_MCAST_SUBSCR_CFG, 0x0101);
	omci_set_u16(row + 2, vid);
	omci_set_u16(row + 4, max_groups);
	omci_set_u16(row + 10, 1);
	mib_row_add(cfg, MCAST_SUBSCR_PACKAGES, row, sizeof(row));
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, des);
	mib_clear(fx_mib);
	return port_of(&des->bridges[0], 0x0101);
}

/**
 * test_mcast_package - the service package of a multicast subscriber
 *
 * ITU-T G.988 clause 9.3.28: a package row with max simultaneous groups 0
 * imposes no limit and leaves the limit of the ME (8); a lower row limit
 * wins. A VID (UNI) of 4096 "Matches untagged IGMP/MLD messages only";
 * clause 9.3.27 then has control 5 add the tag of the attribute and
 * controls 6 and 7 strip the outer tag. A VID goes into the tag with the
 * P-bits of the attribute; tc takes no VID 4095.
 */
static void test_mcast_package(void)
{
	const struct model_bridge_port *port;
	struct desired des;
	uint8_t control;

	port = t_mcast_package(MCAST_VID_UNSPECIFIED, 0, MCAST_DS_REPLACE,
			       &des);
	CHECK(port && port->brport.mcast_max_groups == 8);
	port = t_mcast_package(MCAST_VID_UNSPECIFIED, 5, MCAST_DS_REPLACE,
			       &des);
	CHECK(port && port->brport.mcast_max_groups == 5);
	port = t_mcast_package(MCAST_VID_UNSPECIFIED, 20, MCAST_DS_REPLACE,
			       &des);
	CHECK(port && port->brport.mcast_max_groups == 8);

	port = t_mcast_package(MCAST_VID_UNTAGGED, 0, MCAST_DS_ADD_UNI, &des);
	CHECK(port && port->mcast.ds_control == MCAST_DS_ADD);
	CHECK(port && port->mcast.ds_tci == 0x8190);
	port = t_mcast_package(MCAST_VID_UNTAGGED, 0, MCAST_DS_REPLACE_UNI,
			       &des);
	CHECK(port && port->mcast.ds_control == MCAST_DS_STRIP);
	port = t_mcast_package(MCAST_VID_UNTAGGED, 0, MCAST_DS_REPLACE_VID_UNI,
			       &des);
	CHECK(port && port->mcast.ds_control == MCAST_DS_STRIP);
	CHECK(!(des.bridges[0].mcast_unsupported & MCAST_UNSUP_DS_UNI_VID));
	port = t_mcast_package(MCAST_VID_UNSPECIFIED, 0, MCAST_DS_REPLACE_UNI,
			       &des);
	CHECK(port && port->mcast.ds_control == MCAST_DS_REPLACE);

	for (control = MCAST_DS_ADD_UNI; control <= MCAST_DS_REPLACE_VID_UNI;
	     control++) {
		port = t_mcast_package(500, 0, control, &des);
		CHECK(port && port->mcast.ds_control == control - 3);
		CHECK(port && port->mcast.ds_tci == (0x8000 | 500));
		CHECK(!(des.bridges[0].mcast_unsupported &
			MCAST_UNSUP_DS_UNI_VID));
	}
	port = t_mcast_package(MCAST_VID_MAX + 1, 0, MCAST_DS_ADD_UNI, &des);
	CHECK(port && port->mcast.ds_control == MCAST_DS_PASS);
	CHECK(des.bridges[0].mcast_unsupported & MCAST_UNSUP_DS_UNI_VID);
}

/**
 * t_locked_pon - whether the PON data interface drops all VEIP traffic
 * @des: the desired state
 *
 * Return: true when egress chain 0 and ingress chain 0 hold only a drop.
 */
static bool t_locked_pon(const struct desired *des)
{
	static struct tc_filters fs;
	const struct oa_filter *up, *down;

	tcrules_compile(des, &fs);
	up = filter_at(&fs, OA_EGRESS, TC_CHAIN_UNI, TC_PRIO_LOCK);
	down = filter_at(&fs, OA_INGRESS, TC_CHAIN_DS_POLICE, TC_PRIO_LOCK);
	return fs.n == 2 && up && up->control == OA_CTL_DROP && down &&
	       down->control == OA_CTL_DROP;
}

static void t_catch_alls(void)
{
	static struct tc_filters fs;
	struct desired des;
	unsigned int i;

	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.veip_locked);
	tcrules_compile(&des, &fs);
	for (i = 0; i < fs.n; i++)
		CHECK(fs.f[i].chain || fs.f[i].prio != TC_PRIO_LOCK);
	CHECK(filter_at(&fs, OA_EGRESS, TC_CHAIN_UNI, TC_PRIO_CATCH_ALL));
	CHECK(filter_at(&fs, OA_INGRESS, TC_CHAIN_DS_POLICE,
			TC_PRIO_CATCH_ALL));
}

static void test_catch_alls(void)
{
	mib_init(fx_mib);
	t_catch_alls();
	mib_clear(fx_mib);
	mib_fill(SCHED_POLICY_STRICT);
	t_catch_alls();
	mib_clear(fx_mib);
	sfu_fill();
	t_catch_alls();
	mib_clear(fx_mib);
}

/**
 * test_admin_lock - administrative locks stop user traffic
 *
 * ITU-T G.988 clause 9.1.1: a locked ONU-G locks "the functions performed
 * by the ONU as an entirety" (clause A.1.6: "preventing all user traffic
 * from flowing"): no bridge, no classifier rule, a drop on the PON data
 * interface. A locked PON circuit pack does the same. A locked VEIP
 * (clause 9.5.5) or VEIP circuit pack stops the VEIP service; a locked
 * Ethernet circuit pack (clause 9.1.6) locks its UNI ports.
 */
static void test_admin_lock(void)
{
	struct desired des;

	mib_fill(SCHED_POLICY_STRICT);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.onu_locked && !des.veip_locked);
	CHECK(!t_locked_pon(&des));
	attr(inst(ME_CLASS_ONU_G, 0), ONU_G_ADMIN_STATE, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(des.onu_locked && des.veip_locked);
	CHECK_EQ(des.n_gems, 1);
	CHECK_EQ(des.n_maps, 0);
	CHECK(t_locked_pon(&des));
	mib_clear(fx_mib);

	mib_fill(SCHED_POLICY_STRICT);
	attr(mib_inst_find(fx_mib, ME_CLASS_VEIP, 0x0201), VEIP_ADMIN_STATE, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.onu_locked && des.veip_locked);
	CHECK(t_locked_pon(&des));
	mib_clear(fx_mib);

	mib_fill(SCHED_POLICY_STRICT);
	attr(inst(ME_CLASS_CIRCUIT_PACK, 0x0102), CIRCUIT_PACK_ADMIN_STATE, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.onu_locked && des.veip_locked);
	mib_clear(fx_mib);

	sfu_fill();
	attr(inst(ME_CLASS_ONU_G, 0), ONU_G_ADMIN_STATE, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_bridges, 0);
	CHECK(!model_gem_find(&des, 3000)->netdev);
	mib_clear(fx_mib);

	sfu_fill();
	attr(inst(ME_CLASS_CIRCUIT_PACK, 0x0180), CIRCUIT_PACK_ADMIN_STATE, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(des.onu_locked);
	CHECK_EQ(des.n_bridges, 0);
	mib_clear(fx_mib);

	sfu_fill();
	attr(inst(ME_CLASS_CIRCUIT_PACK, 0x0101), CIRCUIT_PACK_ADMIN_STATE, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.onu_locked);
	CHECK(des.bridges[0].ports[0].locked);
	mib_clear(fx_mib);
}

/**
 * test_gem_td_downstream - the downstream traffic descriptor of a GEM port
 *
 * ITU-T G.988 clause 9.2.3 attribute 9 points at the downstream traffic
 * descriptor; attribute 8 is the encryption state and names none.
 */
static void test_gem_td_downstream(void)
{
	struct mib_inst *gem;
	struct desired des;

	mib_fill(SCHED_POLICY_STRICT);
	gem = mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 1);
	attr(gem, 9, 1);
	attr(gem, 8, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(des.gems[0].police_ds_set);
	CHECK_EQ(des.gems[0].police_ds.cir, 100000);
	attr(gem, 9, 0);
	attr(gem, 8, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.gems[0].police_ds_set);
	mib_clear(fx_mib);
}

/**
 * test_downstream_table - the inverses of ITU-T G.988 Table 9.3.13-2
 *
 * Downstream mode 2 ("Filter on VID and P-bit value. On a match, perform
 * the inverse operation on both the VID and P-bit value") for the rows of
 * Table 9.3.13-2 that tc can carry: insert one or two tags into an
 * untagged, a single tagged and a double tagged frame, modify one tag,
 * modify one tag and insert one, modify both tags, remove one and remove
 * both. For "Modify and insert tag: C-F→Y-X-F" the table strips only Y;
 * the inverse restores C, the inverse operation of mode 2. Where the
 * table filters on "X and C", the inverse matches the kept tag C behind
 * the added tag X. Mode 1 forwards every frame unmodified and emits no
 * inverse; mode 8 discards every frame.
 */
static void test_downstream_table(void)
{
	const struct oa_filter *filter;
	unsigned int i, j;

	for (i = 0; i < ARRAY_SIZE(t_ds_rows); i++) {
		const struct t_ds_row *row = &t_ds_rows[i];

		filter = t_ds_rule(&ds_filters, EVTOCD_DS_VID_PBIT,
				   row->f_outer_prio, row->f_outer_vid,
				   row->f_inner_prio, row->f_inner_vid,
				   row->remove, row->t_outer_prio,
				   row->t_outer_vid, row->t_inner_prio,
				   row->t_inner_vid);
		CHECK(filter);
		if (!filter)
			continue;
		CHECK_EQ(filter->match.vlans, row->vlans);
		CHECK_EQ(filter->match.outer_vid, row->outer_vid);
		CHECK_EQ(filter->match.inner_vid, row->inner_vid);
		CHECK_EQ(filter->n_vlan_ops, row->n_ops);
		for (j = 0; j < row->n_ops; j++) {
			CHECK_EQ(filter->vlan_ops[j].kind, row->ops[j]);
			if (row->op_vid[j] >= 0)
				CHECK_EQ(filter->vlan_ops[j].vid,
					 row->op_vid[j]);
		}
	}

	filter = t_ds_rule(&ds_filters, EVTOCD_DS_FORWARD, 15, 4096, 15, 4096,
			   0, 15, 0, 3, 100);
	CHECK(!filter);
	CHECK(!filter_at(&ds_filters, OA_INGRESS, TC_CHAIN_DS_UNI,
			 TC_PRIO_CATCH_ALL));
	filter = t_ds_rule(&ds_filters, EVTOCD_DS_DISCARD, 15, 4096, 15, 4096,
			   0, 15, 0, 3, 100);
	CHECK(!filter);
	filter = filter_at(&ds_filters, OA_INGRESS, TC_CHAIN_DS_UNI,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->control == OA_CTL_DROP);
}

/**
 * t_handle - the handle of a filter
 * @filter: the filter, or NULL
 *
 * Return: the handle, or 0 for no filter.
 */
static uint32_t t_handle(const struct oa_filter *filter)
{
	return filter ? filter->handle : 0;
}

/**
 * test_handle_content - a changed rule at the same position changes handle
 *
 * The reconciler compares handles only, so every field a filter installs
 * must reach its handle. Three changes keep the position of the filter:
 * the untagged action of forward operation 0x10 against 0x0F on a UNI
 * (drop against pass); a null mapper pointer against a GEM port (drop
 * against pass); the queue of a GEM port (skb priority 3 against 4).
 */
static void test_handle_content(void)
{
	const struct tc_filters *fs;
	struct tc_filters queue_fs;
	struct desired des;
	uint32_t before;

	sfu_fill();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_devices_compile(&des, &plan);
	fs = t_device("lan1");
	before = fs ? t_handle(filter_at(fs, OA_INGRESS, TC_CHAIN_STEP2, 1)) :
		      0;
	CHECK(before);
	attr(mib_inst_find(fx_mib, ME_CLASS_VLAN_FILTER, 0x0101), 2, 0x0f);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_devices_compile(&des, &plan);
	fs = t_device("lan1");
	CHECK(fs && t_handle(filter_at(fs, OA_INGRESS, TC_CHAIN_STEP2, 1)));
	CHECK(fs && t_handle(filter_at(fs, OA_INGRESS, TC_CHAIN_STEP2, 1)) !=
		    before);
	mib_clear(fx_mib);

	sfu_mapper_fill();
	attr(mib_inst_find(fx_mib, ME_CLASS_MAPPER, 7), 2, MAPPER_POINTER_NULL);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_devices_compile(&des, &plan);
	fs = t_device("gem3000");
	before = fs ? t_handle(t_mapper_filter(fs, 1, 0)) : 0;
	CHECK(before);
	attr(mib_inst_find(fx_mib, ME_CLASS_MAPPER, 7), 2, 2);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_devices_compile(&des, &plan);
	fs = t_device("gem3000");
	CHECK(fs && t_handle(t_mapper_filter(fs, 1, 0)));
	CHECK(fs && t_handle(t_mapper_filter(fs, 1, 0)) != before);
	mib_clear(fx_mib);

	mib_fill(SCHED_POLICY_STRICT);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &queue_fs);
	before = t_handle(filter_find(&queue_fs, OA_EGRESS, TC_CHAIN_QUEUE, 0,
				      -1, -1));
	CHECK(before);
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 1), 4, 0x800d);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.gems[0].hwq, 1);
	tcrules_compile(&des, &queue_fs);
	CHECK(t_handle(filter_find(&queue_fs, OA_EGRESS, TC_CHAIN_QUEUE, 0, -1,
				   -1)) != before);
	mib_clear(fx_mib);
}

/**
 * t_policers - the filters of one direction that carry a policer
 * @fs: the filters
 * @dir: the direction
 *
 * Return: how many there are.
 */
static unsigned int t_policers(const struct tc_filters *fs, uint8_t dir)
{
	unsigned int i, n = 0;

	for (i = 0; i < fs->n; i++)
		n += fs->f[i].dir == dir && fs->f[i].police_set;
	return n;
}

/**
 * test_police_per_gem - one token bucket per GEM port and direction
 *
 * ITU-T G.988 clause 9.2.3: attributes 5 and 9 point at the one traffic
 * descriptor of the GEM port for each direction. The 17 classifier filters
 * of GEM port 2306 share one policer upstream and one downstream; every
 * downstream frame goes on to the inverse ANI-side rules. On an 802.1p
 * mapper of an SFU bridge the P-bits of the GEM port that stands for the
 * mapper share one policer as well.
 */
static void test_police_per_gem(void)
{
	static struct tc_filters fs;
	const struct oa_filter *filter;
	const struct tc_filters *root;
	struct desired des;
	unsigned int i, rules = 0;

	mib_fill(SCHED_POLICY_STRICT);
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 1), 9, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK_EQ(t_policers(&fs, OA_EGRESS), 1);
	CHECK_EQ(t_policers(&fs, OA_INGRESS), 1);
	for (i = 0; i < fs.n; i++) {
		if (fs.f[i].dir != OA_INGRESS ||
		    fs.f[i].chain != TC_CHAIN_DS_POLICE ||
		    fs.f[i].prio == TC_PRIO_CATCH_ALL)
			continue;
		rules++;
		CHECK(fs.f[i].prio > TC_PRIO_LOCK);
		CHECK_EQ(fs.f[i].goto_chain, TC_CHAIN_GEM_BASE);
	}
	CHECK_EQ(rules, 17);
	filter = filter_at(&fs, OA_INGRESS, TC_CHAIN_GEM_BASE,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter);
	if (filter) {
		CHECK(filter->police_set);
		CHECK_EQ(filter->police.cir, 100000);
		CHECK_EQ(filter->goto_chain, TC_CHAIN_DS_ANI);
	}
	filter = filter_at(&fs, OA_INGRESS, TC_CHAIN_DS_POLICE,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_DS_ANI);
	mib_clear(fx_mib);

	sfu_mapper_fill();
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 2), 5, 2);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_devices_compile(&des, &plan);
	root = t_device("gem3000");
	CHECK(root);
	if (root) {
		CHECK_EQ(t_policers(root, OA_EGRESS), 1);
		filter = filter_at(root, OA_EGRESS, TC_CHAIN_STEP4,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->police_set &&
		      filter->police.cir == 500000);
	}
	mib_clear(fx_mib);
}

/**
 * t_brport_receive_only - whether the flags of a port let it only receive
 * @bp: the bridge-port flags
 *
 * Return: true when the port neither learns nor takes a flooded frame.
 */
static bool t_brport_receive_only(const struct oa_brport *bp)
{
	return !bp->learning && !bp->unicast_flood && !bp->mcast_flood &&
	       !bp->bcast_flood && bp->isolated &&
	       bp->mcast_router == BRPORT_ROUTER_DISABLED;
}

/**
 * test_receive_only - a GEM port that only receives learns nothing
 *
 * A GEM port of direction ANI-to-UNI (ITU-T G.988 clause 9.2.3) cannot
 * send upstream; neither does a GEM interworking termination point of
 * option 6, downstream broadcast (clause 9.2.4). The bridge must not learn
 * a MAC address on such a port nor flood frames to it. A bidirectional
 * GEM port of option 1 learns and floods.
 */
static void test_receive_only(void)
{
	const struct model_bridge_port *port;
	struct desired des;

	sfu_fill();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	port = port_of(&des.bridges[0], 0x0102);
	CHECK(port && !port->receive_only);
	CHECK(port && port->brport.learning && port->brport.bcast_flood);
	mib_clear(fx_mib);

	sfu_fill();
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 2), 3, GEM_DIR_DOWNSTREAM);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	port = port_of(&des.bridges[0], 0x0102);
	CHECK(port && port->receive_only);
	CHECK(port && t_brport_receive_only(&port->brport));
	port = port_of(&des.bridges[0], 0x0101);
	CHECK(port && port->brport.learning);
	mib_clear(fx_mib);

	sfu_fill();
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_IWTP, 2), 2,
	     IWTP_OPTION_BROADCAST);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	port = port_of(&des.bridges[0], 0x0102);
	CHECK(port && port->receive_only);
	CHECK(port && t_brport_receive_only(&port->brport));
	mib_clear(fx_mib);
}

/**
 * t_vid_filter - let a bridge port pass one VID only
 * @port_me: the bridge port
 * @vid: the VID
 */
static void t_vid_filter(uint16_t port_me, uint16_t vid)
{
	struct mib_inst *me = inst(ME_CLASS_VLAN_FILTER, port_me);
	uint8_t list[24] = { 0 };

	omci_set_u16(list, vid);
	mib_attr_set(me, 1, list);
	attr(me, 2, 0x10);
	attr(me, 3, 1);
}

static unsigned int t_vid_count(const struct tc_filters *fs, uint8_t dir,
				int vid)
{
	unsigned int i, n = 0;

	for (i = 0; i < fs->n; i++)
		n += fs->f[i].dir == dir && fs->f[i].match.outer_vid == vid;
	return n;
}

/**
 * t_joined_sfu - the two CTPs of a GEM port sit on two ports of an SFU bridge
 * @down_port: the bridge port of the downstream CTP
 */
static void t_joined_sfu(uint16_t down_port)
{
	const struct model_bridge_port *up, *down;
	const struct tc_filters *fs;
	unsigned int i, devices = 0;
	struct desired des;

	sfu_fill();
	gem_ctp_split(2, 3, GEM_DIR_DOWNSTREAM);
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 2), 9, 0);
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 3), 9, 2);
	gem_port_add(down_port, 1, 3);
	t_vid_filter(0x0102, 100);
	t_vid_filter(down_port, 200);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);

	CHECK_EQ(des.gems[0].state, GEM_STATE_LIVE);
	CHECK_EQ(des.gems[0].dir, GEM_DIR_BIDIR);
	CHECK_EQ(des.gems[0].tcont_index, 1);
	CHECK(des.gems[0].police_ds_set);
	CHECK(des.gems[0].no_offload);
	CHECK_EQ(des.gems[1].state, GEM_STATE_JOINED);
	up = port_of(&des.bridges[0], 0x0102);
	down = port_of(&des.bridges[0], down_port);
	CHECK(up && up->n_gems == 1 && !up->receive_only);
	CHECK(up && up->brport.learning && up->brport.bcast_flood);
	CHECK(down && !down->n_gems);

	tcrules_devices_compile(&des, &plan);
	for (i = 0; i < plan.n; i++)
		devices += !strcmp(plan.dev[i]->name, "gem3000");
	CHECK_EQ(devices, 1);
	fs = t_device("gem3000");
	CHECK(fs && t_vid_count(fs, OA_EGRESS, 100));
	CHECK(fs && !t_vid_count(fs, OA_EGRESS, 200));
	CHECK(fs && t_vid_count(fs, OA_INGRESS, 200));
	CHECK(fs && !t_vid_count(fs, OA_INGRESS, 100));
	CHECK(fs && t_policers(fs, OA_INGRESS) == 1);
	mib_clear(fx_mib);
}

/**
 * t_joined_veip - the steering of the VEIP path does not see the join
 * @mapper: whether the upstream CTP is behind the 802.1p mapper
 * @down_bridge: the bridge of the downstream CTP; the service is on bridge 0
 * @down_port: the bridge port of the downstream CTP
 */
static void t_joined_veip(bool mapper, uint16_t down_bridge,
			  uint16_t down_port)
{
	struct desired whole, des;
	struct mib_inst *port, *veip;

	mib_fill(SCHED_POLICY_STRICT);
	port = mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT, 1);
	CHECK(port);
	if (!port)
		return;
	if (down_bridge) {
		inst(ME_CLASS_BRIDGE, down_bridge);
		inst(ME_CLASS_VEIP, 0x0202);
		veip = inst(ME_CLASS_BRIDGE_PORT, 0x0701);
		attr(veip, BRIDGE_PORT_BRIDGE_ID, down_bridge);
		attr(veip, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_VEIP);
		attr(veip, BRIDGE_PORT_TP_POINTER, 0x0202);
	}
	if (!mapper) {
		attr(port, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
		attr(mib_inst_find(fx_mib, ME_CLASS_GEM_IWTP, 1), 2,
		     IWTP_OPTION_BRIDGE);
	}
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &whole);
	CHECK(whole.n_maps > 0);

	gem_ctp_split(1, 2, GEM_DIR_DOWNSTREAM);
	gem_port_add(down_port, down_bridge, 2);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.gems[0].dir, GEM_DIR_BIDIR);
	CHECK_EQ(des.gems[0].hwq, whole.gems[0].hwq);
	CHECK(!des.gems[0].netdev);
	CHECK_EQ(des.n_maps, whole.n_maps);
	CHECK(!memcmp(des.maps, whole.maps, sizeof(des.maps)));
	CHECK(!memcmp(&des.veip_mapper, &whole.veip_mapper,
		      sizeof(des.veip_mapper)));
	CHECK_EQ(des.n_mapdevs, 0);
	mib_clear(fx_mib);
}

/**
 * t_joined_ring - the key ring of a joined GEM port
 * @up: the key ring of the upstream CTP
 * @down: the key ring of the downstream CTP
 * @want: the key ring of the GEM port
 */
static void t_joined_ring(uint8_t up, uint8_t down, uint8_t want)
{
	struct desired des;

	sfu_fill();
	gem_ctp_split(2, 3, GEM_DIR_UPSTREAM);
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 3), 10, up);
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 2), 10, down);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.gems[0].dir, GEM_DIR_BIDIR);
	CHECK_EQ(des.gems[0].key_ring, want);
	mib_clear(fx_mib);
}

/**
 * test_gem_joined - an upstream and a downstream CTP share a Port-ID
 *
 * ITU-T G.988 clause 9.2.3 allows it. They give one bidirectional GEM port,
 * whose device joins the bridge through the port of the upstream CTP and
 * takes its downstream filters from the port of the downstream one.
 */
static void test_gem_joined(void)
{
	t_joined_sfu(0x0100);
	t_joined_sfu(0x0103);
	t_joined_veip(true, 0, 0);
	t_joined_veip(true, 0, 0x0fff);
	t_joined_veip(true, 7, 0x0fff);
	t_joined_veip(false, 0, 0);
	t_joined_veip(false, 0, 0x0fff);
	t_joined_veip(false, 7, 0x0fff);
	t_joined_ring(PON_GEM_KEY_RING_NONE, PON_GEM_KEY_RING_NONE,
		      PON_GEM_KEY_RING_NONE);
	t_joined_ring(PON_GEM_KEY_RING_NONE, PON_GEM_KEY_RING_UNICAST,
		      PON_GEM_KEY_RING_UNICAST_DOWNSTREAM);
	t_joined_ring(PON_GEM_KEY_RING_UNICAST, PON_GEM_KEY_RING_UNICAST,
		      PON_GEM_KEY_RING_UNICAST);
	t_joined_ring(PON_GEM_KEY_RING_NONE, PON_GEM_KEY_RING_BROADCAST,
		      PON_GEM_KEY_RING_BROADCAST);
}

/**
 * t_mac_row - add a row to the MAC filter table of a bridge port
 * @port_me: the bridge port, whose ME 49 is created when missing
 * @key: the entry number
 * @flags: the filter byte without the operation bits
 * @last: the last byte of the MAC address 02:00:00:00:00:xx
 */
static void t_mac_row(uint16_t port_me, uint8_t key, uint8_t flags,
		      uint8_t last)
{
	struct mib_inst *me = mib_inst_find(fx_mib, ME_CLASS_PORT_FILTER_TABLE,
					    port_me);
	uint8_t row[PORT_FILTER_ROW] = { key, flags, 0x02, 0, 0, 0, 0, last };

	if (!me)
		me = inst(ME_CLASS_PORT_FILTER_TABLE, port_me);
	mib_row_add(me, 1, row, sizeof(row));
}

/**
 * t_dst_filters - the filters of one chain that match a destination
 * @fs: the filters
 * @dir: the direction
 * @chain: the chain
 * @dst0: the first byte of the destination address
 * @eth_type: the Ethertype the filters match
 *
 * Return: how many filters match a destination whose first byte is @dst0
 * and the Ethertype @eth_type.
 */
static unsigned int t_dst_filters(const struct tc_filters *fs, uint8_t dir,
				  uint8_t chain, uint8_t dst0,
				  uint16_t eth_type)
{
	unsigned int i, n = 0;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		n += filter->dir == dir && filter->chain == chain &&
		     filter->match.dst_mask[0] &&
		     filter->match.dst[0] == dst0 &&
		     filter->match.eth_type == eth_type &&
		     filter->control == OA_CTL_DROP;
	}
	return n;
}

/**
 * test_mac_filters - the MAC filters of the bridge ports
 *
 * ITU-T G.988 clause 9.3.7: a pre-assigned group set to 1 is filtered;
 * clause 9.3.6: a forward row passes its address and filters all others,
 * a filter row drops its address. Both act on the frames that leave the
 * bridge through the port: downstream on a UNI, upstream on a GEM port.
 * On a VEIP bridge the PON data interface applies the filters of a GEM
 * port to the frames of its classifier rules and those of the VEIP port
 * to the downstream frames. A row beyond the table size is counted.
 */
static void test_mac_filters(void)
{
	static struct tc_filters fs;
	const struct model_bridge_port *port;
	const struct tc_filters *uni, *gem;
	const struct oa_filter *filter;
	struct mib_inst *me;
	struct desired des;
	unsigned int i;

	sfu_fill();
	me = inst(ME_CLASS_PORT_FILTER_PREASSIGN, 0x0101);
	attr(me, 2, 1);
	attr(me, 10, 1);
	attr(me, 3, 2);
	t_mac_row(0x0102, 1, 0, 0x01);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	port = port_of(&des.bridges[0], 0x0101);
	CHECK(port && port->mac.preassign == (1 << 1 | 1 << 9));
	port = port_of(&des.bridges[0], 0x0102);
	CHECK(port && port->mac.n_entries == 1 &&
	      !port->mac.entries[0].filter && !port->mac.entries[0].source);
	CHECK_EQ(des.filters_unsupported, 0);
	CHECK(model_gem_find(&des, 3000)->no_offload);

	tcrules_devices_compile(&des, &plan);
	uni = t_device("lan1");
	gem = t_device("gem3000");
	CHECK(uni && gem);
	if (uni) {
		filter = filter_find(uni, OA_EGRESS, TC_CHAIN_STEP1, 1, 100,
				     -1);
		CHECK(filter && filter->goto_chain == TC_CHAIN_PORT_MAC);
		CHECK_EQ(t_dst_filters(uni, OA_EGRESS, TC_CHAIN_PORT_MAC, 0x33,
				       0), 1);
		CHECK_EQ(t_dst_filters(uni, OA_EGRESS, TC_CHAIN_PORT_MAC, 0xff,
				       ETH_TYPE_PPPOE_DISC), TC_VLANS_MAX + 1);
		CHECK_EQ(t_dst_filters(uni, OA_EGRESS, TC_CHAIN_PORT_MAC, 0x01,
				       0), 0);
		filter = filter_at(uni, OA_EGRESS, TC_CHAIN_PORT_MAC,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->goto_chain == TC_CHAIN_STEP2);
		CHECK(!filter_at(uni, OA_INGRESS, TC_CHAIN_PORT_MAC,
				 TC_PRIO_CATCH_ALL));
	}
	if (gem) {
		filter = filter_at(gem, OA_EGRESS, TC_CHAIN_STEP1,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->goto_chain == TC_CHAIN_PORT_MAC);
		filter = filter_at(gem, OA_EGRESS, TC_CHAIN_PORT_MAC, 1);
		CHECK(filter && filter->match.dst[5] == 0x01 &&
		      filter->match.dst_mask[5] == 0xff &&
		      filter->control == OA_CTL_GOTO_CHAIN &&
		      filter->goto_chain == TC_CHAIN_STEP2);
		filter = filter_at(gem, OA_EGRESS, TC_CHAIN_PORT_MAC,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->control == OA_CTL_DROP);
		t_prio_groups_check(gem);
	}
	if (uni)
		t_prio_groups_check(uni);

	for (i = 2; i <= MODEL_MAC_ENTRIES_MAX + 1; i++)
		t_mac_row(0x0102, i, PORT_FILTER_ROW_FILTER, i);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.filters_unsupported, 1);
	mib_clear(fx_mib);

	veip_mcast_fill(1);
	t_mac_row(2306, 1, PORT_FILTER_ROW_FILTER | PORT_FILTER_ROW_SOURCE,
		  0x07);
	attr(inst(ME_CLASS_PORT_FILTER_PREASSIGN, 513), 3, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(model_gem_find(&des, 2306)->no_offload);
	tcrules_compile(&des, &fs);
	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 0, -1, -1);
	CHECK(filter && filter->goto_chain == TC_CHAIN_MAC_BASE);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_MAC_BASE, 1);
	CHECK(filter && filter->match.src[5] == 0x07 &&
	      filter->control == OA_CTL_DROP);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_MAC_BASE,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_CONTROL);
	filter = filter_at(&fs, OA_INGRESS, TC_CHAIN_DS_ANI,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_PORT_MAC);
	CHECK_EQ(t_dst_filters(&fs, OA_INGRESS, TC_CHAIN_PORT_MAC, 0xff,
			       ETH_TYPE_IPV4), TC_VLANS_MAX + 1);
	filter = filter_at(&fs, OA_INGRESS, TC_CHAIN_PORT_MAC,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_DS_UNI);
	t_prio_groups_check(&fs);
	mib_clear(fx_mib);
}

static void test_bridge_port_pointers(void)
{
	struct mib_inst *port;
	struct desired des;

	sfu_fill();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 0);

	port = inst(ME_CLASS_BRIDGE_PORT, 0x0109);
	attr(port, BRIDGE_PORT_BRIDGE_ID, 1);
	attr(port, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
	attr(port, BRIDGE_PORT_TP_POINTER, 0x7777);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 1);
	attr(port, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_MAPPER);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 1);
	attr(port, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_IPHOST);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 1);
	attr(port, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_PPTP_UNI);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 1);

	attr(port, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
	attr(port, BRIDGE_PORT_BRIDGE_ID, 99);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 1);
	mib_clear(fx_mib);
}

/**
 * t_rate_limiter - add a dot1 rate limiter
 * @me_id: its instance
 * @parent: the bridge or 802.1p mapper it belongs to
 * @tp_type: 1 for a bridge, 2 for a mapper
 * @broadcast: the traffic descriptor of the broadcast rate, or 0
 * @multicast: the traffic descriptor of the multicast rate, or 0
 */
static void t_rate_limiter(uint16_t me_id, uint16_t parent, uint8_t tp_type,
			   uint16_t broadcast, uint16_t multicast)
{
	struct mib_inst *me = inst(ME_CLASS_DOT1_RATE_LIMITER, me_id);

	attr(me, RATE_LIMITER_PARENT, parent);
	attr(me, RATE_LIMITER_TP_TYPE, tp_type);
	attr(me, RATE_LIMITER_BROADCAST, broadcast);
	attr(me, RATE_LIMITER_MULTICAST, multicast);
}

/**
 * t_veip_second - add a second VEIP bridge beside the one of the fixture
 *
 * Bridge 600 with VEIP port 601 and GEM port 2320 behind port 602.
 */
static void t_veip_second(void)
{
	struct mib_inst *me;

	inst(ME_CLASS_BRIDGE, 600);
	me = inst(ME_CLASS_BRIDGE_PORT, 601);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 600);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_VEIP);
	attr(me, BRIDGE_PORT_TP_POINTER, 0x0201);
	me = inst(ME_CLASS_GEM_CTP, 5);
	attr(me, 1, 2320);
	attr(me, 2, 0x8001);
	attr(me, 3, GEM_DIR_BIDIR);
	me = inst(ME_CLASS_GEM_IWTP, 5);
	attr(me, 1, 5);
	attr(me, 2, IWTP_OPTION_BRIDGE);
	me = inst(ME_CLASS_BRIDGE_PORT, 602);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 600);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
	attr(me, BRIDGE_PORT_TP_POINTER, 5);
}

/**
 * test_rate_limit - the dot1 rate limiter of a bridge
 *
 * ITU-T G.988 clause 9.3.18: the traffic descriptors police the upstream
 * broadcast and multicast frames of the bridge, on the subscriber port of
 * an SFU bridge after its VLAN tagging filter and on the PON data
 * interface for the VEIP bridge. The UNI and the IP host of one bridge
 * share the buckets; the limiter of a mapper acts on the port of that
 * mapper alone. A broadcast frame never takes the
 * multicast bucket. A limiter of a bridge that does not exist is counted.
 * So is the limiter of a VEIP bridge beside a second VEIP bridge: the data
 * interface would police the frames of both.
 */
static void test_rate_limit(void)
{
	static struct tc_filters fs;
	const struct oa_filter *filter, *host;
	const struct tc_filters *uni;
	struct desired des;

	sfu_fill();
	t_rate_limiter(1, 1, RATE_LIMITER_TP_BRIDGE, 2, 0);
	t_rate_limiter(2, 99, RATE_LIMITER_TP_BRIDGE, 2, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(des.bridges[0].rate.broadcast_set);
	CHECK(!des.bridges[0].rate.multicast_set);
	CHECK_EQ(des.rates_unsupported, 1);
	attr(mib_inst_find(fx_mib, ME_CLASS_DOT1_RATE_LIMITER, 1),
	     RATE_LIMITER_MULTICAST, 77);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.bridges[0].rate.multicast_set);
	CHECK_EQ(des.rates_unsupported, 2);
	attr(mib_inst_find(fx_mib, ME_CLASS_DOT1_RATE_LIMITER, 1),
	     RATE_LIMITER_MULTICAST, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_devices_compile(&des, &plan);
	uni = t_device("lan1");
	CHECK(uni);
	if (uni) {
		filter = filter_find(uni, OA_INGRESS, TC_CHAIN_STEP2, 1, 100,
				     -1);
		CHECK(filter && filter->goto_chain == TC_CHAIN_RATE);
		filter = filter_at(uni, OA_INGRESS, TC_CHAIN_RATE, 1);
		CHECK(filter && filter->police_set &&
		      filter->police.cir == 500000 &&
		      filter->match.dst_mask[0] == 0xff &&
		      filter->control == OA_CTL_PASS);
		CHECK(!filter_at(uni, OA_INGRESS, TC_CHAIN_RATE, 2));
		filter = filter_at(uni, OA_INGRESS, TC_CHAIN_RATE,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && !filter->police_set &&
		      filter->control == OA_CTL_PASS);
		t_prio_groups_check(uni);
	}
	mib_clear(fx_mib);

	sfu_mapper_fill();
	t_rate_limiter(1, 7, RATE_LIMITER_TP_MAPPER, 0, 2);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.bridges[0].rate.multicast_set);
	CHECK(des.bridges[0].ports[1].rate.multicast_set);
	CHECK_EQ(des.rates_unsupported, 0);
	tcrules_devices_compile(&des, &plan);
	uni = t_device("lan1");
	CHECK(uni && !filter_at(uni, OA_INGRESS, TC_CHAIN_RATE, 1));
	uni = t_device("gem3000");
	filter = uni ? filter_at(uni, OA_EGRESS, TC_CHAIN_RATE, 1) : NULL;
	CHECK(filter && !filter->police_set &&
	      filter->match.dst_mask[0] == 0xff);
	filter = uni ? filter_at(uni, OA_EGRESS, TC_CHAIN_RATE, 2) : NULL;
	CHECK(filter && filter->police_set &&
	      filter->match.dst[0] == 0x01 &&
	      filter->match.dst_mask[0] == 0x01 &&
	      filter->goto_chain == TC_CHAIN_STEP3);
	if (uni)
		t_prio_groups_check(uni);
	mib_clear(fx_mib);

	iphost_fill(true);
	t_rate_limiter(1, 2, RATE_LIMITER_TP_BRIDGE, 3, 3);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.rates_unsupported, 0);
	tcrules_devices_compile(&des, &plan);
	uni = t_device("lan1");
	filter = uni ? filter_at(uni, OA_INGRESS, TC_CHAIN_RATE, 1) : NULL;
	uni = t_device(des.bridges[0].device);
	host = uni ? filter_at(uni, OA_EGRESS, TC_CHAIN_RATE, 1) : NULL;
	CHECK(filter && host && filter->police.share &&
	      filter->police.share == host->police.share);
	host = uni ? filter_at(uni, OA_EGRESS, TC_CHAIN_RATE, 2) : NULL;
	CHECK(filter && host && filter->police.share != host->police.share);
	mib_clear(fx_mib);

	veip_mcast_fill(1);
	attr(inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 9), 1, 1000);
	t_rate_limiter(1, 512, RATE_LIMITER_TP_BRIDGE, 9, 9);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_QUEUE, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_RATE);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_RATE, 1);
	CHECK(filter && filter->police_set && filter->police.cir == 1000 &&
	      filter->goto_chain == TC_CHAIN_CONTROL);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_RATE, 2);
	CHECK(filter && filter->police_set &&
	      filter->goto_chain == TC_CHAIN_CONTROL);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_RATE, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_CONTROL);
	t_prio_groups_check(&fs);

	t_veip_second();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.rates_unsupported, 2);
	tcrules_compile(&des, &fs);
	CHECK(!filter_at(&fs, OA_EGRESS, TC_CHAIN_RATE, 1));
	CHECK(!filter_at(&fs, OA_EGRESS, TC_CHAIN_RATE, TC_PRIO_CATCH_ALL));
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_QUEUE, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain != TC_CHAIN_RATE);
	mib_clear(fx_mib);
}

static void t_port_td_set(uint16_t me_id, uint16_t outbound, uint16_t inbound)
{
	struct mib_inst *port = mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      me_id);

	attr(port, BRIDGE_PORT_OUTBOUND_TD, outbound);
	attr(port, BRIDGE_PORT_INBOUND_TD, inbound);
}

static void t_port_police_check(const struct tc_filters *fs, uint8_t dir,
				uint8_t chain, uint32_t cir)
{
	const struct oa_filter *police;
	bool reached = false;
	unsigned int i;

	CHECK(fs);
	if (!fs)
		return;
	police = filter_at(fs, dir, chain, TC_PRIO_CATCH_ALL);
	CHECK(police && police->police_set && police->police.cir == cir);
	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *tf = &fs->f[i];

		if (tf->dir != dir)
			continue;
		if (tf != police && tf->control == OA_CTL_PASS)
			CHECK(police && police->control != OA_CTL_PASS);
		reached |= tf->control == OA_CTL_GOTO_CHAIN &&
			   tf->goto_chain == chain;
	}
	CHECK(reached);
	CHECK(filter_at(fs, dir, 0, TC_PRIO_CATCH_ALL));
	t_prio_groups_check(fs);
}

static void test_port_rates_sfu(void)
{
	const struct oa_filter *filter;
	struct desired des;

	sfu_fill();
	attr(inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 9), 1, 1000);
	attr(inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 10), 1, 2000);
	t_port_td_set(0x0101, 9, 10);
	t_port_td_set(0x0102, 10, 9);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.rates_unsupported, 0);
	tcrules_devices_compile(&des, &plan);
	t_port_police_check(t_device("lan1"), OA_EGRESS, TC_CHAIN_PORT_POLICE,
			    1000);
	t_port_police_check(t_device("lan1"), OA_INGRESS, TC_CHAIN_PORT_POLICE,
			    2000);
	t_port_police_check(t_device("gem3000"), OA_EGRESS,
			    TC_CHAIN_PORT_POLICE, 2000);
	t_port_police_check(t_device("gem3000"), OA_INGRESS,
			    TC_CHAIN_PORT_POLICE, 1000);
	filter = t_device("gem3000") ?
			 filter_at(t_device("gem3000"), OA_EGRESS,
				   TC_CHAIN_PORT_POLICE, TC_PRIO_CATCH_ALL) :
			 NULL;
	CHECK(filter && filter->control == OA_CTL_GOTO_CHAIN &&
	      filter->goto_chain == TC_CHAIN_STEP3);

	t_port_td_set(0x0101, 0, 0xffff);
	t_port_td_set(0x0102, 77, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.rates_unsupported, 1);
	tcrules_devices_compile(&des, &plan);
	CHECK(!filter_at(t_device("lan1"), OA_EGRESS, TC_CHAIN_PORT_POLICE,
			 TC_PRIO_CATCH_ALL));
	CHECK(!filter_at(t_device("gem3000"), OA_EGRESS, TC_CHAIN_PORT_POLICE,
			 TC_PRIO_CATCH_ALL));
	mib_clear(fx_mib);
}

static void test_port_rates_mcast(void)
{
	const struct oa_filter *filter;
	const struct tc_filters *fs;
	struct mib_inst *me;
	struct desired des;

	mcast_fill();
	me = mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 1);
	attr(me, MCAST_OPS_US_TAG_CONTROL, MCAST_US_REPLACE);
	attr(me, MCAST_OPS_US_RATE, 10);
	attr(inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 9), 1, 1000);
	attr(inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 10), 1, 2000);
	t_port_td_set(0x0101, 9, 10);
	t_port_td_set(0x0103, 0, 9);
	me = inst(ME_CLASS_DOT1_RATE_LIMITER, 1);
	attr(me, RATE_LIMITER_PARENT, 1);
	attr(me, RATE_LIMITER_TP_TYPE, RATE_LIMITER_TP_BRIDGE);
	attr(me, RATE_LIMITER_MULTICAST, 9);
	t_mcast_row(4, MCAST_IWTP_ATTR_IPV4, 4000, 0xe8010103, 0xe8010209);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.rates_unsupported, 0);
	t_desired_check(&des);

	fs = t_device("lan1");
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_MCAST_US, TC_PRIO_MCAST);
	CHECK(filter && filter->police.pps == 10 &&
	      filter->control == OA_CTL_CONTINUE);
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_MCAST_US,
			   TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_STEP2);
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_RATE, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_PORT_POLICE);
	t_port_police_check(fs, OA_INGRESS, TC_CHAIN_PORT_POLICE, 2000);
	t_port_police_check(fs, OA_EGRESS, TC_CHAIN_PORT_POLICE, 1000);

	fs = t_device("gem4000");
	CHECK(t_group_admits(fs, false, 0xe8010103));
	CHECK(!t_group_admits(fs, false, 0xe8010102));
	filter = filter_at(fs, OA_INGRESS, TC_CHAIN_STEP1, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->goto_chain == TC_CHAIN_STEP4);
	t_port_police_check(fs, OA_INGRESS, TC_CHAIN_PORT_POLICE, 1000);
	mib_clear(fx_mib);
}

static void test_port_rates_iphost(void)
{
	struct mib_inst *port;
	struct desired des;

	iphost_fill(false);
	attr(inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 9), 1, 1000);
	attr(inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 10), 1, 2000);
	attr(inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 11), 1, 3000);
	attr(inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 12), 1, 4000);
	mib_for_each_inst(fx_mib, port) {
		if (port->class_id != ME_CLASS_BRIDGE_PORT)
			continue;
		if (mib_attr_uint(port, BRIDGE_PORT_TP_TYPE) ==
		    BRIDGE_PORT_TP_IPHOST)
			t_port_td_set(port->instance, 9, 10);
		else
			t_port_td_set(port->instance, 11, 12);
	}
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.rates_unsupported, 0);
	tcrules_devices_compile(&des, &plan);
	t_port_police_check(t_device("iphost0"), OA_EGRESS,
			    TC_CHAIN_HOST_POLICE, 2000);
	t_port_police_check(t_device("iphost0"), OA_EGRESS,
			    TC_CHAIN_PORT_POLICE, 3000);
	t_port_police_check(t_device("iphost0"), OA_INGRESS,
			    TC_CHAIN_PORT_POLICE, 4000);
	t_port_police_check(t_device("iphost0"), OA_INGRESS,
			    TC_CHAIN_HOST_POLICE, 1000);
	mib_clear(fx_mib);
}

static void test_port_rates_veip(void)
{
	static struct tc_filters fs;
	const struct oa_filter *filter;
	struct mib_inst *port;
	struct desired des;

	veip_mcast_fill(1);
	attr(inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 9), 1, 1000);
	attr(inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 10), 1, 2000);
	mib_for_each_inst(fx_mib, port) {
		if (port->class_id == ME_CLASS_BRIDGE_PORT)
			t_port_td_set(port->instance, 9, 10);
	}
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.rates_unsupported, 2 * (des.bridges[0].n_ports - 1));
	tcrules_compile(&des, &fs);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_ANI, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->police_set && filter->police.cir == 2000 &&
	      filter->goto_chain == TC_CHAIN_QUEUE);
	t_port_police_check(&fs, OA_INGRESS, TC_CHAIN_PORT_POLICE, 1000);

	t_veip_second();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.rates_unsupported, 2 * des.bridges[0].n_ports);
	mib_clear(fx_mib);
}

static void t_bridge_fill(uint16_t me_id, unsigned int n_ports)
{
	struct mib_inst *me;
	unsigned int i;

	inst(ME_CLASS_BRIDGE, me_id);
	for (i = 0; i < n_ports; i++) {
		me = inst(ME_CLASS_BRIDGE_PORT, me_id << 8 | i);
		attr(me, BRIDGE_PORT_BRIDGE_ID, me_id);
		attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_PPTP_UNI);
		attr(me, BRIDGE_PORT_TP_POINTER, 0x0101);
	}
}

static void test_bridge_limits(void)
{
	struct desired des;
	unsigned int i;

	mib_init(fx_mib);
	inst(ME_CLASS_PPTP_ETH_UNI, 0x0101);
	for (i = 1; i <= MODEL_BRIDGE_MAX; i++)
		t_bridge_fill(i, i == 1 ? MODEL_BRIDGE_PORTS_MAX : 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_bridges, 8);
	CHECK_EQ(des.bridges[0].n_ports, 16);
	CHECK_EQ(des.bridges_unsupported, 0);
	t_bridge_fill(i, 1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_bridges, 8);
	CHECK_EQ(des.bridges_unsupported, 1);
	mib_clear(fx_mib);
}

static void test_bridge_names(void)
{
	struct desired des;

	mib_init(fx_mib);
	inst(ME_CLASS_PPTP_ETH_UNI, 0x0101);
	t_bridge_fill(0x0100, 1);
	t_bridge_fill(0x0200, 0);
	t_bridge_fill(3, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_bridges, 3);
	CHECK(!strcmp(des.bridges[0].device, "br-sfu3"));
	CHECK(!strcmp(des.bridges[1].device, "br-sfu0"));
	CHECK(!strcmp(des.bridges[2].device, "br-sfu512"));
	mib_clear(fx_mib);
}

static void test_gem_in_two_bridges(void)
{
	struct omcid_config cfg = fx_cfg;
	struct mib_inst *me;
	struct desired des;

	cfg.n_uni = 2;
	strcpy(cfg.uni[1].device, "lan2");
	sfu_fill();
	inst(ME_CLASS_BRIDGE, 2);
	me = inst(ME_CLASS_BRIDGE_PORT, 0x0201);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 2);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_PPTP_UNI);
	attr(me, BRIDGE_PORT_TP_POINTER, 0x0102);
	model_build(fx_mib, &cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 0);

	me = inst(ME_CLASS_BRIDGE_PORT, 0x0202);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 2);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
	attr(me, BRIDGE_PORT_TP_POINTER, 2);
	model_build(fx_mib, &cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 1);
	CHECK_EQ(model_gem_find(&des, 3000)->bridge_me, 1);
	CHECK(model_port_netdev(&des, port_of(&des.bridges[0], 0x0102)));
	CHECK(!model_port_netdev(&des, port_of(&des.bridges[1], 0x0202)));
	mib_clear(fx_mib);
}

static void t_veip_board_fill(const uint16_t *gem_ids, bool mappers)
{
	struct mib_inst *me;
	unsigned int i;

	mib_init(fx_mib);
	attr(inst(ME_CLASS_TCONT, 0x8001), 1, 1027);
	inst(ME_CLASS_VEIP, 0x0201);
	inst(ME_CLASS_BRIDGE, 512);
	me = inst(ME_CLASS_BRIDGE_PORT, 513);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 512);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_VEIP);
	attr(me, BRIDGE_PORT_TP_POINTER, 0x0201);
	for (i = 0; i < 3; i++) {
		me = inst(ME_CLASS_GEM_CTP, i + 1);
		attr(me, 1, gem_ids[i]);
		attr(me, 2, 0x8001);
		attr(me, 3, GEM_DIR_BIDIR);
		me = inst(ME_CLASS_GEM_IWTP, i + 1);
		attr(me, 1, i + 1);
		attr(me, 2, IWTP_OPTION_BRIDGE);
		me = inst(ME_CLASS_BRIDGE_PORT, gem_ids[i]);
		attr(me, BRIDGE_PORT_BRIDGE_ID, 512);
		attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
		attr(me, BRIDGE_PORT_TP_POINTER, i + 1);
		attr(inst(ME_CLASS_VLAN_FILTER, gem_ids[i]), 2, 1);
		if (mappers)
			veip_port_mapper_set(gem_ids[i], i + 1);
	}
}

static void t_veip_together_check(const char *flood)
{
	const struct oa_filter *filter;
	const struct tc_filters *fs;
	struct desired des;
	unsigned int i, j;

	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.bridges[0].sfu);
	CHECK(!des.bridges[0].unis_apart);
	tcrules_devices_compile(&des, &plan);
	for (i = 0; i < plan.n; i++) {
		fs = &plan.dev[i]->filters;
		for (j = 0; j < fs->n; j++)
			CHECK(!fs->f[j].match.indev[0]);
	}
	fs = t_device(flood);
	filter = fs ? filter_at(fs, OA_EGRESS, TC_CHAIN_STEP1, 1) : NULL;
	CHECK(filter && filter->control == OA_CTL_GOTO_CHAIN);
	mib_clear(fx_mib);
}

static void test_veip_ports_together(void)
{
	static const uint16_t sdg8716v[] = { 2306, 2310, 2312 };
	static const uint16_t gs3101[] = { 261, 262, 267 };

	t_veip_board_fill(sdg8716v, false);
	vid_filter_add(2312, 60);
	t_veip_together_check("gem2310");

	t_veip_board_fill(gs3101, true);
	vid_filter_add(262, 60);
	t_veip_together_check("gem267");
}

static void test_unis_apart(void)
{
	const struct oa_filter *filter;
	const struct tc_filters *gem;
	struct omcid_config cfg = fx_cfg;
	struct mib_inst *me;
	struct desired des;
	unsigned int i, drops = 0;

	cfg.n_uni = 2;
	strcpy(cfg.uni[1].device, "lan2");
	sfu_mapper_fill();
	me = inst(ME_CLASS_GEM_CTP, 6);
	attr(me, 1, 3002);
	attr(me, 2, 0x8001);
	attr(me, 3, GEM_DIR_BIDIR);
	me = inst(ME_CLASS_GEM_IWTP, 6);
	attr(me, 1, 6);
	attr(me, 2, IWTP_OPTION_BRIDGE);
	me = inst(ME_CLASS_BRIDGE_PORT, 0x0103);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 1);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
	attr(me, BRIDGE_PORT_TP_POINTER, 6);
	model_build(fx_mib, &cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.bridges[0].unis_apart);
	CHECK(!port_of(&des.bridges[0], 0x0101)->brport.isolated);
	CHECK(port_of(&des.bridges[0], 0x0102)->brport.isolated);

	me = inst(ME_CLASS_BRIDGE_PORT, 0x0104);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 1);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_PPTP_UNI);
	attr(me, BRIDGE_PORT_TP_POINTER, 0x0102);
	model_build(fx_mib, &cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(des.bridges[0].unis_apart);
	CHECK(port_of(&des.bridges[0], 0x0101)->brport.isolated);
	CHECK(port_of(&des.bridges[0], 0x0104)->brport.isolated);
	CHECK(!port_of(&des.bridges[0], 0x0102)->brport.isolated);
	CHECK(!port_of(&des.bridges[0], 0x0103)->brport.isolated);
	tcrules_devices_compile(&des, &plan);
	gem = t_device("gem3000");
	filter = gem ? filter_at(gem, OA_EGRESS, TC_CHAIN_STEP1, 1) : NULL;
	CHECK(filter && filter->control == OA_CTL_DROP &&
	      !strcmp(filter->match.indev, "gem3002"));
	gem = t_device("gem3002");
	CHECK(gem);
	for (i = 0; gem && i < gem->n; i++)
		drops += gem->f[i].match.indev[0] && gem->f[i].prio == 1 &&
			 gem->f[i].control == OA_CTL_DROP;
	CHECK_EQ(drops, 2);
	if (gem)
		t_prio_groups_check(gem);

	attr(mib_inst_find(fx_mib, ME_CLASS_BRIDGE, 1), BRIDGE_PORT_BRIDGING,
	     1);
	model_build(fx_mib, &cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.bridges[0].unis_apart);
	CHECK(!port_of(&des.bridges[0], 0x0101)->brport.isolated);
	CHECK(port_of(&des.bridges[0], 0x0102)->brport.isolated);
	mib_clear(fx_mib);
}

/**
 * test_uni_mapper - an 802.1p mapper directly associated with a UNI
 *
 * ITU-T G.988 clause 9.3.10 TP type 1: the frames of the UNI go to the GEM
 * ports of the mapper by P-bit, keyed on the UNI, without a MAC bridge
 * and without a classifier rule on the PON data interface. The GEM
 * network devices send what they receive out of the UNI. A mapper of TP
 * type 0 without a bridge port serves nothing and is counted; neither
 * gets a classifier rule.
 */
static void test_uni_mapper(void)
{
	const struct model_bridge *bridge;
	const struct tc_filters *uni, *gem;
	const struct oa_filter *filter;
	struct mib_inst *me;
	struct desired des;

	uni_mapper_fill();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_bridges, 1);
	CHECK_EQ(des.n_maps, 0);
	CHECK_EQ(des.bridges_unsupported, 0);
	bridge = &des.bridges[0];
	CHECK(bridge->uni_mapper && bridge->sfu && !bridge->bridged);
	CHECK(!strcmp(bridge->ports[0].device, "lan1"));
	CHECK(bridge->ports[0].vlan.present);
	CHECK_EQ(bridge->ports[1].n_gems, 2);
	CHECK(model_gem_find(&des, 3000) && model_gem_find(&des, 3000)->netdev);
	CHECK(model_gem_find(&des, 3001) && model_gem_find(&des, 3001)->netdev);

	tcrules_devices_compile(&des, &plan);
	CHECK_EQ(plan.n, 3);
	uni = t_device("lan1");
	gem = t_device("gem3001");
	CHECK(uni && gem);
	if (uni) {
		filter = filter_at(uni, OA_INGRESS, TC_CHAIN_STEP1,
				   TC_PRIO_RULES);
		CHECK(filter && filter->n_vlan_ops == 1 &&
		      filter->vlan_ops[0].vid == 100 &&
		      filter->goto_chain == TC_CHAIN_STEP2);
		filter = filter_find(uni, OA_INGRESS, TC_CHAIN_STEP2, 1, -1, 5);
		CHECK(filter && filter->mirred == OA_MIRRED_EGRESS_REDIRECT &&
		      !strcmp(filter->mirred_dev, "gem3001"));
		filter = filter_find(uni, OA_INGRESS, TC_CHAIN_STEP2, 0, -1,
				     -1);
		CHECK(filter && filter->mirred == OA_MIRRED_EGRESS_REDIRECT &&
		      !strcmp(filter->mirred_dev, "gem3000"));
		filter = filter_at(uni, OA_INGRESS, TC_CHAIN_STEP2,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->control == OA_CTL_DROP);
		CHECK(filter_find(uni, OA_EGRESS, TC_CHAIN_STEP1, 1, 100, 0));
		t_prio_groups_check(uni);
	}
	if (gem) {
		filter = filter_at(gem, OA_INGRESS, TC_CHAIN_STEP1,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->mirred == OA_MIRRED_EGRESS_REDIRECT &&
		      !strcmp(filter->mirred_dev, "lan1"));
		CHECK(filter_at(gem, OA_EGRESS, TC_CHAIN_STEP1,
				TC_PRIO_CATCH_ALL));
	}
	mib_clear(fx_mib);

	uni_mapper_fill();
	me = inst(ME_CLASS_EVTOCD, 0x0902);
	attr(me, 1, EVTOCD_ASSOC_MAPPER);
	attr(me, 3, 0x8100);
	attr(me, 4, 0x8100);
	attr(me, 7, 7);
	vlan_row(me, 15, 4096, 8, 4096, 0, 0, 0, 15, 0, 0, 8, 200,
		 EVTOCD_TPID_8100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_devices_compile(&des, &plan);
	uni = t_device("lan1");
	CHECK(uni != NULL);
	if (uni) {
		CHECK_EQ(uni->unsupported, 0);
		filter = t_op_filter(uni, OA_INGRESS, TC_CHAIN_STEP2,
				     OA_VLAN_PUSH);
		CHECK(filter && filter->vlan_ops[0].vid == 200 &&
		      filter->goto_chain == TC_CHAIN_STEP3);
		filter = filter_find(uni, OA_INGRESS, TC_CHAIN_STEP3, 1, -1, 5);
		CHECK(filter && filter->mirred == OA_MIRRED_EGRESS_REDIRECT &&
		      !strcmp(filter->mirred_dev, "gem3001"));
		filter = t_op_filter(uni, OA_EGRESS, TC_CHAIN_STEP1,
				     OA_VLAN_POP);
		CHECK(filter && filter->match.outer_vid == 200 &&
		      filter->goto_chain == TC_CHAIN_STEP2);
		CHECK(filter_find(uni, OA_EGRESS, TC_CHAIN_STEP2, 1, 100, 0));
		t_prio_groups_check(uni);
	}
	mib_clear(fx_mib);

	uni_mapper_fill();
	attr(mib_inst_find(fx_mib, ME_CLASS_MAPPER, 7), MAPPER_TP_TYPE,
	     MAPPER_TP_BRIDGING);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_bridges, 0);
	CHECK_EQ(des.n_maps, 0);
	CHECK(des.bridges_unsupported >= 1);
	mib_clear(fx_mib);
}

/**
 * test_veip_bridges - two VEIP bridges, one or both with a filter on
 * their VEIP port
 *
 * ITU-T G.988 clause 9.3.11: the filter of a VEIP port belongs to its own
 * bridge. The PON data interface carries both bridges. Upstream the
 * steering rules of the ports of a bridge sit in a scope that only the
 * frames reach which the VEIP port of that bridge admits. Downstream the
 * network device of a port applies the filters of the VEIP port of its
 * bridge, and the data interface admits what one of the VEIP filters
 * admits, which counts once as unsupported. The MAC filters of the VEIP
 * port count for the bridge whose frames the data interface receives.
 */
static void test_veip_bridges(void)
{
	static struct tc_filters fs;
	const struct oa_filter *filter;
	const struct tc_filters *dev;
	struct desired des;
	unsigned int i, n_b = 0, vid100 = 0, vid200 = 0;

	veip_mcast_fill(1);
	vid_filter_add(513, 100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 0);
	tcrules_compile(&des, &fs);
	CHECK(filter_at(&fs, OA_EGRESS, TC_CHAIN_VEIP, TC_PRIO_CATCH_ALL));

	t_veip_second();
	t_mac_row(513, 1, PORT_FILTER_ROW_FILTER, 0x07);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 1);
	CHECK_EQ(des.filters_unsupported, 1);
	for (i = 0; i < des.n_maps; i++) {
		if (des.maps[i].gem_id != 2320)
			continue;
		n_b++;
		vid100 += des.maps[i].vid == 100;
	}
	CHECK(n_b > 0);
	CHECK_EQ(vid100, 0);
	tcrules_compile(&des, &fs);
	CHECK(!filter_at(&fs, OA_EGRESS, TC_CHAIN_VEIP, TC_PRIO_CATCH_ALL));
	CHECK(!filter_at(&fs, OA_INGRESS, TC_CHAIN_VEIP, TC_PRIO_CATCH_ALL));
	CHECK(!filter_at(&fs, OA_INGRESS, TC_CHAIN_PORT_MAC,
			 TC_PRIO_CATCH_ALL));

	vid_filter_add(601, 200);
	t_mac_row(601, 1, PORT_FILTER_ROW_FILTER, 0x08);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 1);
	CHECK_EQ(des.filters_unsupported, 1);
	CHECK_EQ(des.n_scopes, 3);
	for (i = 0; i < des.n_maps; i++) {
		const struct model_map *map = &des.maps[i];

		if (map->scope == MODEL_SCOPE_ROOT) {
			CHECK(map->gem_id >= MODEL_MAP_SCOPE(1));
			CHECK_EQ(map->tag, 1);
			vid100 += map->vid == 100;
			vid200 += map->vid == 200 &&
				  map->gem_id == MODEL_MAP_SCOPE(2);
		}
		if (map->gem_id == 2320)
			CHECK_EQ(map->scope, 2);
	}
	CHECK_EQ(vid100, 1);
	CHECK_EQ(vid200, 1);
	tcrules_compile(&des, &fs);
	CHECK(!filter_at(&fs, OA_EGRESS, TC_CHAIN_VEIP, TC_PRIO_CATCH_ALL));
	filter = filter_at(&fs, OA_INGRESS, TC_CHAIN_VEIP, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->control == OA_CTL_DROP);
	CHECK(filter_find(&fs, OA_INGRESS, TC_CHAIN_VEIP, 1, 100, -1));
	CHECK(filter_find(&fs, OA_INGRESS, TC_CHAIN_VEIP, 1, 200, -1));
	CHECK(!filter_at(&fs, OA_INGRESS, TC_CHAIN_PORT_MAC,
			 TC_PRIO_CATCH_ALL));
	tcrules_devices_compile(&des, &plan);
	dev = t_device("gem2320");
	CHECK(dev != NULL);
	if (dev) {
		CHECK(!filter_find(dev, OA_INGRESS, TC_CHAIN_VEIP, 1, 100, -1));
		filter = filter_find(dev, OA_INGRESS, TC_CHAIN_VEIP, 1, 200,
				     -1);
		CHECK(filter && filter->goto_chain == TC_CHAIN_PORT_MAC);
		filter = filter_at(dev, OA_INGRESS, TC_CHAIN_VEIP,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->control == OA_CTL_DROP);
		filter = filter_at(dev, OA_INGRESS, TC_CHAIN_PORT_MAC,
				   TC_PRIO_CATCH_ALL);
		CHECK(filter && filter->goto_chain == TC_CHAIN_DS_UNI);
	}
	mib_clear(fx_mib);
}

/**
 * t_gem_chain - the chain of a GEM port on the PON data interface
 * @des: the desired state
 * @gem_id: the GEM port
 *
 * Return: the chain, or TC_CHAIN_NONE when the GEM port is not desired.
 */
static uint8_t t_gem_chain(const struct desired *des, uint32_t gem_id)
{
	const struct model_gem *gem = model_gem_find(des, gem_id);

	return gem ? TC_CHAIN_GEM_BASE + (gem - des->gems) : TC_CHAIN_NONE;
}

/**
 * t_steer - a steering filter of chain 2 by tag count and target chain
 * @fs: the filters of the PON data interface
 * @vlans: the number of tags the filter matches
 * @chain: the chain the filter leads to
 *
 * Return: the first such filter, or NULL.
 */
static const struct oa_filter *t_steer(const struct tc_filters *fs, int vlans,
				       uint8_t chain)
{
	unsigned int i;

	for (i = 0; i < fs->n; i++) {
		const struct oa_filter *filter = &fs->f[i];

		if (filter->dir == OA_EGRESS &&
		    filter->chain == TC_CHAIN_QUEUE &&
		    filter->match.vlans == vlans &&
		    filter->control == OA_CTL_GOTO_CHAIN &&
		    filter->goto_chain == chain)
			return filter;
	}
	return NULL;
}

/**
 * t_redirects_to - whether the chain of a GEM port sends its frames away
 * @fs: the filters of the PON data interface
 * @chain: the chain of the GEM port
 * @dev: the network device the frames should leave through
 *
 * Return: true when the one filter of @chain redirects to @dev.
 */
static bool t_redirects_to(const struct tc_filters *fs, uint8_t chain,
			   const char *dev)
{
	const struct oa_filter *filter = filter_at(fs, OA_EGRESS, chain,
						   TC_PRIO_CATCH_ALL);

	return filter && filter->mirred == OA_MIRRED_EGRESS_REDIRECT &&
	       !strcmp(filter->mirred_dev, dev) &&
	       filter->control == OA_CTL_PASS;
}

/**
 * test_veip_one_port - the VEIP service as the lab OLT provisions it
 *
 * One GEM port on the VEIP bridge whose VLAN tagging filter discards tagged
 * frames (forward operation 1). The mapper of the PON data interface sends
 * every P-bit to it and no gem-mapper device exists. The untagged frames
 * keep their priority; a tagged frame matches no steering rule and is
 * dropped; untagged control frames take the control queue, because the
 * P-bit cannot change their GEM port.
 */
static void test_veip_one_port(void)
{
	static struct tc_filters fs;
	const struct oa_filter *filter;
	const struct model_gem *gem;
	struct desired des;
	unsigned int pbit;

	veip_mcast_fill(1);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	for (pbit = 0; pbit < MODEL_PBITS; pbit++)
		CHECK_EQ(des.veip_mapper.gem_of_pbit[pbit], 2306);
	CHECK_EQ(des.n_mapdevs, 0);
	gem = model_gem_find(&des, 2306);
	CHECK(gem && !gem->steered && !gem->netdev && !gem->mapper[0]);

	tcrules_compile(&des, &fs);
	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 0, -1, -1);
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->priority, -1);
	CHECK(!filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 1, -1, -1));
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_QUEUE, TC_PRIO_CATCH_ALL);
	CHECK(filter && filter->control == OA_CTL_DROP);
	t_control_check(&fs, 0);
	mib_clear(fx_mib);
}

/**
 * test_untagged_priority - the priority of an untagged frame on a mapper
 *
 * The mapper of the PON data interface sends P-bits 0 to 3 to GEM port
 * 2306 and P-bits 4 to 7 to GEM port 2307; untagged frames take the
 * default P-bit 5. The priority of an untagged frame also picks its GEM
 * port, so it is the queue of GEM port 2307 while the mapper sends that
 * queue's P-bit to 2307, else the lowest P-bit that goes to 2307. A tagged
 * frame keeps the queue of its GEM port. Untagged control frames keep their
 * priority. With the DSCP option (ITU-T G.988 clause 9.3.10) each DSCP
 * rule takes the priority of the GEM port its P-bit names.
 */
static void test_untagged_priority(void)
{
	static struct tc_filters fs;
	const struct oa_filter *filter;
	const struct model_gem *gem;
	struct mib_inst *ctp, *me;
	uint8_t dscp_map[24];
	struct desired des;
	unsigned int pbit;

	mib_fill(SCHED_POLICY_STRICT);
	ctp = inst(ME_CLASS_GEM_CTP, 2);
	attr(ctp, 1, 2307);
	attr(ctp, 2, 0x8001);
	attr(ctp, 3, GEM_DIR_BIDIR);
	attr(ctp, 4, 0x8009);
	attr(ctp, 5, 1);
	me = inst(ME_CLASS_GEM_IWTP, 2);
	attr(me, 1, 2);
	attr(me, 2, IWTP_OPTION_MAPPER);
	me = mib_inst_find(fx_mib, ME_CLASS_MAPPER, 1);
	for (pbit = 4; pbit < MODEL_PBITS; pbit++)
		attr(me, 2 + pbit, 2);
	attr(me, 12, 5);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	for (pbit = 0; pbit < MODEL_PBITS; pbit++)
		CHECK_EQ(des.veip_mapper.gem_of_pbit[pbit],
			 pbit < 4 ? 2306 : 2307);
	gem = model_gem_find(&des, 2307);
	CHECK(gem && gem->hwq == 5);

	tcrules_compile(&des, &fs);
	filter = t_steer(&fs, 0, t_gem_chain(&des, 2307));
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->priority, 5);
	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 1, -1, 4);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->priority, 5);
		CHECK_EQ(filter->goto_chain, t_gem_chain(&des, 2307));
	}
	t_control_check(&fs, 1);

	attr(ctp, 4, 0x800e);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	gem = model_gem_find(&des, 2307);
	CHECK(gem && gem->hwq == 0);
	tcrules_compile(&des, &fs);
	filter = t_steer(&fs, 0, t_gem_chain(&des, 2307));
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->priority, MODEL_PBITS + 4);

	attr(me, 10, MAPPER_UNMARKED_DSCP);
	t_dscp_map_fill(dscp_map);
	mib_attr_set(me, 11, dscp_map);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	filter = t_dscp_filter(&fs, 40);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->priority, MODEL_PBITS + 4);
		CHECK_EQ(filter->goto_chain, t_gem_chain(&des, 2307));
	}
	filter = t_dscp_filter(&fs, 16);
	CHECK(filter);
	if (filter) {
		CHECK_EQ(filter->priority, 2);
		CHECK_EQ(filter->goto_chain, t_gem_chain(&des, 2306));
	}
	mib_clear(fx_mib);
}

/**
 * test_veip_steer_gem - a second GEM port of the VEIP bridge with its VID
 *
 * GEM port 2310 has a VLAN tagging filter of its own, so the mapper of the
 * PON data interface, which serves GEM port 2306, cannot hold it. Its
 * frames of VID 200 go to its chain, which redirects them to its GEM
 * network device. That device has no egress filter and hands what it
 * receives to the PON data interface.
 */
static void test_veip_steer_gem(void)
{
	static struct tc_filters fs;
	const struct tc_filters *dev;
	const struct oa_filter *filter;
	const struct model_gem *gem;
	struct desired des;
	unsigned int i, pbit, redirects = 0;

	veip_mcast_fill(1);
	vid_filter_add(2310, 200);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	gem = model_gem_find(&des, 2310);
	CHECK(gem && gem->steered && gem->netdev && !gem->flood);
	CHECK(gem && !strcmp(gem->ifname, "gem2310"));
	for (pbit = 0; pbit < MODEL_PBITS; pbit++)
		CHECK_EQ(des.veip_mapper.gem_of_pbit[pbit], 2306);
	CHECK_EQ(des.n_mapdevs, 0);

	tcrules_compile(&des, &fs);
	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 1, 200, -1);
	CHECK(filter && filter->goto_chain == t_gem_chain(&des, 2310));
	CHECK(t_redirects_to(&fs, t_gem_chain(&des, 2310), "gem2310"));

	tcrules_devices_compile(&des, &plan);
	dev = t_device("gem2310");
	CHECK(dev);
	for (i = 0; dev && i < dev->n; i++) {
		CHECK_EQ(dev->f[i].dir, OA_INGRESS);
		redirects += dev->f[i].mirred == OA_MIRRED_INGRESS_REDIRECT &&
			     !strcmp(dev->f[i].mirred_dev, "pon0");
	}
	CHECK(redirects > 0);
	mib_clear(fx_mib);
}

/**
 * test_veip_mapdev - a second 802.1p mapper port of the VEIP bridge
 *
 * The mapper port comes after GEM port 2306, so it gets the gem-mapper
 * network device gmap9 with its own P-bit table. Each of its GEM ports
 * leaves through that device; the default P-bit of its untagged frames
 * picks the lowest P-bit of GEM port 2331, as that GEM port has no queue.
 * tc puts no filter on the device.
 */
static void test_veip_mapdev(void)
{
	static struct tc_filters fs;
	const struct model_mapdev *mapdev;
	const struct oa_filter *filter;
	const struct model_gem *gem;
	struct desired des;
	unsigned int pbit;

	veip_mcast_fill(1);
	veip_mapper_port_add();
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 0);
	CHECK_EQ(des.n_mapdevs, 1);
	mapdev = &des.mapdevs[0];
	CHECK(!strcmp(mapdev->ifname, "gmap9"));
	CHECK_EQ(mapdev->me_id, 9);
	for (pbit = 0; pbit < MODEL_PBITS; pbit++) {
		CHECK_EQ(mapdev->gem_of_pbit[pbit], pbit < 4 ? 2330 : 2331);
		CHECK_EQ(des.veip_mapper.gem_of_pbit[pbit], 2306);
	}
	gem = model_gem_find(&des, 2331);
	CHECK(gem && !gem->netdev && !strcmp(gem->mapper, "gmap9"));
	CHECK(model_gem_mapdev(&des, gem) == mapdev);

	tcrules_compile(&des, &fs);
	filter = filter_find(&fs, OA_EGRESS, TC_CHAIN_QUEUE, 1, -1, 0);
	CHECK(filter && filter->goto_chain == t_gem_chain(&des, 2330));
	CHECK(t_redirects_to(&fs, t_gem_chain(&des, 2330), "gmap9"));
	CHECK(t_redirects_to(&fs, t_gem_chain(&des, 2331), "gmap9"));
	filter = t_steer(&fs, 0, t_gem_chain(&des, 2331));
	CHECK(filter);
	if (filter)
		CHECK_EQ(filter->priority, MODEL_PBITS + 4);
	tcrules_devices_compile(&des, &plan);
	CHECK(t_device("gmap9"));
	mib_clear(fx_mib);
}

/**
 * test_copy_tpid - "copy TPID" from a tag of any TPID
 *
 * ITU-T G.988 clause 9.3.13 treatment TPID code 000 copies the TPID of the
 * inner tag of the received frame. With a filter that takes any TPID, a
 * frame of TPID 0x88a8 must leave with 0x88a8: the rule takes one filter
 * per TPID tc keys, then the frames of another TPID take the rule with
 * 0x8100 at the next priority.
 */
static void test_copy_tpid(void)
{
	static struct tc_filters fs;
	const struct oa_filter *filter;
	struct mib_inst *evtocd;
	struct desired des;
	unsigned int i, found = 0;

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 8, 100, EVTOCD_TPID_FILTER_ANY, 0, 1, 15, 0,
		 0, 3, 200, EVTOCD_TPID_COPY_INNER);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK_EQ(fs.unsupported, 0);
	for (i = 0; i < fs.n; i++) {
		filter = &fs.f[i];
		if (filter->dir != OA_EGRESS || filter->chain != TC_CHAIN_UNI ||
		    filter->prio != TC_PRIO_RULES)
			continue;
		CHECK_EQ(filter->match.outer_vid, 100);
		CHECK(filter->match.outer_tpid == ETH_TYPE_8021Q ||
		      filter->match.outer_tpid == ETH_TYPE_8021AD);
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].tpid, filter->match.outer_tpid);
		found++;
	}
	CHECK_EQ(found, 2);
	filter = filter_at(&fs, OA_EGRESS, TC_CHAIN_UNI, TC_PRIO_RULES + 1);
	CHECK(filter && filter->match.outer_tpid == 0 &&
	      filter->vlan_ops[0].tpid == ETH_TYPE_8021Q);
	t_prio_groups_check(&fs);
	mib_clear(fx_mib);
}

static void t_tpid_check(uint8_t f_prio, uint8_t f_tpid, uint8_t t_tpid,
			 uint16_t written)
{
	static struct tc_filters fs;
	struct desired des;
	unsigned int i, n = 0;

	t_tpid_rule(f_prio, f_tpid, t_tpid);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK_EQ(fs.unsupported, 0);
	for (i = 0; i < fs.n; i++) {
		const struct oa_filter *filter = &fs.f[i];

		if (filter->dir != OA_EGRESS || filter->chain != TC_CHAIN_UNI ||
		    filter->prio == TC_PRIO_CATCH_ALL)
			continue;
		CHECK_EQ(filter->n_vlan_ops, written ? 1 : 0);
		if (written)
			CHECK_EQ(filter->vlan_ops[0].tpid, written);
		n++;
	}
	CHECK(n > 0);
	mib_clear(fx_mib);
}

static void test_tpid_copy_inner(void)
{
	static struct tc_filters fs;
	struct mib_inst *evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	struct desired des;
	unsigned int i, n = 0;

	vlan_row(evtocd, 3, 200, 5, 300, EVTOCD_TPID_FILTER_ANY, 0, 1, 15, 0, 0,
		 3, 200, EVTOCD_TPID_COPY_INNER);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	for (i = 0; i < fs.n; i++) {
		const struct oa_filter *filter = &fs.f[i];

		if (filter->dir != OA_EGRESS || !filter->match.inner_tpid)
			continue;
		CHECK_EQ(filter->n_vlan_ops, 1);
		CHECK_EQ(filter->vlan_ops[0].tpid, filter->match.inner_tpid);
		n++;
	}
	CHECK_EQ(n, 2);
	mib_clear(fx_mib);
}

static void test_tpid_rewrite(void)
{
	t_tpid_check(3, EVTOCD_TPID_FILTER_ANY, EVTOCD_TPID_OUTPUT_DEI0,
		     ETH_TYPE_8021AD);
	t_tpid_check(8, EVTOCD_TPID_FILTER_ANY, EVTOCD_TPID_OUTPUT_DEI0,
		     ETH_TYPE_8021AD);
	t_tpid_check(3, EVTOCD_TPID_FILTER_ANY, EVTOCD_TPID_8100,
		     ETH_TYPE_8021Q);
	t_tpid_check(3, EVTOCD_TPID_FILTER_ANY, EVTOCD_TPID_COPY_INNER, 0);
	t_tpid_check(3, EVTOCD_TPID_FILTER_ANY, EVTOCD_TPID_COPY_OUTER, 0);
	t_tpid_check(3, EVTOCD_TPID_FILTER_8100, EVTOCD_TPID_8100, 0);
}

/**
 * test_two_copied_pbits - a rule that copies both priorities
 *
 * ITU-T G.988 Table 9.3.13-1, "Insert 2 tags (X,Y), copy external and
 * internal priority" (filter 8, S, 8, C; treatment 9, Y, 8, X) and "Modify
 * both tags, keep original priorities" (the same with remove 2): both
 * added tags copy a P-bit the filter left open. Each takes one filter per
 * pair of P-bits, 64 at one priority. Nothing is refused.
 */
static void test_two_copied_pbits(void)
{
	static struct tc_filters fs;
	const struct oa_filter *filter;
	struct mib_inst *evtocd;
	struct desired des;
	unsigned int remove, i, n;

	for (remove = 0; remove <= 2; remove += 2) {
		evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
		vlan_row(evtocd, 8, 10, 8, 20, EVTOCD_TPID_FILTER_ANY, 0,
			 remove, EVTOCD_PRIO_COPY_OUTER, 300,
			 EVTOCD_TPID_8100, EVTOCD_PRIO_COPY_INNER, 400,
			 EVTOCD_TPID_8100);
		model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
		tcrules_compile(&des, &fs);
		CHECK_EQ(fs.unsupported, 0);
		for (i = 0, n = 0; i < fs.n; i++) {
			filter = &fs.f[i];
			if (filter->dir != OA_EGRESS ||
			    filter->chain != TC_CHAIN_UNI ||
			    filter->prio != TC_PRIO_RULES)
				continue;
			n++;
			if (filter->match.outer_pbit != 3 ||
			    filter->match.inner_pbit != 5)
				continue;
			CHECK_EQ(filter->n_vlan_ops, 2 + remove);
			CHECK_EQ(filter->vlan_ops[remove].vid, 400);
			CHECK_EQ(filter->vlan_ops[remove].pbit, 5);
			CHECK_EQ(filter->vlan_ops[remove + 1].vid, 300);
			CHECK_EQ(filter->vlan_ops[remove + 1].pbit, 3);
		}
		CHECK_EQ(n, 64);
		t_prio_groups_check(&fs);
		mib_clear(fx_mib);
	}
}

/**
 * t_replace_both_check - the inverse of a rule that replaces both tags
 * @ds_mode: the downstream mode
 * @t_outer_prio: the treatment outer priority of the rule
 * @t_inner_prio: the treatment inner priority of the rule
 *
 * The rule takes tags S 10 and C 20 of any P-bit and puts tags 200 and 100
 * in their place. The inverse must restore the VIDs, keep the inner P-bit
 * and give the outer tag back the P-bit it carries: one filter per outer
 * P-bit.
 */
static void t_replace_both_check(uint8_t ds_mode, uint8_t t_outer_prio,
				 uint8_t t_inner_prio)
{
	static struct tc_filters fs;
	const struct oa_filter *filter;
	struct mib_inst *evtocd;
	struct desired des;
	unsigned int i, n = 0;

	evtocd = t_veip_evtocd(ds_mode);
	vlan_row(evtocd, 8, 10, 8, 20, EVTOCD_TPID_FILTER_ANY, 0, 2,
		 t_outer_prio, 200, EVTOCD_TPID_8100, t_inner_prio, 100,
		 EVTOCD_TPID_8100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK_EQ(fs.unsupported, 0);
	for (i = 0; i < fs.n; i++) {
		filter = &fs.f[i];
		if (filter->dir != OA_INGRESS ||
		    filter->chain != TC_CHAIN_DS_UNI ||
		    filter->prio != TC_PRIO_DS_RULES)
			continue;
		n++;
		CHECK_EQ(filter->match.vlans, 2);
		CHECK_EQ(filter->match.outer_vid, 200);
		CHECK_EQ(filter->match.inner_vid, 100);
		CHECK(filter->match.outer_pbit >= 0);
		CHECK_EQ(filter->n_vlan_ops, 3);
		CHECK_EQ(filter->vlan_ops[0].kind, OA_VLAN_POP);
		CHECK_EQ(filter->vlan_ops[1].kind, OA_VLAN_MODIFY);
		CHECK_EQ(filter->vlan_ops[1].vid, 20);
		CHECK_EQ(filter->vlan_ops[1].pbit, -1);
		CHECK_EQ(filter->vlan_ops[2].kind, OA_VLAN_PUSH);
		CHECK_EQ(filter->vlan_ops[2].vid, 10);
		CHECK_EQ(filter->vlan_ops[2].pbit, filter->match.outer_pbit);
	}
	CHECK_EQ(n, 8);
	t_prio_groups_check(&fs);
	mib_clear(fx_mib);
}

/**
 * test_ds_replace_both - the P-bits pass through the inverse of a two-tag
 * replace
 *
 * ITU-T G.988 clause 9.3.13 mode 3: "Filter on VID only. On a match,
 * perform the inverse VID operation only; pass the P bits through." Mode
 * 2 inverts both fields; for a rule that kept the original priorities the
 * inverse of the copy keeps them too.
 */
static void test_ds_replace_both(void)
{
	t_replace_both_check(EVTOCD_DS_VID, 5, 3);
	t_replace_both_check(EVTOCD_DS_VID_DISCARD, 5, 3);
	t_replace_both_check(EVTOCD_DS_VID_PBIT, EVTOCD_PRIO_COPY_OUTER,
			     EVTOCD_PRIO_COPY_INNER);
}

static void t_replace_one_check(uint8_t mode, uint8_t f_prio, uint8_t t_prio,
				int pbit)
{
	static struct tc_filters fs;
	struct mib_inst *evtocd = t_veip_evtocd(mode);
	const struct oa_filter *filter;
	const struct oa_vlan_op *last;
	struct desired des;

	vlan_row(evtocd, 15, 4096, f_prio, 10, 0, 0, 1, 5, 300,
		 EVTOCD_TPID_8100, t_prio, 301, EVTOCD_TPID_8100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK_EQ(fs.unsupported, 0);
	filter = t_op_filter(&fs, OA_INGRESS, TC_CHAIN_DS_UNI, OA_VLAN_POP);
	CHECK(filter && filter->match.vlans == 2 &&
	      filter->match.outer_vid == 300 && filter->match.inner_vid == 301);
	if (filter) {
		last = &filter->vlan_ops[filter->n_vlan_ops - 1];
		CHECK_EQ(last->kind, pbit < 0 ? OA_VLAN_MODIFY : OA_VLAN_PUSH);
		CHECK_EQ(filter->n_vlan_ops, pbit < 0 ? 2 : 3);
		CHECK_EQ(last->vid, 10);
		CHECK_EQ(last->pbit, pbit);
	}
	mib_clear(fx_mib);
}

static void test_ds_replace_one(void)
{
	t_replace_one_check(EVTOCD_DS_VID, 2, 3, -1);
	t_replace_one_check(EVTOCD_DS_VID_DISCARD, 8, 3, -1);
	t_replace_one_check(EVTOCD_DS_VID_PBIT, 2, 3, 2);
	t_replace_one_check(EVTOCD_DS_INVERSE, 8, 3, 0);
	t_replace_one_check(EVTOCD_DS_INVERSE, 8, EVTOCD_PRIO_COPY_INNER, -1);
}

static void test_ds_open_vid(void)
{
	static struct tc_filters fs;
	struct mib_inst *evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	const struct oa_filter *filter;
	struct desired des;

	vlan_row(evtocd, 15, 4096, 8, 4096, 0, 0, 1, 15, 0, 0, 3, 100,
		 EVTOCD_TPID_8100);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK_EQ(fs.unsupported, 0);
	filter = t_op_filter(&fs, OA_INGRESS, TC_CHAIN_DS_UNI, OA_VLAN_MODIFY);
	CHECK(filter && filter->match.outer_vid == 100 &&
	      filter->vlan_ops[0].vid == 0);
	mib_clear(fx_mib);

	evtocd = t_veip_evtocd(EVTOCD_DS_INVERSE);
	vlan_row(evtocd, 15, 4096, 8, 4096, 0, 0, 1, 15, 0, 0, 15, 0, 0);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_compile(&des, &fs);
	CHECK_EQ(fs.unsupported, 1);
	mib_clear(fx_mib);
}

static bool t_uni_gate_run(const char *uni, struct t_mframe *frame,
			   const struct tc_flow *join)
{
	static struct tc_filters room;
	const struct tc_filters *fs = t_device(uni);
	unsigned int i;

	CHECK(fs && !fs->dropped);
	if (!fs)
		return false;
	room = *fs;
	for (i = 0; join && i < join->n; i++) {
		CHECK_EQ(tcrules_flow_index(&(struct oa_filter_seen) {
				.chain = join->filter[i].chain,
				.prio = join->filter[i].prio,
				.handle = join->filter[i].handle }), 7);
		room.f[room.n++] = join->filter[i];
	}
	return t_mframe_run(&room, OA_EGRESS, frame);
}

static bool t_uni_gate_takes(const char *uni, uint32_t low,
			     const struct tc_flow *join)
{
	struct t_mframe frame;

	t_mframe_group(&frame, 0, low);
	frame.indev = "gem4000";
	frame.n_tags = 1;
	frame.tci[0] = 100;
	return t_uni_gate_run(uni, &frame, join);
}

static void test_uni_gate(void)
{
	struct omcid_config cfg = fx_cfg;
	const struct model_bridge_port *port;
	struct acl_range join = {
		.valid = true, .source_any = true, .gem_port = 4000,
		.vlan = 100, .first = 0xe9000001,
		.last = 0xe9000001,
	};
	struct mib_inst *ops, *me;
	struct t_mframe frame;
	struct tc_flow flow;
	struct desired des;
	uint8_t row[24] = { 0x40, 0x02 };

	snprintf(cfg.uni[1].device, sizeof(cfg.uni[1].device), "lan2");
	cfg.n_uni = 2;
	mcast_fill();
	me = inst(ME_CLASS_BRIDGE_PORT, 0x0104);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 1);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_PPTP_UNI);
	attr(me, BRIDGE_PORT_TP_POINTER, seed_uni_instance(1));
	ops = mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 1);
	attr(ops, MCAST_OPS_US_TCI, 5 << 13 | 100);
	omci_set_u16(row + 2, 4000);
	omci_set_u16(row + 4, 100);
	omci_set_u32(row + 10, 0xe8010203);
	omci_set_u32(row + 14, 0xe8010203);
	mib_row_add(ops, MCAST_OPS_STATIC_ACL, row, sizeof(row));
	model_build(fx_mib, &cfg, OMCI_TC_LAYER_G987, &des);
	tcrules_devices_compile(&des, &plan);
	CHECK(des.bridges[0].mcast_gated);
	CHECK(t_uni_gate_takes("lan1", 0xe8010203, NULL));
	CHECK(t_uni_gate_takes("lan1", 0xe0000001, NULL));
	CHECK(!t_uni_gate_takes("lan1", 0xe9000001, NULL));
	CHECK(!t_uni_gate_takes("lan2", 0xe8010203, NULL));
	CHECK(t_uni_gate_takes("lan2", 0xe0000001, NULL));
	t_mframe_group(&frame, 0, 0xe9000001);
	frame.indev = "gem4000";
	frame.ip_proto = IP_PROTO_IGMP;
	CHECK(t_uni_gate_run("lan2", &frame, NULL));

	port = port_of(&des.bridges[0], 0x0101);
	CHECK(port && tcrules_flow_compile(&des, port, &join, 7, &flow));
	CHECK(!strcmp(flow.device, "lan1"));
	CHECK_EQ(flow.n, TC_VLANS_MAX);
	CHECK(t_uni_gate_takes("lan1", 0xe9000001, &flow));
	CHECK(!t_uni_gate_takes("lan1", 0xe9000002, &flow));
	join.gem_port = 4001;
	CHECK(port && !tcrules_flow_compile(&des, port, &join, 7, &flow));

	t_mframe_group(&frame, 0, 0xe9000001);
	frame.n_tags = 1;
	frame.tci[0] = 100;
	frame.indev = "gem3000";
	CHECK(t_uni_gate_run("lan1", &frame, NULL));
	t_mframe_group(&frame, 0, 0xe0000016);
	frame.n_tags = 1;
	frame.tci[0] = 100;
	frame.ip_proto = 2;
	frame.indev = "gem3000";
	CHECK(t_uni_gate_run("lan1", &frame, NULL));

	t_mframe_group(&frame, 0, 0xe0000016);
	frame.ip_proto = 2;
	CHECK(!t_mframe_run(t_device("lan1"), OA_INGRESS, &frame));
	CHECK(frame.dropped && !frame.n_copies);
	frame.dropped = false;
	CHECK(!t_uni_gate_run("lan1", &frame, NULL));
	CHECK_EQ(frame.n_copies, 1);
	CHECK(frame.n_copies && !strcmp(frame.copy[0], "gem3000"));
	CHECK_EQ(frame.copy_tags[0], 1);
	CHECK_EQ(frame.tci[0], 5 << 13 | 100);
	t_mframe_group(&frame, 0, 0xe0000001);
	frame.ip_proto = 2;
	CHECK(t_uni_gate_run("lan1", &frame, NULL));
	CHECK(!frame.n_copies);

	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_MCAST_SUBSCR_CFG,
					      0x0101));
	model_build(fx_mib, &cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(!des.bridges[0].mcast_gated);
	tcrules_devices_compile(&des, &plan);
	CHECK(!t_device("lan1") ||
	      !filter_at(t_device("lan1"), OA_EGRESS, TC_CHAIN_JOIN,
			 TC_PRIO_CATCH_ALL));
	mib_clear(fx_mib);
}

static void test_veip_joins(void)
{
	static const struct acl_range join = {
		.valid = true, .source_any = true, .gem_port = 4095,
		.first = 0xef000001, .last = 0xef000001,
	};
	const struct model_bridge_port *port;
	static struct tc_filters fs, gem;
	const struct oa_filter *filter;
	struct mib_inst *ops;
	struct t_mframe frame;
	struct tc_flow flow;
	struct desired des;

	t_veip_gate_fill();
	t_acl_row(MCAST_OPS_DYNAMIC_ACL, 1, 4095, ACL_VLAN_UNTAGGED, 0,
		  0xef000001, 0xefffffff);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK(des.mcast_report);
	CHECK(!des.mcast_report_ready);
	port = model_veip_mcast_port(&des);
	CHECK(port && port->kind == PORT_VEIP);
	tcrules_devices_compile(&des, &plan);
	CHECK(!t_device(MCAST_REPORT_DEVICE));

	des.mcast_report_ready = true;
	tcrules_devices_compile(&des, &plan);
	CHECK(t_device("gem4095"));
	gem = *t_device("gem4095");
	t_mframe_group(&frame, 0, 0xef000001);
	CHECK(!t_mframe_run(&gem, OA_INGRESS, &frame));
	CHECK(frame.dropped);
	CHECK(port && tcrules_flow_compile(&des, port, &join, 7, &flow));
	CHECK(!strcmp(flow.device, "gem4095"));
	CHECK_EQ(flow.n, 1);
	gem.f[gem.n++] = flow.filter[0];
	t_mframe_group(&frame, 0, 0xef000001);
	CHECK(!t_mframe_run(&gem, OA_INGRESS, &frame));
	CHECK(!frame.dropped);
	CHECK_EQ(frame.n_copies, 1);

	tcrules_compile(&des, &fs);
	t_mframe_group(&frame, 0, 0xef000001);
	frame.ip_proto = 2;
	CHECK(!t_mframe_run(&fs, OA_EGRESS, &frame));
	CHECK_EQ(frame.n_copies, 1);
	CHECK(!strcmp(frame.copy[0], MCAST_REPORT_DEVICE));
	frame.indev = "pon0";
	CHECK(t_mframe_run(t_device(MCAST_REPORT_DEVICE), OA_EGRESS, &frame));
	frame.indev = NULL;
	frame.n_copies = 0;
	CHECK(!t_mframe_run(t_device(MCAST_REPORT_DEVICE), OA_EGRESS, &frame));
	CHECK(frame.n_copies == 1 && !strcmp(frame.copy[0], "pon0"));
	ops = mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 9);
	attr(ops, MCAST_OPS_US_TAG_CONTROL, MCAST_US_REPLACE);
	attr(ops, MCAST_OPS_US_TCI, 5 << 13 | 300);
	attr(ops, MCAST_OPS_US_RATE, 10);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	des.mcast_report_ready = true;
	tcrules_devices_compile(&des, &plan);
	frame.n_copies = 0;
	CHECK(!t_mframe_run(t_device(MCAST_REPORT_DEVICE), OA_EGRESS, &frame));
	CHECK(frame.n_copies == 1 && !strcmp(frame.copy[0], "pon0"));
	CHECK_EQ(frame.copy_tags[0], 1);
	CHECK_EQ(frame.tci[0], 5 << 13 | 300);
	filter = filter_at(t_device(MCAST_REPORT_DEVICE), OA_EGRESS,
			   TC_CHAIN_MCAST_US, TC_PRIO_MCAST);
	CHECK(filter && filter->police_set && filter->police.pps == 10);

	tcrules_compile(&des, &fs);
	frame.indev = MCAST_REPORT_DEVICE;
	frame.n_copies = 0;
	t_mframe_run(&fs, OA_EGRESS, &frame);
	CHECK(!frame.n_copies || strcmp(frame.copy[0], MCAST_REPORT_DEVICE));
	t_mframe_group(&frame, 0, 0xef000001);
	t_mframe_run(&fs, OA_EGRESS, &frame);
	CHECK(!frame.n_copies || strcmp(frame.copy[0], MCAST_REPORT_DEVICE));
	mib_clear(fx_mib);
}

static void t_profile_row(uint16_t ops, uint8_t list, uint16_t key,
			  uint16_t gem_port, uint32_t group)
{
	uint8_t row[24] = { 0 };

	omci_set_u16(row, key);
	omci_set_u16(row + 2, gem_port);
	omci_set_u16(row + 4, ACL_VLAN_ANY);
	omci_set_u32(row + 10, group);
	omci_set_u32(row + 14, group);
	mib_row_add(mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, ops), list, row,
		    sizeof(row));
}

static bool t_router_takes(const char *device, uint32_t group, bool *bridged)
{
	struct t_mframe frame;

	t_mframe_group(&frame, 0, group);
	*bridged = t_mframe_run(t_device(device), OA_INGRESS, &frame);
	CHECK(frame.n_copies <= 1);
	CHECK(!frame.n_copies || !strcmp(frame.copy[0], "pon0"));
	return frame.n_copies;
}

static void t_mcast_both(bool shared)
{
	const char *device = shared ? "gem4000" : "gem4095";
	uint16_t gem_port = shared ? 4000 : 4095;
	struct desired des;
	bool bridged;

	mcast_both_fill(shared);
	t_profile_row(1, MCAST_OPS_STATIC_ACL, 0x4001, 4000, 0xe9000001);
	t_profile_row(1, MCAST_OPS_STATIC_ACL, 0x4002, 4000, 0xe9000003);
	t_profile_row(9, MCAST_OPS_STATIC_ACL, 0x4001, gem_port, 0xe9000002);
	t_profile_row(9, MCAST_OPS_STATIC_ACL, 0x4002, gem_port, 0xe9000003);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_bridges, 2);
	CHECK_EQ(des.bridges_unsupported, 0);
	CHECK_EQ(des.mcast_subscribers_unsupported, 0);
	CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	CHECK_EQ(des.bridges[1].mcast_unsupported, 0);
	CHECK(des.bridges[0].mcast_gated && des.mcast_report);
	tcrules_devices_compile(&des, &plan);

	CHECK(!t_router_takes(device, 0xe9000001, &bridged));
	CHECK_EQ(bridged, shared);
	CHECK(t_router_takes(device, 0xe9000002, &bridged));
	CHECK_EQ(bridged, shared);
	CHECK(t_router_takes(device, 0xe9000003, &bridged));
	CHECK_EQ(bridged, shared);
	CHECK(t_uni_gate_takes("lan1", 0xe9000001, NULL));
	CHECK(!t_uni_gate_takes("lan1", 0xe9000002, NULL));
	CHECK(t_uni_gate_takes("lan1", 0xe9000003, NULL));
	mib_clear(fx_mib);
}

static uint32_t t_veip_copy_limit(uint8_t control, uint16_t vlan)
{
	uint8_t ds_tci[3] = { control, 0, 0 };
	struct desired des;

	mcast_both_fill(true);
	t_acl_row(MCAST_OPS_DYNAMIC_ACL, 0x4001, 4000, vlan, 0, 0xe0000001,
		  0xefffffff);
	mib_attr_set(mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 9),
		     MCAST_OPS_DS_TCI, ds_tci);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	mib_clear(fx_mib);
	return des.bridges[1].mcast_unsupported;
}

static void test_mcast_both(void)
{
	CHECK_EQ(t_veip_copy_limit(MCAST_DS_STRIP, ACL_VLAN_UNTAGGED), 0);
	CHECK_EQ(t_veip_copy_limit(MCAST_DS_STRIP, 100), MCAST_UNSUP_VEIP);
	CHECK_EQ(t_veip_copy_limit(MCAST_DS_ADD, ACL_VLAN_UNTAGGED),
		 MCAST_UNSUP_VEIP);
	t_mcast_both(true);
	t_mcast_both(false);
}

static void test_mcast_uni_alone(void)
{
	struct desired des;
	bool bridged;

	mcast_both_fill(true);
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      515));
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib,
					      ME_CLASS_MCAST_SUBSCR_CFG, 513));
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 9));
	t_profile_row(1, MCAST_OPS_STATIC_ACL, 0x4001, 4000, 0xe9000001);
	model_build(fx_mib, &fx_cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.bridges_unsupported, 0);
	CHECK_EQ(des.mcast_subscribers_unsupported, 0);
	CHECK_EQ(des.bridges[0].mcast_unsupported, 0);
	CHECK_EQ(des.bridges[1].mcast_unsupported, 0);
	CHECK(!des.mcast_report);
	tcrules_devices_compile(&des, &plan);
	CHECK(!t_router_takes("gem4000", 0xe9000001, &bridged));
	CHECK(bridged);
	CHECK(t_uni_gate_takes("lan1", 0xe9000001, NULL));
	mib_clear(fx_mib);
}

/**
 * main - run the cases
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	test_row_decode();
	test_sched_strict();
	test_key_ring();
	test_key_ring_g984();
	test_tcont_beyond();
	test_sched_wrr();
	test_sched_tcont_policy();
	test_sched_vendor_seed();
	test_control_queue();
	test_queue_stable();
	test_vlan_rules();
	test_queue_rules();
	test_control_frames();
	test_color_marking();
	test_sfu();
	test_path_complete();
	test_iphost();
	test_mcast();
	test_mcast_upstream();
	test_mcast_subscribers();
	test_mcast_groups();
	test_veip_gate_lists();
	test_veip_gate_tag();
	test_uni_gate();
	test_veip_joins();
	test_mcast_both();
	test_mcast_uni_alone();
	test_veip_flood();
	test_veip_mcast();
	test_veip_flood_mapper();
	test_flood_mapper_vlan();
	test_offload_mark();
	test_offload_mark_ports();
	test_offload_mark_filter();
	test_offload_services();
	test_offload_services_refused();
	test_offload_services_pon();
	test_offload_mark_evtocd();
	test_offload_push();
	test_offload_push_refused();
	test_offload_push_bridge();
	test_offload_push_filter_op();
	test_offload_push_list_op(2306);
	test_offload_push_list_op(513);
	test_offload_push_list(2306);
	test_offload_push_list(513);
	test_offload_push_list_other();
	test_offload_filter_op_other();
	test_offload_mark_ani();
	test_mapper_downstream_gem();
	test_mapper_null_pointer();
	test_filter_reserved();
	test_dei_refused();
	test_downstream_remove();
	test_downstream_pbit_only();
	test_downstream_copy_back();
	test_dscp_fallback();
	test_prio_groups();
	test_forward_ops();
	test_sfu_mapper();
	test_mapper_dscp_not_live();
	test_veip_port_filter();
	test_flood_limit();
	test_vlan_per_port();
	test_vlan_veip_bridge_uni();
	test_ani_vlan_scope();
	test_ani_filter_downstream();
	test_filter_negative();
	test_veip_unknown_discard();
	test_stp_unapplied();
	test_veip_uni_count();
	test_mcast_package();
	test_catch_alls();
	test_admin_lock();
	test_gem_td_downstream();
	test_downstream_table();
	test_handle_content();
	test_police_per_gem();
	test_receive_only();
	test_gem_joined();
	test_mac_filters();
	test_bridge_port_pointers();
	test_rate_limit();
	test_bridge_limits();
	test_bridge_names();
	test_gem_in_two_bridges();
	test_unis_apart();
	test_veip_ports_together();
	test_port_rates_sfu();
	test_port_rates_mcast();
	test_port_rates_iphost();
	test_port_rates_veip();
	test_uni_mapper();
	test_veip_bridges();
	test_veip_one_port();
	test_untagged_priority();
	test_veip_steer_gem();
	test_veip_mapdev();
	test_copy_tpid();
	test_tpid_rewrite();
	test_tpid_copy_inner();
	test_two_copied_pbits();
	test_ds_replace_both();
	test_ds_replace_one();
	test_ds_open_vid();
	return test_report("test-model");
}
