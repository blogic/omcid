// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <arpa/inet.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <linux/if_ether.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/ppp_defs.h>
#include <linux/rtnetlink.h>
#include <net/if.h>

#include <linux/tc_act/tc_gact.h>
#include <linux/tc_act/tc_mirred.h>
#include <linux/tc_act/tc_skbedit.h>
#include <linux/tc_act/tc_vlan.h>

#include <netlink/netlink.h>
#include <netlink/msg.h>
#include <netlink/attr.h>

#include "internal.h"

#define TC_BANDS		OA_BANDS
#define POLICE_INDEX_SHARED	0x80000000u
#define POLICE_HASH_BITS	14
#define POLICE_HASH_FACTOR	0x9e3779b1u
#define TC_RTAB_CELL_LOG	3
#define TC_POLICE_MIN_BURST	3044
#define TC_TICKS_PER_SEC_DEFAULT 15625000ull

/**
 * struct qdisc_dump - the state of a qdisc dump
 * @observed: the observation, filled
 * @ifindex: the device whose qdiscs are kept
 */
struct qdisc_dump {
	struct oa_tc_observed *observed;
	unsigned int ifindex;
};

/**
 * struct filter_dump - the state of a filter dump of one side
 * @observed: the observation, filled
 * @dir: the side of the clsact qdisc, an enum oa_dir value
 */
struct filter_dump {
	struct oa_tc_observed *observed;
	uint8_t dir;
};

static uint64_t ticks_per_sec = TC_TICKS_PER_SEC_DEFAULT;
static const uint8_t zero_mac[6];

static const struct nla_policy tca_policy[TCA_MAX + 1] = {
	[TCA_KIND] = LA_POLICY_STRING,
	[TCA_OPTIONS] = LA_POLICY_NESTED,
	[TCA_HW_OFFLOAD] = LA_POLICY_U8,
	[TCA_CHAIN] = LA_POLICY_U32,
};

static const struct nla_policy ets_policy[TCA_ETS_MAX + 1] = {
	[TCA_ETS_NBANDS] = LA_POLICY_U8,
	[TCA_ETS_NSTRICT] = LA_POLICY_U8,
	[TCA_ETS_QUANTA] = LA_POLICY_NESTED,
	[TCA_ETS_PRIOMAP] = LA_POLICY_NESTED,
};

static const struct nla_policy flower_policy[TCA_FLOWER_MAX + 1] = {
	[TCA_FLOWER_ACT] = LA_POLICY_NESTED,
};

static const struct nla_policy act_policy[TCA_ACT_MAX + 1] = {
	[TCA_ACT_COOKIE] = { .type = NLA_UNSPEC, .maxlen = OA_COOKIE_MAX },
};

/**
 * oa_tc_init - read the clock the kernel's traffic control counts in
 *
 * A policer's burst crosses netlink in scheduler ticks; the ratio comes
 * from /proc/net/psched as iproute2 reads it. Call it once, before the
 * first filter with a policer.
 */
void oa_tc_init(void)
{
	FILE *file = fopen("/proc/net/psched", "r");
	unsigned int t2us, us2t, clock_res, nsec_per_hz;

	if (!file)
		return;
	if (fscanf(file, "%x %x %x %x", &t2us, &us2t, &clock_res,
		   &nsec_per_hz) == 4 && us2t)
		ticks_per_sec = (uint64_t)t2us * clock_res / us2t;
	fclose(file);
}

/**
 * tc_msg - a traffic control request
 * @type: the message type
 * @flags: the netlink flags
 * @ifindex: the device
 * @parent: the parent of the qdisc or filter
 * @handle: the handle of the qdisc or filter
 * @info: the tcm_info, the priority and protocol of a filter
 *
 * Return: the message, or NULL when out of memory.
 */
static struct nl_msg *tc_msg(int type, int flags, unsigned int ifindex,
			     uint32_t parent, uint32_t handle, uint32_t info)
{
	struct nl_msg *msg = nlmsg_alloc_simple(type, flags);
	struct tcmsg tcm = {
		.tcm_family = AF_UNSPEC,
		.tcm_ifindex = ifindex,
		.tcm_handle = handle,
		.tcm_parent = parent,
		.tcm_info = info,
	};

	if (!msg)
		return NULL;
	if (nlmsg_append(msg, &tcm, sizeof(tcm), NLMSG_ALIGNTO) < 0) {
		nlmsg_free(msg);
		return NULL;
	}
	return msg;
}

/**
 * ets_options_put - add the options of an ets qdisc
 * @msg: the request
 * @ets: the scheduler
 *
 * Return: 0, or -EMSGSIZE when the options do not fit.
 */
static int ets_options_put(struct nl_msg *msg, const struct oa_ets *ets)
{
	struct nlattr *opts, *list;
	unsigned int i;

	opts = nla_nest_start(msg, TCA_OPTIONS);
	if (!opts || nla_put_u8(msg, TCA_ETS_NBANDS, TC_BANDS) ||
	    nla_put_u8(msg, TCA_ETS_NSTRICT, ets->nstrict))
		return -EMSGSIZE;
	if (ets->nstrict < TC_BANDS) {
		list = nla_nest_start(msg, TCA_ETS_QUANTA);
		if (!list)
			return -EMSGSIZE;
		for (i = ets->nstrict; i < TC_BANDS; i++) {
			if (nla_put_u32(msg, TCA_ETS_QUANTA_BAND,
					ets->quanta[i]))
				return -EMSGSIZE;
		}
		nla_nest_end(msg, list);
	}
	list = nla_nest_start(msg, TCA_ETS_PRIOMAP);
	if (!list)
		return -EMSGSIZE;
	for (i = 0; i < OA_PRIOMAP; i++) {
		if (nla_put_u8(msg, TCA_ETS_PRIOMAP_BAND, ets->priomap[i]))
			return -EMSGSIZE;
	}
	nla_nest_end(msg, list);
	nla_nest_end(msg, opts);
	return 0;
}

/**
 * qdisc_replace - create or replace a qdisc
 * @rtnl: the rtnetlink client
 * @ifindex: the interface
 * @parent: the parent of the qdisc
 * @handle: the handle of the qdisc
 * @kind: the kind of the qdisc
 * @ets: the scheduler of an ets qdisc, or NULL for a qdisc without options
 *
 * Return: 0, or a negative errno.
 */
static int qdisc_replace(struct pon_nl *rtnl, unsigned int ifindex,
			 uint32_t parent, uint32_t handle, const char *kind,
			 const struct oa_ets *ets)
{
	int flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE;
	struct nl_msg *msg;

	msg = tc_msg(RTM_NEWQDISC, flags, ifindex, parent, handle, 0);
	if (!msg)
		return -ENOMEM;
	if (nla_put_string(msg, TCA_KIND, kind) ||
	    (ets && ets_options_put(msg, ets)))
		return la_msg_full(rtnl, msg);
	return pon_nl_run(rtnl, msg, NULL, NULL);
}

/**
 * oa_tc_mq_root - put the mq root on the interface
 * @rtnl: the rtnetlink client
 * @ifindex: the PON data interface
 *
 * The PON data interface has one transmit queue per T-CONT index, so
 * child N + 1 of the root is the queue of T-CONT index N.
 *
 * Return: 0, or a negative errno.
 */
int oa_tc_mq_root(struct pon_nl *rtnl, unsigned int ifindex)
{
	return qdisc_replace(rtnl, ifindex, TC_H_ROOT, OA_TC_MQ_HANDLE, "mq",
			     NULL);
}

/**
 * oa_tc_clsact - put the clsact qdisc on the interface
 * @rtnl: the rtnetlink client
 * @ifindex: the interface
 *
 * Return: 0, or a negative errno.
 */
int oa_tc_clsact(struct pon_nl *rtnl, unsigned int ifindex)
{
	return qdisc_replace(rtnl, ifindex, TC_H_CLSACT,
			     TC_H_MAKE(TC_H_CLSACT, 0), "clsact", NULL);
}

/**
 * oa_tc_clsact_del - remove the clsact qdisc and every filter on it
 * @rtnl: the rtnetlink client
 * @ifindex: the interface
 *
 * Return: 0, or a negative errno.
 */
int oa_tc_clsact_del(struct pon_nl *rtnl, unsigned int ifindex)
{
	struct nl_msg *msg = tc_msg(RTM_DELQDISC, NLM_F_REQUEST, ifindex,
				    TC_H_CLSACT, TC_H_MAKE(TC_H_CLSACT, 0), 0);

	if (!msg)
		return -ENOMEM;
	if (nla_put_string(msg, TCA_KIND, "clsact"))
		return la_msg_full(rtnl, msg);
	return pon_nl_run(rtnl, msg, NULL, NULL);
}

/**
 * oa_tc_ets_replace - put the scheduler of one T-CONT on its transmit queue
 * @rtnl: the rtnetlink client
 * @ifindex: the PON data interface
 * @ets: the scheduler: the strict bands come first; the quanta of the
 *	 bands from @nstrict up are used; @priomap gives the band of each
 *	 skb priority
 *
 * The kernel offloads the scheduler to the T-CONT that exists at that
 * moment. Send it again after every tcont-set of that index: a T-CONT
 * that was deleted and created again has lost it, while the qdisc still
 * reads as present. An ets on an index without a T-CONT is accepted and
 * offloaded nowhere. The kernel also accepts an ets that the driver refuses.
 * The dump tells these cases by @offloaded of struct oa_qdisc_seen.
 *
 * Return: 0, or a negative errno.
 */
int oa_tc_ets_replace(struct pon_nl *rtnl, unsigned int ifindex,
		      const struct oa_ets *ets)
{
	return qdisc_replace(rtnl, ifindex,
			     TC_H_MAKE(OA_TC_MQ_HANDLE, ets->tcont_index + 1),
			     TC_H_MAKE((OA_TC_ETS_HANDLE_BASE +
					ets->tcont_index) << 16, 0),
			     "ets", ets);
}

/**
 * oa_tc_fq_codel_replace - take the scheduler off a T-CONT's transmit queue
 * @rtnl: the rtnetlink client
 * @ifindex: the PON data interface
 * @tcont_index: the T-CONT
 *
 * A child of mq is replaced, never deleted: a queue without a qdisc
 * drops every frame, so that T-CONT's traffic would be gone.
 *
 * Return: 0, or a negative errno.
 */
int oa_tc_fq_codel_replace(struct pon_nl *rtnl, unsigned int ifindex,
			   uint32_t tcont_index)
{
	return qdisc_replace(rtnl, ifindex,
			     TC_H_MAKE(OA_TC_MQ_HANDLE, tcont_index + 1),
			     TC_H_MAKE((OA_TC_FQ_CODEL_HANDLE_BASE +
					tcont_index) << 16, 0),
			     "fq_codel", NULL);
}

/**
 * filter_parent - the parent of a filter on the clsact qdisc
 * @dir: the side, an enum oa_dir value
 *
 * Return: the parent handle.
 */
static uint32_t filter_parent(uint8_t dir)
{
	return TC_H_MAKE(TC_H_CLSACT, dir == OA_INGRESS ?
				      TC_H_MIN_INGRESS : TC_H_MIN_EGRESS);
}

/**
 * filter_info - the tcm_info of a filter
 * @prio: the priority of the filter
 *
 * The filter takes frames of every protocol.
 *
 * Return: the priority and the protocol in the form tcm_info takes.
 */
static uint32_t filter_info(uint16_t prio)
{
	return TC_H_MAKE((uint32_t)prio << 16, htons(ETH_P_ALL));
}

/**
 * ports_put - add the port and TCP flag keys of a match
 * @msg: the request
 * @match: the match
 *
 * Return: 0, or -EMSGSIZE when a key does not fit.
 */
static int ports_put(struct nl_msg *msg, const struct oa_match *match)
{
	bool tcp = match->ip_proto == IPPROTO_TCP;
	int src = tcp ? TCA_FLOWER_KEY_TCP_SRC : TCA_FLOWER_KEY_UDP_SRC;
	int dst = tcp ? TCA_FLOWER_KEY_TCP_DST : TCA_FLOWER_KEY_UDP_DST;
	uint16_t flags = htons(match->tcp_flags);
	uint16_t mask = htons(match->tcp_flags | match->tcp_flags_clear);

	if (!tcp && match->ip_proto != IPPROTO_UDP)
		return 0;
	if (match->src_port && nla_put_u16(msg, src, htons(match->src_port)))
		return -EMSGSIZE;
	if (match->dst_port && nla_put_u16(msg, dst, htons(match->dst_port)))
		return -EMSGSIZE;
	if (!tcp || !mask)
		return 0;
	if (nla_put_u16(msg, TCA_FLOWER_KEY_TCP_FLAGS, flags) ||
	    nla_put_u16(msg, TCA_FLOWER_KEY_TCP_FLAGS_MASK, mask))
		return -EMSGSIZE;
	return 0;
}

/**
 * icmp_put - add the ICMP type key of a match
 * @msg: the request
 * @match: the match
 *
 * Return: 0, or -EMSGSIZE when the key does not fit.
 */
static int icmp_put(struct nl_msg *msg, const struct oa_match *match)
{
	if (match->icmp_type < 0)
		return 0;
	if (match->ip_proto == IPPROTO_ICMP &&
	    nla_put_u8(msg, TCA_FLOWER_KEY_ICMPV4_TYPE, match->icmp_type))
		return -EMSGSIZE;
	if (match->ip_proto == IPPROTO_ICMPV6 &&
	    nla_put_u8(msg, TCA_FLOWER_KEY_ICMPV6_TYPE, match->icmp_type))
		return -EMSGSIZE;
	return 0;
}

/**
 * vlans_put - add the VLAN keys of a match
 * @msg: the request
 * @match: the match
 * @eth_type_attr: the attribute of the innermost ethertype, set
 *
 * Return: 0, or -EMSGSIZE when a key does not fit.
 */
static int vlans_put(struct nl_msg *msg, const struct oa_match *match,
		     int *eth_type_attr)
{
	uint16_t tpid = match->outer_tpid ? match->outer_tpid : ETH_P_8021Q;
	int err = 0;

	*eth_type_attr = TCA_FLOWER_KEY_ETH_TYPE;
	if (match->vlans >= 0)
		err = nla_put_u8(msg, TCA_FLOWER_KEY_NUM_OF_VLANS,
				 match->vlans);

	if (match->vlans >= 1 || (match->vlans < 0 && match->tagged == 1)) {
		if (!err && (match->outer_tpid || match->vlans < 0))
			err = nla_put_u16(msg, TCA_FLOWER_KEY_ETH_TYPE,
					  htons(tpid));
		if (!err && match->outer_vid >= 0)
			err = nla_put_u16(msg, TCA_FLOWER_KEY_VLAN_ID,
					  match->outer_vid);
		if (!err && match->outer_pbit >= 0)
			err = nla_put_u8(msg, TCA_FLOWER_KEY_VLAN_PRIO,
					 match->outer_pbit);
		*eth_type_attr = TCA_FLOWER_KEY_VLAN_ETH_TYPE;
	}
	if (match->vlans == 2) {
		if (!err && match->inner_tpid)
			err = nla_put_u16(msg, TCA_FLOWER_KEY_VLAN_ETH_TYPE,
					  htons(match->inner_tpid));
		if (!err && match->inner_vid >= 0)
			err = nla_put_u16(msg, TCA_FLOWER_KEY_CVLAN_ID,
					  match->inner_vid);
		if (!err && match->inner_pbit >= 0)
			err = nla_put_u8(msg, TCA_FLOWER_KEY_CVLAN_PRIO,
					 match->inner_pbit);
		*eth_type_attr = TCA_FLOWER_KEY_CVLAN_ETH_TYPE;
	}
	return err ? -EMSGSIZE : 0;
}

/**
 * mac_put - add a MAC address key and its mask
 * @msg: the request
 * @attr: the attribute of the address
 * @mask_attr: the attribute of its mask
 * @addr: the address
 * @mask: the bits of @addr that must match; all zero adds no key
 *
 * Return: 0, or -EMSGSIZE when the key does not fit.
 */
static int mac_put(struct nl_msg *msg, int attr, int mask_attr,
		   const uint8_t *addr, const uint8_t *mask)
{
	if (!memcmp(mask, zero_mac, sizeof(zero_mac)))
		return 0;
	if (nla_put(msg, attr, sizeof(zero_mac), addr) ||
	    nla_put(msg, mask_attr, sizeof(zero_mac), mask))
		return -EMSGSIZE;
	return 0;
}

/**
 * match_ip_type - the ethertype of the IP header a match reaches
 * @match: the match
 *
 * cls_flower reads the IP keys only behind IPv4 or IPv6, or behind a
 * PPPoE session whose PPP protocol is IPv4 or IPv6.
 *
 * Return: ETH_P_IP, ETH_P_IPV6, or 0 when the match reaches no IP header.
 */
static uint16_t match_ip_type(const struct oa_match *match)
{
	if (match->eth_type == ETH_P_IP || match->eth_type == ETH_P_IPV6)
		return match->eth_type;
	if (match->eth_type != ETH_P_PPP_SES)
		return 0;
	if (match->ppp_proto == PPP_IP)
		return ETH_P_IP;
	if (match->ppp_proto == PPP_IPV6)
		return ETH_P_IPV6;
	return 0;
}

static bool ip_mask_set(const uint8_t *mask)
{
	static const uint8_t none[OA_IP_LEN];

	return memcmp(mask, none, sizeof(none));
}

static int ips_put(struct nl_msg *msg, const struct oa_match *match)
{
	bool ipv4 = match_ip_type(match) == ETH_P_IP;
	size_t len = ipv4 ? sizeof(struct in_addr) : OA_IP_LEN;
	int dst = ipv4 ? TCA_FLOWER_KEY_IPV4_DST : TCA_FLOWER_KEY_IPV6_DST;
	int src = ipv4 ? TCA_FLOWER_KEY_IPV4_SRC : TCA_FLOWER_KEY_IPV6_SRC;
	int dst_mask = ipv4 ? TCA_FLOWER_KEY_IPV4_DST_MASK :
			      TCA_FLOWER_KEY_IPV6_DST_MASK;
	int src_mask = ipv4 ? TCA_FLOWER_KEY_IPV4_SRC_MASK :
			      TCA_FLOWER_KEY_IPV6_SRC_MASK;

	if (ip_mask_set(match->ip_dst_mask) &&
	    (nla_put(msg, dst, len, match->ip_dst) ||
	     nla_put(msg, dst_mask, len, match->ip_dst_mask)))
		return -EMSGSIZE;
	if (ip_mask_set(match->ip_src_mask) &&
	    (nla_put(msg, src, len, match->ip_src) ||
	     nla_put(msg, src_mask, len, match->ip_src_mask)))
		return -EMSGSIZE;
	return 0;
}

/**
 * match_put - add the keys of a match
 * @msg: the request
 * @match: the match
 *
 * Return: 0, or -EMSGSIZE when a key does not fit.
 */
static int match_put(struct nl_msg *msg, const struct oa_match *match)
{
	int eth_type_attr;
	int err;

	err = vlans_put(msg, match, &eth_type_attr);
	if (!err && match->eth_type)
		err = nla_put_u16(msg, eth_type_attr, htons(match->eth_type));
	if (!err && match->ppp_proto)
		err = nla_put_u16(msg, TCA_FLOWER_KEY_PPP_PROTO,
				  htons(match->ppp_proto));
	if (!err && match->dscp >= 0)
		err = nla_put_u8(msg, TCA_FLOWER_KEY_IP_TOS, match->dscp << 2);
	if (!err && match->dscp >= 0)
		err = nla_put_u8(msg, TCA_FLOWER_KEY_IP_TOS_MASK,
				 match->dscp_mask << 2);
	if (!err && match->ip_proto)
		err = nla_put_u8(msg, TCA_FLOWER_KEY_IP_PROTO, match->ip_proto);
	if (!err)
		err = ports_put(msg, match);
	if (!err)
		err = icmp_put(msg, match);
	if (!err)
		err = mac_put(msg, TCA_FLOWER_KEY_ETH_DST,
			      TCA_FLOWER_KEY_ETH_DST_MASK, match->dst,
			      match->dst_mask);
	if (!err)
		err = mac_put(msg, TCA_FLOWER_KEY_ETH_SRC,
			      TCA_FLOWER_KEY_ETH_SRC_MASK, match->src,
			      match->src_mask);
	if (!err)
		err = ips_put(msg, match);
	if (!err && match->indev[0])
		err = nla_put_string(msg, TCA_FLOWER_INDEV, match->indev);
	return err ? -EMSGSIZE : 0;
}

/**
 * control_code - the kernel's verdict code of a filter
 * @filter: the filter
 *
 * Return: the TC_ACT_ code of its enum oa_control value.
 */
static int control_code(const struct oa_filter *filter)
{
	switch (filter->control) {
	case OA_CTL_DROP:
		return TC_ACT_SHOT;
	case OA_CTL_CONTINUE:
		return TC_ACT_UNSPEC;
	case OA_CTL_GOTO_CHAIN:
		return TC_ACT_GOTO_CHAIN | filter->goto_chain;
	default:
		return TC_ACT_OK;
	}
}

/**
 * action_open - start an action and its options
 * @msg: the request
 * @count: the number of the last action, moved on
 * @kind: the kind of the action
 * @act: the nest of the action, set
 * @opts: the nest of its options, set
 *
 * Return: 0, or -EMSGSIZE when the action does not fit.
 */
static int action_open(struct nl_msg *msg, unsigned int *count,
		       const char *kind, struct nlattr **act,
		       struct nlattr **opts)
{
	*act = nla_nest_start(msg, ++*count);
	if (!*act || nla_put_string(msg, TCA_ACT_KIND, kind))
		return -EMSGSIZE;
	*opts = nla_nest_start(msg, TCA_ACT_OPTIONS);
	return *opts ? 0 : -EMSGSIZE;
}

/**
 * action_close - end an action and its options
 * @msg: the request
 * @act: the nest of the action
 * @opts: the nest of its options
 *
 * Return: 0.
 */
static int action_close(struct nl_msg *msg, struct nlattr *act,
			struct nlattr *opts)
{
	nla_nest_end(msg, opts);
	nla_nest_end(msg, act);
	return 0;
}

/**
 * vlan_action_put - add a vlan action
 * @msg: the request
 * @count: the number of the last action, moved on
 * @op: the tag operation
 *
 * Return: 0, or -EMSGSIZE when the action does not fit.
 */
static int vlan_action_put(struct nl_msg *msg, unsigned int *count,
			   const struct oa_vlan_op *op)
{
	struct tc_vlan parm = { .action = TC_ACT_PIPE };
	struct nlattr *act, *opts;

	if (action_open(msg, count, "vlan", &act, &opts))
		return -EMSGSIZE;

	switch (op->kind) {
	case OA_VLAN_POP:
		parm.v_action = TCA_VLAN_ACT_POP;
		break;
	case OA_VLAN_MODIFY:
		parm.v_action = TCA_VLAN_ACT_MODIFY;
		break;
	default:
		parm.v_action = TCA_VLAN_ACT_PUSH;
		break;
	}
	if (nla_put(msg, TCA_VLAN_PARMS, sizeof(parm), &parm))
		return -EMSGSIZE;
	if (op->kind == OA_VLAN_POP)
		return action_close(msg, act, opts);
	if (nla_put_u16(msg, TCA_VLAN_PUSH_VLAN_ID, op->vid) ||
	    nla_put_u16(msg, TCA_VLAN_PUSH_VLAN_PROTOCOL,
			htons(op->tpid ? op->tpid : ETH_P_8021Q)))
		return -EMSGSIZE;
	if (op->pbit >= 0 &&
	    nla_put_u8(msg, TCA_VLAN_PUSH_VLAN_PRIORITY, op->pbit))
		return -EMSGSIZE;
	return action_close(msg, act, opts);
}

/**
 * rtab_put - add the rate table of a policer
 * @msg: the request
 * @attr: the attribute of the table
 * @rate: the rate in bytes per second
 *
 * Return: 0, or -EMSGSIZE when the table does not fit.
 */
static int rtab_put(struct nl_msg *msg, int attr, uint32_t rate)
{
	uint32_t tab[TC_RTAB_SIZE / sizeof(uint32_t)];
	unsigned int i;

	for (i = 0; i < TC_RTAB_SIZE / sizeof(uint32_t); i++) {
		uint64_t size = (uint64_t)(i + 1) << TC_RTAB_CELL_LOG;
		uint64_t ticks = size * ticks_per_sec / rate;

		tab[i] = ticks > 0xffffffffu ? 0xffffffffu : ticks;
	}
	return nla_put(msg, attr, sizeof(tab), tab) ? -EMSGSIZE : 0;
}

/**
 * burst_ticks - the time a burst takes at a rate, in scheduler ticks
 * @bytes: the burst, in bytes or packets
 * @rate: the rate, in the same unit per second
 *
 * Return: the ticks.
 */
static uint64_t burst_ticks(uint32_t bytes, uint32_t rate)
{
	return (uint64_t)bytes * ticks_per_sec / rate;
}

/**
 * police_bucket - the one token bucket a byte rate policer drops by
 * @police: the policer
 * @rate: the rate in bytes per second
 * @burst: the size of the bucket in bytes
 *
 * A descriptor with PIR above CIR is a color-blind two-rate three-color
 * marker. ITU-T G.988 clause 9.2.12 drops red at once: that is the
 * traffic above PIR with PBS. It marks yellow as drop eligible; the
 * police action cannot do that. So the bucket is PIR with PBS, or with
 * CBS when PBS is 0. Otherwise the bucket is CIR with CBS; PIR alone
 * polices to PIR with PBS. A burst below two full frames would starve the
 * flow, so that is the floor.
 */
static void police_bucket(const struct oa_police *police, uint32_t *rate,
			  uint32_t *burst)
{
	if (police->pir > police->cir) {
		*rate = police->pir;
		*burst = police->pbs ? police->pbs : police->cbs;
	} else {
		*rate = police->cir;
		*burst = police->cbs;
	}
	if (*burst < TC_POLICE_MIN_BURST)
		*burst = TC_POLICE_MIN_BURST;
}

static uint32_t police_index(const struct oa_police *police)
{
	const uint32_t rates[] = { police->cir, police->pir, police->cbs,
				   police->pbs, police->pps };
	uint32_t hash = 0;
	unsigned int i;

	if (!police->share)
		return 0;
	for (i = 0; i < sizeof(rates) / sizeof(rates[0]); i++)
		hash = (hash ^ rates[i]) * POLICE_HASH_FACTOR;
	return POLICE_INDEX_SHARED |
	       (police->share & OA_POLICE_SHARE_MAX) << POLICE_HASH_BITS |
	       hash >> (32 - POLICE_HASH_BITS);
}

/**
 * police_action_put - add the byte rate policer of a filter
 * @msg: the request
 * @count: the number of the last action, moved on
 * @police: the policer
 *
 * The policer has the one token bucket that police_bucket() gives. It
 * has no peak bucket: act_police passes a frame only when both buckets
 * hold tokens, so a peak bucket would police to CIR. The MTU is
 * unlimited. act_police otherwise takes 255 cells of the rate table as
 * the MTU, 2040 bytes; it drops every larger frame.
 *
 * Return: 0, or -EMSGSIZE when the action does not fit.
 */
static int police_action_put(struct nl_msg *msg, unsigned int *count,
			     const struct oa_police *police)
{
	struct tc_police parm = {
		.index = police_index(police),
		.action = TC_ACT_SHOT,
		.rate = {
			.cell_log = TC_RTAB_CELL_LOG,
			.linklayer = TC_LINKLAYER_ETHERNET,
			.cell_align = -1
		},
		.mtu = UINT32_MAX,
	};
	struct nlattr *act, *opts;
	uint32_t rate, burst;

	police_bucket(police, &rate, &burst);
	parm.rate.rate = rate;
	parm.burst = burst_ticks(burst, rate);
	if (action_open(msg, count, "police", &act, &opts) ||
	    nla_put(msg, TCA_POLICE_TBF, sizeof(parm), &parm) ||
	    rtab_put(msg, TCA_POLICE_RATE, rate) ||
	    nla_put_u32(msg, TCA_POLICE_RESULT, TC_ACT_PIPE))
		return -EMSGSIZE;
	return action_close(msg, act, opts);
}

/**
 * police_pps_action_put - add the packet rate policer of a filter
 * @msg: the request
 * @count: the number of the last action, moved on
 * @pps: the rate in packets per second
 *
 * A packet rate polices on its own: the kernel refuses a byte rate in the
 * same action. The bucket holds one second of packets.
 *
 * Return: 0, or -EMSGSIZE when the action does not fit.
 */
static int police_pps_action_put(struct nl_msg *msg, unsigned int *count,
				 const struct oa_police *police)
{
	struct tc_police parm = {
		.index = police_index(police),
		.action = TC_ACT_SHOT,
	};
	uint32_t pps = police->pps;
	struct nlattr *act, *opts;

	if (action_open(msg, count, "police", &act, &opts) ||
	    nla_put(msg, TCA_POLICE_TBF, sizeof(parm), &parm) ||
	    nla_put_u64(msg, TCA_POLICE_PKTRATE64, pps) ||
	    nla_put_u64(msg, TCA_POLICE_PKTBURST64, burst_ticks(pps, pps)) ||
	    nla_put_u32(msg, TCA_POLICE_RESULT, TC_ACT_PIPE))
		return -EMSGSIZE;
	return action_close(msg, act, opts);
}

/**
 * skbedit_action_put - add the action that sets the skb priority
 * @msg: the request
 * @count: the number of the last action, moved on
 * @priority: the priority
 *
 * Return: 0, or -EMSGSIZE when the action does not fit.
 */
static int skbedit_action_put(struct nl_msg *msg, unsigned int *count,
			      uint32_t priority)
{
	struct tc_skbedit parm = { .action = TC_ACT_PIPE };
	struct nlattr *act, *opts;

	if (action_open(msg, count, "skbedit", &act, &opts) ||
	    nla_put(msg, TCA_SKBEDIT_PARMS, sizeof(parm), &parm) ||
	    nla_put_u32(msg, TCA_SKBEDIT_PRIORITY, priority))
		return -EMSGSIZE;
	return action_close(msg, act, opts);
}

/**
 * mirred_action_put - add the mirror or the redirect of a filter
 * @msg: the request
 * @count: the number of the last action, moved on
 * @filter: the filter
 * @ifindex: the device the frame goes to
 *
 * Return: 0, or -EMSGSIZE when the action does not fit.
 */
static int mirred_action_put(struct nl_msg *msg, unsigned int *count,
			     const struct oa_filter *filter,
			     unsigned int ifindex)
{
	struct tc_mirred parm = { .ifindex = ifindex };
	struct nlattr *act, *opts;

	switch (filter->mirred) {
	case OA_MIRRED_EGRESS_MIRROR:
		parm.eaction = TCA_EGRESS_MIRROR;
		parm.action = TC_ACT_PIPE;
		break;
	case OA_MIRRED_INGRESS_MIRROR:
		parm.eaction = TCA_INGRESS_MIRROR;
		parm.action = TC_ACT_PIPE;
		break;
	case OA_MIRRED_EGRESS_REDIRECT:
		parm.eaction = TCA_EGRESS_REDIR;
		parm.action = TC_ACT_STOLEN;
		break;
	default:
		parm.eaction = TCA_INGRESS_REDIR;
		parm.action = TC_ACT_STOLEN;
		break;
	}
	if (action_open(msg, count, "mirred", &act, &opts) ||
	    nla_put(msg, TCA_MIRRED_PARMS, sizeof(parm), &parm))
		return -EMSGSIZE;
	return action_close(msg, act, opts);
}

/**
 * gact_action_put - add the action that carries the verdict of a filter
 * @msg: the request
 * @count: the number of the last action, moved on
 * @filter: the filter, whose cookie the action carries
 *
 * Return: 0, or -EMSGSIZE when the action does not fit.
 */
static int gact_action_put(struct nl_msg *msg, unsigned int *count,
			   const struct oa_filter *filter)
{
	struct tc_gact parm = { .action = control_code(filter) };
	struct nlattr *act, *opts;

	if (action_open(msg, count, "gact", &act, &opts) ||
	    nla_put(msg, TCA_GACT_PARMS, sizeof(parm), &parm))
		return -EMSGSIZE;
	nla_nest_end(msg, opts);
	if (filter->cookie_len &&
	    nla_put(msg, TCA_ACT_COOKIE, filter->cookie_len, filter->cookie))
		return -EMSGSIZE;
	nla_nest_end(msg, act);
	return 0;
}

/**
 * la_refuse - fail a request without sending it
 * @nl: the client
 * @err: the negative errno
 * @why: the text pon_nl_error() gives
 *
 * The refusal is counted in @nl->refusals, as one of the kernel is.
 *
 * Return: @err.
 */
int la_refuse(struct pon_nl *nl, int err, const char *why)
{
	nl->err = err;
	nl->refusals++;
	snprintf(nl->err_msg, sizeof(nl->err_msg), "%s", why);
	return err;
}

/**
 * la_msg_full - fail a request that does not fit in its message
 * @nl: the client
 * @msg: the request; freed
 *
 * Return: -EMSGSIZE.
 */
int la_msg_full(struct pon_nl *nl, struct nl_msg *msg)
{
	nlmsg_free(msg);
	return la_refuse(nl, -EMSGSIZE,
			 "the request does not fit in a message");
}

/**
 * police_has_rate - whether a policer has a rate to police to
 * @police: the policer
 *
 * Return: true when the packet rate, CIR or PIR is set.
 */
static bool police_has_rate(const struct oa_police *police)
{
	return police->pps || police->cir || police->pir;
}

/**
 * police_burst_fits - whether the burst of a policer fits the kernel's
 * @police: the policer, with a rate
 *
 * The kernel takes the burst of a byte rate policer as 32 bits of
 * scheduler ticks, 274.9 s at the default clock.
 *
 * Return: true when the burst fits.
 */
static bool police_burst_fits(const struct oa_police *police)
{
	uint32_t rate, burst;

	if (police->pps)
		return true;
	police_bucket(police, &rate, &burst);
	return burst_ticks(burst, rate) <= UINT32_MAX;
}

/**
 * match_check - find a key that cls_flower would drop without a word
 * @match: the match
 *
 * The kernel ignores a key whose header the match does not reach. The
 * filter then matches every frame, so such a match is refused.
 *
 * Return: NULL, or the reason the match is refused.
 */
static const char *match_check(const struct oa_match *match)
{
	uint16_t ip = match_ip_type(match);
	bool l3 = match->dscp >= 0 || match->ip_proto ||
		  ip_mask_set(match->ip_dst_mask) ||
		  ip_mask_set(match->ip_src_mask);
	bool l4 = match->ip_proto == IPPROTO_TCP ||
		  match->ip_proto == IPPROTO_UDP;

	if (match->ppp_proto && match->eth_type != ETH_P_PPP_SES)
		return "a PPP protocol needs the ethertype of a PPPoE session";
	if (l3 && !ip)
		return "an IP key needs the ethertype of IPv4 or IPv6";
	if ((match->src_port || match->dst_port) && !l4)
		return "a port needs TCP or UDP";
	if ((match->tcp_flags || match->tcp_flags_clear) &&
	    match->ip_proto != IPPROTO_TCP)
		return "TCP flags need TCP";
	if (match->icmp_type < 0)
		return NULL;
	if (match->ip_proto == IPPROTO_ICMP && ip == ETH_P_IP)
		return NULL;
	if (match->ip_proto == IPPROTO_ICMPV6 && ip == ETH_P_IPV6)
		return NULL;
	return "an ICMP type needs ICMP over IPv4 or ICMPv6 over IPv6";
}

/**
 * oa_tc_filter_replace - install one flower filter
 * @rtnl: the rtnetlink client
 * @ifindex: the interface
 * @filter: the filter, with its handle set
 *
 * The vlan actions come first, then the policer, then the skb priority,
 * then a mirror or redirect. A gact carries the rule's verdict and the
 * cookie of @filter.
 *
 * A filter is addressed by direction, chain, priority and handle. The
 * replace changes a filter with the same four; a filter with another
 * handle at the same chain and priority must be deleted first, or the
 * kernel answers -EEXIST. Neither skip_sw nor skip_hw is set: the PON
 * data interface and the GEM network devices run every filter in
 * software.
 *
 * A byte rate policer with PIR above CIR drops what exceeds PIR with PBS
 * and passes the traffic between CIR and PIR unmarked; with one rate it
 * drops what exceeds that rate.
 *
 * An IP key needs the ethertype of IPv4 or IPv6, or of a PPPoE session
 * with the PPP protocol of IPv4 or IPv6; a port needs TCP or UDP; TCP
 * flags need TCP; an ICMP type needs ICMP or ICMPv6 of the right IP
 * version. The kernel ignores such a key otherwise; the filter would then
 * match every frame.
 *
 * Return: 0, or a negative errno; -ENODEV when the device that a mirror, a
 * redirect or the match names does not exist, -EINVAL for a policer without
 * a rate, a key the match does not reach or a cookie longer than
 * OA_COOKIE_MAX, -ERANGE for a policer whose burst lasts more than 2^32
 * scheduler ticks at its rate.
 */
int oa_tc_filter_replace(struct pon_nl *rtnl, unsigned int ifindex,
			 const struct oa_filter *filter)
{
	unsigned int mirred_ifindex = filter->mirred ?
				      if_nametoindex(filter->mirred_dev) : 0;
	const char *why = match_check(&filter->match);
	struct nlattr *opts, *acts;
	unsigned int count = 0, i;
	struct nl_msg *msg;
	int err = 0;

	if (why)
		return la_refuse(rtnl, -EINVAL, why);
	if (filter->mirred && !mirred_ifindex)
		return la_refuse(rtnl, -ENODEV, "");
	if (filter->match.indev[0] && !if_nametoindex(filter->match.indev))
		return la_refuse(rtnl, -ENODEV, "");
	if (filter->police_set && !police_has_rate(&filter->police))
		return la_refuse(rtnl, -EINVAL, "the policer has no rate");
	if (filter->police_set && !police_burst_fits(&filter->police))
		return la_refuse(rtnl, -ERANGE,
				 "the burst is too long for the rate");
	if (filter->cookie_len > OA_COOKIE_MAX)
		return la_refuse(rtnl, -EINVAL, "the cookie is too long");

	msg = tc_msg(RTM_NEWTFILTER,
		     NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE, ifindex,
		     filter_parent(filter->dir), filter->handle,
		     filter_info(filter->prio));
	if (!msg)
		return -ENOMEM;
	if (nla_put_string(msg, TCA_KIND, "flower") ||
	    nla_put_u32(msg, TCA_CHAIN, filter->chain))
		return la_msg_full(rtnl, msg);
	opts = nla_nest_start(msg, TCA_OPTIONS);
	if (!opts || match_put(msg, &filter->match))
		return la_msg_full(rtnl, msg);
	acts = nla_nest_start(msg, TCA_FLOWER_ACT);
	if (!acts)
		return la_msg_full(rtnl, msg);
	for (i = 0; i < filter->n_vlan_ops; i++) {
		if (vlan_action_put(msg, &count, &filter->vlan_ops[i]))
			return la_msg_full(rtnl, msg);
	}
	if (filter->police_set && filter->police.pps)
		err = police_pps_action_put(msg, &count, &filter->police);
	else if (filter->police_set)
		err = police_action_put(msg, &count, &filter->police);
	if (!err && filter->priority >= 0)
		err = skbedit_action_put(msg, &count, filter->priority);
	if (!err && filter->mirred)
		err = mirred_action_put(msg, &count, filter, mirred_ifindex);
	if (!err)
		err = gact_action_put(msg, &count, filter);
	if (err)
		return la_msg_full(rtnl, msg);
	nla_nest_end(msg, acts);
	nla_nest_end(msg, opts);
	return pon_nl_run(rtnl, msg, NULL, NULL);
}

/**
 * oa_tc_filter_del - remove one filter the dump reported
 * @rtnl: the rtnetlink client
 * @ifindex: the interface
 * @seen: what the dump said about it
 *
 * The request names no kind, so a filter of any kind is removed.
 *
 * Return: 0, or a negative errno.
 */
int oa_tc_filter_del(struct pon_nl *rtnl, unsigned int ifindex,
		     const struct oa_filter_seen *seen)
{
	struct nl_msg *msg = tc_msg(RTM_DELTFILTER, NLM_F_REQUEST, ifindex,
				    filter_parent(seen->dir), seen->handle,
				    filter_info(seen->prio));

	if (!msg)
		return -ENOMEM;
	if (nla_put_u32(msg, TCA_CHAIN, seen->chain))
		return la_msg_full(rtnl, msg);
	return pon_nl_run(rtnl, msg, NULL, NULL);
}

/**
 * ets_parse - read the options of an ets qdisc
 * @opts: the options
 * @qdisc: the qdisc, filled
 *
 * Options of the wrong size leave @qdisc as it was; a band of the wrong size
 * is skipped.
 */
static void ets_parse(struct nlattr *opts, struct oa_qdisc_seen *qdisc)
{
	struct nlattr *tb[TCA_ETS_MAX + 1];
	struct nlattr *attr;
	int rem;
	unsigned int i;

	if (nla_parse_nested(tb, TCA_ETS_MAX, opts, ets_policy))
		return;
	qdisc->ets = true;
	if (tb[TCA_ETS_NBANDS])
		qdisc->nbands = nla_get_u8(tb[TCA_ETS_NBANDS]);
	if (tb[TCA_ETS_NSTRICT])
		qdisc->nstrict = nla_get_u8(tb[TCA_ETS_NSTRICT]);
	if (tb[TCA_ETS_QUANTA]) {
		i = qdisc->nstrict;
		nla_for_each_nested(attr, tb[TCA_ETS_QUANTA], rem) {
			if (nla_type(attr) != TCA_ETS_QUANTA_BAND ||
			    i >= OA_BANDS)
				continue;
			if (nla_len(attr) != sizeof(uint32_t))
				continue;
			qdisc->quanta[i++] = nla_get_u32(attr);
		}
	}
	if (tb[TCA_ETS_PRIOMAP]) {
		i = 0;
		nla_for_each_nested(attr, tb[TCA_ETS_PRIOMAP], rem) {
			if (nla_type(attr) != TCA_ETS_PRIOMAP_BAND ||
			    i >= OA_PRIOMAP)
				continue;
			if (nla_len(attr) != sizeof(uint8_t))
				continue;
			qdisc->priomap[i++] = nla_get_u8(attr);
		}
	}
}

/**
 * qdisc_show - note one qdisc of the dump
 * @msg: the qdisc
 * @arg: the struct qdisc_dump
 *
 * The kernel answers a qdisc dump with every interface's qdiscs whatever
 * the request names. It lists the children of mq in no fixed order, so a
 * child is kept by its T-CONT index: a child at an index of
 * OA_QDISC_SEEN_MAX or above is counted in qdiscs_dropped of the
 * observation.
 *
 * Return: NL_OK, or NL_SKIP for a message that is not a qdisc.
 */
static int qdisc_show(struct nl_msg *msg, void *arg)
{
	struct qdisc_dump *dump = arg;
	struct oa_tc_observed *observed = dump->observed;
	struct nlmsghdr *nlh = nlmsg_hdr(msg);
	struct tcmsg *tcm = nlmsg_data(nlh);
	struct nlattr *tb[TCA_MAX + 1];
	struct oa_qdisc_seen *qdisc;
	uint32_t tcont_index;
	const char *kind;

	if (nlh->nlmsg_type != RTM_NEWQDISC)
		return NL_SKIP;
	if (nlmsg_parse(nlh, sizeof(*tcm), tb, TCA_MAX, tca_policy) ||
	    !tb[TCA_KIND])
		return NL_SKIP;
	if ((unsigned int)tcm->tcm_ifindex != dump->ifindex)
		return NL_OK;
	kind = nla_get_string(tb[TCA_KIND]);

	if (tcm->tcm_parent == TC_H_ROOT) {
		observed->mq_root = tcm->tcm_handle == OA_TC_MQ_HANDLE &&
				    !strcmp(kind, "mq");
		return NL_OK;
	}
	if (tcm->tcm_parent == TC_H_CLSACT) {
		observed->clsact = !strcmp(kind, "clsact");
		return NL_OK;
	}
	if (TC_H_MAJ(tcm->tcm_parent) != OA_TC_MQ_HANDLE ||
	    !TC_H_MIN(tcm->tcm_parent))
		return NL_OK;
	tcont_index = TC_H_MIN(tcm->tcm_parent) - 1;
	if (tcont_index >= OA_QDISC_SEEN_MAX ||
	    observed->n_qdiscs >= OA_QDISC_SEEN_MAX) {
		observed->qdiscs_dropped++;
		return NL_OK;
	}
	qdisc = &observed->qdiscs[observed->n_qdiscs++];
	memset(qdisc, 0, sizeof(*qdisc));
	qdisc->tcont_index = tcont_index;
	qdisc->handle = tcm->tcm_handle;
	qdisc->offloaded = tb[TCA_HW_OFFLOAD] &&
			   nla_get_u8(tb[TCA_HW_OFFLOAD]);
	if (!strcmp(kind, "ets") && tb[TCA_OPTIONS])
		ets_parse(tb[TCA_OPTIONS], qdisc);
	return NL_OK;
}

/**
 * cookie_parse - read the cookie of a flower filter
 * @opts: the options of the filter
 * @seen: the filter, whose cookie is filled
 *
 * The cookie is that of the first action that carries one. An action with a
 * cookie longer than OA_COOKIE_MAX is skipped.
 */
static void cookie_parse(struct nlattr *opts, struct oa_filter_seen *seen)
{
	struct nlattr *tb[TCA_FLOWER_MAX + 1];
	struct nlattr *act[TCA_ACT_MAX + 1];
	struct nlattr *attr;
	int rem;

	if (nla_parse_nested(tb, TCA_FLOWER_MAX, opts, flower_policy) ||
	    !tb[TCA_FLOWER_ACT])
		return;
	nla_for_each_nested(attr, tb[TCA_FLOWER_ACT], rem) {
		if (nla_parse_nested(act, TCA_ACT_MAX, attr, act_policy) ||
		    !act[TCA_ACT_COOKIE])
			continue;
		seen->cookie_len = nla_len(act[TCA_ACT_COOKIE]);
		memcpy(seen->cookie, nla_data(act[TCA_ACT_COOKIE]),
		       seen->cookie_len);
		return;
	}
}

/**
 * filter_show - note one filter of the dump
 * @msg: the filter
 * @arg: the struct filter_dump
 *
 * Return: NL_OK, or NL_SKIP for a message that is not a valid filter.
 */
static int filter_show(struct nl_msg *msg, void *arg)
{
	struct filter_dump *dump = arg;
	struct oa_tc_observed *observed = dump->observed;
	struct nlmsghdr *nlh = nlmsg_hdr(msg);
	struct tcmsg *tcm = nlmsg_data(nlh);
	struct nlattr *tb[TCA_MAX + 1];
	struct oa_filter_seen *seen;

	if (nlh->nlmsg_type != RTM_NEWTFILTER)
		return NL_SKIP;
	if (nlmsg_parse(nlh, sizeof(*tcm), tb, TCA_MAX, tca_policy))
		return NL_SKIP;
	if (!tcm->tcm_handle)
		return NL_OK;
	if (observed->n_filters >= OA_FILTER_SEEN_MAX) {
		observed->filters_dropped++;
		return NL_OK;
	}
	seen = &observed->filters[observed->n_filters++];
	seen->dir = dump->dir;
	seen->chain = tb[TCA_CHAIN] ? nla_get_u32(tb[TCA_CHAIN]) : 0;
	seen->prio = TC_H_MAJ(tcm->tcm_info) >> 16;
	seen->handle = tcm->tcm_handle;
	seen->flower = tb[TCA_KIND] &&
		       !strcmp(nla_get_string(tb[TCA_KIND]), "flower");
	if (seen->flower && tb[TCA_OPTIONS])
		cookie_parse(tb[TCA_OPTIONS], seen);
	return NL_OK;
}

/**
 * filters_dump - read the filters of one side of the clsact qdisc
 * @rtnl: the rtnetlink client
 * @ifindex: the device
 * @dir: the side, an enum oa_dir value
 * @observed: the observation, filled
 *
 * Return: 0, or a negative errno.
 */
static int filters_dump(struct pon_nl *rtnl, unsigned int ifindex, uint8_t dir,
			struct oa_tc_observed *observed)
{
	struct filter_dump dump = { observed, dir };
	struct nl_msg *msg = tc_msg(RTM_GETTFILTER, NLM_F_REQUEST | NLM_F_DUMP,
				    ifindex, filter_parent(dir), 0, 0);

	if (!msg)
		return -ENOMEM;
	return pon_nl_run(rtnl, msg, filter_show, &dump);
}

/**
 * oa_tc_observe - read the qdiscs and filters of the interface
 * @rtnl: the rtnetlink client
 * @ifindex: the PON data interface
 * @observed: filled with what the kernel holds
 *
 * Without clsact there are no filters to list, which is not an error.
 * The kernel answers a qdisc dump with the qdiscs of every interface;
 * only those of @ifindex are reported. Every child of mq at a T-CONT index
 * below OA_QDISC_SEEN_MAX is reported whatever the order of the dump; a
 * child at a higher index is counted in @observed->qdiscs_dropped.
 *
 * Return: 0, or a negative errno from the qdisc dump.
 */
int oa_tc_observe(struct pon_nl *rtnl, unsigned int ifindex,
		  struct oa_tc_observed *observed)
{
	struct qdisc_dump dump = { observed, ifindex };
	struct nl_msg *msg;
	int err;

	memset(observed, 0, sizeof(*observed));
	msg = tc_msg(RTM_GETQDISC, NLM_F_REQUEST | NLM_F_DUMP, ifindex, 0, 0,
		     0);
	if (!msg)
		return -ENOMEM;
	err = pon_nl_run(rtnl, msg, qdisc_show, &dump);
	if (err)
		return err;
	if (!observed->clsact)
		return 0;
	err = filters_dump(rtnl, ifindex, OA_EGRESS, observed);
	if (!err)
		err = filters_dump(rtnl, ifindex, OA_INGRESS, observed);
	return err;
}
