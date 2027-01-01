// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <assert.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libubox/utils.h>

#include "apply/tcrules.h"

#define FIELD_ANY	-1
#define VID_LOWEST	0
#define FNV_OFFSET	2166136261u
#define FNV_PRIME	16777619u
#define MAC_ALL		{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }
#define MAC_BCAST	MAC_ALL
#define MAC_APPLETALK(low, mask)					\
	{ 6, { 0x09, 0x00, 0x07, 0x00, 0x00, low },			\
	  { 0xff, 0xff, 0xff, 0xff, 0xff, mask }, 0 }

static_assert(TC_CHAIN_MAC_BASE < TC_CHAIN_SCOPE_BASE,
	      "the chain of every GEM port must lie below those of the scopes");

/**
 * enum filter_side - the way a frame crosses a bridge port
 * @FILTER_INTO_BRIDGE: the frame enters the bridge through the port
 * @FILTER_OUT_OF_BRIDGE: the frame leaves the bridge through the port
 */
enum filter_side {
	FILTER_INTO_BRIDGE,
	FILTER_OUT_OF_BRIDGE,
};

/**
 * struct tag - one VLAN tag of a tagging rule
 * @vid: the VID, or FIELD_ANY
 * @pbit: the P-bit, or FIELD_ANY
 * @tpid: the TPID, 0 for any
 */
struct tag {
	int16_t vid;
	int8_t pbit;
	uint16_t tpid;
};

/**
 * struct ip_variant - one way a frame carries an IP packet
 * @eth_type: the Ethertype
 * @ppp_proto: the PPP protocol in a PPPoE session, 0 outside one
 */
struct ip_variant {
	uint16_t eth_type;
	uint16_t ppp_proto;
};

static const struct ip_variant ip_variants[] = {
	{ ETH_TYPE_IPV4, 0 },
	{ ETH_TYPE_IPV6, 0 },
	{ ETH_TYPE_PPPOE_SESS, PPP_PROTO_IPV4 },
	{ ETH_TYPE_PPPOE_SESS, PPP_PROTO_IPV6 },
};

/**
 * struct control_rule - one step of the control frame classifier
 * @chain: the chain of the filter
 * @step: the order in @chain, added to TC_PRIO_CONTROL
 * @next_chain: the chain that decides, 0 when this rule decides
 * @data: the frame is data and keeps its queue
 * @eth_type: the Ethertype behind the tags and behind a PPPoE session
 * @ppp_proto: the PPP protocol in a PPPoE session, 0 for any
 * @ip_proto: the IP protocol, 0 for any
 * @src_port: the source port, 0 for any
 * @dst_port: the destination port, 0 for any
 * @icmp_type: the ICMPv6 type, 0 for any
 * @tcp_flags_clear: the TCP flags that must be clear, 0 for any
 */
struct control_rule {
	uint8_t chain;
	uint8_t step;
	uint8_t next_chain;
	bool data;
	uint16_t eth_type;
	uint16_t ppp_proto;
	uint8_t ip_proto;
	uint16_t src_port;
	uint16_t dst_port;
	uint8_t icmp_type;
	uint8_t tcp_flags_clear;
};

static const struct control_rule control_rules[] = {
	{ .chain = TC_CHAIN_CONTROL, .data = true, .eth_type = ETH_TYPE_IPV4,
	  .ip_proto = IP_PROTO_TCP,
	  .tcp_flags_clear = TCP_HDR_FIN | TCP_HDR_SYN | TCP_HDR_RST },
	{ .chain = TC_CHAIN_CONTROL, .data = true, .eth_type = ETH_TYPE_IPV6,
	  .ip_proto = IP_PROTO_TCP,
	  .tcp_flags_clear = TCP_HDR_FIN | TCP_HDR_SYN | TCP_HDR_RST },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .next_chain = TC_CHAIN_CONTROL_UDP,
	  .eth_type = ETH_TYPE_IPV4, .ip_proto = IP_PROTO_UDP },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .next_chain = TC_CHAIN_CONTROL_UDP,
	  .eth_type = ETH_TYPE_IPV6, .ip_proto = IP_PROTO_UDP },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .eth_type = ETH_TYPE_IPV4,
	  .ip_proto = IP_PROTO_TCP },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .eth_type = ETH_TYPE_IPV6,
	  .ip_proto = IP_PROTO_TCP },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .eth_type = ETH_TYPE_IPV4,
	  .ip_proto = IP_PROTO_ICMP },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .eth_type = ETH_TYPE_IPV4,
	  .ip_proto = IP_PROTO_IGMP },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .step = 1, .eth_type = ETH_TYPE_ARP },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .step = 1,
	  .eth_type = ETH_TYPE_PPPOE_DISC },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .step = 1,
	  .eth_type = ETH_TYPE_PPPOE_SESS, .ppp_proto = PPP_PROTO_LCP },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .step = 1,
	  .eth_type = ETH_TYPE_PPPOE_SESS, .ppp_proto = PPP_PROTO_IPCP },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .step = 1,
	  .eth_type = ETH_TYPE_PPPOE_SESS, .ppp_proto = PPP_PROTO_IPV6CP },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .step = 1,
	  .eth_type = ETH_TYPE_PPPOE_SESS, .ppp_proto = PPP_PROTO_CHAP },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .step = 1,
	  .eth_type = ETH_TYPE_PPPOE_SESS, .ppp_proto = PPP_PROTO_C057 },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .step = 1,
	  .eth_type = ETH_TYPE_IPV6, .ip_proto = IP_PROTO_ICMPV6,
	  .icmp_type = ICMPV6_TYPE_ROUTER_SOL },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .step = 1,
	  .eth_type = ETH_TYPE_IPV6, .ip_proto = IP_PROTO_ICMPV6,
	  .icmp_type = ICMPV6_TYPE_ROUTER_ADV },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .step = 1,
	  .eth_type = ETH_TYPE_IPV6, .ip_proto = IP_PROTO_ICMPV6,
	  .icmp_type = ICMPV6_TYPE_NEIGH_SOL },
	{ .chain = TC_CHAIN_CONTROL_TYPE, .step = 1,
	  .eth_type = ETH_TYPE_IPV6, .ip_proto = IP_PROTO_ICMPV6,
	  .icmp_type = ICMPV6_TYPE_NEIGH_ADV },
	{ .chain = TC_CHAIN_CONTROL_UDP, .eth_type = ETH_TYPE_IPV4,
	  .ip_proto = IP_PROTO_UDP, .dst_port = PORT_DNS },
	{ .chain = TC_CHAIN_CONTROL_UDP, .next_chain = TC_CHAIN_CONTROL_DNS6,
	  .eth_type = ETH_TYPE_IPV6, .ip_proto = IP_PROTO_UDP,
	  .dst_port = PORT_DNS },
	{ .chain = TC_CHAIN_CONTROL_UDP, .step = 1, .eth_type = ETH_TYPE_IPV4,
	  .ip_proto = IP_PROTO_UDP, .src_port = PORT_DHCP_CLIENT,
	  .dst_port = PORT_DHCP_SERVER },
	{ .chain = TC_CHAIN_CONTROL_UDP, .step = 1, .eth_type = ETH_TYPE_IPV4,
	  .ip_proto = IP_PROTO_UDP, .src_port = PORT_DHCP_SERVER,
	  .dst_port = PORT_DHCP_CLIENT },
	{ .chain = TC_CHAIN_CONTROL_UDP, .step = 1, .eth_type = ETH_TYPE_IPV6,
	  .ip_proto = IP_PROTO_UDP, .src_port = PORT_DHCPV6_SERVER,
	  .dst_port = PORT_DHCPV6_CLIENT },
	{ .chain = TC_CHAIN_CONTROL_UDP, .step = 1, .eth_type = ETH_TYPE_IPV6,
	  .ip_proto = IP_PROTO_UDP, .src_port = PORT_DHCPV6_CLIENT,
	  .dst_port = PORT_DHCPV6_SERVER },
};

/**
 * struct rule_filter - what a tagging rule filters on
 * @vlans: the number of tags, 0 to 2
 * @outer: the outer tag of a two-tag rule
 * @inner: the tag of a single-tag rule, the inner tag of a two-tag rule
 * @eth_types: the Ethertypes, 0 for any
 * @n_eth_types: the number of entries of @eth_types in use
 *
 * Each tag holds the exact fields or "any". A single-tag rule names its
 * tag in the inner fields (ITU-T G.988 clause 9.3.13), so the tag a
 * single-tag rule matches is @inner.
 */
struct rule_filter {
	unsigned int vlans;
	struct tag outer;
	struct tag inner;
	uint16_t eth_types[2];
	unsigned int n_eth_types;
};

/**
 * enum open_field - the field a treatment takes from each frame
 * @OPEN_NONE: the treatment writes fixed values only
 * @OPEN_PBIT: the P-bit comes from a tag whose P-bit the filter left open
 * @OPEN_DSCP: the P-bit comes from the DSCP
 * @OPEN_VID: the VID comes from a tag whose VID the filter left open
 */
enum open_field {
	OPEN_NONE,
	OPEN_PBIT,
	OPEN_DSCP,
	OPEN_VID,
};

/**
 * struct rule_treatment - what a tagging rule does to a frame
 * @remove: the number of tags the rule removes
 * @discard: the rule discards the frame
 * @add_inner: the rule adds @inner
 * @add_outer: the rule adds @outer
 * @inner: the inner tag the rule adds
 * @outer: the outer tag the rule adds
 * @tpid_copied: @inner takes the TPID of the tag the rule removes
 * @open: the field the rule takes from each frame
 * @open_outer: the open field is a field of @outer, not of @inner
 * @open_from_outer: an open P-bit comes from the outer tag of the filter
 * @open2: a second added tag takes an open P-bit too (with @open
 *	   OPEN_PBIT): both tags copy a P-bit the filter left open
 * @open2_outer: the second open P-bit is that of @outer
 * @open2_from_outer: the second open P-bit comes from the outer tag of the
 *		      filter
 */
struct rule_treatment {
	unsigned int remove;
	bool discard;
	bool add_inner;
	bool add_outer;
	struct tag inner;
	struct tag outer;
	bool tpid_copied;
	enum open_field open;
	bool open_outer;
	bool open_from_outer;
	bool open2;
	bool open2_outer;
	bool open2_from_outer;
};

/**
 * struct mcast_mac - a range of multicast destination MAC addresses
 * @addr: the address
 * @mask: the bits of @addr a frame must match
 */
struct mcast_mac {
	uint8_t addr[6];
	uint8_t mask[6];
};

/**
 * struct group_prefix - a prefix of group IP addresses
 * @family: enum mcast_family
 * @addr: the address, an IPv4 address in the first four bytes
 * @bits: the length of the prefix
 */
struct group_prefix {
	uint8_t family;
	uint8_t addr[OA_IP_LEN];
	uint8_t bits;
};

/**
 * struct mcast_gate - a chain that admits the groups of a subscriber port
 * @dir: the direction, OA_EGRESS or OA_INGRESS
 * @chain: the chain
 * @pass_chain: the chain of the frames that pass
 * @refuse_chain: the chain of the frames of another group, TC_CHAIN_NONE to
 *		  drop them
 * @joins: whether the groups of the dynamic access control list pass only
 *	   while a subscriber listens to them
 */
struct mcast_gate {
	uint8_t dir;
	uint8_t chain;
	uint8_t pass_chain;
	uint8_t refuse_chain;
	bool joins;
};

/**
 * struct gate_gem - a multicast GEM port whose frames reach a gate
 * @gem_id: the GEM port
 * @indev: its network device when the gate is on another device, or NULL
 * @retagged: whether a tagging operation changed the tags before the gate
 */
struct gate_gem {
	uint32_t gem_id;
	const char *indev;
	bool retagged;
};

static const struct mcast_mac mcast_macs[MCAST_FAMILY_COUNT] = {
	{ { 0x01, 0x00, 0x5e, 0, 0, 0 }, { 0xff, 0xff, 0xff, 0x80, 0, 0 } },
	{ { 0x33, 0x33, 0, 0, 0, 0 }, { 0xff, 0xff, 0, 0, 0, 0 } },
};

/**
 * struct mcast_kind - one kind of IGMP or MLD frame
 * @eth_type: the EtherType
 * @ip_proto: the IP protocol
 * @icmp_type: the ICMPv6 type, or FIELD_ANY
 */
struct mcast_kind {
	uint16_t eth_type;
	uint8_t ip_proto;
	int16_t icmp_type;
};

static const struct mcast_kind mcast_kinds[] = {
	{ ETH_TYPE_IPV4, IP_PROTO_IGMP, FIELD_ANY },
	{ ETH_TYPE_IPV6, IP_PROTO_ICMPV6, ICMPV6_TYPE_MLD_QUERY },
	{ ETH_TYPE_IPV6, IP_PROTO_ICMPV6, ICMPV6_TYPE_MLD_REPORT },
	{ ETH_TYPE_IPV6, IP_PROTO_ICMPV6, ICMPV6_TYPE_MLD_DONE },
	{ ETH_TYPE_IPV6, IP_PROTO_ICMPV6, ICMPV6_TYPE_MLDV2_REPORT },
};

static void mcast_kind_match(struct oa_match *match,
			     const struct mcast_kind *kind)
{
	match->eth_type = kind->eth_type;
	match->ip_proto = kind->ip_proto;
	match->icmp_type = kind->icmp_type;
}

/**
 * struct preassign_rule - one address range of a pre-assigned group
 * @group: the group, the attribute of ITU-T G.988 clause 9.3.7 less 1
 * @addr: the destination address
 * @mask: the bits of @addr a frame must match
 * @eth_type: the Ethertype, 0 for any
 *
 * preassign_rules holds the table of clause 9.3.7. A range that no mask
 * covers exactly (AppleTalk 09.00.07.00.00.00 to 09.00.07.00.00.FC) is
 * split into masked parts.
 */
struct preassign_rule {
	uint8_t group;
	uint8_t addr[6];
	uint8_t mask[6];
	uint16_t eth_type;
};

static const struct preassign_rule preassign_rules[] = {
	{ 0, { 0x01, 0x00, 0x5e, 0, 0, 0 }, { 0xff, 0xff, 0xff, 0x80, 0, 0 },
	  0 },
	{ 1, { 0x33, 0x33, 0, 0, 0, 0 }, { 0xff, 0xff, 0, 0, 0, 0 }, 0 },
	{ 2, MAC_BCAST, MAC_ALL, ETH_TYPE_IPV4 },
	{ 3, MAC_BCAST, MAC_ALL, ETH_TYPE_RARP },
	{ 4, MAC_BCAST, MAC_ALL, ETH_TYPE_IPX },
	{ 4, { 0x09, 0x00, 0x1b, 0xff, 0xff, 0xff }, MAC_ALL, 0 },
	{ 4, { 0x09, 0x00, 0x4e, 0x00, 0x00, 0x02 }, MAC_ALL, 0 },
	{ 5, { 0x03, 0x00, 0x00, 0x00, 0x00, 0x01 }, MAC_ALL, 0 },
	{ 6, MAC_BCAST, MAC_ALL, ETH_TYPE_APPLETALK },
	{ 6, MAC_BCAST, MAC_ALL, ETH_TYPE_AARP },
	MAC_APPLETALK(0x00, 0x80),
	MAC_APPLETALK(0x80, 0xc0),
	MAC_APPLETALK(0xc0, 0xe0),
	MAC_APPLETALK(0xe0, 0xf0),
	MAC_APPLETALK(0xf0, 0xf8),
	MAC_APPLETALK(0xf8, 0xfc),
	MAC_APPLETALK(0xfc, 0xff),
	{ 6, { 0x09, 0x00, 0x07, 0xff, 0xff, 0xff }, MAC_ALL, 0 },
	{ 7, { 0x01, 0x80, 0xc2, 0, 0, 0 }, { 0xff, 0xff, 0xff, 0xff, 0xff, 0 },
	  0 },
	{ 8, MAC_BCAST, MAC_ALL, ETH_TYPE_ARP },
	{ 9, MAC_BCAST, MAC_ALL, ETH_TYPE_PPPOE_DISC },
};

/**
 * match_init - a match that takes every frame
 * @match: the match, overwritten
 */
static void match_init(struct oa_match *match)
{
	memset(match, 0, sizeof(*match));
	match->vlans = FIELD_ANY;
	match->tagged = FIELD_ANY;
	match->outer_vid = FIELD_ANY;
	match->outer_pbit = FIELD_ANY;
	match->inner_vid = FIELD_ANY;
	match->inner_pbit = FIELD_ANY;
	match->dscp = FIELD_ANY;
	match->icmp_type = FIELD_ANY;
}

/**
 * filter_new - append a filter that passes every frame
 * @out: the filters
 * @dir: the direction, OA_EGRESS or OA_INGRESS
 * @chain: the chain
 * @prio: the priority
 *
 * The filter carries the cookie TC_COOKIE.
 *
 * Return: the filter, or NULL when @out is full. A filter that does not fit
 * is counted in the member dropped of @out.
 */
static struct oa_filter *filter_new(struct tc_filters *out, uint8_t dir,
				    uint8_t chain, uint16_t prio)
{
	struct oa_filter *tf;

	if (out->n >= TC_FILTER_MAX) {
		out->dropped++;
		return NULL;
	}
	tf = &out->f[out->n++];
	memset(tf, 0, sizeof(*tf));
	tf->dir = dir;
	tf->chain = chain;
	tf->prio = prio;
	match_init(&tf->match);
	tf->priority = -1;
	tf->control = OA_CTL_PASS;
	tf->cookie_len = TC_COOKIE_LEN;
	memcpy(tf->cookie, TC_COOKIE, TC_COOKIE_LEN);
	return tf;
}

/**
 * filter_drop_last - remove the filter that filter_new() appended last
 * @out: the filters
 */
static void filter_drop_last(struct tc_filters *out)
{
	out->n--;
}

static void every_frame(struct tc_filters *out, uint8_t dir, uint8_t chain,
			uint16_t prio, uint8_t control, uint8_t next_chain)
{
	struct oa_filter *tf = filter_new(out, dir, chain, prio);

	if (!tf)
		return;
	tf->control = control;
	tf->goto_chain = next_chain;
}

/**
 * catch_all - append a filter of the last priority that takes every frame
 * @out: the filters
 * @dir: the direction, OA_EGRESS or OA_INGRESS
 * @chain: the chain
 * @control: what the filter does with a frame, an OA_CTL_ value
 * @next_chain: the chain the frame goes to with OA_CTL_GOTO_CHAIN
 */
static void catch_all(struct tc_filters *out, uint8_t dir, uint8_t chain,
		      uint8_t control, uint8_t next_chain)
{
	every_frame(out, dir, chain, TC_PRIO_CATCH_ALL, control, next_chain);
}

/**
 * vlan_op_add - append a VLAN action to a filter
 * @tf: the filter
 * @kind: OA_VLAN_PUSH, OA_VLAN_POP or OA_VLAN_MODIFY
 * @vid: the VID
 * @pbit: the P-bit, or FIELD_ANY to keep the P-bit of the frame
 * @tpid: the TPID
 *
 * An action beyond OA_VLAN_OPS_MAX is left out.
 */
static void vlan_op_add(struct oa_filter *tf, uint8_t kind, uint16_t vid,
			int pbit, uint16_t tpid)
{
	struct oa_vlan_op *op;

	if (tf->n_vlan_ops >= OA_VLAN_OPS_MAX)
		return;
	op = &tf->vlan_ops[tf->n_vlan_ops++];
	op->kind = kind;
	op->vid = vid;
	op->pbit = pbit;
	op->tpid = tpid;
}

/**
 * tpid_is_vlan - whether tc can match a TPID as a VLAN tag
 * @tpid: the TPID
 *
 * Return: true for 0x8100 and 0x88a8.
 */
static bool tpid_is_vlan(uint16_t tpid)
{
	return tpid == ETH_TYPE_8021Q || tpid == ETH_TYPE_8021AD;
}

/**
 * tag_tpid - the TPID of a tag, 0x8100 when the tag names none
 * @tag: the tag
 *
 * Return: the TPID.
 */
static uint16_t tag_tpid(const struct tag *tag)
{
	return tag->tpid ? tag->tpid : ETH_TYPE_8021Q;
}

/**
 * filter_tpid - the TPID a tagging rule filters a tag on
 * @vlan: the extended VLAN tagging operation
 * @code: the filter TPID/DEI field, ITU-T G.988 clause 9.3.13
 * @tpid: the TPID, 0 for any
 *
 * The flower classifier has no DEI key, so codes 6 and 7, which filter on
 * the DEI bit, cannot be matched.
 *
 * Return: false when tc cannot match the code.
 */
static bool filter_tpid(const struct model_vlan *vlan, uint8_t code,
			uint16_t *tpid)
{
	switch (code) {
	case EVTOCD_TPID_FILTER_ANY:
		*tpid = 0;
		return true;
	case EVTOCD_TPID_FILTER_8100:
		*tpid = ETH_TYPE_8021Q;
		return true;
	case EVTOCD_TPID_FILTER_INPUT:
		*tpid = vlan->input_tpid;
		return tpid_is_vlan(vlan->input_tpid);
	default:
		return false;
	}
}

/**
 * treatment_tpid - the TPID of a tag a rule adds
 * @vlan: the extended VLAN tagging operation
 * @code: the treatment TPID/DEI field, ITU-T G.988 clause 9.3.13
 * @inner: the inner tag the rule filters, or NULL
 * @outer: the outer tag the rule filters, or NULL
 * @tpid: the TPID
 *
 * The vlan action writes DEI 0, so code 7, which sets DEI 1, cannot be
 * carried.
 *
 * Return: false when tc cannot carry the code.
 */
static bool treatment_tpid(const struct model_vlan *vlan, uint8_t code,
			   const struct tag *inner, const struct tag *outer,
			   uint16_t *tpid)
{
	switch (code) {
	case EVTOCD_TPID_COPY_INNER:
		*tpid = inner ? tag_tpid(inner) : ETH_TYPE_8021Q;
		return true;
	case EVTOCD_TPID_COPY_OUTER:
		*tpid = outer ? tag_tpid(outer) : ETH_TYPE_8021Q;
		return true;
	case EVTOCD_TPID_8100:
		*tpid = ETH_TYPE_8021Q;
		return true;
	case EVTOCD_TPID_OUTPUT_DEI_INNER:
	case EVTOCD_TPID_OUTPUT_DEI_OUTER:
	case EVTOCD_TPID_OUTPUT_DEI0:
		*tpid = vlan->output_tpid;
		return tpid_is_vlan(vlan->output_tpid);
	default:
		return false;
	}
}

/**
 * ethertypes_of - the Ethertypes of a filter Ethertype field
 * @code: the filter Ethertype field, ITU-T G.988 clause 9.3.13
 * @types: two entries, set to the Ethertypes (0 for any)
 *
 * Return: the number of Ethertypes, 0 for a code tc cannot match.
 */
static unsigned int ethertypes_of(uint8_t code, uint16_t *types)
{
	switch (code) {
	case EVTOCD_ETHERTYPE_ANY:
		types[0] = 0;
		return 1;
	case EVTOCD_ETHERTYPE_IPV4:
		types[0] = ETH_TYPE_IPV4;
		return 1;
	case EVTOCD_ETHERTYPE_PPPOE:
		types[0] = ETH_TYPE_PPPOE_DISC;
		types[1] = ETH_TYPE_PPPOE_SESS;
		return 2;
	case EVTOCD_ETHERTYPE_ARP:
		types[0] = ETH_TYPE_ARP;
		return 1;
	case EVTOCD_ETHERTYPE_IPV6:
		types[0] = ETH_TYPE_IPV6;
		return 1;
	case EVTOCD_ETHERTYPE_EAPOL:
		types[0] = ETH_TYPE_EAPOL;
		return 1;
	default:
		return 0;
	}
}

/**
 * filter_tag_decode - the priority and VID filter fields of one tag
 * @prio: the filter priority field: 0..7, 8 any, 14 default, 15 no tag
 * @vid: the filter VID field: 0..4094, 4096 any
 * @tag: the tag, its P-bit and VID set
 *
 * ITU-T G.988 clause 9.3.13 calls every other value reserved.
 *
 * Return: false for a reserved value.
 */
static bool filter_tag_decode(uint8_t prio, uint16_t vid, struct tag *tag)
{
	if (prio >= 9 && prio < EVTOCD_PRIO_DEFAULT)
		return false;
	if (vid > 4094 && vid != EVTOCD_VID_ANY)
		return false;
	tag->pbit = prio <= 7 ? prio : FIELD_ANY;
	tag->vid = vid <= 4094 ? vid : FIELD_ANY;
	return true;
}

/**
 * rule_filter_decode - the filter part of one tagging rule
 * @vlan: the extended VLAN tagging operation
 * @rule: the rule
 * @filter: the filter, overwritten
 *
 * Return: false when the rule filters on something tc cannot match or on
 * a reserved value.
 */
static bool rule_filter_decode(const struct model_vlan *vlan,
			       const struct model_vlan_rule *rule,
			       struct rule_filter *filter)
{
	memset(filter, 0, sizeof(*filter));
	if (rule->f_extended)
		return false;
	filter->n_eth_types =
		ethertypes_of(rule->f_ethertype, filter->eth_types);
	if (!filter->n_eth_types)
		return false;

	if (rule->f_outer_prio == EVTOCD_PRIO_NONE) {
		if (rule->f_inner_prio == EVTOCD_PRIO_NONE) {
			filter->vlans = 0;
			return true;
		}
		filter->vlans = 1;
	} else {
		filter->vlans = 2;
		if (!filter_tag_decode(rule->f_outer_prio, rule->f_outer_vid,
				       &filter->outer))
			return false;
		if (!filter_tpid(vlan, rule->f_outer_tpid, &filter->outer.tpid))
			return false;
	}
	if (!filter_tag_decode(rule->f_inner_prio, rule->f_inner_vid,
			       &filter->inner))
		return false;
	if (!filter_tpid(vlan, rule->f_inner_tpid, &filter->inner.tpid))
		return false;
	return true;
}

/**
 * removed_tag - the first tag a rule removes
 * @filter: the filter of the rule
 *
 * A single-tag rule removes its inner tag. A two-tag rule removes its
 * outer tag first.
 *
 * Return: the tag, or NULL for a rule on untagged frames.
 */
static const struct tag *removed_tag(const struct rule_filter *filter)
{
	if (filter->vlans == 2)
		return &filter->outer;
	if (filter->vlans == 1)
		return &filter->inner;
	return NULL;
}

/**
 * kept_tag - the outermost tag a rule leaves on the frame
 * @filter: the filter of the rule
 * @n_keep: how many of its tags the rule keeps
 *
 * Return: the tag, or NULL when the rule keeps none.
 */
static const struct tag *kept_tag(const struct rule_filter *filter,
				  unsigned int n_keep)
{
	if (!n_keep)
		return NULL;
	return n_keep == 2 ? &filter->outer : &filter->inner;
}

/**
 * resolve_pbit - the P-bit of a tag a treatment adds
 * @code: the treatment priority field, ITU-T G.988 clause 9.3.13
 * @inner: the inner tag the rule filters, or NULL
 * @outer: the outer tag the rule filters, or NULL
 * @treatment: the treatment, whose open field this can set
 * @target_outer: the tag is the outer tag the rule adds
 * @out: the P-bit, set when the value is fixed
 *
 * A P-bit that comes from the DSCP, or from a tag whose P-bit the filter
 * left open, becomes the open field of @treatment. Two added tags may each
 * copy an open P-bit, as the rows of ITU-T G.988 Table 9.3.13-1 that keep
 * or copy both priorities do; the second becomes @open2.
 *
 * Return: 0, or -1 when the code is reserved, names a tag the rule does
 * not filter or opens a second field of another kind.
 */
static int resolve_pbit(uint8_t code, const struct tag *inner,
			const struct tag *outer,
			struct rule_treatment *treatment, bool target_outer,
			uint8_t *out)
{
	const struct tag *src;

	if (code <= 7) {
		*out = code;
		return 0;
	}
	if (code == EVTOCD_PRIO_FROM_DSCP) {
		if (treatment->open != OPEN_NONE)
			return -1;
		treatment->open = OPEN_DSCP;
		treatment->open_outer = target_outer;
		return 0;
	}
	if (code == EVTOCD_PRIO_COPY_INNER)
		src = inner;
	else if (code == EVTOCD_PRIO_COPY_OUTER)
		src = outer ? outer : inner;
	else
		return -1;
	if (!src)
		return -1;
	if (src->pbit != FIELD_ANY) {
		*out = src->pbit;
		return 0;
	}
	if (treatment->open == OPEN_PBIT && !treatment->open2) {
		treatment->open2 = true;
		treatment->open2_outer = target_outer;
		treatment->open2_from_outer = src == outer;
		return 0;
	}
	if (treatment->open != OPEN_NONE)
		return -1;
	treatment->open = OPEN_PBIT;
	treatment->open_outer = target_outer;
	treatment->open_from_outer = src == outer;
	return 0;
}

/**
 * resolve_vid - the VID of a tag a treatment adds
 * @code: the treatment VID field, ITU-T G.988 clause 9.3.13
 * @inner: the inner tag the rule filters, or NULL
 * @outer: the outer tag the rule filters, or NULL
 * @treatment: the treatment, whose open field this can set
 * @out: the VID, set when the value is fixed
 *
 * A VID that comes from a tag whose VID the filter left open becomes the
 * open field of @treatment.
 *
 * Return: 0, or -1 when the code is reserved, names a tag the rule does
 * not filter or opens a second field.
 */
static int resolve_vid(uint16_t code, const struct tag *inner,
		       const struct tag *outer,
		       struct rule_treatment *treatment, uint16_t *out)
{
	const struct tag *src;

	if (code <= 4094) {
		*out = code;
		return 0;
	}
	if (code == EVTOCD_VID_COPY_INNER)
		src = inner;
	else if (code == EVTOCD_VID_COPY_OUTER)
		src = outer ? outer : inner;
	else
		return -1;
	if (!src)
		return -1;
	if (src->vid != FIELD_ANY) {
		*out = src->vid;
		return 0;
	}
	if (treatment->open != OPEN_NONE)
		return -1;
	treatment->open = OPEN_VID;
	return 0;
}

/**
 * treatment_copies_removed - whether a treatment adds back what it strips
 * @rule: the rule
 * @filter: the filter of the rule
 *
 * A treatment that strips one tag and adds it back with every field
 * copied from it changes nothing; it is the shape of an explicit
 * pass-through rule.
 *
 * Return: true for that shape.
 */
static bool treatment_copies_removed(const struct model_vlan_rule *rule,
				     const struct rule_filter *filter)
{
	bool from_outer = filter->vlans == 2;

	if (rule->t_remove != 1 || rule->t_outer_prio != EVTOCD_PRIO_NONE ||
	    rule->t_inner_prio == EVTOCD_PRIO_NONE)
		return false;
	if (rule->t_inner_prio !=
	    (from_outer ? EVTOCD_PRIO_COPY_OUTER : EVTOCD_PRIO_COPY_INNER))
		return false;
	if (rule->t_inner_vid !=
	    (from_outer ? EVTOCD_VID_COPY_OUTER : EVTOCD_VID_COPY_INNER))
		return false;
	return rule->t_inner_tpid ==
	       (from_outer ? EVTOCD_TPID_COPY_OUTER : EVTOCD_TPID_COPY_INNER);
}

/**
 * rule_treatment_decode - the treatment part of one tagging rule
 * @vlan: the extended VLAN tagging operation
 * @rule: the rule
 * @filter: the filter of the rule
 * @treatment: the treatment, overwritten
 *
 * A pass-through rule (see treatment_copies_removed()) gives a treatment
 * that changes nothing.
 *
 * Return: false when tc cannot carry the treatment or it holds a reserved
 * value.
 */
static bool rule_treatment_decode(const struct model_vlan *vlan,
				  const struct model_vlan_rule *rule,
				  const struct rule_filter *filter,
				  struct rule_treatment *treatment)
{
	const struct tag *inner = filter->vlans >= 1 ? &filter->inner : NULL;
	const struct tag *outer = filter->vlans == 2 ? &filter->outer : NULL;
	uint8_t pbit = 0;
	uint16_t vid = 0;

	memset(treatment, 0, sizeof(*treatment));
	if (rule->t_remove == EVTOCD_REMOVE_DISCARD) {
		treatment->discard = true;
		return true;
	}
	if (treatment_copies_removed(rule, filter))
		return true;
	treatment->remove = rule->t_remove;
	if (treatment->remove > filter->vlans)
		treatment->remove = filter->vlans;

	if (rule->t_inner_prio != EVTOCD_PRIO_NONE) {
		treatment->add_inner = true;
		if (resolve_pbit(rule->t_inner_prio, inner, outer, treatment,
				 false, &pbit) ||
		    resolve_vid(rule->t_inner_vid, inner, outer, treatment,
				&vid) ||
		    !treatment_tpid(vlan, rule->t_inner_tpid, inner, outer,
				    &treatment->inner.tpid))
			return false;
		treatment->inner.pbit = pbit;
		treatment->inner.vid = vid;
		treatment->tpid_copied =
			rule->t_inner_tpid == EVTOCD_TPID_COPY_OUTER ||
			(rule->t_inner_tpid == EVTOCD_TPID_COPY_INNER &&
			 filter->vlans == 1);
	}
	if (rule->t_outer_prio != EVTOCD_PRIO_NONE) {
		treatment->add_outer = true;
		if (resolve_pbit(rule->t_outer_prio, inner, outer, treatment,
				 true, &pbit) ||
		    resolve_vid(rule->t_outer_vid, inner, outer, treatment,
				&vid) ||
		    !treatment_tpid(vlan, rule->t_outer_tpid, inner, outer,
				    &treatment->outer.tpid))
			return false;
		treatment->outer.pbit = pbit;
		treatment->outer.vid = vid;
	}
	return true;
}

/**
 * match_from_filter - the match on the tags a rule filters
 * @match: the match, overwritten
 * @filter: the filter of the rule
 * @eth_type: the Ethertype, 0 for any
 *
 * The match keys the tag of a single-tag rule as its outer tag.
 */
static void match_from_filter(struct oa_match *match,
			      const struct rule_filter *filter,
			      uint16_t eth_type)
{
	match_init(match);
	match->vlans = filter->vlans;
	match->eth_type = eth_type;
	if (filter->vlans == 1) {
		match->outer_vid = filter->inner.vid;
		match->outer_pbit = filter->inner.pbit;
		match->outer_tpid = filter->inner.tpid;
	} else if (filter->vlans == 2) {
		match->outer_vid = filter->outer.vid;
		match->outer_pbit = filter->outer.pbit;
		match->outer_tpid = filter->outer.tpid;
		match->inner_vid = filter->inner.vid;
		match->inner_pbit = filter->inner.pbit;
		match->inner_tpid = filter->inner.tpid;
	}
}

/**
 * treatment_apply - the VLAN actions of a treatment
 * @tf: the filter that carries the actions
 * @treatment: the treatment
 *
 * One tag removed and one added is a modify: act_vlan rewrites the tag
 * in place, which also covers a frame whose tag rides in metadata.
 */
static void treatment_apply(struct oa_filter *tf,
			    const struct rule_treatment *treatment)
{
	const struct tag *adds[2];
	unsigned int n_adds = 0, i;

	if (treatment->add_inner)
		adds[n_adds++] = &treatment->inner;
	if (treatment->add_outer)
		adds[n_adds++] = &treatment->outer;

	if (treatment->remove == 1 && n_adds >= 1) {
		vlan_op_add(tf, OA_VLAN_MODIFY, adds[0]->vid, adds[0]->pbit,
			    adds[0]->tpid);
		for (i = 1; i < n_adds; i++)
			vlan_op_add(tf, OA_VLAN_PUSH, adds[i]->vid,
				    adds[i]->pbit, adds[i]->tpid);
		return;
	}
	for (i = 0; i < treatment->remove; i++)
		vlan_op_add(tf, OA_VLAN_POP, 0, FIELD_ANY, 0);
	for (i = 0; i < n_adds; i++)
		vlan_op_add(tf, OA_VLAN_PUSH, adds[i]->vid, adds[i]->pbit,
			    adds[i]->tpid);
}

/**
 * treatment_is_noop - whether a treatment leaves the tags as they were
 * @filter: the filter of the rule
 * @treatment: the treatment of the rule
 *
 * Return: true when the treatment removes and adds nothing, or when it
 * adds back the tag it removes with the same fields.
 */
static bool treatment_is_noop(const struct rule_filter *filter,
			      const struct rule_treatment *treatment)
{
	const struct tag *have = removed_tag(filter);

	if (treatment->discard || treatment->open != OPEN_NONE)
		return false;
	if (treatment->remove == 0 && !treatment->add_inner &&
	    !treatment->add_outer)
		return true;
	if (treatment->remove == 1 && have && treatment->add_inner &&
	    !treatment->add_outer)
		return have->vid == treatment->inner.vid &&
		       have->pbit == treatment->inner.pbit &&
		       (have->tpid ? have->tpid == treatment->inner.tpid :
				     treatment->tpid_copied);
	return false;
}

/**
 * upstream_emit - one upstream filter of a rule
 * @out: the filters
 * @chain: the chain
 * @prio: the priority of the rule
 * @filter: the filter of the rule
 * @treatment: the treatment of the rule
 * @eth_type: the Ethertype, 0 for any
 * @ppp_proto: the PPP protocol, 0 for any
 * @dscp: the DSCP, or FIELD_ANY
 * @dscp_mask: the bits of @dscp a frame must match
 * @next_chain: where the frames go next
 *
 * A rule that discards drops the frames. Any other rule applies its
 * treatment and sends the frames to @next_chain.
 */
static void upstream_emit(struct tc_filters *out, uint8_t chain, uint16_t prio,
			  const struct rule_filter *filter,
			  const struct rule_treatment *treatment,
			  uint16_t eth_type, uint16_t ppp_proto, int dscp,
			  uint8_t dscp_mask, uint8_t next_chain)
{
	struct oa_filter *tf = filter_new(out, OA_EGRESS, chain, prio);

	if (!tf)
		return;
	match_from_filter(&tf->match, filter, eth_type);
	tf->match.ppp_proto = ppp_proto;
	tf->match.dscp = dscp;
	tf->match.dscp_mask = dscp_mask;
	if (treatment->discard) {
		tf->control = OA_CTL_DROP;
		return;
	}
	if (!treatment_is_noop(filter, treatment))
		treatment_apply(tf, treatment);
	tf->control = OA_CTL_GOTO_CHAIN;
	tf->goto_chain = next_chain;
}

/**
 * upstream_emit_open2 - the filters of the second open P-bit of a rule
 * @out: the filters
 * @chain: the chain
 * @prio: the priority of the rule
 * @filter: the filter, whose first open P-bit is fixed already
 * @treatment: the treatment, whose first open P-bit is fixed already
 * @open: the treatment as decoded, with its second open P-bit
 * @first: the tag of @filter that holds the first open P-bit
 * @eth_type: the Ethertype the filter names, 0 for any
 * @next_chain: where the frames go next
 *
 * One filter per value of the second open P-bit. When both P-bits come
 * from the same tag of the frame, only the value of the first is left.
 */
static void upstream_emit_open2(struct tc_filters *out, uint8_t chain,
				uint16_t prio, struct rule_filter *filter,
				struct rule_treatment *treatment,
				const struct rule_treatment *open,
				const struct tag *first, uint16_t eth_type,
				uint8_t next_chain)
{
	struct tag *src = (open->open2_from_outer && filter->vlans == 2) ?
			  &filter->outer : &filter->inner;
	struct tag *target = open->open2_outer ? &treatment->outer :
						 &treatment->inner;
	int k;

	for (k = 0; k < 8; k++) {
		if (src == first && k != first->pbit)
			continue;
		src->pbit = k;
		target->pbit = k;
		upstream_emit(out, chain, prio, filter, treatment, eth_type, 0,
			      FIELD_ANY, 0, next_chain);
	}
}

/**
 * upstream_emit_open - the upstream filters of a rule with an open field
 * @out: the filters
 * @vlan: the extended VLAN tagging operation
 * @chain: the chain
 * @prio: the priority of the rule
 * @filter: the filter of the rule
 * @treatment: the treatment of the rule
 * @eth_type: the Ethertype the filter names, 0 for any
 * @next_chain: where the frames go next
 *
 * A treatment that copies a P-bit the filter left open, or derives it
 * from the DSCP, becomes one filter per value that field can take.
 * Treatment priority 10 (ITU-T G.988 clause 9.3.13) adds the tag to every
 * frame the rule filters; a frame without a DSCP gets the P-bit of DSCP 0
 * from a filter at the next priority, so that it never overlaps the
 * filters by DSCP.
 *
 * Return: the first priority left unused.
 */
static uint16_t upstream_emit_open(struct tc_filters *out,
				   const struct model_vlan *vlan, uint8_t chain,
				   uint16_t prio,
				   const struct rule_filter *filter,
				   const struct rule_treatment *treatment,
				   uint16_t eth_type, uint8_t next_chain)
{
	struct rule_treatment tt = *treatment;
	struct rule_filter ff = *filter;
	struct tag *target = treatment->open_outer ? &tt.outer : &tt.inner;
	unsigned int i, step;
	bool by_precedence = true;

	tt.open = OPEN_NONE;
	tt.open2 = false;
	switch (treatment->open) {
	case OPEN_PBIT:
		for (i = 0; i < 8; i++) {
			struct tag *src =
				(treatment->open_from_outer && ff.vlans == 2) ?
				&ff.outer : &ff.inner;

			src->pbit = i;
			target->pbit = i;
			if (!treatment->open2) {
				upstream_emit(out, chain, prio, &ff, &tt,
					      eth_type, 0, FIELD_ANY, 0,
					      next_chain);
				continue;
			}
			upstream_emit_open2(out, chain, prio, &ff, &tt,
					    treatment, src, eth_type,
					    next_chain);
		}
		return prio + 1;
	case OPEN_DSCP:
		if (!vlan->dscp_map_set) {
			out->unsupported++;
			return prio + 1;
		}
		for (i = 0; i < 64; i++) {
			if (vlan->dscp_pbit[i] != vlan->dscp_pbit[i & 0x38])
				by_precedence = false;
		}
		step = by_precedence ? 8 : 1;
		for (i = 0; i < 64; i += step) {
			unsigned int variant;

			target->pbit = vlan->dscp_pbit[i];
			for (variant = 0; variant < ARRAY_SIZE(ip_variants);
			     variant++) {
				const struct ip_variant *iv =
					&ip_variants[variant];

				if (eth_type && eth_type != iv->eth_type)
					continue;
				upstream_emit(out, chain, prio, &ff, &tt,
					      iv->eth_type, iv->ppp_proto, i,
					      by_precedence ? 0x38 : 0x3f,
					      next_chain);
			}
		}
		prio++;
		if (eth_type == ETH_TYPE_IPV4 || eth_type == ETH_TYPE_IPV6)
			return prio;
		target->pbit = vlan->dscp_pbit[0];
		upstream_emit(out, chain, prio, &ff, &tt, eth_type, 0,
			      FIELD_ANY, 0, next_chain);
		return prio + 1;
	default:
		out->unsupported++;
		return prio + 1;
	}
}

/**
 * downstream_pbit_only - the inverse P-bit operation of modes 4 and 7
 * @out: the filters, the last of which matches the rule
 * @prio: the next free priority, advanced past a filter this adds
 * @treatment: the treatment of the upstream rule
 * @orig: the tag the upstream rule removed, or NULL
 * @added: the outermost tag the upstream rule added, or NULL
 *
 * ITU-T G.988 clause 9.3.13 downstream modes 4 and 7: "On a match,
 * perform the inverse P-bit operation only; pass the VID through." No tag
 * is popped or pushed. Only a rule that replaced one tag changed a P-bit
 * that can be put back. The vlan action writes a VID whenever it modifies
 * a tag, so the P-bit goes back only on frames that carry the VID the
 * rule wrote; a later filter passes the frames of that P-bit with any
 * other VID unchanged.
 */
static void downstream_pbit_only(struct tc_filters *out, uint16_t *prio,
				 const struct rule_treatment *treatment,
				 const struct tag *orig,
				 const struct tag *added)
{
	struct oa_filter *tf = &out->f[out->n - 1];
	struct oa_filter *pass;

	if (!added || !orig || treatment->remove != 1 ||
	    treatment->add_inner == treatment->add_outer)
		return;
	if (orig->pbit == FIELD_ANY || orig->pbit == added->pbit)
		return;
	tf->match.outer_vid = added->vid;
	vlan_op_add(tf, OA_VLAN_MODIFY, added->vid, orig->pbit,
		    tag_tpid(added));
	pass = filter_new(out, OA_INGRESS, tf->chain, (*prio)++);
	if (!pass)
		return;
	pass->match = tf->match;
	pass->match.outer_vid = FIELD_ANY;
}

/**
 * downstream_copy_back - the inverse of "insert a tag, copy priority"
 * @out: the filters, the last of which matches the rule
 * @filter: the filter of the upstream rule
 * @treatment: the treatment of the upstream rule
 *
 * ITU-T G.988 Table 9.3.13-2, "Insert 1 tag (X), copy priority:
 * C-F→X-C-F": strip X and copy its priority onto C. The vlan action
 * writes a VID whenever it modifies a tag, so this works only when the
 * upstream filter fixed the VID of C; the frame then gets one filter per
 * P-bit value that pops X and writes that P-bit onto C.
 *
 * Return: true when the rule has this form and the filters are in place.
 */
static bool downstream_copy_back(struct tc_filters *out,
				 const struct rule_filter *filter,
				 const struct rule_treatment *treatment)
{
	struct oa_filter *tf = &out->f[out->n - 1];
	const struct tag *kept = &filter->inner;
	struct oa_filter base = *tf;
	unsigned int pbit;

	if (treatment->open != OPEN_PBIT || treatment->remove ||
	    filter->vlans != 1 ||
	    treatment->add_inner == treatment->add_outer ||
	    kept->vid == FIELD_ANY)
		return false;
	for (pbit = 0; pbit < 8; pbit++) {
		struct oa_filter *pf = tf;

		if (pbit) {
			pf = filter_new(out, OA_INGRESS, base.chain, base.prio);
			if (!pf)
				return true;
			pf->match = base.match;
		}
		pf->match.outer_pbit = pbit;
		pf->match.inner_vid = kept->vid;
		vlan_op_add(pf, OA_VLAN_POP, 0, FIELD_ANY, 0);
		vlan_op_add(pf, OA_VLAN_MODIFY, kept->vid, pbit,
			    tag_tpid(kept));
	}
	return true;
}

/**
 * pbit_copied_in_place - whether an added tag copies the P-bit of the tag
 * it replaces
 * @treatment: the treatment
 * @outer: true for the outer tag, false for the inner tag
 *
 * Return: true when the open P-bit (or the second, see struct
 * rule_treatment) of that added tag comes from the same tag of the filter.
 */
static bool pbit_copied_in_place(const struct rule_treatment *treatment,
				 bool outer)
{
	if (treatment->open == OPEN_PBIT && treatment->open_outer == outer &&
	    treatment->open_from_outer == outer)
		return true;
	return treatment->open2 && treatment->open2_outer == outer &&
	       treatment->open2_from_outer == outer;
}

/**
 * downstream_replace_both - the inverse of a rule that replaces both tags
 * @out: the filters, the last of which matches the rule
 * @filter: the filter of the upstream rule
 * @treatment: the treatment of the upstream rule
 * @n_result: the number of tags the upstream rule produced
 * @match_pbit: whether the downstream mode filters on the P-bits
 *
 * ITU-T G.988 clause 9.3.13: the inverse puts back the VIDs of both tags.
 * A P-bit passes through when the downstream mode does not filter on it
 * (modes 3 and 6), or when the upstream rule copied it from the same tag
 * of the frame; otherwise the inverse writes the P-bit the filter named,
 * or the lowest legal value 0. The vlan action changes the outer tag
 * only: the inverse pops the outer tag, then modifies the inner one,
 * which keeps its P-bit where it passes through. Last it pushes the outer
 * one again. A push writes a P-bit, so a passing outer P-bit takes one
 * filter per value.
 *
 * Return: true when the rule has this form, a P-bit passes through and
 * the filters are in place.
 */
static bool downstream_replace_both(struct tc_filters *out,
				    const struct rule_filter *filter,
				    const struct rule_treatment *treatment,
				    unsigned int n_result, bool match_pbit)
{
	struct oa_filter *tf = &out->f[out->n - 1];
	bool outer_keep = !match_pbit || pbit_copied_in_place(treatment, true);
	bool inner_keep = !match_pbit ||
			  pbit_copied_in_place(treatment, false);
	struct oa_filter base = *tf;
	unsigned int pbit, last;

	if (treatment->remove != 2 || n_result != 2 || filter->vlans != 2 ||
	    (!outer_keep && !inner_keep) || filter->outer.vid == FIELD_ANY ||
	    filter->inner.vid == FIELD_ANY)
		return false;
	last = !outer_keep || base.match.outer_pbit >= 0 ? 0 : 7;
	for (pbit = 0; pbit <= last; pbit++) {
		struct oa_filter *pf = tf;
		int outer_pbit = pbit;

		if (pbit) {
			pf = filter_new(out, OA_INGRESS, base.chain, base.prio);
			if (!pf)
				return true;
			pf->match = base.match;
		}
		if (!outer_keep)
			outer_pbit = filter->outer.pbit == FIELD_ANY ? 0 :
				     filter->outer.pbit;
		else if (base.match.outer_pbit >= 0)
			outer_pbit = base.match.outer_pbit;
		else
			pf->match.outer_pbit = pbit;
		vlan_op_add(pf, OA_VLAN_POP, 0, FIELD_ANY, 0);
		vlan_op_add(pf, OA_VLAN_MODIFY, filter->inner.vid,
			    inner_keep ? FIELD_ANY :
			    filter->inner.pbit == FIELD_ANY ? 0 :
			    filter->inner.pbit,
			    tag_tpid(&filter->inner));
		vlan_op_add(pf, OA_VLAN_PUSH, filter->outer.vid, outer_pbit,
			    tag_tpid(&filter->outer));
	}
	return true;
}

static int restored_vid(const struct tag *tag)
{
	return tag->vid == FIELD_ANY ? VID_LOWEST : tag->vid;
}

static bool pbit_passes(const struct rule_filter *filter,
			const struct rule_treatment *treatment,
			const struct tag *orig, bool match_pbit)
{
	const struct tag *from = treatment->open_from_outer ? &filter->outer :
							      &filter->inner;

	if (!orig)
		return false;
	if (!match_pbit)
		return true;
	return orig->pbit == FIELD_ANY && treatment->open == OPEN_PBIT &&
	       !treatment->open_outer && from == orig;
}

/**
 * downstream_emit - the downstream inverse of one upstream rule
 * @out: the filters
 * @vlan: the extended VLAN tagging operation
 * @chain: the ingress chain
 * @prio: the next free priority, advanced past the filters this adds
 * @filter: the filter of the upstream rule
 * @treatment: the treatment of the upstream rule
 *
 * Match the tags the upstream treatment produced, then the outermost tag
 * it kept behind them while flower can key it, as the "X and C" of
 * ITU-T G.988 Table 9.3.13-2; match the kept tag alone when the
 * treatment produced none. Then put back the tags the upstream filter named. A
 * field the upstream rule carried through is neither filtered on nor
 * changed. Where two tags replaced one and the P-bit passes through (the
 * downstream mode does not filter on it, or the inner tag copied it), the
 * inverse pops the outer tag and rewrites the inner one, which keeps its
 * P-bit. A removed tag whose VID the filter left open takes VID_LOWEST
 * where an added tag replaced it, and has no inverse otherwise.
 */
static void downstream_emit(struct tc_filters *out,
			    const struct model_vlan *vlan, uint8_t chain,
			    uint16_t *prio, const struct rule_filter *filter,
			    const struct rule_treatment *treatment)
{
	struct oa_filter *tf;
	struct tag result[2];
	const struct tag *orig = removed_tag(filter);
	unsigned int n_result = 0,
		     n_keep = filter->vlans - treatment->remove, i;
	const struct tag *kept = kept_tag(filter, n_keep);
	unsigned int open2_slot;
	bool match_vid, match_pbit, replaced;

	if (treatment->discard || treatment->open == OPEN_VID)
		return;
	switch (vlan->downstream_mode) {
	case EVTOCD_DS_INVERSE:
	case EVTOCD_DS_VID_PBIT:
	case EVTOCD_DS_VID_PBIT_DISCARD:
		match_vid = true;
		match_pbit = true;
		break;
	case EVTOCD_DS_VID:
	case EVTOCD_DS_VID_DISCARD:
		match_vid = true;
		match_pbit = false;
		break;
	case EVTOCD_DS_PBIT:
	case EVTOCD_DS_PBIT_DISCARD:
		match_vid = false;
		match_pbit = true;
		break;
	default:
		return;
	}

	if (treatment->add_outer)
		result[n_result++] = treatment->outer;
	if (treatment->add_inner)
		result[n_result++] = treatment->inner;
	replaced = n_result >= treatment->remove;
	if (treatment->open != OPEN_NONE && n_result)
		result[(n_result == 2 && !treatment->open_outer) ? 1 : 0].pbit =
			FIELD_ANY;
	if (treatment->open2 && n_result) {
		open2_slot = (n_result == 2 && !treatment->open2_outer) ? 1 : 0;
		result[open2_slot].pbit = FIELD_ANY;
	}

	tf = filter_new(out, OA_INGRESS, chain, (*prio)++);
	if (!tf)
		return;
	tf->match.vlans = n_result + n_keep;
	if (n_result >= 1) {
		tf->match.outer_vid = match_vid ? result[0].vid : FIELD_ANY;
		tf->match.outer_pbit = match_pbit ? result[0].pbit : FIELD_ANY;
	}
	if (n_result == 2) {
		tf->match.inner_vid = match_vid ? result[1].vid : FIELD_ANY;
		tf->match.inner_pbit = match_pbit ? result[1].pbit : FIELD_ANY;
	}
	if (n_result == 1 && kept) {
		tf->match.inner_vid = match_vid ? kept->vid : FIELD_ANY;
		tf->match.inner_pbit = match_pbit ? kept->pbit : FIELD_ANY;
	}
	if (!n_result && kept) {
		tf->match.outer_vid = match_vid ? kept->vid : FIELD_ANY;
		tf->match.outer_pbit = match_pbit ? kept->pbit : FIELD_ANY;
	}
	if (!n_result && !treatment->remove) {
		tf->control = OA_CTL_PASS;
		return;
	}
	if (!match_vid) {
		downstream_pbit_only(out, prio, treatment, orig,
				     n_result ? result : NULL);
		return;
	}
	if (match_pbit && downstream_copy_back(out, filter, treatment))
		return;
	if (downstream_replace_both(out, filter, treatment, n_result,
				    match_pbit))
		return;

	if (n_result == 1 && treatment->remove == 1) {
		if (!orig)
			goto unsupported;
		vlan_op_add(tf, OA_VLAN_MODIFY, restored_vid(orig),
			    match_pbit ? orig->pbit : FIELD_ANY,
			    tag_tpid(orig));
		return;
	}
	if (n_result == 2 && treatment->remove == 1 &&
	    pbit_passes(filter, treatment, orig, match_pbit)) {
		vlan_op_add(tf, OA_VLAN_POP, 0, FIELD_ANY, 0);
		vlan_op_add(tf, OA_VLAN_MODIFY, restored_vid(orig), FIELD_ANY,
			    tag_tpid(orig));
		return;
	}
	for (i = 0; i < n_result; i++)
		vlan_op_add(tf, OA_VLAN_POP, 0, FIELD_ANY, 0);
	if (treatment->remove == 2) {
		if (filter->inner.vid == FIELD_ANY && !replaced)
			goto unsupported;
		vlan_op_add(tf, OA_VLAN_PUSH, restored_vid(&filter->inner),
			    filter->inner.pbit == FIELD_ANY ? 0 :
			    filter->inner.pbit,
			    tag_tpid(&filter->inner));
	}
	if (treatment->remove >= 1) {
		if (!orig || (orig->vid == FIELD_ANY && !replaced))
			goto unsupported;
		vlan_op_add(tf, OA_VLAN_PUSH, restored_vid(orig),
			    orig->pbit == FIELD_ANY ? 0 : orig->pbit,
			    tag_tpid(orig));
	}
	return;

unsupported:
	filter_drop_last(out);
	out->unsupported++;
}

/**
 * downstream_discards - whether frames that no inverse matches are dropped
 * @vlan: the extended VLAN tagging operation
 *
 * Return: true when @vlan is present and its downstream mode discards
 * the frames that match no rule.
 */
static bool downstream_discards(const struct model_vlan *vlan)
{
	switch (vlan->downstream_mode) {
	case EVTOCD_DS_DISCARD:
	case EVTOCD_DS_VID_PBIT_DISCARD:
	case EVTOCD_DS_VID_DISCARD:
	case EVTOCD_DS_PBIT_DISCARD:
		return vlan->present;
	default:
		return false;
	}
}

static bool rule_passes(const struct model_vlan *vlan,
			const struct model_vlan_rule *rule)
{
	struct rule_treatment treatment;
	struct rule_filter filter;

	return rule_filter_decode(vlan, rule, &filter) &&
	       rule_treatment_decode(vlan, rule, &filter, &treatment) &&
	       treatment_is_noop(&filter, &treatment);
}

/**
 * tcrules_vlan_effective - whether a tagging operation touches a frame
 * @vlan: the extended VLAN tagging operation, ITU-T G.988 clause 9.3.13
 *
 * Return: true when @vlan can change or discard a frame in either
 * direction, false when every frame passes unmodified.
 */
bool tcrules_vlan_effective(const struct model_vlan *vlan)
{
	unsigned int i;

	if (!vlan->present)
		return false;
	if (vlan->rules_dropped || downstream_discards(vlan))
		return true;
	for (i = 0; i < vlan->n_rules; i++) {
		if (!rule_passes(vlan, &vlan->rules[i]))
			return true;
	}
	return false;
}

static bool rules_decode_all(const struct model_vlan *vlan)
{
	struct rule_treatment treatment;
	struct rule_filter filter;
	unsigned int i;

	if (!vlan->present || vlan->rules_dropped)
		return false;
	for (i = 0; i < vlan->n_rules; i++) {
		if (!rule_filter_decode(vlan, &vlan->rules[i], &filter) ||
		    !rule_treatment_decode(vlan, &vlan->rules[i], &filter,
					   &treatment))
			return false;
	}
	return true;
}

static bool filter_takes_type(const struct rule_filter *filter,
			      uint16_t eth_type)
{
	unsigned int i;

	for (i = 0; i < filter->n_eth_types; i++) {
		if (!filter->eth_types[i] || filter->eth_types[i] == eth_type)
			return true;
	}
	return false;
}

static bool tag_takes(const struct tag *tag, const struct model_push *frame)
{
	return (tag->vid == FIELD_ANY || tag->vid == frame->vid) &&
	       (tag->pbit == FIELD_ANY || tag->pbit == frame->pbit) &&
	       (!tag->tpid || tag->tpid == frame->tpid);
}

static bool filter_takes(const struct rule_filter *filter, uint16_t eth_type,
			 const struct model_push *frame)
{
	if (filter->vlans != frame->set || !filter_takes_type(filter, eth_type))
		return false;
	return !frame->set || tag_takes(&filter->inner, frame);
}

static bool treatment_run(const struct rule_filter *filter,
			  const struct rule_treatment *treatment,
			  const struct model_push *frame,
			  struct model_push *out)
{
	const struct tag *tag = treatment->add_inner ? &treatment->inner :
						       &treatment->outer;
	unsigned int n_tags = filter->vlans - treatment->remove +
			      treatment->add_inner + treatment->add_outer;
	bool pbit_copied = treatment->open == OPEN_PBIT;

	if (treatment->discard || n_tags > 1 || treatment->open2 ||
	    (treatment->open != OPEN_NONE && !pbit_copied))
		return false;
	memset(out, 0, sizeof(*out));
	if (!n_tags)
		return true;
	if (!treatment->add_inner && !treatment->add_outer) {
		*out = *frame;
		return true;
	}
	out->set = true;
	out->tpid = tag->tpid ? tag->tpid : frame->tpid;
	out->vid = tag->vid;
	out->pbit = pbit_copied ? frame->pbit : tag->pbit;
	return true;
}

static bool frame_send(const struct model_vlan *vlan, uint16_t eth_type,
		       const struct model_push *frame, struct model_push *out)
{
	struct rule_treatment treatment;
	struct rule_filter filter;
	unsigned int i;

	for (i = 0; i < vlan->n_rules; i++) {
		const struct model_vlan_rule *rule = &vlan->rules[i];

		if (!rule_filter_decode(vlan, rule, &filter) ||
		    !filter_takes(&filter, eth_type, frame))
			continue;
		return rule_treatment_decode(vlan, rule, &filter, &treatment) &&
		       treatment_run(&filter, &treatment, frame, out);
	}
	*out = *frame;
	return true;
}

static bool inverse_takes(const struct rule_filter *filter,
			  const struct rule_treatment *treatment,
			  const struct model_push *wire, bool match_pbit)
{
	unsigned int n_keep = filter->vlans - treatment->remove;
	const struct tag *tag = kept_tag(filter, n_keep);
	unsigned int n_adds = treatment->add_inner + treatment->add_outer;

	if (treatment->discard || treatment->open == OPEN_VID ||
	    n_keep + n_adds != wire->set)
		return false;
	if (!wire->set)
		return true;
	if (n_adds)
		tag = treatment->add_inner ? &treatment->inner :
					     &treatment->outer;
	if (tag->vid != FIELD_ANY && tag->vid != wire->vid)
		return false;
	return !match_pbit || (n_adds && treatment->open != OPEN_NONE) ||
	       tag->pbit == FIELD_ANY || tag->pbit == wire->pbit;
}

static bool inverse_run(const struct rule_filter *filter,
			const struct rule_treatment *treatment,
			const struct model_push *wire, struct model_push *out)
{
	const struct tag *orig = removed_tag(filter);

	*out = *wire;
	if (!treatment->remove && !treatment->add_inner &&
	    !treatment->add_outer)
		return true;
	memset(out, 0, sizeof(*out));
	if (!orig)
		return true;
	if (filter->vlans != 1 || !treatment->remove || orig->vid == FIELD_ANY)
		return false;
	out->set = true;
	out->tpid = tag_tpid(orig);
	out->vid = orig->vid;
	return true;
}

static bool frame_receive(const struct model_vlan *vlan,
			  const struct model_push *wire, struct model_push *out)
{
	bool match_pbit = vlan->downstream_mode == EVTOCD_DS_INVERSE ||
			  vlan->downstream_mode == EVTOCD_DS_VID_PBIT ||
			  vlan->downstream_mode == EVTOCD_DS_VID_PBIT_DISCARD;
	struct rule_treatment treatment;
	struct rule_filter filter;
	unsigned int i;

	*out = *wire;
	switch (vlan->downstream_mode) {
	case EVTOCD_DS_FORWARD:
		return true;
	case EVTOCD_DS_PBIT:
	case EVTOCD_DS_PBIT_DISCARD:
	case EVTOCD_DS_DISCARD:
		return false;
	default:
		break;
	}
	for (i = 0; i < vlan->n_rules; i++) {
		const struct model_vlan_rule *rule = &vlan->rules[i];

		if (!rule_filter_decode(vlan, rule, &filter) ||
		    !rule_treatment_decode(vlan, rule, &filter, &treatment) ||
		    !inverse_takes(&filter, &treatment, wire, match_pbit))
			continue;
		return inverse_run(&filter, &treatment, wire, out);
	}
	return !downstream_discards(vlan);
}

/**
 * tcrules_push_same - whether two pushed tags are the same
 * @one: a tag
 * @other: another tag
 *
 * Return: true when both are not set or every member is equal.
 */
bool tcrules_push_same(const struct model_push *one,
		       const struct model_push *other)
{
	if (!one->set || !other->set)
		return one->set == other->set;
	return one->tpid == other->tpid && one->vid == other->vid &&
	       one->pbit == other->pbit;
}

/**
 * tcrules_vlan_flow_send - the tag the frames of a routed flow leave with
 * @vlan: the extended VLAN tagging operation, ITU-T G.988 clause 9.3.13
 * @flow: the tag of the frames as the router sends them, or no tag
 * @wire: the tag behind @vlan, or no tag, set when this returns true
 *
 * The router sends IPv4, IPv6 and PPPoE session frames. The kernel holds one
 * tag per GEM port, so all three must leave with the same one.
 *
 * Return: true when every such frame leaves with at most one tag whose TPID,
 * VID and P-bit do not depend on the frame.
 */
bool tcrules_vlan_flow_send(const struct model_vlan *vlan,
			    const struct model_push *flow,
			    struct model_push *wire)
{
	static const uint16_t eth_types[] = {
		ETH_TYPE_IPV4, ETH_TYPE_IPV6, ETH_TYPE_PPPOE_SESS,
	};
	struct model_push sent[ARRAY_SIZE(eth_types)] = { 0 };
	unsigned int i;

	if (vlan->present && !rules_decode_all(vlan))
		return false;
	for (i = 0; vlan->present && i < ARRAY_SIZE(eth_types); i++) {
		if (!frame_send(vlan, eth_types[i], flow, &sent[i]) ||
		    !tcrules_push_same(&sent[0], &sent[i]))
			return false;
	}
	*wire = vlan->present ? sent[0] : *flow;
	return true;
}

/**
 * tcrules_vlan_flow_returns - whether a flow receives the tag it sends
 * @vlan: the extended VLAN tagging operation, ITU-T G.988 clause 9.3.13
 * @flow: the tag of the frames as the router sends them, or no tag
 * @wire: the tag of tcrules_vlan_flow_send()
 *
 * Return: true when a downstream frame with the tag @wire reaches the router
 * with the TPID and the VID of @flow, or without a tag when @flow has none.
 */
bool tcrules_vlan_flow_returns(const struct model_vlan *vlan,
			       const struct model_push *flow,
			       const struct model_push *wire)
{
	struct model_push received = *wire;

	if (vlan->present && (!rules_decode_all(vlan) ||
			      !frame_receive(vlan, wire, &received)))
		return false;
	if (!flow->set || !received.set)
		return flow->set == received.set;
	return flow->tpid == received.tpid && flow->vid == received.vid;
}

/**
 * tcrules_vlan_push_get - the tag an operation adds to every routed frame
 * @vlan: the extended VLAN tagging operation, ITU-T G.988 clause 9.3.13
 * @push: the tag, set when this returns true
 *
 * Return: true when every untagged frame of the router leaves with the same
 * tag, see tcrules_vlan_flow_send().
 */
bool tcrules_vlan_push_get(const struct model_vlan *vlan,
			   struct model_push *push)
{
	const struct model_push untagged = { 0 };
	struct model_push wire;

	if (!tcrules_vlan_flow_send(vlan, &untagged, &wire) || !wire.set)
		return false;
	*push = wire;
	return true;
}

/**
 * rule_upstream_emit - the upstream filters of one rule
 * @out: the filters
 * @vlan: the extended VLAN tagging operation
 * @chain: the chain
 * @prio: the first priority to use
 * @filter: the filter of the rule
 * @treatment: the treatment of the rule
 * @next_chain: where the frames go next
 *
 * One filter per Ethertype the rule names, each expanded over the values
 * of its open field (see upstream_emit_open()).
 *
 * Return: the first priority left unused.
 */
static uint16_t rule_upstream_emit(struct tc_filters *out,
				   const struct model_vlan *vlan, uint8_t chain,
				   uint16_t prio,
				   const struct rule_filter *filter,
				   const struct rule_treatment *treatment,
				   uint8_t next_chain)
{
	unsigned int j;

	for (j = 0; j < filter->n_eth_types; j++) {
		if (treatment->open != OPEN_NONE) {
			prio = upstream_emit_open(out, vlan, chain, prio,
						  filter, treatment,
						  filter->eth_types[j],
						  next_chain);
			continue;
		}
		upstream_emit(out, chain, prio++, filter, treatment,
			      filter->eth_types[j], 0, FIELD_ANY, 0,
			      next_chain);
	}
	return prio;
}

/**
 * tpid_copied_open - the tags whose open TPID a treatment copies
 * @rule: the rule
 * @filter: the filter of the rule
 * @treatment: the treatment of the rule
 *
 * Treatment TPID codes 000 and 001 of ITU-T G.988 clause 9.3.13 copy the
 * TPID of the inner or the outer tag of the received frame.
 *
 * Return: bit 0 when an added tag copies the TPID of the inner tag the
 * filter matches with any TPID, bit 1 for the outer tag.
 */
static unsigned int tpid_copied_open(const struct model_vlan_rule *rule,
				     const struct rule_filter *filter,
				     const struct rule_treatment *treatment)
{
	uint8_t codes[2] = { 0xff, 0xff };
	unsigned int i, open = 0;

	if (treatment->add_inner)
		codes[0] = rule->t_inner_tpid;
	if (treatment->add_outer)
		codes[1] = rule->t_outer_tpid;
	for (i = 0; i < 2; i++) {
		if (codes[i] == EVTOCD_TPID_COPY_INNER && filter->vlans >= 1 &&
		    !filter->inner.tpid)
			open |= 1;
		if (codes[i] == EVTOCD_TPID_COPY_OUTER && filter->vlans == 2 &&
		    !filter->outer.tpid)
			open |= 2;
	}
	return open;
}

/**
 * tpid_variants_emit - the upstream filters of a rule per copied TPID
 * @out: the filters
 * @vlan: the extended VLAN tagging operation
 * @chain: the chain
 * @prio: the first priority to use
 * @rule: the rule
 * @filter: the filter of the rule
 * @open: the tags whose TPID is copied and open, see tpid_copied_open()
 * @next_chain: where the frames go next
 *
 * "Copy TPID" from a tag that the filter takes with any TPID writes the
 * TPID of the frame, which a vlan action cannot read. Each open tag takes
 * one filter per TPID tc keys as a VLAN tag, 0x8100 and 0x88a8, that
 * writes that TPID; a frame of another TPID takes the filters that follow.
 *
 * Return: the first priority left unused.
 */
static uint16_t tpid_variants_emit(struct tc_filters *out,
				   const struct model_vlan *vlan, uint8_t chain,
				   uint16_t prio,
				   const struct model_vlan_rule *rule,
				   const struct rule_filter *filter,
				   unsigned int open, uint8_t next_chain)
{
	static const uint16_t tpids[] = { ETH_TYPE_8021Q, ETH_TYPE_8021AD };
	uint16_t next = prio;
	unsigned int combo;

	for (combo = 0; combo < 4; combo++) {
		struct rule_treatment treatment;
		struct rule_filter variant = *filter;
		uint16_t end;

		if ((combo & 1 && !(open & 1)) || (combo & 2 && !(open & 2)))
			continue;
		if (open & 1)
			variant.inner.tpid = tpids[combo & 1];
		if (open & 2)
			variant.outer.tpid = tpids[(combo >> 1) & 1];
		if (!rule_treatment_decode(vlan, rule, &variant, &treatment))
			continue;
		end = rule_upstream_emit(out, vlan, chain, prio, &variant,
					 &treatment, next_chain);
		if (end > next)
			next = end;
	}
	return next;
}

/**
 * vlan_compile - the filters of one extended VLAN tagging operation
 * @out: the filters
 * @vlan: the operation
 * @chain: the upstream chain
 * @next_chain: where upstream frames go next, or TC_CHAIN_NONE
 * @ds_chain: the downstream chain
 * @ds_next: where downstream frames go next, or TC_CHAIN_NONE
 *
 * Each rule becomes its upstream filters in list order (with the TPID
 * variants of tpid_variants_emit() first) and, unless the downstream mode
 * forwards or discards everything, its inverse.
 */
static void vlan_compile(struct tc_filters *out, const struct model_vlan *vlan,
			 uint8_t chain, uint8_t next_chain, uint8_t ds_chain,
			 uint8_t ds_next)
{
	unsigned int i, j, before, open;
	uint16_t prio = TC_PRIO_RULES, ds_prio = TC_PRIO_DS_RULES;

	for (i = 0; vlan->present && i < vlan->n_rules; i++) {
		const struct model_vlan_rule *rule = &vlan->rules[i];
		struct rule_filter filter;
		struct rule_treatment treatment;

		if (!rule_filter_decode(vlan, rule, &filter) ||
		    !rule_treatment_decode(vlan, rule, &filter, &treatment)) {
			out->unsupported++;
			continue;
		}
		open = tpid_copied_open(rule, &filter, &treatment);
		if (open)
			prio = tpid_variants_emit(out, vlan, chain, prio, rule,
						  &filter, open, next_chain);
		prio = rule_upstream_emit(out, vlan, chain, prio, &filter,
					  &treatment, next_chain);
		if (vlan->downstream_mode == EVTOCD_DS_FORWARD ||
		    vlan->downstream_mode == EVTOCD_DS_DISCARD)
			continue;
		before = out->n;
		downstream_emit(out, vlan, ds_chain, &ds_prio, &filter,
				&treatment);
		for (j = before; ds_next != TC_CHAIN_NONE && j < out->n; j++) {
			if (out->f[j].control != OA_CTL_PASS)
				continue;
			out->f[j].control = OA_CTL_GOTO_CHAIN;
			out->f[j].goto_chain = ds_next;
		}
	}
	catch_all(out, OA_EGRESS, chain,
		  next_chain == TC_CHAIN_NONE ? OA_CTL_PASS : OA_CTL_GOTO_CHAIN,
		  next_chain);

	if (downstream_discards(vlan))
		catch_all(out, OA_INGRESS, ds_chain, OA_CTL_DROP, 0);
	else if (ds_next != TC_CHAIN_NONE)
		catch_all(out, OA_INGRESS, ds_chain, OA_CTL_GOTO_CHAIN,
			  ds_next);
}

static uint16_t vlan_filter_list_compile(struct tc_filters *out, uint8_t dir,
					 uint8_t chain, uint16_t prio,
					 const struct model_vlan_filter *vf,
					 uint8_t control, uint8_t next_chain)
{
	unsigned int i;

	for (i = 0; i < vf->n_entries * 2; i++) {
		uint16_t tci = vf->tci[i / 2];
		struct oa_filter *tf = filter_new(out, dir, chain, prio + i / 2);

		if (!tf)
			break;
		tf->match.vlans = 1 + i % 2;
		if (vf->field == FILTER_FIELD_VID ||
		    vf->field == FILTER_FIELD_TCI)
			tf->match.outer_vid = tci & 0xfff;
		if (vf->field == FILTER_FIELD_PBIT ||
		    vf->field == FILTER_FIELD_TCI)
			tf->match.outer_pbit = tci >> 13;
		tf->control = control;
		tf->goto_chain = next_chain;
	}
	return prio + vf->n_entries;
}

/**
 * vlan_filter_compile - the filters of one VLAN tagging filter
 * @out: the filters
 * @dir: the direction
 * @chain: the chain
 * @side: whether the frames enter the bridge through the port or leave
 *	  it through the port
 * @vf: the VLAN tagging filter data, ITU-T G.988 clause 9.3.11
 * @next_chain: where passed frames go, or TC_CHAIN_NONE
 *
 * Untagged frames match at priority 1. Each list entry matches frames of
 * one and of two tags at priority 2 + its index; flower matches the
 * number of tags exactly and then keys the outer tag of any TPID, as the
 * TCI of clause 9.3.11 carries no TPID. Negative filtering (action (g))
 * and positive filtering by TCI and DA (action (j)) admit every frame
 * into the bridge and filter only the frames that leave it; discarding,
 * action (c), acts in both directions.
 */
static void vlan_filter_compile(struct tc_filters *out, uint8_t dir,
				uint8_t chain, enum filter_side side,
				const struct model_vlan_filter *vf,
				uint8_t next_chain)
{
	uint8_t pass =
		next_chain == TC_CHAIN_NONE ? OA_CTL_PASS : OA_CTL_GOTO_CHAIN;
	uint8_t listed, others;
	struct oa_filter *tf;

	if (!vf->present) {
		catch_all(out, dir, chain, pass, next_chain);
		return;
	}

	tf = filter_new(out, dir, chain, 1);
	if (tf) {
		tf->match.vlans = 0;
		tf->control =
			vf->untagged == FILTER_DISCARD ? OA_CTL_DROP : pass;
		tf->goto_chain = next_chain;
	}

	switch (vf->tagged) {
	case FILTER_DISCARD:
		catch_all(out, dir, chain, OA_CTL_DROP, 0);
		return;
	case FILTER_POSITIVE_DA:
		if (side == FILTER_INTO_BRIDGE) {
			catch_all(out, dir, chain, pass, next_chain);
			return;
		}
		listed = pass;
		others = OA_CTL_DROP;
		break;
	case FILTER_POSITIVE:
		listed = pass;
		others = OA_CTL_DROP;
		break;
	case FILTER_NEGATIVE:
		if (side == FILTER_INTO_BRIDGE) {
			catch_all(out, dir, chain, pass, next_chain);
			return;
		}
		listed = OA_CTL_DROP;
		others = pass;
		break;
	default:
		catch_all(out, dir, chain, pass, next_chain);
		return;
	}

	vlan_filter_list_compile(out, dir, chain, 2, vf, listed, next_chain);
	catch_all(out, dir, chain, others,
		  others == OA_CTL_DROP ? 0 : next_chain);
}

typedef const struct model_bridge_port *
(*port_next_fn)(const struct desired *des,
		const struct model_bridge_port *prev);

static bool filters_union_compile(struct tc_filters *out,
				  const struct desired *des, uint8_t chain,
				  port_next_fn port_next, uint8_t next_chain)
{
	const struct model_bridge_port *port = NULL;
	bool untagged = false, tagged = false;
	struct oa_filter *tf;
	uint16_t prio = 2;

	if (!port_next(des, NULL))
		return false;
	while ((port = port_next(des, port))) {
		untagged |= model_filter_admits_all(&port->filter, false);
		tagged |= model_filter_admits_all(&port->filter, true);
	}
	if (untagged && tagged)
		return false;
	tf = filter_new(out, OA_INGRESS, chain, 1);
	if (!tf)
		return true;
	tf->match.vlans = 0;
	tf->control = untagged ? OA_CTL_GOTO_CHAIN : OA_CTL_DROP;
	tf->goto_chain = next_chain;
	while (!tagged && (port = port_next(des, port))) {
		if (port->filter.tagged == FILTER_POSITIVE)
			prio = vlan_filter_list_compile(out, OA_INGRESS, chain,
							prio, &port->filter,
							OA_CTL_GOTO_CHAIN,
							next_chain);
	}
	catch_all(out, OA_INGRESS, chain,
		  tagged ? OA_CTL_GOTO_CHAIN : OA_CTL_DROP, next_chain);
	return true;
}

/**
 * mac_filter_present - whether a bridge port has MAC filters
 * @mac: the MAC filters of the port
 *
 * Return: true when a pre-assigned group is filtered or the MAC filter
 * table holds a row.
 */
static bool mac_filter_present(const struct model_mac_filter *mac)
{
	return mac->preassign || mac->n_entries;
}

/**
 * preassign_compile - the drops of one range of a pre-assigned group
 * @out: the filters
 * @dir: the direction
 * @chain: the chain
 * @prio: the priority
 * @rule: the range
 *
 * A range with an Ethertype takes one filter for frames of no tag, of one
 * tag and of two, so that flower keys the Ethertype behind the tags.
 */
static void preassign_compile(struct tc_filters *out, uint8_t dir,
			      uint8_t chain, uint16_t prio,
			      const struct preassign_rule *rule)
{
	int vlans = rule->eth_type ? 0 : FIELD_ANY;
	int last = rule->eth_type ? TC_VLANS_MAX : FIELD_ANY;
	struct oa_filter *tf;

	for (; vlans <= last; vlans++) {
		tf = filter_new(out, dir, chain, prio);
		if (!tf)
			return;
		tf->match.vlans = vlans;
		tf->match.eth_type = rule->eth_type;
		memcpy(tf->match.dst, rule->addr, sizeof(rule->addr));
		memcpy(tf->match.dst_mask, rule->mask, sizeof(rule->mask));
		tf->control = OA_CTL_DROP;
	}
}

/**
 * mac_filter_compile - the MAC filters of a bridge port
 * @out: the filters
 * @dir: the direction of the frames that leave the bridge through the port
 * @chain: the chain
 * @mac: the MAC filters of the port
 * @next_chain: where passed frames go, or TC_CHAIN_NONE
 *
 * First the filtered groups of the MAC bridge port filter pre-assign
 * table, ITU-T G.988 clause 9.3.7, drop their frames. Then the rows of the
 * MAC bridge port filter table data (clause 9.3.6): a row that filters
 * drops the frames of its address, a row that forwards passes them. "The
 * setting of an entry with a forward action implies that all other
 * addresses are filtered"; without such a row every other frame passes.
 * A table holds only one of the two kinds: the class hook refuses a Set
 * that would mix them.
 */
static void mac_filter_compile(struct tc_filters *out, uint8_t dir,
			       uint8_t chain,
			       const struct model_mac_filter *mac,
			       uint8_t next_chain)
{
	uint8_t pass =
		next_chain == TC_CHAIN_NONE ? OA_CTL_PASS : OA_CTL_GOTO_CHAIN;
	bool forward_list = false;
	unsigned int i, round;
	uint16_t prio = 1;

	for (i = 0; i < ARRAY_SIZE(preassign_rules); i++) {
		if (mac->preassign & 1 << preassign_rules[i].group)
			preassign_compile(out, dir, chain, prio++,
					  &preassign_rules[i]);
	}
	for (round = 0; round < 2; round++) {
		for (i = 0; i < mac->n_entries; i++) {
			const struct model_mac_entry *entry = &mac->entries[i];
			struct oa_filter *tf;

			if (entry->filter != !round)
				continue;
			tf = filter_new(out, dir, chain, prio++);
			if (!tf)
				return;
			memcpy(entry->source ? tf->match.src : tf->match.dst,
			       entry->mac, sizeof(entry->mac));
			memset(entry->source ? tf->match.src_mask :
			       tf->match.dst_mask, 0xff, sizeof(entry->mac));
			tf->control = round ? pass : OA_CTL_DROP;
			tf->goto_chain = round ? next_chain : 0;
			forward_list |= round;
		}
	}
	catch_all(out, dir, chain, forward_list ? OA_CTL_DROP : pass,
		  forward_list ? 0 : next_chain);
}

static void port_police(struct tc_filters *out, uint8_t dir, uint8_t chain,
			const struct oa_police *police, uint8_t control,
			uint8_t next_chain)
{
	struct oa_filter *tf = filter_new(out, dir, chain, TC_PRIO_CATCH_ALL);

	if (!tf)
		return;
	tf->police_set = true;
	tf->police = *police;
	tf->control = control;
	tf->goto_chain = next_chain;
}

static void port_police_last(struct tc_filters *out, uint8_t dir,
			     uint8_t chain, bool set,
			     const struct oa_police *police)
{
	bool reached[TC_CHAINS] = { [0] = true };
	bool closed[TC_CHAINS] = { false };
	unsigned int i;

	if (!set)
		return;
	for (i = 0; i < out->n; i++) {
		struct oa_filter *tf = &out->f[i];

		if (tf->dir != dir)
			continue;
		if (tf->prio == TC_PRIO_CATCH_ALL)
			closed[tf->chain] = true;
		if (tf->control == OA_CTL_GOTO_CHAIN)
			reached[tf->goto_chain] = true;
		if (tf->control != OA_CTL_PASS || tf->mirred)
			continue;
		tf->control = OA_CTL_GOTO_CHAIN;
		tf->goto_chain = chain;
	}
	for (i = 0; i < TC_CHAINS; i++) {
		if (reached[i] && !closed[i])
			catch_all(out, dir, i, OA_CTL_GOTO_CHAIN, chain);
	}
	port_police(out, dir, chain, police, OA_CTL_PASS, 0);
}

/**
 * rate_active - whether a dot1 rate limiter limits a rate
 * @rate: the rate limiter of a bridge
 *
 * Return: true when it polices the broadcast or the multicast frames.
 */
static bool rate_active(const struct model_rate_limit *rate)
{
	return rate->broadcast_set || rate->multicast_set;
}

/**
 * rate_compile - the dot1 rate limiter of a bridge
 * @out: the filters
 * @dir: the direction of the upstream frames
 * @chain: the chain
 * @rate: the rate limiter, ITU-T G.988 clause 9.3.18
 * @next_chain: where the frames go next, or TC_CHAIN_NONE
 *
 * One filter takes the broadcast frames and polices them when the limiter
 * names a broadcast rate; a second takes the other frames of a group
 * address, so that a broadcast frame never counts against the multicast
 * rate. The filters of one limiter on several devices share a token bucket
 * for each rate. The multicast filter takes IGMP
 * and MLD frames too: the clause does not say which frames are payload.
 */
static void rate_compile(struct tc_filters *out, uint8_t dir, uint8_t chain,
			 const struct model_rate_limit *rate,
			 uint8_t next_chain)
{
	static const uint8_t group[6] = { 0x01 };
	uint8_t pass =
		next_chain == TC_CHAIN_NONE ? OA_CTL_PASS : OA_CTL_GOTO_CHAIN;
	struct oa_filter *tf;

	tf = filter_new(out, dir, chain, 1);
	if (!tf)
		return;
	memset(tf->match.dst, 0xff, sizeof(tf->match.dst));
	memset(tf->match.dst_mask, 0xff, sizeof(tf->match.dst_mask));
	tf->police_set = rate->broadcast_set;
	tf->police = rate->broadcast;
	tf->control = pass;
	tf->goto_chain = next_chain;
	if (rate->multicast_set) {
		tf = filter_new(out, dir, chain, 2);
		if (!tf)
			return;
		memcpy(tf->match.dst, group, sizeof(group));
		memcpy(tf->match.dst_mask, group, sizeof(group));
		tf->police_set = true;
		tf->police = rate->multicast;
		tf->control = pass;
		tf->goto_chain = next_chain;
	}
	catch_all(out, dir, chain, pass, next_chain);
}

/**
 * map_tagged - whether a steering rule of the model is for tagged frames
 * @map: the steering rule
 *
 * A VID or a P-bit exists only on a tagged frame, so a rule keyed on
 * either is a rule for tagged frames.
 *
 * Return: true for a rule for tagged frames.
 */
static bool map_tagged(const struct model_map *map)
{
	if (map->tag == 0)
		return false;
	return map->tag > 0 || map->vid >= 0 || map->pbit >= 0;
}

/**
 * map_variants - the number of filters a steering rule takes
 * @map: the steering rule
 *
 * Return: two for a rule for tagged frames, one per entry of ip_variants
 * for a rule on the DSCP, the product for a rule on both, else 1.
 */
static unsigned int map_variants(const struct model_map *map)
{
	unsigned int n = map_tagged(map) ? 2 : 1;

	return map->dscp >= 0 ? n * ARRAY_SIZE(ip_variants) : n;
}

/**
 * match_from_map - the match of one filter of a steering rule
 * @match: the match, overwritten
 * @map: the steering rule
 * @variant: the filter, below map_variants()
 *
 * Flower matches the number of tags exactly and then keys the outer tag
 * of any TPID, so a rule for tagged frames takes the frames of one tag
 * and those of two in two filters; a frame of more tags matches neither.
 * A rule on the DSCP takes one filter per entry of ip_variants.
 */
static void match_from_map(struct oa_match *match, const struct model_map *map,
			   unsigned int variant)
{
	match_init(match);
	if (map_tagged(map)) {
		match->vlans = 1 + variant % 2;
		variant /= 2;
	} else if (map->tag == 0) {
		match->vlans = 0;
	}
	if (map->vid >= 0)
		match->outer_vid = map->vid;
	if (map->pbit >= 0)
		match->outer_pbit = map->pbit;
	if (map->dscp < 0)
		return;
	match->dscp = map->dscp;
	match->dscp_mask = 0x3f;
	match->eth_type = ip_variants[variant].eth_type;
	match->ppp_proto = ip_variants[variant].ppp_proto;
}

/**
 * flood_compile - the multicast mirrors to the flood GEM ports
 * @out: the filters
 * @des: the desired state
 *
 * Each flood GEM port gets a copy of every multicast frame, one mirror
 * per priority below TC_PRIO_CONTROL. A flood GEM port beyond those
 * priorities gets no mirror and is counted in the dropped of @out.
 */
static void flood_compile(struct tc_filters *out, const struct desired *des)
{
	static const uint8_t group[6] = { 0x01 };
	uint16_t prio = TC_PRIO_MCAST;
	unsigned int i;

	for (i = 0; i < des->n_gems; i++) {
		const struct model_gem *gem = &des->gems[i];
		struct oa_filter *tf;

		if (!gem->flood || gem->state != GEM_STATE_LIVE)
			continue;
		if (prio >= TC_PRIO_CONTROL) {
			out->dropped++;
			continue;
		}
		tf = filter_new(out, OA_EGRESS, TC_CHAIN_QUEUE, prio++);
		if (!tf)
			return;
		memcpy(tf->match.dst, group, sizeof(group));
		memcpy(tf->match.dst_mask, group, sizeof(group));
		tf->mirred = OA_MIRRED_EGRESS_MIRROR;
		snprintf(tf->mirred_dev, sizeof(tf->mirred_dev), "%s",
			 gem->ifname);
		tf->control = OA_CTL_CONTINUE;
	}
}

static uint8_t scope_chain(uint8_t scope)
{
	if (scope == MODEL_SCOPE_ROOT)
		return TC_CHAIN_QUEUE;
	return TC_CHAIN_SCOPE_BASE + 2 * (scope - 1) + 1;
}

static uint8_t scope_entry_chain(const struct desired *des, uint8_t scope)
{
	if (des->scopes[scope].tagging)
		return scope_chain(scope) - 1;
	return scope_chain(scope);
}

/**
 * drops_compile - the upstream discards of one scope of the VEIP path
 * @out: the filters
 * @des: the desired state
 * @scope: the scope
 * @prio: the first priority to use
 *
 * Each discard of the model, a frame that an 802.1p mapper sends nowhere,
 * becomes a drop ahead of the queue rules.
 *
 * Return: the first priority left unused.
 */
static uint16_t drops_compile(struct tc_filters *out, const struct desired *des,
			      uint8_t scope, uint16_t prio)
{
	unsigned int i, variant;

	for (i = 0; i < des->n_drops; i++) {
		const struct model_map *map = &des->drops[i];

		if (map->scope != scope)
			continue;
		for (variant = 0; variant < map_variants(map); variant++) {
			struct oa_filter *tf;

			tf = filter_new(out, OA_EGRESS, scope_chain(scope),
					prio);
			if (!tf)
				return prio;
			match_from_map(&tf->match, map, variant);
			tf->control = OA_CTL_DROP;
		}
		prio++;
	}
	return prio;
}

/**
 * gem_chain - the chain of the queue and policers of a GEM port
 * @des: the desired state
 * @gem: one of its GEM ports
 *
 * Return: TC_CHAIN_GEM_BASE plus the position of @gem in the GEM ports of
 * @des.
 */
static uint8_t gem_chain(const struct desired *des, const struct model_gem *gem)
{
	return TC_CHAIN_GEM_BASE + (gem - des->gems);
}

/**
 * gem_redirect_dev - the network device that sends the frames of a GEM port
 * @gem: the GEM port
 *
 * Return: its GEM network device when it is steered there, the gem-mapper
 * network device it goes through, or NULL when the PON data interface
 * sends its frames.
 */
static const char *gem_redirect_dev(const struct model_gem *gem)
{
	if (gem->steered)
		return gem->ifname;
	return gem->mapper[0] ? gem->mapper : NULL;
}

static bool gem_on_dev(const struct model_gem *gem, const char *dev)
{
	const char *own = gem_redirect_dev(gem);

	if (!dev || !own)
		return !dev && !own;
	return !strcmp(own, dev);
}

/**
 * gem_chained - whether the upstream frames of a GEM port need its chain
 * @gem: the GEM port, or NULL
 *
 * Return: true when @gem has an upstream policer or a network device of
 * its own sends its frames.
 */
static bool gem_chained(const struct model_gem *gem)
{
	return gem && (gem->police_us_set || gem_redirect_dev(gem));
}

/**
 * mapdev_uniform - whether a kernel mapper sends every P-bit to one GEM port
 * @mapdev: the mapper
 *
 * Return: true when all eight P-bits map to the same GEM port.
 */
static bool mapdev_uniform(const struct model_mapdev *mapdev)
{
	unsigned int pbit;

	for (pbit = 1; pbit < MODEL_PBITS; pbit++) {
		if (mapdev->gem_of_pbit[pbit] != mapdev->gem_of_pbit[0])
			return false;
	}
	return mapdev->gem_of_pbit[0] != MAPPER_GEM_NONE;
}

/**
 * map_priority - the skb priority a steering rule gives its frames
 * @des: the desired state
 * @map: the steering rule
 * @gem: its GEM port
 *
 * The priority picks the queue of the T-CONT. For an untagged frame that a
 * kernel mapper sends it also picks the P-bit, and so the GEM port. A
 * tagged frame, a frame that a GEM network device sends and a frame of a
 * mapper that sends every P-bit to one GEM port take the queue of their
 * GEM port. Any other untagged frame takes that queue when the mapper maps
 * it to the GEM port, else the lowest P-bit that the mapper maps to the
 * GEM port, plus MODEL_PBITS. The mapper reads the priority modulo
 * MODEL_PBITS, and no such priority equals TC_CONTROL_PRIORITY.
 *
 * Return: the priority, or -1 to leave it.
 */
static int map_priority(const struct desired *des, const struct model_map *map,
			const struct model_gem *gem)
{
	const struct model_mapdev *mapdev = model_gem_mapdev(des, gem);
	unsigned int pbit;

	if (map_tagged(map) || !mapdev || mapdev_uniform(mapdev))
		return gem->hwq;
	if (gem->hwq >= 0 && gem->hwq < MODEL_PBITS &&
	    mapdev->gem_of_pbit[gem->hwq] == gem->gem_id)
		return gem->hwq;
	for (pbit = 0; pbit < MODEL_PBITS; pbit++) {
		if (mapdev->gem_of_pbit[pbit] == gem->gem_id)
			return MODEL_PBITS + pbit;
	}
	return gem->hwq;
}

/**
 * veip_port_of_gem - the bridge port of a GEM port on the VEIP path
 * @des: the desired state
 * @gem: the GEM port
 *
 * Return: the port of a bridge that is not an SFU bridge whose GEM ports
 * hold @gem, or NULL.
 */
static const struct model_bridge_port *
veip_port_of_gem(const struct desired *des, const struct model_gem *gem)
{
	unsigned int i, j, n;

	for (i = 0; i < des->n_bridges; i++) {
		const struct model_bridge *bridge = &des->bridges[i];

		for (j = 0; !bridge->sfu && j < bridge->n_ports; j++) {
			const struct model_bridge_port *port =
				&bridge->ports[j];

			for (n = 0; n < port->n_gems; n++) {
				if (port->gem_ids[n] == gem->gem_id)
					return port;
			}
		}
	}
	return NULL;
}

/**
 * gem_mac_of - the MAC filters of the bridge port of a GEM port
 * @des: the desired state
 * @gem: the GEM port
 *
 * Return: the MAC filters of its port on the VEIP path, or NULL when the
 * port has none.
 */
static const struct model_mac_filter *gem_mac_of(const struct desired *des,
						 const struct model_gem *gem)
{
	const struct model_bridge_port *port = veip_port_of_gem(des, gem);

	return port && mac_filter_present(&port->mac) ? &port->mac : NULL;
}

/**
 * gem_mac_chain - the chain of the MAC filters of a GEM port
 * @des: the desired state
 * @gem: the GEM port, whose port has MAC filters
 *
 * The GEM ports with MAC filters take the chains from TC_CHAIN_MAC_BASE
 * in the order of the GEM ports of @des.
 *
 * Return: the chain, or TC_CHAIN_NONE when no chain is left.
 */
static uint8_t gem_mac_chain(const struct desired *des,
			     const struct model_gem *gem)
{
	unsigned int i, rank = 0;

	for (i = 0; &des->gems[i] != gem; i++)
		rank += des->gems[i].state == GEM_STATE_LIVE &&
			gem_mac_of(des, &des->gems[i]);
	if (rank >= TC_CHAIN_SCOPE_BASE - TC_CHAIN_MAC_BASE)
		return TC_CHAIN_NONE;
	return TC_CHAIN_MAC_BASE + rank;
}

/**
 * gem_chain_fill - the one filter of the chain of a GEM port
 * @tf: the filter
 * @gem: the GEM port
 * @dir: OA_EGRESS or OA_INGRESS
 * @next_chain: where the frames go next
 *
 * Upstream the filter holds the policer and, for a GEM port that a network
 * device of its own sends, the redirect to that device instead of the next
 * chain. Downstream it holds the policer.
 */
static void gem_chain_fill(struct oa_filter *tf, const struct model_gem *gem,
			   uint8_t dir, uint8_t next_chain)
{
	const char *dev = gem_redirect_dev(gem);

	tf->control = OA_CTL_GOTO_CHAIN;
	tf->goto_chain = next_chain;
	if (dir == OA_INGRESS) {
		tf->police_set = true;
		tf->police = gem->police_ds;
		return;
	}
	tf->police_set = gem->police_us_set;
	tf->police = gem->police_us;
	if (!dev)
		return;
	tf->control = OA_CTL_PASS;
	tf->mirred = OA_MIRRED_EGRESS_REDIRECT;
	snprintf(tf->mirred_dev, sizeof(tf->mirred_dev), "%s", dev);
}

/**
 * gem_chains_compile - one chain per GEM port with its policer
 * @out: the filters
 * @des: the desired state
 * @dir: OA_EGRESS for the upstream policer and device, OA_INGRESS for the
 *	 downstream policer
 * @dev: with OA_INGRESS, the network device that receives the GEM ports to
 *	 take, or NULL for the PON data interface
 * @next_chain: where the frames go next
 *
 * ITU-T G.988 clause 9.2.3 gives each GEM port one traffic descriptor per
 * direction. The steering rules of a GEM port all lead to its chain, whose
 * one filter holds the policer, so the frames of every rule share one
 * token bucket. See gem_chain_fill().
 */
static void gem_chains_compile(struct tc_filters *out,
			       const struct desired *des, uint8_t dir,
			       const char *dev, uint8_t next_chain)
{
	unsigned int i;

	for (i = 0; i < des->n_gems; i++) {
		const struct model_gem *gem = &des->gems[i];
		struct oa_filter *tf;

		if (gem->state != GEM_STATE_LIVE ||
		    !model_gem_mapped(des, gem->gem_id))
			continue;
		if (dir == OA_EGRESS ? !gem_chained(gem) :
		    !gem->police_ds_set || !gem_on_dev(gem, dev))
			continue;
		tf = filter_new(out, dir, gem_chain(des, gem),
				TC_PRIO_CATCH_ALL);
		if (!tf)
			return;
		gem_chain_fill(tf, gem, dir, next_chain);
	}
}

/**
 * veip_rate_of - the dot1 rate limiter of the VEIP bridge
 * @des: the desired state
 *
 * Return: the limiter of the only VEIP bridge (see model_veip_bridge())
 * when it limits a rate, or NULL.
 */
static const struct model_rate_limit *veip_rate_of(const struct desired *des)
{
	const struct model_bridge *bridge = model_veip_bridge(des);

	return bridge && rate_active(&bridge->rate) ? &bridge->rate : NULL;
}

/**
 * gem_upstream_chain - the chain the upstream frames of a GEM port go to
 * @des: the desired state
 * @gem: the GEM port, or NULL
 *
 * Return: the chain of the MAC filters of its bridge port when it has
 * some, else the chain of the GEM port (see gem_chained()), or
 * TC_CHAIN_NONE when the GEM port needs neither.
 */
static uint8_t gem_upstream_chain(const struct desired *des,
				  const struct model_gem *gem)
{
	if (!gem)
		return TC_CHAIN_NONE;
	if (gem_mac_of(des, gem) && gem_mac_chain(des, gem) != TC_CHAIN_NONE)
		return gem_mac_chain(des, gem);
	return gem_chained(gem) ? gem_chain(des, gem) : TC_CHAIN_NONE;
}

/**
 * gem_macs_compile - the MAC filters of the GEM ports on the VEIP path
 * @out: the filters
 * @des: the desired state
 * @next_chain: where a passed frame of a GEM port without a chain of its
 *		own goes
 *
 * The frames that leave a VEIP bridge through a GEM or mapper port pass
 * the MAC filters of that port (see mac_filter_compile()), then the chain
 * of their GEM port. A GEM port beyond the chains left is counted in the
 * dropped of @out and goes without its MAC filters.
 */
static void gem_macs_compile(struct tc_filters *out, const struct desired *des,
			     uint8_t next_chain)
{
	unsigned int i;

	for (i = 0; i < des->n_gems; i++) {
		const struct model_gem *gem = &des->gems[i];
		const struct model_mac_filter *mac = gem_mac_of(des, gem);
		uint8_t chain;

		if (gem->state != GEM_STATE_LIVE || !mac ||
		    !model_gem_mapped(des, gem->gem_id))
			continue;
		chain = gem_mac_chain(des, gem);
		if (chain == TC_CHAIN_NONE) {
			out->dropped++;
			continue;
		}
		mac_filter_compile(out, OA_EGRESS, chain, mac,
				   gem_chained(gem) ? gem_chain(des, gem) :
						      next_chain);
	}
}

/**
 * map_steer_compile - the filters of one steering rule in the chain of its
 * scope
 * @out: the filters
 * @des: the desired state
 * @map: the steering rule
 * @gem: its GEM port, or NULL for a rule that leads to another scope
 * @prio: the priority of the filters
 * @next: the chain after the chains of the GEM ports
 *
 * Each filter of a rule that names a GEM port gives the frame the priority
 * of map_priority() and sends it to the chain of its GEM port (see
 * gem_upstream_chain()), or to @next when the GEM port has no chain. Each
 * filter of a rule that leads to another scope sends the frame to the
 * chain of scope_entry_chain().
 */
static void map_steer_compile(struct tc_filters *out,
			      const struct desired *des,
			      const struct model_map *map,
			      const struct model_gem *gem, uint16_t prio,
			      uint8_t next)
{
	uint8_t target = gem_upstream_chain(des, gem);
	unsigned int variant;

	if (!gem)
		target = scope_entry_chain(des, model_map_scope(map));
	if (target == TC_CHAIN_NONE)
		target = next;
	for (variant = 0; variant < map_variants(map); variant++) {
		struct oa_filter *tf = filter_new(out, OA_EGRESS,
						  scope_chain(map->scope),
						  prio);

		if (!tf)
			return;
		match_from_map(&tf->match, map, variant);
		if (gem)
			tf->priority = map_priority(des, map, gem);
		tf->control = target == TC_CHAIN_NONE ? OA_CTL_PASS :
							OA_CTL_GOTO_CHAIN;
		tf->goto_chain = target;
	}
}

static void scope_rules_compile(struct tc_filters *out,
				const struct desired *des, uint8_t scope,
				uint8_t next)
{
	uint16_t prio = drops_compile(out, des, scope, TC_PRIO_RULES);
	unsigned int i;

	for (i = 0; i < des->n_maps; i++) {
		const struct model_map *map = &des->maps[i];
		const struct model_gem *gem = model_gem_find(des, map->gem_id);

		if (map->scope != scope ||
		    (!gem && model_map_scope(map) == MODEL_SCOPE_NONE))
			continue;
		map_steer_compile(out, des, map, gem, prio++, next);
	}
}

/**
 * queue_compile - chain 2 of the PON data interface
 * @out: the filters
 * @des: the desired state
 *
 * The flood mirrors, the upstream discards, then per steering rule of
 * MODEL_SCOPE_ROOT the filters of map_steer_compile(), through the MAC
 * filters of its bridge port where it has some (see gem_macs_compile());
 * then the same for every further scope in its own chain, which drops what
 * no rule of the scope takes. A GEM port whose frames
 * a network device of its own sends leaves from its chain (see
 * gem_chain_fill()). The other frames go on to the dot1 rate limiter of the
 * VEIP bridge in TC_CHAIN_RATE (see rate_compile()) when it has one, then
 * to the control frames of TC_CHAIN_CONTROL when the model holds a
 * steering rule. A frame that no steering rule takes is dropped while the
 * model holds one, as the mapper of the data interface would otherwise
 * send it by its P-bit alone.
 */
static void queue_compile(struct tc_filters *out, const struct desired *des)
{
	const struct model_rate_limit *rate = veip_rate_of(des);
	uint8_t control = des->n_maps ? TC_CHAIN_CONTROL : TC_CHAIN_NONE;
	uint8_t next = rate ? TC_CHAIN_RATE : control;
	uint8_t verdict = next == TC_CHAIN_NONE ? OA_CTL_PASS :
						  OA_CTL_GOTO_CHAIN;
	uint8_t scope;

	flood_compile(out, des);
	scope_rules_compile(out, des, MODEL_SCOPE_ROOT, next);
	catch_all(out, OA_EGRESS, TC_CHAIN_QUEUE,
		  des->n_maps ? OA_CTL_DROP : verdict, next);
	gem_macs_compile(out, des, next);
	gem_chains_compile(out, des, OA_EGRESS, NULL, next);
	if (rate)
		rate_compile(out, OA_EGRESS, TC_CHAIN_RATE, rate, control);
	for (scope = MODEL_SCOPE_ROOT + 1; scope < des->n_scopes; scope++) {
		scope_rules_compile(out, des, scope, next);
		catch_all(out, OA_EGRESS, scope_chain(scope), OA_CTL_DROP, 0);
	}
}

/**
 * downstream_police_compile - the downstream policers of a device
 * @out: the filters
 * @des: the desired state
 * @dev: the gem-mapper or GEM network device, or NULL for the PON data
 *	 interface
 *
 * Ingress chain 0 sends the frames of each steering rule whose GEM port
 * @dev receives and has a downstream policer to the chain of that GEM
 * port (see gem_chains_compile()); every frame then goes on to the inverse
 * ANI-side rules of TC_CHAIN_DS_ANI.
 */
static void downstream_police_compile(struct tc_filters *out,
				      const struct desired *des,
				      const char *dev)
{
	unsigned int i, variant;
	uint16_t prio = TC_PRIO_LOCK + 1;

	for (i = 0; i < des->n_maps; i++) {
		const struct model_map *map = &des->maps[i];
		const struct model_gem *gem = model_gem_find(des, map->gem_id);

		if (!gem || !gem->police_ds_set || !gem_on_dev(gem, dev))
			continue;
		for (variant = 0; variant < map_variants(map); variant++) {
			struct oa_filter *tf =
				filter_new(out, OA_INGRESS, TC_CHAIN_DS_POLICE,
					   prio);

			if (!tf)
				return;
			match_from_map(&tf->match, map, variant);
			tf->control = OA_CTL_GOTO_CHAIN;
			tf->goto_chain = gem_chain(des, gem);
		}
		prio++;
	}
	catch_all(out, OA_INGRESS, TC_CHAIN_DS_POLICE, OA_CTL_GOTO_CHAIN,
		  TC_CHAIN_DS_ANI);
	gem_chains_compile(out, des, OA_INGRESS, dev, TC_CHAIN_DS_ANI);
}

/**
 * control_rule_compile - the filter of one step of the classifier
 * @out: the filters
 * @rule: the step
 */
static void control_rule_compile(struct tc_filters *out,
				 const struct control_rule *rule)
{
	struct oa_filter *tf = filter_new(out, OA_EGRESS, rule->chain,
					  TC_PRIO_CONTROL + rule->step);

	if (!tf)
		return;
	tf->match.eth_type = rule->eth_type;
	tf->match.ppp_proto = rule->ppp_proto;
	tf->match.ip_proto = rule->ip_proto;
	tf->match.src_port = rule->src_port;
	tf->match.dst_port = rule->dst_port;
	tf->match.tcp_flags_clear = rule->tcp_flags_clear;
	if (rule->icmp_type)
		tf->match.icmp_type = rule->icmp_type;
	if (rule->next_chain) {
		tf->control = OA_CTL_GOTO_CHAIN;
		tf->goto_chain = rule->next_chain;
		return;
	}
	if (!rule->data)
		tf->priority = TC_CONTROL_PRIORITY;
}

/**
 * control_depth_compile - let the frames of one tag depth be control frames
 * @out: the filters
 * @vlans: the number of tags
 *
 * The first filter leads the frames to TC_CHAIN_CONTROL_TYPE. The second
 * queues DNS over IPv6 whose Ethertype behind the tags is IPv6.
 */
static void control_depth_compile(struct tc_filters *out, int vlans)
{
	struct oa_filter *tf = filter_new(out, OA_EGRESS, TC_CHAIN_CONTROL,
					  TC_PRIO_CONTROL + 1);

	if (!tf)
		return;
	tf->match.vlans = vlans;
	tf->control = OA_CTL_GOTO_CHAIN;
	tf->goto_chain = TC_CHAIN_CONTROL_TYPE;

	tf = filter_new(out, OA_EGRESS, TC_CHAIN_CONTROL_DNS6, TC_PRIO_CONTROL);
	if (!tf)
		return;
	tf->match.vlans = vlans;
	tf->match.eth_type = ETH_TYPE_IPV6;
	tf->priority = TC_CONTROL_PRIORITY;
}

/**
 * control_compile - queue the control frames ahead of the data
 * @out: the filters
 * @des: the desired state
 *
 * When the model holds a steering rule, each control frame with up to
 * TC_CONTROL_VLANS_MAX tags takes queue TC_CONTROL_PRIORITY; every other
 * frame keeps its queue. The frames reach TC_CHAIN_CONTROL after the
 * policer of their GEM port, so a control frame counts against the traffic
 * descriptor of its GEM port as the data does. The skb priority of an
 * untagged frame is also its P-bit for the mapper of the data interface, so
 * untagged control frames keep their priority unless that mapper sends
 * every P-bit to one GEM port.
 *
 * The flower classifier dissects a frame and looks it up once per set of
 * keys, until a filter matches. So the first filters of TC_CHAIN_CONTROL
 * pass the TCP segments with FIN, SYN and RST clear, at any number of tags
 * and in a PPPoE session. TC_CHAIN_CONTROL_TYPE reads the Ethertype and the
 * IP protocol, where every TCP segment left is a control frame.
 * TC_CHAIN_CONTROL_UDP reads the ports. A frame that meets no filter in
 * these two chains passes with its queue.
 */
static void control_compile(struct tc_filters *out, const struct desired *des)
{
	unsigned int i;
	int vlans;

	if (!des->n_maps)
		return;
	for (i = 0; i < ARRAY_SIZE(control_rules); i++)
		control_rule_compile(out, &control_rules[i]);
	vlans = mapdev_uniform(&des->veip_mapper) ? 0 : 1;
	for (; vlans <= TC_CONTROL_VLANS_MAX; vlans++)
		control_depth_compile(out, vlans);
	catch_all(out, OA_EGRESS, TC_CHAIN_CONTROL, OA_CTL_PASS, 0);
}

/**
 * hash_bytes - add bytes to an FNV-1a hash
 * @hash: the hash so far
 * @data: the bytes
 * @len: the number of bytes
 *
 * Return: the new hash.
 */
static uint32_t hash_bytes(uint32_t hash, const void *data, size_t len)
{
	const uint8_t *byte = data;
	size_t i;

	for (i = 0; i < len; i++)
		hash = (hash ^ byte[i]) * FNV_PRIME;
	return hash;
}

/**
 * hash_value - add the value of one field to an FNV-1a hash
 * @hash: the hash so far
 * @value: the value; a negative one in two's complement
 *
 * The value goes in as four bytes, the most significant first, whatever
 * the byte order and the layout of the host.
 *
 * Return: the new hash.
 */
static uint32_t hash_value(uint32_t hash, uint32_t value)
{
	const uint8_t bytes[] = {
		value >> 24, value >> 16, value >> 8, value
	};

	return hash_bytes(hash, bytes, sizeof(bytes));
}

static uint32_t hash_device(uint32_t hash, const char *name)
{
	unsigned int ifindex = name[0] ? if_nametoindex(name) : 0;

	hash = hash_bytes(hash, name, strnlen(name, IFNAMSIZ));
	return ifindex ? hash_value(hash, ifindex) : hash;
}

/**
 * hash_match - add the keys of a filter to an FNV-1a hash
 * @hash: the hash so far
 * @match: the keys
 *
 * Return: the new hash.
 */
static uint32_t hash_match(uint32_t hash, const struct oa_match *match)
{
	static const uint8_t any[OA_IP_LEN];
	const uint32_t keys[] = {
		(uint32_t)match->vlans, (uint32_t)match->tagged,
		(uint32_t)match->outer_vid, (uint32_t)match->outer_pbit,
		match->outer_tpid, (uint32_t)match->inner_vid,
		(uint32_t)match->inner_pbit, match->inner_tpid,
		match->eth_type, match->ppp_proto, (uint32_t)match->dscp,
		match->dscp_mask, match->ip_proto, match->src_port,
		match->dst_port, match->tcp_flags, match->tcp_flags_clear,
		(uint32_t)match->icmp_type,
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(keys); i++)
		hash = hash_value(hash, keys[i]);
	hash = hash_bytes(hash, match->dst, sizeof(match->dst));
	hash = hash_bytes(hash, match->dst_mask, sizeof(match->dst_mask));
	hash = hash_bytes(hash, match->src, sizeof(match->src));
	hash = hash_bytes(hash, match->src_mask, sizeof(match->src_mask));
	if (memcmp(match->ip_dst_mask, any, sizeof(any))) {
		hash = hash_bytes(hash, match->ip_dst, sizeof(match->ip_dst));
		hash = hash_bytes(hash, match->ip_dst_mask,
				  sizeof(match->ip_dst_mask));
	}
	if (memcmp(match->ip_src_mask, any, sizeof(any))) {
		hash = hash_bytes(hash, match->ip_src, sizeof(match->ip_src));
		hash = hash_bytes(hash, match->ip_src_mask,
				  sizeof(match->ip_src_mask));
	}
	return hash_device(hash, match->indev);
}

/**
 * hash_actions - add the actions of a filter to an FNV-1a hash
 * @hash: the hash so far
 * @tf: the filter
 *
 * Return: the new hash.
 */
static uint32_t hash_actions(uint32_t hash, const struct oa_filter *tf)
{
	const uint32_t actions[] = {
		(uint32_t)tf->priority, tf->police_set, tf->police.cir,
		tf->police.pir, tf->police.cbs, tf->police.pbs, tf->police.pps,
		tf->police.share, tf->mirred, tf->control, tf->goto_chain,
	};
	unsigned int i;

	hash = hash_value(hash, tf->n_vlan_ops);
	for (i = 0; i < tf->n_vlan_ops; i++) {
		hash = hash_value(hash, tf->vlan_ops[i].kind);
		hash = hash_value(hash, tf->vlan_ops[i].vid);
		hash = hash_value(hash, (uint32_t)tf->vlan_ops[i].pbit);
		hash = hash_value(hash, tf->vlan_ops[i].tpid);
	}
	for (i = 0; i < ARRAY_SIZE(actions); i++)
		hash = hash_value(hash, actions[i]);
	return hash_device(hash, tf->mirred_dev);
}

/**
 * tcrules_handle - the identifier a filter is installed under
 * @tf: the filter
 * @index: its position, 1-based
 *
 * The low half holds 15 bits of a hash over every field the filter
 * installs: the match, the VLAN actions, the skb priority, the policer,
 * the mirror or redirect, the verdict and its chain. A changed rule at the
 * same position gets a new identifier, so the old one is seen as stale;
 * two contents share an identifier once in 32768. The hash takes the value
 * of each field, so it does not depend on the byte order or the padding of
 * the host. The kernel keeps the interface index of a device that the match
 * or the mirror names, so the hash takes that too.
 *
 * Return: the handle, never 0.
 */
static uint32_t tcrules_handle(const struct oa_filter *tf, unsigned int index)
{
	uint32_t hash = FNV_OFFSET;

	hash = hash_match(hash, &tf->match);
	hash = hash_actions(hash, tf);
	hash ^= hash >> 16;
	return ((index & 0x7fff) << 16) | (hash & 0xfffe) | 1;
}

/**
 * tcrules_filter_same - whether two filters install the same rule
 * @existing: one
 * @requested: the other
 *
 * Return: true when direction, chain, priority and handle agree.
 */
bool tcrules_filter_same(const struct oa_filter *existing,
			 const struct oa_filter *requested)
{
	return existing->dir == requested->dir &&
	       existing->chain == requested->chain &&
	       existing->prio == requested->prio &&
	       existing->handle == requested->handle;
}

/**
 * tcrules_priomap - the priority to band table of a scheduler
 * @sched: the scheduler
 * @priomap: 16 entries, one per skb priority
 *
 * The conduit serves the strict bands above the weighted ones and reads
 * the hardware queue from the skb priority: priority p below the
 * weighted count is weighted band nstrict + p, above it strict band
 * 7 - p (airoha_qdma_set_tx_ets_sched()).
 */
void tcrules_priomap(const struct model_sched *sched, uint8_t *priomap)
{
	unsigned int prio, nwrr = MODEL_QUEUES - sched->nstrict;

	for (prio = 0; prio < 16; prio++) {
		unsigned int queue = prio % MODEL_QUEUES;

		priomap[prio] = queue < nwrr ? sched->nstrict + queue :
					       MODEL_QUEUES - 1 - queue;
	}
}

/**
 * tcrules_ets - a scheduler as the kernel call takes it
 * @sched: the scheduler
 * @ets: the ets parameters, overwritten
 *
 * A weight of ITU-T G.988 clause 9.2.10 (1 to 255) becomes a quantum of
 * that many full frames, TC_ETS_QUANTUM_PER_WEIGHT bytes each: sch_ets
 * adds one quantum per round, so a quantum of a few bytes would take a
 * round per byte of a frame. The offload takes the ratio of the quanta,
 * which the scaling keeps.
 */
void tcrules_ets(const struct model_sched *sched, struct oa_ets *ets)
{
	unsigned int i;

	memset(ets, 0, sizeof(*ets));
	ets->tcont_index = sched->tcont_index;
	ets->nstrict = sched->nstrict;
	for (i = 0; i < MODEL_QUEUES; i++)
		ets->quanta[i] = sched->quanta[i] * TC_ETS_QUANTUM_PER_WEIGHT;
	tcrules_priomap(sched, ets->priomap);
}

/**
 * tcrules_handles_set - give every filter of a set its handle
 * @out: the filters
 *
 * The handle of a filter that names a device changes when another device has
 * the name.
 */
void tcrules_handles_set(struct tc_filters *out)
{
	unsigned int i;

	for (i = 0; i < out->n; i++)
		out->f[i].handle = tcrules_handle(&out->f[i], i + 1);
}

/**
 * port_of_kind - the first bridge port of a kind
 * @bridge: the bridge
 * @kind: the kind, a PORT_ value
 *
 * Return: the port, or NULL.
 */
static const struct model_bridge_port *
port_of_kind(const struct model_bridge *bridge, uint8_t kind)
{
	unsigned int i;

	for (i = 0; i < bridge->n_ports; i++) {
		if (bridge->ports[i].kind == kind)
			return &bridge->ports[i];
	}
	return NULL;
}

static const struct model_bridge_port *veip_port_get(const struct desired *des)
{
	const struct model_bridge *bridge = model_veip_bridge(des);

	return bridge ? port_of_kind(bridge, PORT_VEIP) : NULL;
}

/**
 * veip_mac_of - the MAC filters of the VEIP bridge port
 * @des: the desired state
 *
 * Return: the MAC filters of the VEIP port of the only VEIP bridge (see
 * model_veip_bridge()) when it has some, or NULL.
 */
static const struct model_mac_filter *veip_mac_of(const struct desired *des)
{
	const struct model_bridge_port *port = veip_port_get(des);

	return port && mac_filter_present(&port->mac) ? &port->mac : NULL;
}

/**
 * tcrules_lock_compile - the drop filters of a lock
 * @out: the filters, overwritten
 *
 * The first chain of each direction drops every frame.
 */
void tcrules_lock_compile(struct tc_filters *out)
{
	memset(out, 0, sizeof(*out));
	every_frame(out, OA_EGRESS, TC_CHAIN_UNI, TC_PRIO_LOCK, OA_CTL_DROP, 0);
	every_frame(out, OA_INGRESS, TC_CHAIN_DS_POLICE, TC_PRIO_LOCK,
		    OA_CTL_DROP, 0);
	tcrules_handles_set(out);
}

/**
 * direction_keep - remove the filters of the other direction
 * @out: the filters
 * @start: the first filter to look at
 * @dir: OA_EGRESS or OA_INGRESS, the direction to keep
 */
static void direction_keep(struct tc_filters *out, unsigned int start,
			   uint8_t dir)
{
	unsigned int i, n = start;

	for (i = start; i < out->n; i++) {
		if (out->f[i].dir == dir)
			out->f[n++] = out->f[i];
	}
	out->n = n;
}

static void vlan_discard_clear(struct model_vlan *vlan)
{
	switch (vlan->downstream_mode) {
	case EVTOCD_DS_VID_PBIT_DISCARD:
		vlan->downstream_mode = EVTOCD_DS_VID_PBIT;
		break;
	case EVTOCD_DS_VID_DISCARD:
		vlan->downstream_mode = EVTOCD_DS_VID;
		break;
	case EVTOCD_DS_PBIT_DISCARD:
		vlan->downstream_mode = EVTOCD_DS_PBIT;
		break;
	case EVTOCD_DS_DISCARD:
		vlan->downstream_mode = EVTOCD_DS_FORWARD;
		break;
	default:
		break;
	}
}

static bool scope_vlan_compile(struct tc_filters *out,
			       const struct desired *des, uint8_t scope,
			       uint8_t ds_next)
{
	const struct model_scope *sc = &des->scopes[scope];
	const struct model_bridge_port *port =
		&des->bridges[sc->bridge].ports[sc->port];
	struct model_vlan vlan = port->vlan;
	unsigned int start = out->n;

	if (model_pon_shared(des))
		vlan_discard_clear(&vlan);
	vlan_compile(out, &vlan, scope_entry_chain(des, scope),
		     scope_chain(scope), TC_CHAIN_DS_ANI, ds_next);
	if (port->place == PORT_PLACE_PON)
		return true;
	direction_keep(out, start, OA_EGRESS);
	return false;
}

static void scope_vlans_compile(struct tc_filters *out,
				const struct desired *des, uint8_t ds_next)
{
	const struct model_vlan *mcast = model_veip_mcast_vlan(des);
	unsigned int start;
	struct model_vlan vlan;
	bool inverse = false;
	uint8_t scope;

	for (scope = MODEL_SCOPE_ROOT + 1; scope < des->n_scopes; scope++) {
		if (des->scopes[scope].tagging)
			inverse |= scope_vlan_compile(out, des, scope, ds_next);
	}
	if (inverse)
		return;
	if (!mcast) {
		catch_all(out, OA_INGRESS, TC_CHAIN_DS_ANI, OA_CTL_GOTO_CHAIN,
			  ds_next);
		return;
	}
	vlan = *mcast;
	vlan_discard_clear(&vlan);
	start = out->n;
	vlan_compile(out, &vlan, TC_CHAIN_ANI, TC_CHAIN_QUEUE, TC_CHAIN_DS_ANI,
		     ds_next);
	direction_keep(out, start, OA_INGRESS);
}

static void veip_reports_compile(struct tc_filters *out,
				 const struct desired *des, uint8_t next_chain);

/**
 * tcrules_compile - the tc filters of the desired state
 * @des: the desired state
 * @out: the filters, overwritten
 *
 * Egress of the PON data interface: chain 0 holds the UNI-side tagging
 * rules; chain 1 leads on to chain 2 with the upstream discards and the
 * steering rules, each of which sets the queue and leads to the chain of
 * its GEM port with its policer or its device (TC_CHAIN_GEM_BASE on), and
 * drops what no rule takes (see queue_compile()). The frames of an
 * ANI-side port with a tagging operation pass that operation and the
 * steering rules of its scope in two chains from TC_CHAIN_SCOPE_BASE on
 * (see scope_vlans_compile()). Then TC_CHAIN_CONTROL puts
 * the control frames into queue TC_CONTROL_PRIORITY. Ingress: chain 0
 * leads the frames of a GEM port with a downstream policer through the
 * chain of that GEM port; TC_CHAIN_DS_ANI holds the inverse ANI-side
 * rules; TC_CHAIN_DS_PORT admits what the VLAN tagging filter of an
 * ANI-side port admits into its bridge, while one of them filters; chain 1
 * holds the inverse UNI-side rules. When the VEIP bridge port has
 * a VLAN tagging filter (ITU-T G.988 clause 9.3.11), chain 3 applies it in
 * both directions between the UNI side and the ANI side; MAC filters of
 * the VEIP port (clauses 9.3.6 and 9.3.7) check the downstream frames
 * after it in ingress TC_CHAIN_PORT_MAC. The traffic descriptors of the
 * VEIP port (clause 9.3.4) police in egress chain 1 and in ingress
 * TC_CHAIN_PORT_POLICE. While the VEIP service is locked,
 * the first chain of each direction drops every frame.
 */
void tcrules_compile(const struct desired *des, struct tc_filters *out)
{
	const struct model_vlan_filter *veip = model_veip_filter(des);
	const struct model_mac_filter *veip_mac = veip_mac_of(des);
	const struct model_bridge_port *port = veip_port_get(des);
	uint8_t uni_next = veip ? TC_CHAIN_VEIP : TC_CHAIN_ANI;
	uint8_t uni_ds = veip_mac ? TC_CHAIN_PORT_MAC : TC_CHAIN_DS_UNI;
	uint8_t port_ds_next = veip ? TC_CHAIN_VEIP : uni_ds;
	uint8_t ani_ds_next;

	memset(out, 0, sizeof(*out));
	if (des->veip_locked) {
		tcrules_lock_compile(out);
		return;
	}
	if (!veip && filters_union_compile(out, des, TC_CHAIN_VEIP,
					   model_veip_port_next, uni_ds))
		port_ds_next = TC_CHAIN_VEIP;
	ani_ds_next = port_ds_next;
	vlan_compile(out, &des->uni_vlan, TC_CHAIN_UNI, uni_next,
		     TC_CHAIN_DS_UNI, TC_CHAIN_NONE);
	if (port && port->police_in_set)
		port_police(out, OA_EGRESS, TC_CHAIN_ANI, &port->police_in,
			    OA_CTL_GOTO_CHAIN, TC_CHAIN_QUEUE);
	else
		catch_all(out, OA_EGRESS, TC_CHAIN_ANI, OA_CTL_GOTO_CHAIN,
			  TC_CHAIN_QUEUE);
	if (filters_union_compile(out, des, TC_CHAIN_DS_PORT,
				  model_veip_ani_port_next, port_ds_next))
		ani_ds_next = TC_CHAIN_DS_PORT;
	scope_vlans_compile(out, des, ani_ds_next);
	if (veip) {
		vlan_filter_compile(out, OA_EGRESS, TC_CHAIN_VEIP,
				    FILTER_INTO_BRIDGE, veip, TC_CHAIN_ANI);
		vlan_filter_compile(out, OA_INGRESS, TC_CHAIN_VEIP,
				    FILTER_OUT_OF_BRIDGE, veip, uni_ds);
	}
	if (veip_mac)
		mac_filter_compile(out, OA_INGRESS, TC_CHAIN_PORT_MAC, veip_mac,
				   TC_CHAIN_DS_UNI);
	queue_compile(out, des);
	downstream_police_compile(out, des, NULL);
	if (port)
		port_police_last(out, OA_INGRESS, TC_CHAIN_PORT_POLICE,
				 port->police_out_set, &port->police_out);
	control_compile(out, des);
	if (des->mcast_report_ready)
		veip_reports_compile(out, des, uni_next);
	tcrules_handles_set(out);
}

/**
 * directions_swap - turn a set of filters round
 * @out: the filters
 *
 * Each egress filter becomes an ingress filter and each ingress filter an
 * egress filter.
 */
static void directions_swap(struct tc_filters *out)
{
	unsigned int i;

	for (i = 0; i < out->n; i++)
		out->f[i].dir =
			out->f[i].dir == OA_EGRESS ? OA_INGRESS : OA_EGRESS;
}

static bool mcast_us_active(const struct model_mcast_port *mcast)
{
	return mcast->us_control != MCAST_US_PASS || mcast->us_rate;
}

static void mcast_us_tag_compile(struct tc_filters *out,
				 const struct model_mcast_port *mcast)
{
	uint16_t vid = mcast->us_tci & 0xfff;
	uint8_t pbit = mcast->us_tci >> 13;
	bool replace = mcast->us_control != MCAST_US_ADD;
	struct oa_filter *tf;

	if (mcast->us_control == MCAST_US_PASS) {
		catch_all(out, OA_INGRESS, TC_CHAIN_MCAST_US, OA_CTL_GOTO_CHAIN,
			  TC_CHAIN_STEP3);
		return;
	}
	tf = filter_new(out, OA_INGRESS, TC_CHAIN_MCAST_US, TC_PRIO_MCAST + 1);
	if (!tf)
		return;
	if (replace)
		tf->match.vlans = 0;
	vlan_op_add(tf, OA_VLAN_PUSH, vid, pbit, ETH_TYPE_8021Q);
	tf->control = OA_CTL_GOTO_CHAIN;
	tf->goto_chain = TC_CHAIN_STEP2;
	if (!replace)
		return;
	tf = filter_new(out, OA_INGRESS, TC_CHAIN_MCAST_US, TC_PRIO_CATCH_ALL);
	if (!tf)
		return;
	vlan_op_add(tf, OA_VLAN_MODIFY, vid,
		    mcast->us_control == MCAST_US_REPLACE ? pbit : FIELD_ANY,
		    ETH_TYPE_8021Q);
	tf->control = OA_CTL_GOTO_CHAIN;
	tf->goto_chain = TC_CHAIN_STEP2;
}

static void mcast_us_compile(struct tc_filters *out,
			     const struct model_mcast_port *mcast)
{
	struct oa_filter *tf;

	if (mcast->us_rate) {
		tf = filter_new(out, OA_INGRESS, TC_CHAIN_MCAST_US,
				TC_PRIO_MCAST);
		if (!tf)
			return;
		tf->police_set = true;
		tf->police.pps = mcast->us_rate;
		tf->control = OA_CTL_CONTINUE;
	}
	mcast_us_tag_compile(out, mcast);
}

/**
 * mcast_upstream_compile - the upstream IGMP and MLD frames of a port
 * @out: the filters
 * @mcast: the multicast settings of the port, ITU-T G.988 clause 9.3.27
 *
 * Ingress chain 0 sends the IGMP and MLD frames, with any number of tags,
 * to TC_CHAIN_MCAST_US and every other frame to TC_CHAIN_STEP3 (see
 * port_side_compile()). TC_CHAIN_MCAST_US polices them by the upstream IGMP
 * rate in one filter, so that they share one token bucket, then applies the
 * upstream IGMP tag control. Clause 9.3.27 means MLD as well wherever it
 * says IGMP.
 */
static void mcast_upstream_compile(struct tc_filters *out,
				   const struct model_mcast_port *mcast)
{
	struct oa_filter *tf;
	unsigned int i;

	if (!mcast_us_active(mcast))
		return;
	mcast_us_compile(out, mcast);
	for (i = 0; i < ARRAY_SIZE(mcast_kinds); i++) {
		tf = filter_new(out, OA_INGRESS, TC_CHAIN_STEP1, TC_PRIO_MCAST);
		if (!tf)
			return;
		mcast_kind_match(&tf->match, &mcast_kinds[i]);
		tf->control = OA_CTL_GOTO_CHAIN;
		tf->goto_chain = TC_CHAIN_MCAST_US;
	}
	catch_all(out, OA_INGRESS, TC_CHAIN_STEP1, OA_CTL_GOTO_CHAIN,
		  TC_CHAIN_STEP3);
}

/**
 * mcast_mac_filter - an egress filter on a range of multicast addresses
 * @out: the filters
 * @mac: the range
 * @prio: the priority
 *
 * Return: the filter on egress chain 1, or NULL when @out is full.
 */
static struct oa_filter *mcast_mac_filter(struct tc_filters *out,
					  const struct mcast_mac *mac,
					  uint16_t prio)
{
	struct oa_filter *tf = filter_new(out, OA_EGRESS, TC_CHAIN_STEP2, prio);

	if (!tf)
		return NULL;
	memcpy(tf->match.dst, mac->addr, sizeof(tf->match.dst));
	memcpy(tf->match.dst_mask, mac->mask, sizeof(tf->match.dst_mask));
	return tf;
}

static void mcast_ds_tag_add(struct oa_filter *tf,
			     const struct model_mcast_port *mcast, int vlans)
{
	uint16_t vid = mcast->ds_tci & 0xfff;
	uint8_t pbit = mcast->ds_tci >> 13;

	if (mcast->ds_control == MCAST_DS_ADD)
		vlan_op_add(tf, OA_VLAN_PUSH, vid, pbit, ETH_TYPE_8021Q);
	else if (!vlans)
		return;
	else if (mcast->ds_control == MCAST_DS_STRIP)
		vlan_op_add(tf, OA_VLAN_POP, 0, FIELD_ANY, 0);
	else if (mcast->ds_control == MCAST_DS_REPLACE)
		vlan_op_add(tf, OA_VLAN_MODIFY, vid, pbit, ETH_TYPE_8021Q);
	else if (mcast->ds_control == MCAST_DS_REPLACE_VID)
		vlan_op_add(tf, OA_VLAN_MODIFY, vid, FIELD_ANY,
			    ETH_TYPE_8021Q);
}

/**
 * mcast_tagged_compile - the downstream tag control of tagged multicast
 * @out: the filters
 * @mcast: the multicast settings of the port, ITU-T G.988 clause 9.3.27
 * @mac: the range of multicast addresses
 * @prio: the priority
 *
 * Flower matches the number of tags exactly and then keys the outer tag
 * of any TPID, so frames of one tag and frames of two take one filter
 * each; both strip or replace the outer tag. A frame of more tags matches
 * neither.
 *
 * Return: false when @out is full.
 */
static bool mcast_tagged_compile(struct tc_filters *out,
				 const struct model_mcast_port *mcast,
				 const struct mcast_mac *mac, uint16_t prio)
{
	struct oa_filter *tf;
	int vlans;

	for (vlans = 1; vlans <= TC_VLANS_MAX; vlans++) {
		tf = mcast_mac_filter(out, mac, prio);
		if (!tf)
			return false;
		tf->match.vlans = vlans;
		mcast_ds_tag_add(tf, mcast, vlans);
	}
	return true;
}

/**
 * mcast_downstream_compile - the downstream multicast frames of a UNI port
 * @out: the filters
 * @mcast: the multicast settings of the port, ITU-T G.988 clause 9.3.27
 *
 * Per range of multicast addresses, a downstream IGMP and multicast tag
 * control that adds a tag adds it to every frame. The other controls
 * change the tag of a tagged frame (see mcast_tagged_compile()) and pass
 * the other frames.
 */
static void mcast_downstream_compile(struct tc_filters *out,
				     const struct model_mcast_port *mcast)
{
	uint16_t prio = TC_PRIO_MCAST;
	struct oa_filter *tf;
	unsigned int i;

	if (mcast->ds_control == MCAST_DS_PASS)
		return;
	for (i = 0; i < ARRAY_SIZE(mcast_macs); i++) {
		if (mcast->ds_control != MCAST_DS_ADD &&
		    !mcast_tagged_compile(out, mcast, &mcast_macs[i], prio++))
			return;
		tf = mcast_mac_filter(out, &mcast_macs[i], prio++);
		if (tf)
			mcast_ds_tag_add(tf, mcast, 0);
	}
}

/**
 * port_side_compile - the filters of a UNI-side port, upstream as egress
 * @out: the filters
 * @port: the bridge port
 * @rate: the dot1 rate limiter of the bridge
 *
 * Upstream the extended VLAN tagging operation of the port (ITU-T G.988
 * clause 9.3.13) tags the frame in chain 0, then the VLAN tagging filter
 * (clause 9.3.11) admits it into the bridge in chain 1. Downstream the
 * filter checks the frame that leaves the bridge in chain 0, the MAC
 * filters of the port (see mac_filter_compile()) in TC_CHAIN_PORT_MAC,
 * then the inverse rules untag it in chain 1. The dot1 rate limiter of the
 * bridge polices the upstream frames that the filter admits in
 * TC_CHAIN_RATE (see rate_compile()); the ports of one bridge share its
 * buckets. While a multicast operations profile changes the upstream IGMP
 * and MLD frames, chain 0 sorts them out (see mcast_upstream_compile()) and
 * the tagging operation is in TC_CHAIN_STEP3. The traffic descriptors of the
 * port (clause 9.3.4) police last in each direction, in
 * TC_CHAIN_PORT_POLICE.
 */
static void port_side_compile(struct tc_filters *out,
			      const struct model_bridge_port *port,
			      const struct model_rate_limit *rate)
{
	bool mac = mac_filter_present(&port->mac);
	bool limited = rate_active(rate);
	uint8_t tagging = mcast_us_active(&port->mcast) ? TC_CHAIN_STEP3 :
							  TC_CHAIN_STEP1;

	vlan_compile(out, &port->vlan, tagging, TC_CHAIN_STEP2, TC_CHAIN_STEP2,
		     TC_CHAIN_NONE);
	vlan_filter_compile(out, OA_EGRESS, TC_CHAIN_STEP2, FILTER_INTO_BRIDGE,
			    &port->filter,
			    limited ? TC_CHAIN_RATE : TC_CHAIN_NONE);
	if (limited)
		rate_compile(out, OA_EGRESS, TC_CHAIN_RATE, rate,
			     TC_CHAIN_NONE);
	vlan_filter_compile(out, OA_INGRESS, TC_CHAIN_STEP1,
			    FILTER_OUT_OF_BRIDGE, &port->filter,
			    mac ? TC_CHAIN_PORT_MAC : TC_CHAIN_STEP2);
	if (mac)
		mac_filter_compile(out, OA_INGRESS, TC_CHAIN_PORT_MAC,
				   &port->mac, TC_CHAIN_STEP2);
}

/**
 * uni_port_compile - the filters of a subscriber port of an SFU bridge
 * @out: the filters
 * @port: the bridge port
 * @rate: the dot1 rate limiter of the bridge
 *
 * The filters are built as for the PON side, upstream as egress (see
 * port_side_compile()), then turned round: on the subscriber device
 * upstream frames arrive at ingress.
 */
static void uni_port_compile(struct tc_filters *out,
			     const struct model_bridge_port *port,
			     const struct model_rate_limit *rate)
{
	port_side_compile(out, port, rate);
	directions_swap(out);
	mcast_upstream_compile(out, &port->mcast);
	mcast_downstream_compile(out, &port->mcast);
	port_police_last(out, OA_INGRESS, TC_CHAIN_PORT_POLICE,
			 port->police_in_set, &port->police_in);
	port_police_last(out, OA_EGRESS, TC_CHAIN_PORT_POLICE,
			 port->police_out_set, &port->police_out);
}

/**
 * gem_police_ds_compile - the downstream policer of a GEM network device
 * @out: the filters
 * @ds_chain: the ingress chain
 * @gem: the GEM port
 */
static void gem_police_ds_compile(struct tc_filters *out, uint8_t ds_chain,
				  const struct model_gem *gem)
{
	struct oa_filter *tf;

	if (!gem->police_ds_set)
		return;
	tf = filter_new(out, OA_INGRESS, ds_chain, TC_PRIO_CATCH_ALL);
	if (tf) {
		tf->police_set = true;
		tf->police = gem->police_ds;
	}
}

/**
 * gem_queue_compile - the queue and the policers of a GEM network device
 * @out: the filters
 * @chain: the egress chain
 * @ds_chain: the ingress chain
 * @gem: the GEM port
 */
static void gem_queue_compile(struct tc_filters *out, uint8_t chain,
			      uint8_t ds_chain, const struct model_gem *gem)
{
	struct oa_filter *tf =
		filter_new(out, OA_EGRESS, chain, TC_PRIO_CATCH_ALL);

	if (tf) {
		tf->priority = gem->hwq;
		tf->police_set = gem->police_us_set;
		tf->police = gem->police_us;
	}
	gem_police_ds_compile(out, ds_chain, gem);
}

/**
 * mapper_filter - one steering filter of an 802.1p mapper
 * @out: the filters
 * @des: the desired state
 * @self: the GEM port whose device stands for the mapper in the bridge
 * @chain: the egress chain
 * @prio: the priority
 * @target: the GEM port id, MODEL_MAP_DISCARD or MAPPER_GEM_NONE
 *
 * A frame for @self goes on to the chain after @chain, whose one filter
 * holds the queue and the upstream policer of @self; a frame for another
 * GEM port of the mapper is redirected to that GEM network device; a
 * discarded frame is dropped.
 *
 * Return: the filter, whose match the caller fills, or NULL when the
 * target has no device or the set is full.
 */
static struct oa_filter *mapper_filter(struct tc_filters *out,
				       const struct desired *des,
				       const struct model_gem *self,
				       uint8_t chain, uint16_t prio,
				       uint32_t target)
{
	const struct model_gem *dest = NULL;
	struct oa_filter *tf;

	if (target == MAPPER_GEM_NONE)
		return NULL;
	if (target != MODEL_MAP_DISCARD) {
		dest = model_gem_find(des, target);
		if (!dest || !dest->netdev)
			return NULL;
	}
	tf = filter_new(out, OA_EGRESS, chain, prio);
	if (!tf)
		return NULL;
	if (!dest) {
		tf->control = OA_CTL_DROP;
	} else if (dest == self) {
		tf->control = OA_CTL_GOTO_CHAIN;
		tf->goto_chain = chain + 1;
	} else {
		tf->mirred = OA_MIRRED_EGRESS_REDIRECT;
		snprintf(tf->mirred_dev, sizeof(tf->mirred_dev), "%s",
			 dest->ifname);
	}
	return tf;
}

/**
 * mapper_untagged_compile - the steering of untagged frames by a mapper
 * @out: the filters
 * @des: the desired state
 * @mapper: the mapper
 * @self: the GEM port whose device stands for the mapper in the bridge
 * @chain: the egress chain
 * @prio: the first priority to use
 *
 * ITU-T G.988 clause 9.3.10 unmarked frame option: with option 1 every
 * untagged frame takes the default P-bit; with option 0 its DSCP gives the
 * GEM port that model_mapper_dscp_gem() names. A frame without a DSCP
 * takes the P-bit that model_mapper_untagged_pbit() picks, at a later
 * priority.
 */
static void mapper_untagged_compile(struct tc_filters *out,
				    const struct desired *des,
				    const struct model_mapper *mapper,
				    const struct model_gem *self,
				    uint8_t chain, uint16_t prio)
{
	unsigned int best, dscp, variant;
	struct oa_filter *tf;

	if (mapper->unmarked == MAPPER_UNMARKED_DEFAULT_PBIT) {
		tf = mapper_filter(out, des, self, chain, prio,
				   mapper->gem_of_pbit[mapper->default_pbit]);
		if (tf)
			tf->match.vlans = 0;
		return;
	}
	if (!mapper->dscp_set)
		return;
	best = model_mapper_untagged_pbit(mapper);
	for (dscp = 0; dscp < 64; dscp++) {
		if (mapper->dscp_pbit[dscp] == best)
			continue;
		for (variant = 0; variant < ARRAY_SIZE(ip_variants);
		     variant++) {
			tf = mapper_filter(out, des, self, chain, prio,
					   model_mapper_dscp_gem(mapper, dscp));
			if (!tf)
				break;
			tf->match.vlans = 0;
			tf->match.eth_type = ip_variants[variant].eth_type;
			tf->match.ppp_proto = ip_variants[variant].ppp_proto;
			tf->match.dscp = dscp;
			tf->match.dscp_mask = 0x3f;
		}
	}
	if (best == 8)
		return;
	tf = mapper_filter(out, des, self, chain, prio + 1,
			   mapper->gem_of_pbit[best]);
	if (tf)
		tf->match.vlans = 0;
}

/**
 * mapper_compile - the steering of an 802.1p mapper on an SFU bridge
 * @out: the filters
 * @des: the desired state
 * @port: the bridge port of the mapper
 * @self: the GEM port whose device stands for the mapper in the bridge
 * @chain: the egress chain
 *
 * ITU-T G.988 clause 9.3.10: "This ME directs upstream traffic to the
 * designated GEM ports." A frame of one or two tags goes by its outer
 * P-bit, an untagged frame by the unmarked frame option. A P-bit whose
 * pointer is null discards its frames. A frame for a GEM port that is not
 * live is dropped; so is a frame of more tags.
 */
static void mapper_compile(struct tc_filters *out, const struct desired *des,
			   const struct model_bridge_port *port,
			   const struct model_gem *self, uint8_t chain)
{
	const struct model_mapper *mapper = &port->mapper;
	unsigned int pbit, vlans;

	for (pbit = 0; pbit < 8; pbit++) {
		for (vlans = 1; vlans <= 2; vlans++) {
			struct oa_filter *tf;

			tf = mapper_filter(out, des, self, chain, 1 + pbit,
					   mapper->gem_of_pbit[pbit]);
			if (!tf)
				break;
			tf->match.vlans = vlans;
			tf->match.outer_pbit = pbit;
		}
	}
	mapper_untagged_compile(out, des, mapper, self, chain, 9);
	catch_all(out, OA_EGRESS, chain, OA_CTL_DROP, 0);
}

/**
 * police_chain - the chain of the downstream policer of a GEM port
 * @gem: the GEM port
 * @chain: the chain of the policer
 *
 * Return: @chain when @gem has a downstream policer, else TC_CHAIN_NONE.
 */
static uint8_t police_chain(const struct model_gem *gem, uint8_t chain)
{
	return gem->police_ds_set ? chain : TC_CHAIN_NONE;
}

static uint32_t group_prefix_last(uint32_t first, uint32_t last)
{
	uint32_t hosts = first ? (first & -first) - 1 : UINT32_MAX;

	while (hosts > last - first)
		hosts >>= 1;
	return first + hosts;
}

static unsigned int
group_prefixes_count(const struct model_mcast_groups *groups)
{
	unsigned int i, count = 0;

	for (i = 0; i < groups->n_ranges; i++) {
		uint32_t last = groups->ranges[i].last;
		uint32_t first = groups->ranges[i].first;
		uint32_t end = group_prefix_last(first, last);

		for (count++; end != last; count++)
			end = group_prefix_last(end + 1, last);
	}
	return count;
}

static struct oa_filter *group_filter(struct tc_filters *out, uint16_t prio,
				      const struct mcast_mac *mac,
				      uint32_t first, uint32_t hosts)
{
	struct oa_filter *tf = filter_new(out, OA_INGRESS, TC_CHAIN_STEP1,
					  prio);
	unsigned int i;

	if (!tf)
		return NULL;
	memcpy(tf->match.dst, mac->addr, sizeof(tf->match.dst));
	memcpy(tf->match.dst_mask, mac->mask, sizeof(tf->match.dst_mask));
	for (i = 0; i < 4; i++) {
		tf->match.dst[5 - i] |= first >> (8 * i);
		tf->match.dst_mask[5 - i] |= ~hosts >> (8 * i);
	}
	return tf;
}

static void filter_next(struct oa_filter *tf, uint8_t chain)
{
	if (!tf)
		return;
	tf->control = chain == TC_CHAIN_NONE ? OA_CTL_DROP : OA_CTL_GOTO_CHAIN;
	if (chain != TC_CHAIN_NONE)
		tf->goto_chain = chain;
}

static struct oa_filter *group_ip_filter(struct tc_filters *out, uint8_t dir,
					 uint8_t chain, uint16_t prio,
					 const struct group_prefix *prefix)
{
	struct oa_filter *tf = filter_new(out, dir, chain, prio);
	unsigned int i;

	if (!tf)
		return NULL;
	tf->match.eth_type = prefix->family == MCAST_FAMILY_IPV4 ?
			     ETH_TYPE_IPV4 : ETH_TYPE_IPV6;
	for (i = 0; i < prefix->bits; i++)
		tf->match.ip_dst_mask[i / 8] |= 0x80 >> (i % 8);
	for (i = 0; i < OA_IP_LEN; i++)
		tf->match.ip_dst[i] = prefix->addr[i] &
				      tf->match.ip_dst_mask[i];
	return tf;
}

static void link_local_compile(struct tc_filters *out, uint8_t dir,
			       uint8_t chain, uint16_t prio, uint8_t next_chain)
{
	static const struct group_prefix prefixes[MCAST_FAMILY_COUNT] = {
		{ MCAST_FAMILY_IPV4, { 224, 0, 0 }, 24 },
		{ MCAST_FAMILY_IPV6, { 0xff, 0x02 }, 16 },
	};
	unsigned int i;

	for (i = 0; i < MCAST_FAMILY_COUNT; i++)
		filter_next(group_ip_filter(out, dir, chain, prio,
					    &prefixes[i]), next_chain);
}

static void mcast_groups_compile(struct tc_filters *out,
				 const struct model_bridge_port *port,
				 uint8_t next_chain, uint8_t outside_chain)
{
	unsigned int family, i;

	link_local_compile(out, OA_INGRESS, TC_CHAIN_STEP1, TC_PRIO_MCAST,
			   next_chain);
	for (family = 0; family < MCAST_FAMILY_COUNT; family++) {
		const struct model_mcast_groups *groups = &port->groups[family];
		const struct mcast_mac *mac = &mcast_macs[family];
		unsigned int count = group_prefixes_count(groups);

		if (!groups->limited)
			continue;
		if (count > TC_GROUP_PREFIXES_MAX) {
			out->dropped += count;
			continue;
		}
		for (i = 0; i < groups->n_ranges; i++) {
			uint32_t first = groups->ranges[i].first;
			uint32_t last = groups->ranges[i].last;
			uint32_t end;

			do {
				end = group_prefix_last(first, last);
				filter_next(group_filter(out,
							 TC_PRIO_MCAST + 1, mac,
							 first, end - first),
					    next_chain);
				first = end + 1;
			} while (end != last);
		}
		filter_next(group_filter(out, TC_PRIO_MCAST + 2, mac, 0,
					 UINT32_MAX), outside_chain);
	}
	catch_all(out, OA_INGRESS, TC_CHAIN_STEP1, OA_CTL_GOTO_CHAIN,
		  next_chain);
}

/**
 * gem_port_compile - the filters of the GEM network device of a bridge port
 * @out: the filters
 * @des: the desired state
 * @port: the bridge port
 * @gem: the GEM port
 *
 * On the port of an 802.1p mapper egress chain 2 steers each frame to the
 * GEM port of its P-bit; the frames of @gem take its queue and upstream
 * policer in chain 3, so that every P-bit of @gem shares one token bucket.
 * The MAC filters of the port (see mac_filter_compile()) check the frames
 * that leave the bridge in TC_CHAIN_PORT_MAC, after the VLAN tagging
 * filter. On a multicast GEM port that carries some groups only, ingress
 * chain 0 admits them (see mcast_groups_compile()) and the inverse rules of
 * the tagging operation are in TC_CHAIN_STEP4. The outbound traffic
 * descriptor of the port (ITU-T G.988 clause 9.3.4) polices the frames that
 * leave the bridge in TC_CHAIN_PORT_POLICE before the mapper steers them, so
 * all its GEM ports share one token bucket. The dot1 rate limiter of a
 * mapper (clause 9.3.18) polices them before it in TC_CHAIN_RATE.
 */
static void gem_port_compile(struct tc_filters *out, const struct desired *des,
			     const struct model_bridge_port *port,
			     const struct model_gem *gem)
{
	bool mac = mac_filter_present(&port->mac);
	bool groups = model_groups_limited(port);
	uint8_t steer = port->police_out_set ? TC_CHAIN_PORT_POLICE :
					       TC_CHAIN_STEP3;
	bool limited = rate_active(&port->rate);

	if (groups)
		mcast_groups_compile(out, port, TC_CHAIN_STEP4, TC_CHAIN_NONE);
	vlan_filter_compile(out, OA_EGRESS, TC_CHAIN_STEP1,
			    FILTER_OUT_OF_BRIDGE, &port->filter,
			    mac ? TC_CHAIN_PORT_MAC : TC_CHAIN_STEP2);
	if (mac)
		mac_filter_compile(out, OA_EGRESS, TC_CHAIN_PORT_MAC,
				   &port->mac, TC_CHAIN_STEP2);
	vlan_compile(out, &port->vlan, TC_CHAIN_STEP2,
		     limited ? TC_CHAIN_RATE : steer,
		     groups ? TC_CHAIN_STEP4 : TC_CHAIN_STEP1, TC_CHAIN_STEP2);
	if (limited)
		rate_compile(out, OA_EGRESS, TC_CHAIN_RATE, &port->rate, steer);
	if (port->police_out_set)
		port_police(out, OA_EGRESS, TC_CHAIN_PORT_POLICE,
			    &port->police_out, OA_CTL_GOTO_CHAIN,
			    TC_CHAIN_STEP3);
	if (port->kind == PORT_MAPPER && port->mapper.present) {
		mapper_compile(out, des, port, gem, TC_CHAIN_STEP3);
		gem_queue_compile(out, TC_CHAIN_STEP4, TC_CHAIN_STEP3, gem);
	} else {
		gem_queue_compile(out, TC_CHAIN_STEP3, TC_CHAIN_STEP3, gem);
	}
	vlan_filter_compile(out, OA_INGRESS, TC_CHAIN_STEP2, FILTER_INTO_BRIDGE,
			    &port->filter, police_chain(gem, TC_CHAIN_STEP3));
}

/**
 * ds_port_of - the bridge port that holds the downstream rules of a GEM port
 * @des: the desired state
 * @gem: the GEM port
 *
 * Return: the port, or NULL when the port of the GEM port holds them.
 */
static const struct model_bridge_port *
ds_port_of(const struct desired *des, const struct model_gem *gem)
{
	const struct model_bridge *bridge = des->bridges;
	unsigned int i;

	if (!gem->ds_port_set)
		return NULL;
	for (; bridge < des->bridges + des->n_bridges; bridge++) {
		for (i = 0; i < bridge->n_ports; i++) {
			if (bridge->ports[i].me_id == gem->ds_port)
				return &bridge->ports[i];
		}
	}
	return NULL;
}

static bool indev_dropped(const struct tc_filters *out, const char *name)
{
	unsigned int i;

	for (i = 0; i < out->n; i++) {
		if (!strcmp(out->f[i].match.indev, name))
			return true;
	}
	return false;
}

static void port_peer_drop(struct tc_filters *out, const struct desired *des,
			   const struct model_bridge_port *peer,
			   const struct model_gem *self)
{
	unsigned int n;

	for (n = 0; n < peer->n_gems; n++) {
		const struct model_gem *gem =
			model_gem_find(des, peer->gem_ids[n]);
		struct oa_filter *tf;

		if (!gem || !gem->netdev || gem == self ||
		    indev_dropped(out, gem->ifname))
			continue;
		tf = filter_new(out, OA_EGRESS, TC_CHAIN_STEP1, 1);
		if (!tf)
			return;
		tf->control = OA_CTL_DROP;
		memcpy(tf->match.indev, gem->ifname, sizeof(tf->match.indev));
	}
}

static void port_peers_drop(struct tc_filters *out, const struct desired *des,
			    const struct model_bridge_port *port,
			    const struct model_gem *self)
{
	const struct model_bridge *bridge = model_port_bridge(des, port);
	unsigned int i;

	if (!bridge || !bridge->unis_apart)
		return;
	for (i = 0; i < out->n; i++) {
		struct oa_filter *tf = &out->f[i];

		if (tf->dir == OA_EGRESS && tf->chain == TC_CHAIN_STEP1 &&
		    tf->prio != TC_PRIO_CATCH_ALL)
			tf->prio++;
	}
	for (i = 0; i < bridge->n_ports; i++) {
		if (&bridge->ports[i] != port)
			port_peer_drop(out, des, &bridge->ports[i], self);
	}
}

/**
 * gem_ports_compile - the filters of a GEM network device in a bridge
 * @out: the filters, empty
 * @des: the desired state
 * @port: the bridge port that holds the GEM port
 * @gem: the GEM port
 *
 * The downstream rules are those of ds_port_of(), when there is such a port.
 */
static void gem_ports_compile(struct tc_filters *out, const struct desired *des,
			      const struct model_bridge_port *port,
			      const struct model_gem *gem)
{
	const struct model_bridge_port *ds_port = ds_port_of(des, gem);
	unsigned int start;

	gem_port_compile(out, des, port, gem);
	if (ds_port) {
		direction_keep(out, 0, OA_EGRESS);
		start = out->n;
		gem_port_compile(out, des, ds_port, gem);
		direction_keep(out, start, OA_INGRESS);
	} else {
		ds_port = port;
	}
	port_peers_drop(out, des, port, gem);
	port_police_last(out, OA_INGRESS, TC_CHAIN_PORT_POLICE,
			 ds_port->police_in_set, &ds_port->police_in);
}

/**
 * iphost_compile - the filters of an IP host that rides its GEM port alone
 * @out: the filters
 * @host: the bridge port of the IP host
 * @port: the bridge port of the GEM port
 * @gem: the GEM port
 *
 * Upstream a frame enters the bridge through @host and leaves it through
 * @port; downstream the other way round. The MAC filters of the port the
 * frame leaves through (see mac_filter_compile()) follow its VLAN tagging
 * filter in TC_CHAIN_PORT_MAC.
 */
static void iphost_compile(struct tc_filters *out,
			   const struct model_bridge_port *host,
			   const struct model_bridge_port *port,
			   const struct model_gem *gem)
{
	bool port_mac = mac_filter_present(&port->mac);
	bool host_mac = mac_filter_present(&host->mac);

	vlan_compile(out, &host->vlan, TC_CHAIN_STEP1, TC_CHAIN_STEP2,
		     TC_CHAIN_STEP4, police_chain(gem, TC_CHAIN_STEP5));
	vlan_filter_compile(out, OA_EGRESS, TC_CHAIN_STEP2, FILTER_INTO_BRIDGE,
			    &host->filter, TC_CHAIN_STEP3);
	vlan_filter_compile(out, OA_EGRESS, TC_CHAIN_STEP3,
			    FILTER_OUT_OF_BRIDGE, &port->filter,
			    port_mac ? TC_CHAIN_PORT_MAC : TC_CHAIN_STEP4);
	if (port_mac)
		mac_filter_compile(out, OA_EGRESS, TC_CHAIN_PORT_MAC,
				   &port->mac, TC_CHAIN_STEP4);
	vlan_compile(out, &port->vlan, TC_CHAIN_STEP4, TC_CHAIN_STEP5,
		     TC_CHAIN_STEP1, TC_CHAIN_STEP2);
	gem_queue_compile(out, TC_CHAIN_STEP5, TC_CHAIN_STEP5, gem);
	vlan_filter_compile(out, OA_INGRESS, TC_CHAIN_STEP2, FILTER_INTO_BRIDGE,
			    &port->filter, TC_CHAIN_STEP3);
	vlan_filter_compile(out, OA_INGRESS, TC_CHAIN_STEP3,
			    FILTER_OUT_OF_BRIDGE, &host->filter,
			    host_mac ? TC_CHAIN_PORT_MAC : TC_CHAIN_STEP4);
	if (host_mac)
		mac_filter_compile(out, OA_INGRESS, TC_CHAIN_PORT_MAC,
				   &host->mac, TC_CHAIN_STEP4);
}

/**
 * iphost_ports_compile - iphost_compile() with the port of each direction
 * @out: the filters, empty
 * @des: the desired state
 * @host: the bridge port of the IP host
 * @port: the bridge port that holds the GEM port
 * @gem: the GEM port
 *
 * The downstream rules are those of ds_port_of(), when there is such a port.
 */
static void iphost_ports_compile(struct tc_filters *out,
				 const struct desired *des,
				 const struct model_bridge_port *host,
				 const struct model_bridge_port *port,
				 const struct model_gem *gem)
{
	const struct model_bridge_port *ds_port = ds_port_of(des, gem);
	unsigned int start;

	iphost_compile(out, host, port, gem);
	if (ds_port) {
		direction_keep(out, 0, OA_EGRESS);
		start = out->n;
		iphost_compile(out, host, ds_port, gem);
		direction_keep(out, start, OA_INGRESS);
	} else {
		ds_port = port;
	}
	port_police_last(out, OA_EGRESS, TC_CHAIN_HOST_POLICE,
			 host->police_in_set, &host->police_in);
	port_police_last(out, OA_EGRESS, TC_CHAIN_PORT_POLICE,
			 port->police_out_set, &port->police_out);
	port_police_last(out, OA_INGRESS, TC_CHAIN_PORT_POLICE,
			 ds_port->police_in_set, &ds_port->police_in);
	port_police_last(out, OA_INGRESS, TC_CHAIN_HOST_POLICE,
			 host->police_out_set, &host->police_out);
}

static const struct model_bridge_port *
/**
 * port_of_gem - the bridge port that carries a GEM port
 * @bridge: the bridge
 * @gem: the GEM port
 *
 * Return: the port, or NULL.
 */
port_of_gem(const struct model_bridge *bridge, const struct model_gem *gem)
{
	unsigned int i, n;

	for (i = 0; i < bridge->n_ports; i++) {
		for (n = 0; n < bridge->ports[i].n_gems; n++) {
			if (bridge->ports[i].gem_ids[n] == gem->gem_id)
				return &bridge->ports[i];
		}
	}
	return NULL;
}

/**
 * device_new - the next filter set of a plan
 * @plan: the plan
 * @name: the network device
 *
 * The set that an earlier compile allocated at that position is used
 * again.
 *
 * Return: the set, cleared, or NULL when the plan is full or memory is
 * short. Either failure is counted in the member dropped of @plan.
 */
static struct tc_device *device_new(struct tc_plan *plan, const char *name)
{
	struct tc_device *dev;

	if (plan->n >= TC_DEVICE_MAX) {
		plan->dropped++;
		return NULL;
	}
	dev = plan->dev[plan->n];
	if (!dev)
		dev = malloc(sizeof(*dev));
	if (!dev) {
		plan->dropped++;
		return NULL;
	}
	plan->dev[plan->n++] = dev;
	memset(dev, 0, sizeof(*dev));
	snprintf(dev->name, sizeof(dev->name), "%s", name);
	return dev;
}

/**
 * tcrules_plan_free - release the filter sets of a plan
 * @plan: the plan
 *
 * tcrules_devices_compile() allocates a filter set for a device the first
 * time the plan holds one at that position and uses it again afterwards.
 */
void tcrules_plan_free(struct tc_plan *plan)
{
	unsigned int i;

	for (i = 0; i < TC_DEVICE_MAX; i++)
		free(plan->dev[i]);
	memset(plan, 0, sizeof(*plan));
}

/**
 * iphost_device_compile - the filters of an IP host without a Linux bridge
 * @des: the desired state
 * @bridge: the SFU bridge of the IP host
 * @plan: the plan
 *
 * The GEM network device of the IP host gets one set that holds the IP
 * host side and the GEM side, see iphost_compile().
 */
static void iphost_device_compile(const struct desired *des,
				  const struct model_bridge *bridge,
				  struct tc_plan *plan)
{
	const struct model_bridge_port *host =
		port_of_kind(bridge, PORT_IPHOST);
	const struct model_bridge_port *port;
	const struct model_gem *gem = NULL;
	struct tc_device *dev;
	unsigned int i;

	for (i = 0; i < des->n_gems; i++) {
		if (des->gems[i].netdev &&
		    !strcmp(des->gems[i].ifname, bridge->iphost.device))
			gem = &des->gems[i];
	}
	if (!host || !gem)
		return;
	port = port_of_gem(bridge, gem);
	if (!port)
		return;
	dev = device_new(plan, gem->ifname);
	if (!dev)
		return;
	iphost_ports_compile(&dev->filters, des, host, port, gem);
	tcrules_handles_set(&dev->filters);
}

/**
 * bridge_host_compile - the filters of an IP host on a Linux bridge
 * @bridge: the SFU bridge, whose IP host sits on its bridge device
 * @plan: the plan
 *
 * The bridge device gets the IP host side of the bridge (see
 * port_side_compile()): what the host sends leaves the bridge device at
 * egress before the bridge forwards it; what the bridge hands the host
 * arrives at its ingress.
 */
static void bridge_host_compile(const struct model_bridge *bridge,
				struct tc_plan *plan)
{
	const struct model_bridge_port *host =
		port_of_kind(bridge, PORT_IPHOST);
	struct tc_device *dev;

	if (!host || !bridge->iphost_set ||
	    strcmp(bridge->iphost.device, bridge->device))
		return;
	dev = device_new(plan, bridge->device);
	if (!dev)
		return;
	port_side_compile(&dev->filters, host, &bridge->rate);
	port_police_last(&dev->filters, OA_EGRESS, TC_CHAIN_PORT_POLICE,
			 host->police_in_set, &host->police_in);
	port_police_last(&dev->filters, OA_INGRESS, TC_CHAIN_PORT_POLICE,
			 host->police_out_set, &host->police_out);
	tcrules_handles_set(&dev->filters);
}

/**
 * ingress_redirect - hand every frame a device passes to another device
 * @out: the filters of the device
 * @kind: OA_MIRRED_INGRESS_REDIRECT to hand the frames to @dev as if it
 *	  received them, OA_MIRRED_EGRESS_REDIRECT to send them out of @dev
 * @dev: the device that takes the frames instead
 */
static void ingress_redirect(struct tc_filters *out, uint8_t kind,
			     const char *dev)
{
	unsigned int i;

	for (i = 0; i < out->n; i++) {
		struct oa_filter *tf = &out->f[i];

		if (tf->dir != OA_INGRESS || tf->control != OA_CTL_PASS)
			continue;
		tf->mirred = kind;
		snprintf(tf->mirred_dev, sizeof(tf->mirred_dev), "%s", dev);
	}
}

static void chain_move(struct tc_filters *out, uint8_t dir, uint8_t from,
		       uint8_t to)
{
	unsigned int i;

	for (i = 0; i < out->n; i++) {
		if (out->f[i].dir == dir && out->f[i].chain == from)
			out->f[i].chain = to;
	}
}

static unsigned int range_vlans(const struct acl_range *range)
{
	return range->vlan == ACL_VLAN_UNTAGGED ||
	       range->vlan == ACL_VLAN_ANY ? 1 : TC_VLANS_MAX;
}

static void range_vlan_match(struct oa_match *match,
			     const struct acl_range *range, unsigned int vlans)
{
	if (range->vlan == ACL_VLAN_ANY)
		return;
	match->vlans = range->vlan == ACL_VLAN_UNTAGGED ? 0 : vlans;
	if (range->vlan != ACL_VLAN_UNTAGGED && range->vlan != ACL_VLAN_TAGGED)
		match->outer_vid = range->vlan;
}

static void range_source_match(struct oa_match *match,
			       const struct acl_range *range, uint8_t family)
{
	size_t len = family == MCAST_FAMILY_IPV4 ? 4 : OA_IP_LEN;

	if (range->source_any)
		return;
	memcpy(match->ip_src, range->source + sizeof(range->source) - len, len);
	memset(match->ip_src_mask, 0xff, len);
}

static struct acl_range gem_range(const struct gate_gem *gem,
				  const struct acl_range *range)
{
	struct acl_range seen = *range;

	if (gem->retagged)
		seen.vlan = ACL_VLAN_ANY;
	return seen;
}

static void indev_match(struct oa_match *match, const char *indev)
{
	if (indev)
		snprintf(match->indev, sizeof(match->indev), "%s", indev);
}

static unsigned int gate_range_compile(struct tc_filters *out,
				       const struct mcast_gate *gate,
				       uint16_t prio, const char *indev,
				       const struct acl_range *range)
{
	const struct model_mcast_groups one = {
		.n_ranges = 1,
		.ranges = { { range->first, range->last } },
	};
	struct group_prefix prefix = { 0 };
	uint32_t first = range->first, end;
	unsigned int vlans, lead = 0, count;

	count = group_prefixes_count(&one) * range_vlans(range);
	if (count > TC_GATE_FILTERS_MAX)
		return count;
	prefix.family = range->lead[0] ? MCAST_FAMILY_IPV6 : MCAST_FAMILY_IPV4;
	if (prefix.family == MCAST_FAMILY_IPV6)
		lead = sizeof(range->lead);
	memcpy(prefix.addr, range->lead, lead);
	do {
		end = group_prefix_last(first, range->last);
		omci_set_u32(prefix.addr + lead, first);
		prefix.bits = 8 * lead + __builtin_popcount(~(end - first));
		for (vlans = 1; vlans <= range_vlans(range); vlans++) {
			struct oa_filter *tf;

			tf = group_ip_filter(out, gate->dir, gate->chain, prio,
					     &prefix);
			if (!tf)
				return count;
			range_vlan_match(&tf->match, range, vlans);
			range_source_match(&tf->match, range, prefix.family);
			indev_match(&tf->match, indev);
			filter_next(tf, gate->pass_chain);
		}
		first = end + 1;
	} while (end != range->last);
	return count;
}

static void gate_acl_compile(struct tc_filters *out,
			     const struct mcast_gate *gate, uint16_t prio,
			     const struct gate_gem *gem,
			     const struct model_mcast_acl *acl)
{
	unsigned int i, start = out->n, count;

	for (i = 0; i < acl->n; i++) {
		struct acl_range range = gem_range(gem, &acl->ranges[i]);
		unsigned int before = out->n;

		if (range.gem_port != gem->gem_id)
			continue;
		count = gate_range_compile(out, gate, prio, gem->indev, &range);
		if (out->n - start <= TC_GATE_FILTERS_MAX &&
		    out->n - before == count)
			continue;
		out->n = before;
		out->dropped += count;
	}
}

static void queries_compile(struct tc_filters *out,
			    const struct mcast_gate *gate, uint16_t prio)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(mcast_kinds); i++) {
		const struct mcast_kind *kind = &mcast_kinds[i];
		struct oa_filter *tf;

		if (kind->ip_proto != IP_PROTO_IGMP &&
		    kind->icmp_type != ICMPV6_TYPE_MLD_QUERY)
			continue;
		tf = filter_new(out, gate->dir, gate->chain, prio);
		if (tf)
			mcast_kind_match(&tf->match, kind);
		filter_next(tf, gate->pass_chain);
	}
}

static void gate_compile(struct tc_filters *out, const struct mcast_gate *gate,
			 const struct gate_gem *gems, unsigned int n_gems,
			 const struct model_mcast_profile *profile)
{
	static const struct group_prefix every[MCAST_FAMILY_COUNT] = {
		{ MCAST_FAMILY_IPV4, { 224 }, 4 },
		{ MCAST_FAMILY_IPV6, { 0xff }, 8 },
	};
	uint8_t other = gate->joins ? TC_CHAIN_JOIN : gate->refuse_chain;
	uint16_t prio = TC_PRIO_MCAST;
	unsigned int i;

	if (gate->joins)
		filter_next(filter_new(out, gate->dir, TC_CHAIN_JOIN,
				       TC_PRIO_CATCH_ALL), gate->refuse_chain);
	link_local_compile(out, gate->dir, gate->chain, prio++,
			   gate->pass_chain);
	queries_compile(out, gate, prio++);
	for (i = 0; profile && i < n_gems; i++)
		gate_acl_compile(out, gate, prio++, &gems[i],
				 &profile->static_acl);
	for (i = 0; profile && !gate->joins && i < n_gems; i++)
		gate_acl_compile(out, gate, prio++, &gems[i],
				 &profile->dynamic_acl);
	for (i = 0; i < MCAST_FAMILY_COUNT; i++)
		filter_next(group_ip_filter(out, gate->dir, gate->chain, prio,
					    &every[i]), other);
	catch_all(out, gate->dir, gate->chain, OA_CTL_GOTO_CHAIN,
		  gate->pass_chain);
}

static void veip_pass_compile(struct tc_filters *out,
			      const struct desired *des, uint8_t chain,
			      const struct model_mcast_port *mcast,
			      bool bridged)
{
	bool tagged = !bridged && mcast && mcast->ds_control != MCAST_DS_PASS;
	int vlans = tagged && mcast->ds_control != MCAST_DS_ADD ?
		    TC_VLANS_MAX : 0;
	struct oa_filter *tf;

	for (; vlans >= 0; vlans--) {
		tf = filter_new(out, OA_INGRESS, chain,
				vlans ? TC_PRIO_MCAST : TC_PRIO_CATCH_ALL);
		if (!tf)
			return;
		if (vlans)
			tf->match.vlans = vlans;
		if (tagged)
			mcast_ds_tag_add(tf, mcast, vlans);
		tf->mirred = bridged ? OA_MIRRED_INGRESS_MIRROR :
				       OA_MIRRED_INGRESS_REDIRECT;
		snprintf(tf->mirred_dev, sizeof(tf->mirred_dev), "%s",
			 des->veip_device);
		if (bridged)
			filter_next(tf, TC_CHAIN_BRIDGED);
	}
}

static const struct model_bridge *
veip_mcast_bridge_of(const struct desired *des, const struct model_gem *gem)
{
	unsigned int i;

	for (i = 0; gem->veip_mcast && i < des->n_bridges; i++) {
		const struct model_bridge *bridge = &des->bridges[i];

		if (port_of_kind(bridge, PORT_VEIP) && port_of_gem(bridge, gem))
			return bridge;
	}
	return NULL;
}

static void veip_mcast_compile(struct tc_filters *out,
			       const struct desired *des,
			       const struct model_gem *gem,
			       const struct model_bridge *bridge)
{
	const struct model_bridge_port *veip = port_of_kind(bridge, PORT_VEIP);
	const struct model_bridge_port *port = port_of_gem(bridge, gem);
	const struct model_mcast_profile *profile =
		model_mcast_profile_of(des, veip);
	bool bridged = gem->bridge_me != bridge->me_id;
	bool limited = model_groups_limited(port);
	struct mcast_gate gate = {
		.dir = OA_INGRESS,
		.chain = limited ? TC_CHAIN_GATE : TC_CHAIN_STEP1,
		.pass_chain = TC_CHAIN_GATE_PASS,
		.refuse_chain = bridged ? TC_CHAIN_BRIDGED : TC_CHAIN_NONE,
		.joins = des->mcast_report_ready &&
			 veip == model_veip_mcast_port(des),
	};
	const struct gate_gem from = { .gem_id = gem->gem_id };

	if (bridged)
		chain_move(out, OA_INGRESS, TC_CHAIN_STEP1, TC_CHAIN_BRIDGED);
	if (limited)
		mcast_groups_compile(out, port, gate.chain, gate.refuse_chain);
	if (profile)
		gate_compile(out, &gate, &from, 1, profile);
	veip_pass_compile(out, des, profile ? gate.pass_chain : gate.chain,
			  profile ? &veip->mcast : NULL, bridged);
}

static struct oa_filter *igmp_queries_filter(struct tc_filters *out,
					     uint16_t prio)
{
	static const struct group_prefix all_hosts = {
		MCAST_FAMILY_IPV4, { 224, 0, 0, 1 }, 32,
	};
	struct oa_filter *tf = group_ip_filter(out, OA_EGRESS, TC_CHAIN_STEP1,
					       prio, &all_hosts);

	if (tf)
		tf->match.ip_proto = IP_PROTO_IGMP;
	return tf;
}

static void report_copy_compile(struct tc_filters *out)
{
	unsigned int i, n = out->n;

	for (i = 0; i < n; i++) {
		const struct oa_filter *from = &out->f[i];
		struct oa_filter *tf;

		if (from->dir != OA_INGRESS)
			continue;
		tf = filter_new(out, OA_EGRESS,
				TC_CHAIN_REPORT_BASE + from->chain, from->prio);
		if (!tf)
			return;
		tf->match = from->match;
		tf->n_vlan_ops = from->n_vlan_ops;
		memcpy(tf->vlan_ops, from->vlan_ops, sizeof(tf->vlan_ops));
		tf->priority = from->priority;
		tf->police_set = from->police_set;
		tf->police = from->police;
		tf->control = from->control;
		if (from->control == OA_CTL_GOTO_CHAIN)
			tf->goto_chain = TC_CHAIN_REPORT_BASE +
					 from->goto_chain;
		if (from->control == OA_CTL_PASS)
			filter_next(tf, TC_CHAIN_REPORT_OUT);
	}
}

static unsigned int bridge_uplinks(const struct desired *des,
				   const struct model_bridge *bridge,
				   const char **devices)
{
	unsigned int i, j, n = 0;

	for (i = 0; i < bridge->n_ports; i++) {
		const struct model_bridge_port *port = &bridge->ports[i];

		if ((port->kind != PORT_GEM && port->kind != PORT_MAPPER) ||
		    !port->brport.mcast_flood)
			continue;
		for (j = 0; j < port->n_gems; j++) {
			const struct model_gem *gem =
				model_gem_find(des, port->gem_ids[j]);

			if (gem && gem->netdev &&
			    model_port_gem_bridged(des, port, gem->gem_id))
				devices[n++] = gem->ifname;
		}
	}
	return n;
}

static void query_send(struct oa_filter *tf,
		       const struct model_bridge_port *port)
{
	if (port->police_out_set)
		filter_next(tf, TC_CHAIN_PORT_POLICE);
}

static void uni_reports_compile(struct tc_filters *out,
				const struct desired *des,
				const struct model_bridge *bridge,
				const struct model_bridge_port *port)
{
	const char *uplinks[MODEL_BRIDGE_PORTS_MAX * MODEL_PORT_GEMS_MAX];
	unsigned int i, n = bridge_uplinks(des, bridge, uplinks);
	struct oa_filter *tf;

	report_copy_compile(out);
	for (i = 0; i < n; i++) {
		tf = filter_new(out, OA_EGRESS, TC_CHAIN_REPORT_OUT, i + 1);
		if (tf) {
			tf->mirred = OA_MIRRED_EGRESS_MIRROR;
			snprintf(tf->mirred_dev, sizeof(tf->mirred_dev), "%s",
				 uplinks[i]);
			tf->control = OA_CTL_CONTINUE;
		}
		tf = filter_new(out, OA_EGRESS, TC_CHAIN_STEP1,
				TC_PRIO_MCAST + 1);
		if (tf)
			indev_match(&tf->match, uplinks[i]);
		filter_next(tf, TC_CHAIN_BRIDGED);
	}
	catch_all(out, OA_EGRESS, TC_CHAIN_REPORT_OUT, OA_CTL_DROP, 0);

	chain_move(out, OA_INGRESS, TC_CHAIN_STEP1, TC_CHAIN_UPSTREAM);
	catch_all(out, OA_INGRESS, TC_CHAIN_STEP1, OA_CTL_GOTO_CHAIN,
		  TC_CHAIN_UPSTREAM);
	query_send(igmp_queries_filter(out, TC_PRIO_MCAST + 2), port);
	for (i = 0; i < ARRAY_SIZE(mcast_kinds); i++) {
		tf = filter_new(out, OA_EGRESS, TC_CHAIN_STEP1,
				TC_PRIO_MCAST + 3);
		if (tf)
			mcast_kind_match(&tf->match, &mcast_kinds[i]);
		if (mcast_kinds[i].icmp_type == ICMPV6_TYPE_MLD_QUERY) {
			query_send(tf, port);
			continue;
		}
		filter_next(tf, TC_CHAIN_REPORT_BASE);
		tf = filter_new(out, OA_INGRESS, TC_CHAIN_STEP1, TC_PRIO_MCAST);
		if (tf)
			mcast_kind_match(&tf->match, &mcast_kinds[i]);
		filter_next(tf, TC_CHAIN_NONE);
	}
}

static bool port_retagged(const struct model_bridge_port *port)
{
	return tcrules_vlan_effective(&port->vlan);
}

static void uni_gate_compile(struct tc_filters *out, const struct desired *des,
			     const struct model_bridge *bridge,
			     const struct model_bridge_port *port)
{
	static const struct mcast_gate gate = {
		.dir = OA_EGRESS,
		.chain = TC_CHAIN_GATE,
		.pass_chain = TC_CHAIN_BRIDGED,
		.refuse_chain = TC_CHAIN_NONE,
		.joins = true,
	};
	struct gate_gem gems[MODEL_BRIDGE_PORTS_MAX];
	unsigned int i, n = 0;

	for (i = 0; i < bridge->n_ports; i++) {
		const struct model_gem *gem =
			model_mcast_gem_of(des, &bridge->ports[i]);

		if (!gem)
			continue;
		gems[n].gem_id = gem->gem_id;
		gems[n].indev = gem->ifname;
		gems[n++].retagged = port_retagged(&bridge->ports[i]);
	}
	chain_move(out, OA_EGRESS, TC_CHAIN_STEP1, TC_CHAIN_BRIDGED);
	gate_compile(out, &gate, gems, n, model_mcast_profile_of(des, port));
	for (i = 0; i < n; i++) {
		struct oa_filter *tf = filter_new(out, OA_EGRESS,
						  TC_CHAIN_STEP1,
						  TC_PRIO_MCAST);

		if (tf)
			indev_match(&tf->match, gems[i].indev);
		filter_next(tf, TC_CHAIN_GATE);
	}
	uni_reports_compile(out, des, bridge, port);
	catch_all(out, OA_EGRESS, TC_CHAIN_STEP1, OA_CTL_GOTO_CHAIN,
		  TC_CHAIN_BRIDGED);
}

static const struct model_gem *flow_gem(const struct desired *des,
					const struct model_bridge_port *port,
					uint32_t gem_id, struct gate_gem *from)
{
	const struct model_bridge *bridge = model_port_bridge(des, port);
	unsigned int i;

	for (i = 0; bridge && i < bridge->n_ports; i++) {
		const struct model_gem *gem =
			model_mcast_gem_of(des, &bridge->ports[i]);

		if (!gem || gem->gem_id != gem_id)
			continue;
		from->gem_id = gem_id;
		from->indev = port->kind == PORT_VEIP ? NULL : gem->ifname;
		from->retagged = from->indev &&
				 port_retagged(&bridge->ports[i]);
		return gem;
	}
	return NULL;
}

static uint32_t tcrules_flow_handle(unsigned int index, unsigned int i)
{
	return index * TC_VLANS_MAX + i + 1;
}

/**
 * tcrules_flow_compile - the filters of a downstream flow that joins opened
 * @des: the desired state
 * @port: the subscriber port of the joins
 * @range: the flow, with one group
 * @index: a number that no other flow has at the same time
 * @flow: the filters, written
 *
 * They go into the join chain of the gate of @port, before its end.
 *
 * Return: false when the ONU has no such GEM port for @port.
 */
bool tcrules_flow_compile(const struct desired *des,
			  const struct model_bridge_port *port,
			  const struct acl_range *range, unsigned int index,
			  struct tc_flow *flow)
{
	bool veip = port->kind == PORT_VEIP;
	const struct mcast_gate gate = {
		.dir = veip ? OA_INGRESS : OA_EGRESS,
		.chain = TC_CHAIN_JOIN,
		.pass_chain = veip ? TC_CHAIN_GATE_PASS : TC_CHAIN_BRIDGED,
	};
	static struct tc_filters room;
	const struct model_gem *gem;
	struct acl_range seen;
	struct gate_gem from;
	unsigned int i;

	memset(flow, 0, sizeof(*flow));
	gem = flow_gem(des, port, range->gem_port, &from);
	if (!gem)
		return false;
	room.n = 0;
	seen = gem_range(&from, range);
	gate_range_compile(&room, &gate, TC_PRIO_JOIN, from.indev, &seen);
	flow->hash = FNV_OFFSET;
	flow->n = room.n < TC_VLANS_MAX ? room.n : TC_VLANS_MAX;
	for (i = 0; i < flow->n; i++) {
		flow->filter[i] = room.f[i];
		flow->filter[i].handle = tcrules_flow_handle(index, i);
		flow->hash = hash_match(flow->hash, &room.f[i].match);
		flow->hash = hash_actions(flow->hash, &room.f[i]);
	}
	snprintf(flow->device, sizeof(flow->device), "%s",
		 veip ? gem->ifname : port->device);
	return flow->n;
}

/**
 * tcrules_flow_seen - where a filter of a flow is
 * @dir: the direction of the gate, enum oa_dir
 * @index: the index that tcrules_flow_compile() took
 * @i: the filter, below TC_VLANS_MAX
 *
 * Return: the position of the filter, for its delete.
 */
struct oa_filter_seen tcrules_flow_seen(uint8_t dir, unsigned int index,
					unsigned int i)
{
	return (struct oa_filter_seen) {
		.dir = dir,
		.chain = TC_CHAIN_JOIN,
		.prio = TC_PRIO_JOIN,
		.handle = tcrules_flow_handle(index, i),
		.flower = true,
	};
}

/**
 * tcrules_flow_index - the flow of a dumped filter
 * @seen: the filter
 *
 * Return: the index that tcrules_flow_compile() took, or -1 for a filter
 * that is no filter of a flow.
 */
int tcrules_flow_index(const struct oa_filter_seen *seen)
{
	if (seen->chain != TC_CHAIN_JOIN || seen->prio != TC_PRIO_JOIN ||
	    !seen->handle)
		return -1;
	return (seen->handle - 1) / TC_VLANS_MAX;
}

/**
 * uni_mapper_compile - the filters of an 802.1p mapper on a UNI
 * @des: the desired state
 * @bridge: the bridge of the mapper, see struct model_bridge, uni_mapper
 * @plan: the plan
 *
 * ITU-T G.988 clause 9.3.10 TP type 1. The UNI device tags its upstream
 * frames by its extended VLAN tagging operation, polices them by the dot1
 * rate limiter of the mapper (see rate_compile()), tags them by the
 * operation of the mapper when it has one (clause 9.3.13), then steers
 * them by P-bit to the GEM network devices of the mapper (see
 * mapper_compile()). It untags the downstream frames by the inverse rules
 * of the mapper, then by those of the UNI. Each GEM device queues and
 * polices what it gets and sends what it receives out of the UNI device.
 * A locked UNI drops every frame.
 */
static void uni_mapper_compile(const struct desired *des,
			       const struct model_bridge *bridge,
			       struct tc_plan *plan)
{
	const struct model_bridge_port *uni = &bridge->ports[0];
	const struct model_bridge_port *port = &bridge->ports[1];
	bool limited = rate_active(&bridge->rate);
	bool tagged = port->vlan.present;
	uint8_t steer = tagged ? TC_CHAIN_STEP3 : TC_CHAIN_STEP2;
	struct tc_device *dev;
	unsigned int n;

	dev = device_new(plan, uni->device);
	if (!dev)
		return;
	if (uni->locked) {
		catch_all(&dev->filters, OA_EGRESS, TC_CHAIN_STEP1, OA_CTL_DROP,
			  0);
		catch_all(&dev->filters, OA_INGRESS, TC_CHAIN_STEP1,
			  OA_CTL_DROP, 0);
		tcrules_handles_set(&dev->filters);
		return;
	}
	vlan_compile(&dev->filters, &uni->vlan, TC_CHAIN_STEP1,
		     limited ? TC_CHAIN_RATE : TC_CHAIN_STEP2,
		     tagged ? TC_CHAIN_STEP2 : TC_CHAIN_STEP1, TC_CHAIN_NONE);
	if (limited)
		rate_compile(&dev->filters, OA_EGRESS, TC_CHAIN_RATE,
			     &bridge->rate, TC_CHAIN_STEP2);
	if (tagged)
		vlan_compile(&dev->filters, &port->vlan, TC_CHAIN_STEP2, steer,
			     TC_CHAIN_STEP1, TC_CHAIN_STEP2);
	if (port->mapper.present)
		mapper_compile(&dev->filters, des, port, NULL, steer);
	else
		catch_all(&dev->filters, OA_EGRESS, steer, OA_CTL_DROP, 0);
	directions_swap(&dev->filters);
	tcrules_handles_set(&dev->filters);

	for (n = 0; n < port->n_gems; n++) {
		const struct model_gem *gem = model_gem_find(des,
							     port->gem_ids[n]);

		if (!gem || !gem->netdev)
			continue;
		dev = device_new(plan, gem->ifname);
		if (!dev)
			continue;
		gem_queue_compile(&dev->filters, TC_CHAIN_STEP1, TC_CHAIN_STEP1,
				  gem);
		if (!gem->police_ds_set)
			catch_all(&dev->filters, OA_INGRESS, TC_CHAIN_STEP1,
				  OA_CTL_PASS, 0);
		ingress_redirect(&dev->filters, OA_MIRRED_EGRESS_REDIRECT,
				 uni->device);
		tcrules_handles_set(&dev->filters);
	}
}

/**
 * veip_port_of - the bridge port of a GEM network device of a VEIP bridge
 * @des: the desired state
 * @gem: the GEM port
 *
 * Return: the port of the bridge the device joins that carries @gem, or
 * NULL.
 */
static const struct model_bridge_port *veip_port_of(const struct desired *des,
						    const struct model_gem *gem)
{
	const struct model_bridge_port *port = NULL;
	unsigned int j;

	for (j = 0; j < des->n_bridges && !port; j++)
		if (des->bridges[j].me_id == gem->bridge_me)
			port = port_of_gem(&des->bridges[j], gem);
	return port;
}

static const struct model_bridge_port *
mapdev_port_of(const struct desired *des, const struct model_mapdev *mapdev)
{
	unsigned int i, j;

	for (i = 0; i < des->n_bridges; i++) {
		const struct model_bridge *bridge = &des->bridges[i];

		for (j = 0; !bridge->sfu && j < bridge->n_ports; j++) {
			if (bridge->ports[j].kind == PORT_MAPPER &&
			    bridge->ports[j].tp_pointer == mapdev->me_id)
				return &bridge->ports[j];
		}
	}
	return NULL;
}

static void veip_device_compile(struct tc_device *dev,
				const struct desired *des,
				const struct model_bridge_port *port)
{
	const struct model_bridge_port *veip =
		port_of_kind(model_port_bridge(des, port), PORT_VEIP);
	struct tc_filters *out = &dev->filters;
	bool filters = !model_filter_admits_all(&port->filter, false) ||
		       !model_filter_admits_all(&port->filter, true);
	bool own = veip && !model_veip_bridge(des);
	bool veip_filter = own && veip->filter.present &&
			   !model_veip_filter(des);
	bool veip_mac = own && mac_filter_present(&veip->mac);
	uint8_t mac_next = veip_mac ? TC_CHAIN_PORT_MAC : TC_CHAIN_DS_UNI;
	uint8_t port_next = veip_filter ? TC_CHAIN_VEIP : mac_next;
	unsigned int start;

	downstream_police_compile(out, des, dev->name);
	start = out->n;
	vlan_compile(out, &port->vlan, TC_CHAIN_ANI, TC_CHAIN_QUEUE,
		     TC_CHAIN_DS_ANI, filters ? TC_CHAIN_DS_PORT : port_next);
	direction_keep(out, start, OA_INGRESS);
	if (filters)
		vlan_filter_compile(out, OA_INGRESS, TC_CHAIN_DS_PORT,
				    FILTER_INTO_BRIDGE, &port->filter,
				    port_next);
	if (veip_filter)
		vlan_filter_compile(out, OA_INGRESS, TC_CHAIN_VEIP,
				    FILTER_OUT_OF_BRIDGE, &veip->filter,
				    mac_next);
	if (veip_mac)
		mac_filter_compile(out, OA_INGRESS, TC_CHAIN_PORT_MAC,
				   &veip->mac, TC_CHAIN_DS_UNI);
	catch_all(out, OA_INGRESS, TC_CHAIN_DS_UNI, OA_CTL_PASS, 0);
	ingress_redirect(out, OA_MIRRED_INGRESS_REDIRECT, des->veip_device);
	tcrules_handles_set(out);
}

/**
 * veip_devices_compile - the filters of the GEM network devices of the
 * VEIP bridges
 * @des: the desired state
 * @plan: the plan
 *
 * Each live flood GEM port gets the filters of its bridge port. A steered
 * GEM port and a gem-mapper network device get no egress filter: the PON
 * data interface queued and policed their frames before it sent them there
 * (see gem_chain_fill()). What they receive passes the downstream policers
 * of their GEM ports, the inverse of the tagging operation of their bridge
 * port and its VLAN tagging filter (see veip_device_compile()). What each
 * device receives goes
 * to the VEIP device.
 */
static void veip_devices_compile(const struct desired *des,
				 struct tc_plan *plan)
{
	unsigned int i;

	for (i = 0; i < des->n_mapdevs; i++) {
		const struct model_bridge_port *port =
			mapdev_port_of(des, &des->mapdevs[i]);
		struct tc_device *dev;

		if (!port)
			continue;
		dev = device_new(plan, des->mapdevs[i].ifname);
		if (dev)
			veip_device_compile(dev, des, port);
	}

	for (i = 0; i < des->n_gems; i++) {
		const struct model_gem *gem = &des->gems[i];
		const struct model_bridge_port *port = NULL;
		struct tc_device *dev;

		if ((!gem->flood && !gem->steered) ||
		    gem->state != GEM_STATE_LIVE)
			continue;
		port = gem->flood ? veip_port_of(des, gem) :
				    veip_port_of_gem(des, gem);
		if (!port)
			continue;
		dev = device_new(plan, gem->ifname);
		if (!dev)
			continue;
		if (gem->steered) {
			veip_device_compile(dev, des, port);
			continue;
		}
		gem_ports_compile(&dev->filters, des, port, gem);
		ingress_redirect(&dev->filters, OA_MIRRED_INGRESS_REDIRECT,
				 des->veip_device);
		tcrules_handles_set(&dev->filters);
	}
}

static void veip_mcast_devices_compile(const struct desired *des,
				       struct tc_plan *plan)
{
	unsigned int i;

	for (i = 0; i < des->n_gems; i++) {
		const struct model_gem *gem = &des->gems[i];
		const struct model_bridge *bridge =
			veip_mcast_bridge_of(des, gem);
		struct tc_device *dev;

		if (!bridge || gem->bridge_me != bridge->me_id)
			continue;
		dev = device_new(plan, gem->ifname);
		if (!dev)
			continue;
		veip_mcast_compile(&dev->filters, des, gem, bridge);
		tcrules_handles_set(&dev->filters);
	}
}

/**
 * mapper_member_compile - a GEM device of a mapper that is no bridge port
 * @out: the filters
 * @des: the desired state
 * @port: the bridge port of the mapper
 * @gem: the GEM port
 *
 * Upstream the device takes the frames the mapper steers to it and queues
 * them. Downstream it polices its own frames and hands them to the device
 * that stands for the mapper in the bridge, ITU-T G.988 clause 9.3.10:
 * "Downstream traffic arriving on any of the IEEE 802.1p mapper's GEM
 * ports is directed to the mapper's root TP."
 */
static void mapper_member_compile(struct tc_filters *out,
				  const struct desired *des,
				  const struct model_bridge_port *port,
				  const struct model_gem *gem)
{
	const struct model_gem *root = NULL;
	unsigned int n;

	for (n = 0; n < port->n_gems && !root; n++) {
		if (model_port_gem_bridged(des, port, port->gem_ids[n]))
			root = model_gem_find(des, port->gem_ids[n]);
	}
	gem_queue_compile(out, TC_CHAIN_STEP1, TC_CHAIN_STEP1, gem);
	if (!gem->police_ds_set)
		catch_all(out, OA_INGRESS, TC_CHAIN_STEP1, OA_CTL_PASS, 0);
	if (root)
		ingress_redirect(out, OA_MIRRED_INGRESS_REDIRECT,
				 root->ifname);
}

static void report_filter(struct tc_filters *out, uint16_t prio,
			  const struct mcast_kind *kind, uint8_t mirred,
			  const char *device)
{
	struct oa_filter *tf = filter_new(out, OA_EGRESS, TC_CHAIN_STEP1, prio);

	if (!tf)
		return;
	mcast_kind_match(&tf->match, kind);
	tf->mirred = mirred;
	snprintf(tf->mirred_dev, sizeof(tf->mirred_dev), "%s", device);
}

static void veip_reports_compile(struct tc_filters *out,
				 const struct desired *des, uint8_t next_chain)
{
	bool tagged = model_veip_mcast_port(des)->mcast.us_control !=
		      MCAST_US_PASS;
	struct oa_filter *tf;
	unsigned int i;

	chain_move(out, OA_EGRESS, TC_CHAIN_UNI, TC_CHAIN_UPSTREAM);
	tf = filter_new(out, OA_EGRESS, TC_CHAIN_UNI, TC_PRIO_MCAST);
	if (tf)
		indev_match(&tf->match, MCAST_REPORT_DEVICE);
	filter_next(tf, tagged ? next_chain : TC_CHAIN_UPSTREAM);
	for (i = 0; i < ARRAY_SIZE(mcast_kinds); i++)
		if (mcast_kinds[i].icmp_type != ICMPV6_TYPE_MLD_QUERY)
			report_filter(out, TC_PRIO_MCAST + 1, &mcast_kinds[i],
				      OA_MIRRED_EGRESS_REDIRECT,
				      MCAST_REPORT_DEVICE);
	catch_all(out, OA_EGRESS, TC_CHAIN_UNI, OA_CTL_GOTO_CHAIN,
		  TC_CHAIN_UPSTREAM);
}

static void report_out_compile(struct tc_filters *out,
			       const struct desired *des)
{
	const struct model_mcast_port *mcast =
		&model_veip_mcast_port(des)->mcast;
	static const uint8_t ends[] = { TC_CHAIN_STEP2, TC_CHAIN_STEP3 };
	unsigned int i, first = out->n;

	mcast_us_compile(out, mcast);
	for (i = first; i < out->n; i++)
		out->f[i].dir = OA_EGRESS;
	for (i = 0; i < ARRAY_SIZE(ends); i++) {
		struct oa_filter *tf = filter_new(out, OA_EGRESS, ends[i],
						  TC_PRIO_CATCH_ALL);

		if (!tf)
			return;
		tf->mirred = OA_MIRRED_EGRESS_REDIRECT;
		snprintf(tf->mirred_dev, sizeof(tf->mirred_dev), "%s",
			 des->veip_device);
	}
}

static void report_device_compile(const struct desired *des,
				  struct tc_plan *plan)
{
	struct tc_device *dev = device_new(plan, MCAST_REPORT_DEVICE);
	struct tc_filters *out;
	struct oa_filter *tf;
	unsigned int i;

	if (!dev)
		return;
	out = &dev->filters;
	tf = filter_new(out, OA_EGRESS, TC_CHAIN_STEP1, TC_PRIO_MCAST);
	if (tf)
		indev_match(&tf->match, des->veip_device);
	tf = igmp_queries_filter(out, TC_PRIO_MCAST + 1);
	if (tf) {
		tf->mirred = OA_MIRRED_INGRESS_REDIRECT;
		snprintf(tf->mirred_dev, sizeof(tf->mirred_dev), "%s",
			 des->veip_device);
	}
	for (i = 0; i < ARRAY_SIZE(mcast_kinds); i++) {
		if (mcast_kinds[i].icmp_type == ICMPV6_TYPE_MLD_QUERY) {
			report_filter(out, TC_PRIO_MCAST + 2, &mcast_kinds[i],
				      OA_MIRRED_INGRESS_REDIRECT,
				      des->veip_device);
			continue;
		}
		tf = filter_new(out, OA_EGRESS, TC_CHAIN_STEP1,
				TC_PRIO_MCAST + 2);
		if (tf)
			mcast_kind_match(&tf->match, &mcast_kinds[i]);
		filter_next(tf, TC_CHAIN_MCAST_US);
	}
	report_out_compile(out, des);
	catch_all(out, OA_EGRESS, TC_CHAIN_STEP1, OA_CTL_DROP, 0);
	tcrules_handles_set(out);
}

/**
 * tcrules_devices_compile - the tc filters of the GEM and UNI network devices
 * @des: the desired state
 * @plan: one filter set per device, overwritten. A plan that was never
 *	  compiled must be zeroed; tcrules_plan_free() releases it
 *
 * The plan holds TC_DEVICE_MAX devices. A device that does not fit, or for
 * which memory is short, is counted in the member dropped of @plan.
 *
 * Every subscriber port and every GEM network device of a Linux bridge gets
 * its own filters on its own clsact; so does the bridge device that an IP
 * host sits on. The GEM network device of an IP host without a bridge
 * carries the IP host side and the GEM side in one set.
 * The GEM network device of a VEIP bridge's flood or steered GEM port hands
 * what it receives to the VEIP device, as the one of a multicast GEM port
 * does (see veip_mcast_compile()). The other GEM network devices of an
 * 802.1p mapper hand what they receive to the one that is the bridge port.
 */
void tcrules_devices_compile(const struct desired *des, struct tc_plan *plan)
{
	unsigned int i, j, n;

	plan->n = 0;
	plan->dropped = 0;
	veip_devices_compile(des, plan);
	veip_mcast_devices_compile(des, plan);
	if (des->mcast_report_ready)
		report_device_compile(des, plan);
	for (i = 0; i < des->n_bridges; i++) {
		const struct model_bridge *bridge = &des->bridges[i];

		if (!bridge->sfu)
			continue;
		if (bridge->uni_mapper) {
			uni_mapper_compile(des, bridge, plan);
			continue;
		}
		if (!bridge->bridged) {
			iphost_device_compile(des, bridge, plan);
			continue;
		}
		bridge_host_compile(bridge, plan);
		for (j = 0; j < bridge->n_ports; j++) {
			const struct model_bridge_port *port =
				&bridge->ports[j];
			const struct model_bridge *veip;
			struct tc_device *dev;

			if (port->kind == PORT_UNI && port->device[0]) {
				dev = device_new(plan, port->device);
				if (!dev)
					continue;
				uni_port_compile(&dev->filters, port,
						 &bridge->rate);
				if (bridge->mcast_gated)
					uni_gate_compile(&dev->filters, des,
							 bridge, port);
				tcrules_handles_set(&dev->filters);
				continue;
			}
			for (n = 0; n < port->n_gems; n++) {
				const struct model_gem *gem =
					model_gem_find(des, port->gem_ids[n]);

				if (!gem || !gem->netdev)
					continue;
				dev = device_new(plan, gem->ifname);
				if (!dev)
					continue;
				if (model_port_gem_bridged(des, port,
							   gem->gem_id))
					gem_ports_compile(&dev->filters, des,
							  port, gem);
				else
					mapper_member_compile(&dev->filters,
							      des, port, gem);
				veip = veip_mcast_bridge_of(des, gem);
				if (veip)
					veip_mcast_compile(&dev->filters, des,
							   gem, veip);
				tcrules_handles_set(&dev->filters);
			}
		}
	}
}
