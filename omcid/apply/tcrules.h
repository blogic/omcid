/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: tc rules
 *
 * From the desired state to tc filters: the extended VLAN tagging
 * operations (ITU-T G.988 clause 9.3.13) as flower matches with vlan
 * actions; the queue of the control frames and of each GEM port as a
 * skbedit priority; the traffic descriptors as policers. A pure function;
 * nothing here touches the system.
 */
#ifndef OMCID_TCRULES_H
#define OMCID_TCRULES_H

#include <stdbool.h>
#include <stdint.h>

#include "model/model.h"

#define TC_FILTER_MAX		512
#define TC_GROUP_PREFIXES_MAX	128
#define TC_GATE_FILTERS_MAX	256
#define TC_PRIO_CATCH_ALL	0xffff
#define TC_PRIO_DS_RULES	0x1000
#define TC_PRIO_LOCK		0x0001
#define TC_PRIO_MCAST		0x0001
#define TC_PRIO_JOIN		0x0001
#define TC_PRIO_CONTROL		0x000c
#define TC_PRIO_RULES		0x0010
#define TC_CONTROL_VLANS_MAX	2
#define TC_VLANS_MAX		2
#define TC_CONTROL_PRIORITY	MODEL_QUEUE_CONTROL
#define TC_ETS_QUANTUM_PER_WEIGHT	1514

#define TC_CHAIN_UNI		0
#define TC_CHAIN_ANI		1
#define TC_CHAIN_QUEUE		2
#define TC_CHAIN_VEIP		3
#define TC_CHAIN_CONTROL	4
#define TC_CHAIN_PORT_MAC	5
#define TC_CHAIN_RATE		6
#define TC_CHAIN_CONTROL_TYPE	7
#define TC_CHAIN_CONTROL_UDP	8
#define TC_CHAIN_CONTROL_DNS6	9
#define TC_CHAIN_MCAST_US	10
#define TC_CHAIN_BRIDGED	11
#define TC_CHAIN_GATE		12
#define TC_CHAIN_UPSTREAM	13
#define TC_CHAIN_PORT_POLICE	14
#define TC_CHAIN_HOST_POLICE	15
#define TC_CHAINS		256
#define TC_CHAIN_GEM_BASE	16
#define TC_CHAIN_GATE_PASS	30
#define TC_CHAIN_JOIN		31
#define TC_CHAIN_REPORT_BASE	32
#define TC_CHAIN_REPORT_OUT	63
#define TC_CHAIN_MAC_BASE	(TC_CHAIN_GEM_BASE + MODEL_GEM_MAX)
#define TC_CHAIN_SCOPE_BASE	(TC_CHAIN_NONE - 2 * (MODEL_SCOPE_MAX - 1))
#define TC_CHAIN_DS_POLICE	0
#define TC_CHAIN_DS_UNI		1
#define TC_CHAIN_DS_PORT	2
#define TC_CHAIN_DS_ANI		4
#define TC_CHAIN_NONE		0xff
#define TC_CHAIN_STEP1	0
#define TC_CHAIN_STEP2	1
#define TC_CHAIN_STEP3	2
#define TC_CHAIN_STEP4	3
#define TC_CHAIN_STEP5	4
#define TC_DEVICE_MAX		64
#define TC_COOKIE		"omcid"
#define TC_COOKIE_LEN		(sizeof(TC_COOKIE) - 1)

#define ETH_TYPE_IPV4		0x0800
#define ETH_TYPE_ARP		0x0806
#define ETH_TYPE_8021Q		0x8100
#define ETH_TYPE_8021AD		0x88a8
#define ETH_TYPE_IPV6		0x86dd
#define ETH_TYPE_PPPOE_DISC	0x8863
#define ETH_TYPE_PPPOE_SESS	0x8864
#define ETH_TYPE_EAPOL		0x888e
#define ETH_TYPE_RARP		0x8035
#define ETH_TYPE_IPX		0x8137
#define ETH_TYPE_APPLETALK	0x809b
#define ETH_TYPE_AARP		0x80f3
#define PPP_PROTO_IPV4		0x0021
#define PPP_PROTO_IPV6		0x0057
#define PPP_PROTO_IPCP		0x8021
#define PPP_PROTO_IPV6CP	0x8057
#define PPP_PROTO_LCP		0xc021
#define PPP_PROTO_C057		0xc057
#define PPP_PROTO_CHAP		0xc223
#define IP_PROTO_ICMP		1
#define IP_PROTO_IGMP		2
#define IP_PROTO_TCP		6
#define IP_PROTO_UDP		17
#define IP_PROTO_ICMPV6		58
#define PORT_DNS		53
#define PORT_DHCP_SERVER	67
#define PORT_DHCP_CLIENT	68
#define PORT_DHCPV6_CLIENT	546
#define PORT_DHCPV6_SERVER	547
#define ICMPV6_TYPE_MLD_QUERY	130
#define ICMPV6_TYPE_MLD_REPORT	131
#define ICMPV6_TYPE_MLD_DONE	132
#define ICMPV6_TYPE_ROUTER_SOL	133
#define ICMPV6_TYPE_ROUTER_ADV	134
#define ICMPV6_TYPE_NEIGH_SOL	135
#define ICMPV6_TYPE_NEIGH_ADV	136
#define ICMPV6_TYPE_MLDV2_REPORT	143
#define TCP_HDR_FIN		0x01
#define TCP_HDR_SYN		0x02
#define TCP_HDR_RST		0x04

/**
 * struct tc_filters - a set of tc filters
 * @f: the filters
 * @n: the number of filters in @f
 * @dropped: the filters that did not fit
 * @unsupported: the tagging rules tc cannot express
 */
struct tc_filters {
	struct oa_filter f[TC_FILTER_MAX];
	unsigned int n;
	unsigned int dropped;
	unsigned int unsupported;
};

/**
 * struct tc_device - the filters of one network device
 * @name: the network device
 * @filters: its filters
 */
struct tc_device {
	char name[IFNAMSIZ];
	struct tc_filters filters;
};

/**
 * struct tc_plan - the filter sets of the GEM and UNI network devices
 * @dev: the filter sets, allocated by tcrules_devices_compile()
 * @n: the number of filter sets in use
 * @dropped: the filter sets that did not fit or found no memory
 */
struct tc_plan {
	struct tc_device *dev[TC_DEVICE_MAX];
	unsigned int n;
	unsigned int dropped;
};

/**
 * struct tc_flow - the filters of a downstream flow that joins opened
 * @device: their network device
 * @hash: a hash over every field that the filters install
 * @n: the number of filters in @filter
 * @filter: the filters
 */
struct tc_flow {
	char device[IFNAMSIZ];
	uint32_t hash;
	unsigned int n;
	struct oa_filter filter[TC_VLANS_MAX];
};

bool tcrules_flow_compile(const struct desired *des,
			  const struct model_bridge_port *port,
			  const struct acl_range *range, unsigned int index,
			  struct tc_flow *flow);
struct oa_filter_seen tcrules_flow_seen(uint8_t dir, unsigned int index,
					unsigned int i);
int tcrules_flow_index(const struct oa_filter_seen *seen);
bool tcrules_vlan_effective(const struct model_vlan *vlan);
bool tcrules_vlan_flow_send(const struct model_vlan *vlan,
			    const struct model_push *flow,
			    struct model_push *wire);
bool tcrules_vlan_flow_returns(const struct model_vlan *vlan,
			       const struct model_push *flow,
			       const struct model_push *wire);
bool tcrules_vlan_push_get(const struct model_vlan *vlan,
			   struct model_push *push);
bool tcrules_push_same(const struct model_push *one,
		       const struct model_push *other);
void tcrules_lock_compile(struct tc_filters *out);
void tcrules_compile(const struct desired *des, struct tc_filters *out);
void tcrules_devices_compile(const struct desired *des, struct tc_plan *plan);
void tcrules_plan_free(struct tc_plan *plan);
void tcrules_handles_set(struct tc_filters *out);
bool tcrules_filter_same(const struct oa_filter *existing,
			 const struct oa_filter *requested);
void tcrules_priomap(const struct model_sched *sched, uint8_t *priomap);
void tcrules_ets(const struct model_sched *sched, struct oa_ets *ets);

#endif
