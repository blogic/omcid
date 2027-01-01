/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OMCID_MODEL_H
#define OMCID_MODEL_H

#include <stdbool.h>
#include <stdint.h>

#include <net/if.h>

#include <libomci-apply/apply.h>

#include "config.h"
#include "omci/mib.h"
#include "omci/omci.h"
#include "omci/tables.h"

#define MODEL_TCONT_MAX		32
#define MODEL_GEM_MAX		128
#define MODEL_MAP_MAX		64
#define MODEL_SCOPE_MAX		24
#define MODEL_VID_MAX		12
#define MODEL_QUEUES		8
#define MODEL_QUEUES_DATA	7
#define MODEL_QUEUE_CONTROL	7
#define MODEL_VLAN_RULES_MAX	EVTOCD_ROWS_MAX
#define MODEL_BRIDGE_MAX	8
#define MODEL_BRIDGE_PORTS_MAX	16
#define MODEL_PORT_GEMS_MAX	8
#define MODEL_MAC_ENTRIES_MAX	FILTER_ROWS_MAX
#define MODEL_PBITS		8
#define MODEL_MAPDEV_MAX	8
#define MODEL_ACL_RANGES_MAX	32
#define MODEL_MCAST_PROFILE_MAX	8
#define MODEL_MAPPER_RULES_MAX	(MODEL_PBITS * (MODEL_MAPDEV_MAX + 1))

#define PORT_FILTER_ROW			8
#define PORT_FILTER_ROW_FILTER		0x01
#define PORT_FILTER_ROW_SOURCE		0x02
#define PREASSIGN_GROUPS		10

#define RATE_LIMITER_PARENT		1
#define RATE_LIMITER_TP_TYPE		2
#define RATE_LIMITER_BROADCAST		4
#define RATE_LIMITER_MULTICAST		5
#define RATE_LIMITER_TP_BRIDGE		1
#define RATE_LIMITER_TP_MAPPER		2

#define TRAFFIC_DESCRIPTOR_NULL		0xffff

#define TCONT_ALLOC_UNASSIGNED		0xffff
#define TCONT_ALLOC_UNASSIGNED_GPON	0x00ff

#define GEM_DIR_UPSTREAM		1
#define GEM_DIR_DOWNSTREAM		2
#define GEM_DIR_BIDIR			3

#define IWTP_OPTION_BRIDGE		1
#define IWTP_OPTION_MAPPER		5
#define IWTP_OPTION_BROADCAST		6
#define IWTP_OPTION			2

#define BRIDGE_PORT_TP_PPTP_UNI		1
#define BRIDGE_PORT_TP_MAPPER		3
#define BRIDGE_PORT_TP_IPHOST		4
#define BRIDGE_PORT_TP_GEM_IWTP		5
#define BRIDGE_PORT_TP_MCAST_IWTP	6
#define BRIDGE_PORT_TP_VEIP		11

#define MAPPER_UNMARKED_DSCP		0
#define MAPPER_UNMARKED_DEFAULT_PBIT	1
#define MAPPER_POINTER_NULL		0xffff
#define MAPPER_TP_POINTER		1
#define MAPPER_TP_TYPE			13
#define MAPPER_TP_BRIDGING		0
#define MAPPER_TP_PPTP_ETH_UNI		1
#define MAPPER_GEM_NONE			0xffffffff
#define MODEL_MAP_DISCARD		0xfffffffe
#define MODEL_MAP_SCOPE_BASE		0xffffff00
#define MODEL_MAP_SCOPE(scope)		(MODEL_MAP_SCOPE_BASE | (scope))
#define MODEL_SCOPE_ROOT		0
#define MODEL_SCOPE_NONE		0xff

#define TCONT_POLICY			3
#define SCHED_POLICY			3

#define SCHED_POLICY_STRICT		1
#define SCHED_POLICY_WRR		2

#define QUEUE_UPSTREAM			0x8000
#define QUEUE_COLOR_MARKING		16

#define EVTOCD_ASSOC_BRIDGE_PORT	0
#define EVTOCD_ASSOC_MAPPER		1
#define EVTOCD_ASSOC_PPTP_ETH_UNI	2
#define EVTOCD_ASSOC_IPHOST		3
#define EVTOCD_ASSOC_GEM_IWTP		5
#define EVTOCD_ASSOC_MCAST_IWTP		6
#define EVTOCD_ASSOC_VEIP		10

#define EVTOCD_PRIO_DEFAULT		14
#define EVTOCD_PRIO_NONE		15
#define EVTOCD_VID_ANY			4096
#define EVTOCD_VID_COPY_INNER		4096
#define EVTOCD_VID_COPY_OUTER		4097
#define EVTOCD_PRIO_COPY_INNER		8
#define EVTOCD_PRIO_COPY_OUTER		9
#define EVTOCD_PRIO_FROM_DSCP		10
#define EVTOCD_REMOVE_DISCARD		3

#define EVTOCD_TPID_FILTER_ANY		0
#define EVTOCD_TPID_FILTER_8100		4
#define EVTOCD_TPID_FILTER_INPUT	5
#define EVTOCD_TPID_FILTER_INPUT_DEI0	6
#define EVTOCD_TPID_FILTER_INPUT_DEI1	7

#define EVTOCD_TPID_COPY_INNER		0
#define EVTOCD_TPID_COPY_OUTER		1
#define EVTOCD_TPID_OUTPUT_DEI_INNER	2
#define EVTOCD_TPID_OUTPUT_DEI_OUTER	3
#define EVTOCD_TPID_8100		4
#define EVTOCD_TPID_OUTPUT_DEI0		6
#define EVTOCD_TPID_OUTPUT_DEI1		7

#define EVTOCD_ETHERTYPE_ANY		0
#define EVTOCD_ETHERTYPE_IPV4		1
#define EVTOCD_ETHERTYPE_PPPOE		2
#define EVTOCD_ETHERTYPE_ARP		3
#define EVTOCD_ETHERTYPE_IPV6		4
#define EVTOCD_ETHERTYPE_EAPOL		5

#define EVTOCD_DS_INVERSE		0
#define EVTOCD_DS_FORWARD		1
#define EVTOCD_DS_VID_PBIT		2
#define EVTOCD_DS_VID			3
#define EVTOCD_DS_PBIT			4
#define EVTOCD_DS_VID_PBIT_DISCARD	5
#define EVTOCD_DS_VID_DISCARD		6
#define EVTOCD_DS_PBIT_DISCARD		7
#define EVTOCD_DS_DISCARD		8

#define UNI_AUTODETECT			3
#define UNI_OP_STATE			6
#define UNI_ADMIN_STATE			5
#define ETH_FRAME_OVERHEAD		18
#define UNI_MAX_FRAME_SIZE		8
#define UNI_G_ADMIN_STATE		2
#define ONU_G_ADMIN_STATE		7
#define CIRCUIT_PACK_ADMIN_STATE	6
#define VEIP_ADMIN_STATE		1
#define PORT_DESIGNATION_DESIGNATED	1
#define PORT_DESIGNATION_STATE		2
#define BRIDGE_STP			1
#define BRIDGE_LEARNING			2
#define BRIDGE_PORT_BRIDGING		3
#define BRIDGE_PRIORITY			4
#define BRIDGE_MAX_AGE			5
#define BRIDGE_HELLO_TIME		6
#define BRIDGE_FORWARD_DELAY		7
#define BRIDGE_UNKNOWN_DISCARD		8
#define BRIDGE_AGEING			10
#define BRIDGE_STP_TICKS		256
#define BRIDGE_CONFIG_MAC		1
#define BRIDGE_CONFIG_PRIORITY		2
#define BRIDGE_CONFIG_ROOT		3
#define BRIDGE_CONFIG_ROOT_COST		4
#define BRIDGE_CONFIG_ROOT_PORT		6
#define BRIDGE_CONFIG_HELLO_TIME	7
#define BRIDGE_CONFIG_FORWARD_DELAY	8
#define BRIDGE_PORT_BRIDGE_ID		1
#define BRIDGE_PORT_NUM			2
#define BRIDGE_PORT_TP_TYPE		3
#define BRIDGE_PORT_TP_POINTER		4
#define BRIDGE_PORT_PATH_COST		6
#define BRIDGE_PORT_STP			7
#define BRIDGE_PORT_MAC			10
#define BRIDGE_PORT_OUTBOUND_TD		11
#define BRIDGE_PORT_INBOUND_TD		12
#define BRIDGE_PORT_ALARM_BLOCKING	0
#define IPHOST_OPTIONS			1
#define IPHOST_MAC			2
#define IPHOST_ADDRESS			4
#define IPHOST_MASK			5
#define IPHOST_GATEWAY			6
#define IPHOST_DNS1			7
#define IPHOST_DNS2			8
#define IPHOST_CURRENT_ADDRESS		9
#define IPHOST_CURRENT_MASK		10
#define IPHOST_CURRENT_GATEWAY		11
#define IPHOST_CURRENT_DNS1		12
#define IPHOST_CURRENT_DNS2		13
#define IPHOST_OPTION_DHCP		0x01
#define IPHOST_OPTION_PING		0x02
#define IPHOST_OPTION_TRACEROUTE	0x04
#define IPHOST_OPTION_STACK		0x08
#define MCAST_OPS_VERSION		1
#define MCAST_OPS_FUNCTION		2
#define MCAST_OPS_IMMEDIATE_LEAVE	3
#define MCAST_OPS_US_TCI		4
#define MCAST_OPS_US_TAG_CONTROL	5
#define MCAST_OPS_US_RATE		6
#define MCAST_OPS_DYNAMIC_ACL		7
#define MCAST_OPS_STATIC_ACL		8
#define MCAST_OPS_ROBUSTNESS		10
#define MCAST_OPS_QUERIER_IP		11
#define MCAST_OPS_QUERY_INTERVAL	12
#define MCAST_OPS_QUERY_RESPONSE	13
#define MCAST_OPS_LAST_MEMBER		14
#define MCAST_OPS_UNAUTHORISED		15
#define MCAST_OPS_DS_TCI		16
#define MCAST_SUBSCR_ME_TYPE		1
#define MCAST_SUBSCR_PROFILE		2
#define MCAST_SUBSCR_MAX_GROUPS		3
#define MCAST_SUBSCR_MAX_BANDWIDTH	4
#define MCAST_SUBSCR_PACKAGES		6
#define MCAST_SUBSCR_PREVIEW		7
#define MCAST_SUBSCR_TYPE_BRIDGE_PORT	0
#define MCAST_PACKAGE_ROW		20
#define MCAST_VID_UNSPECIFIED		0xffff
#define MCAST_VID_MAX			4094
#define MCAST_VID_UNTAGGED		4096
#define MCAST_VID_TAGGED		4097
#define MCAST_IGMP_V2			2
#define MCAST_IGMP_V3			3
#define MCAST_MLD_V1			16
#define MCAST_MLD_V2			17
#define MCAST_FUNCTION_SNOOPING		0
#define MCAST_REPORT_DEVICE		"mcast0"
#define MCAST_ROBUSTNESS_DEFAULT	2
#define MCAST_QUERY_INTERVAL_DEFAULT	125
#define MCAST_QUERY_RESPONSE_DEFAULT	100
#define MCAST_LAST_MEMBER_DEFAULT	10
#define MCAST_CS_PER_S			100
#define MCAST_CS_PER_DS			10

/**
 * enum model_gem_state - whether a GEM port can carry traffic
 * @GEM_STATE_LIVE: it can
 * @GEM_STATE_NO_TCONT: an upstream GEM port without a T-CONT
 * @GEM_STATE_UNSUPPORTED_KEY_RING: an unknown key ring
 * @GEM_STATE_UNSUPPORTED_TCONT: an upstream GEM port on a T-CONT at
 *				 an index of MODEL_TCONT_MAX or above, which
 *				 the reconciler does not set
 * @GEM_STATE_JOINED: a one-way GEM port that is part of the live GEM port with
 *		      the same id and the opposite direction
 */
enum model_gem_state {
	GEM_STATE_LIVE,
	GEM_STATE_NO_TCONT,
	GEM_STATE_UNSUPPORTED_KEY_RING,
	GEM_STATE_UNSUPPORTED_TCONT,
	GEM_STATE_JOINED,
};

/**
 * enum bridge_port_state - the port state of a MAC bridge port
 * @PORT_STATE_DISABLED: administratively locked
 * @PORT_STATE_LISTENING: the spanning tree listens
 * @PORT_STATE_LEARNING: the spanning tree learns addresses
 * @PORT_STATE_FORWARDING: the spanning tree forwards
 * @PORT_STATE_BLOCKING: the spanning tree blocks the port
 * @PORT_STATE_LINKDOWN: the Ethernet link is down
 * @PORT_STATE_STP_OFF: the link is up and no spanning tree runs on the port
 *
 * The values are those of ITU-T G.988 clause 9.3.5.
 */
enum bridge_port_state {
	PORT_STATE_DISABLED,
	PORT_STATE_LISTENING,
	PORT_STATE_LEARNING,
	PORT_STATE_FORWARDING,
	PORT_STATE_BLOCKING,
	PORT_STATE_LINKDOWN,
	PORT_STATE_STP_OFF,
};

enum model_port_place {
	PORT_PLACE_NONE,
	PORT_PLACE_PON,
	PORT_PLACE_DEVICE,
};

/**
 * enum model_port_kind - what a MAC bridge port points at
 * @PORT_UNI: a PPTP Ethernet UNI
 * @PORT_VEIP: the virtual Ethernet interface point
 * @PORT_GEM: a GEM interworking termination point
 * @PORT_MAPPER: an 802.1p mapper service profile
 * @PORT_MCAST: a multicast GEM interworking termination point
 * @PORT_IPHOST: an IP host config data
 * @PORT_UNKNOWN: any other termination point
 */
enum model_port_kind {
	PORT_UNI,
	PORT_VEIP,
	PORT_GEM,
	PORT_MAPPER,
	PORT_MCAST,
	PORT_IPHOST,
	PORT_UNKNOWN,
};

/**
 * enum mcast_us_control - the upstream IGMP and MLD tag control
 * @MCAST_US_PASS: pass the upstream IGMP and MLD traffic unchanged
 * @MCAST_US_ADD: add the upstream IGMP TCI as a tag
 * @MCAST_US_REPLACE: replace the whole TCI
 * @MCAST_US_REPLACE_VID: replace only the VID
 *
 * The values are those of ITU-T G.988 clause 9.3.27.
 */
enum mcast_us_control {
	MCAST_US_PASS,
	MCAST_US_ADD,
	MCAST_US_REPLACE,
	MCAST_US_REPLACE_VID,
};

/**
 * enum mcast_ds_control - the downstream IGMP and multicast TCI control
 * @MCAST_DS_PASS: pass the downstream traffic unchanged
 * @MCAST_DS_STRIP: strip the outer tag
 * @MCAST_DS_ADD: add the tag of the attribute
 * @MCAST_DS_REPLACE: replace the tag with that of the attribute
 * @MCAST_DS_REPLACE_VID: replace only the VID
 * @MCAST_DS_ADD_UNI: add the tag of the VID (UNI) of the service package
 * @MCAST_DS_REPLACE_UNI: replace the tag with the VID (UNI)
 * @MCAST_DS_REPLACE_VID_UNI: replace only the VID with the VID (UNI)
 *
 * The values are those of ITU-T G.988 clause 9.3.27.
 */
enum mcast_ds_control {
	MCAST_DS_PASS,
	MCAST_DS_STRIP,
	MCAST_DS_ADD,
	MCAST_DS_REPLACE,
	MCAST_DS_REPLACE_VID,
	MCAST_DS_ADD_UNI,
	MCAST_DS_REPLACE_UNI,
	MCAST_DS_REPLACE_VID_UNI,
};

/**
 * enum mcast_unsupported - the multicast features the model does not build
 * @MCAST_UNSUP_DYNAMIC_ACL: a dynamic access control list with too many rows
 * @MCAST_UNSUP_STATIC_ACL: a static access control list with too many rows
 * @MCAST_UNSUP_BANDWIDTH: a maximum multicast bandwidth
 * @MCAST_UNSUP_PACKAGES: more than one service package
 * @MCAST_UNSUP_PREVIEW: a preview table
 * @MCAST_UNSUP_DS_UNI_VID: a downstream control with a VID (UNI) that is no
 *			   VID of a tag
 * @MCAST_UNSUP_PROFILES: more than MODEL_MCAST_PROFILE_MAX profiles
 * @MCAST_UNSUP_QUERIER_IP: a querier IP address
 * @MCAST_UNSUP_VEIP: on a bridge that is not built, a downstream tag control
 *		      that changes a frame, while an SFU bridge has the same
 *		      multicast GEM port
 * @MCAST_UNSUP_GEM_PORTS: a multicast address row with the GEM port-ID of
 *			   another GEM port than that of its bridge port
 */
enum mcast_unsupported {
	MCAST_UNSUP_DYNAMIC_ACL = 1 << 0,
	MCAST_UNSUP_STATIC_ACL = 1 << 1,
	MCAST_UNSUP_BANDWIDTH = 1 << 2,
	MCAST_UNSUP_PACKAGES = 1 << 3,
	MCAST_UNSUP_PREVIEW = 1 << 4,
	MCAST_UNSUP_DS_UNI_VID = 1 << 5,
	MCAST_UNSUP_PROFILES = 1 << 6,
	MCAST_UNSUP_QUERIER_IP = 1 << 7,
	MCAST_UNSUP_VEIP = 1 << 8,
	MCAST_UNSUP_GEM_PORTS = 1 << 9,
};

/**
 * enum brport_router - the multicast router mode of a Linux bridge port
 * @BRPORT_ROUTER_DISABLED: never a multicast router port
 * @BRPORT_ROUTER_LEARN: a multicast router port when queries arrive
 * @BRPORT_ROUTER_PERMANENT: always a multicast router port
 */
enum brport_router {
	BRPORT_ROUTER_DISABLED,
	BRPORT_ROUTER_LEARN,
	BRPORT_ROUTER_PERMANENT,
};

/**
 * enum model_filter_action - what a VLAN tagging filter does to frames
 * @FILTER_BRIDGE: bridge them
 * @FILTER_DISCARD: discard them
 * @FILTER_POSITIVE: bridge only those that match the filter list
 * @FILTER_NEGATIVE: bridge only those that do not match the filter list
 * @FILTER_POSITIVE_DA: as @FILTER_POSITIVE, forwarded by destination
 *			address only and never flooded (ITU-T G.988 clause
 *			9.3.11 action j)
 */
enum model_filter_action {
	FILTER_BRIDGE,
	FILTER_DISCARD,
	FILTER_POSITIVE,
	FILTER_NEGATIVE,
	FILTER_POSITIVE_DA,
};

/**
 * enum model_filter_field - the field of the tag a VLAN filter compares
 * @FILTER_FIELD_NONE: none
 * @FILTER_FIELD_VID: the VID
 * @FILTER_FIELD_PBIT: the priority
 * @FILTER_FIELD_TCI: the whole TCI
 */
enum model_filter_field {
	FILTER_FIELD_NONE,
	FILTER_FIELD_VID,
	FILTER_FIELD_PBIT,
	FILTER_FIELD_TCI,
};

/**
 * struct model_tcont - a T-CONT with an alloc-id
 * @me_id: the T-CONT instance
 * @index: the index of the T-CONT: the low byte of @me_id, until the
 *	   reconciler gives it the index that holds @alloc_id in the kernel
 * @alloc_id: the alloc-id
 */
struct model_tcont {
	uint16_t me_id;
	uint32_t index;
	uint32_t alloc_id;
};

/**
 * enum mcast_family - the two families of group addresses
 * @MCAST_FAMILY_IPV4: IPv4
 * @MCAST_FAMILY_IPV6: IPv6
 * @MCAST_FAMILY_COUNT: the number of families
 */
enum mcast_family {
	MCAST_FAMILY_IPV4,
	MCAST_FAMILY_IPV6,
	MCAST_FAMILY_COUNT,
};

/**
 * struct model_mcast_range - a range of destination MAC addresses
 * @first: the low bits of the first address
 * @last: the low bits of the last address
 */
struct model_mcast_range {
	uint32_t first;
	uint32_t last;
};

/**
 * struct model_mcast_groups - the groups a multicast GEM port carries
 * @limited: whether @ranges leave any group of the family out
 * @n_ranges: the number of ranges
 * @ranges: the ranges in ascending order, with a gap between two of them:
 *	    23 bits of an IPv4 group (RFC 1112 clause 6.4), 32 bits of an
 *	    IPv6 group (RFC 2464 clause 7)
 */
struct model_mcast_groups {
	bool limited;
	unsigned int n_ranges;
	struct model_mcast_range ranges[2 * MCAST_IWTP_ROWS_MAX];
};

/**
 * struct model_mcast_acl - an access control list of a profile
 * @n: the number of flows in @ranges
 * @dropped: the flows beyond MODEL_ACL_RANGES_MAX
 * @ranges: the downstream flows the list names
 */
struct model_mcast_acl {
	unsigned int n;
	unsigned int dropped;
	struct acl_range ranges[MODEL_ACL_RANGES_MAX];
};

/**
 * struct model_mcast_profile - a multicast operations profile in use
 * @me_id: the instance
 * @immediate_leave: whether a leave stops the group at once
 * @unauthorised_forward: whether the OLT gets the joins of the other groups
 * @robustness: the robustness, 0 to take it from the upstream queries
 * @timers: the settings that a Linux bridge takes from the profile
 * @dynamic_acl: the groups that a subscriber can join
 * @static_acl: the groups that a subscriber gets without a join
 */
struct model_mcast_profile {
	uint16_t me_id;
	bool immediate_leave;
	bool unauthorised_forward;
	uint8_t robustness;
	struct oa_bridge_mcast timers;
	struct model_mcast_acl dynamic_acl;
	struct model_mcast_acl static_acl;
};

/**
 * struct model_mcast_port - the multicast tagging of a subscriber port
 * @profile_set: whether a multicast subscriber config info names a profile
 * @profile_me: the multicast operations profile instance
 * @package_vid: the VID (UNI) of the service package, or
 *		 MCAST_VID_UNSPECIFIED
 * @us_control: the upstream IGMP tag control, enum mcast_us_control
 * @us_tci: the upstream IGMP TCI
 * @us_rate: the upstream IGMP rate, messages per second
 * @ds_control: the downstream control, enum mcast_ds_control
 * @ds_tci: the downstream TCI
 */
struct model_mcast_port {
	bool profile_set;
	uint16_t profile_me;
	uint16_t package_vid;
	uint8_t us_control;
	uint16_t us_tci;
	uint32_t us_rate;
	uint8_t ds_control;
	uint16_t ds_tci;
};

struct model_push {
	bool set;
	uint16_t tpid;
	uint16_t vid;
	uint8_t pbit;
};

/**
 * struct model_gem - a GEM port
 * @me_id: the GEM port network CTP instance
 * @gem_id: the GEM port id
 * @dir: the direction of ITU-T G.988 clause 9.2.3: GEM_DIR_UPSTREAM,
 *	 GEM_DIR_DOWNSTREAM or GEM_DIR_BIDIR. The live GEM port of two joined
 *	 ones is GEM_DIR_BIDIR
 * @ctp_dir: the direction of the GEM port network CTP itself
 * @tcont_index: the index of its T-CONT, -1 for none
 * @key_ring: the encryption key ring
 * @state: enum model_gem_state
 * @hwq: the hardware queue of its upstream priority queue, -1 for none
 * @no_offload: whether its flows stay away from the offload
 * @push: the tag that an offloaded upstream flow takes: an untagged flow, or
 *	  a flow of @flow_vid
 * @flow_vid: the VID of the flows on the PON data interface that belong to
 *	      the service of the GEM port, 0 for none
 * @police_us_set: whether @police_us holds a policer
 * @police_ds_set: whether @police_ds holds a policer
 * @police_us: the upstream policer
 * @police_ds: the downstream policer
 * @netdev: whether the GEM port has its own network device
 * @flood: whether that device is a flood port of a VEIP bridge
 * @steered: whether the PON data interface sends the upstream frames of the
 *	     GEM port to that device, as the port of a VEIP bridge whose rules
 *	     the mapper of the data interface cannot hold
 * @veip_mcast: whether the VEIP device takes the frames of that device, as
 *		the multicast GEM port of a VEIP bridge
 * @bridge_me: the MAC bridge service profile the device joins
 * @ds_port_set: whether @ds_port holds a bridge port
 * @ds_port: the bridge port instance whose rules apply to the downstream
 *	     frames, when it is not the one that holds the GEM port
 * @ifname: the name of the device
 * @mapper: the gem-mapper network device the upstream frames of the GEM
 *	    port go through, empty for the mapper of the data interface
 * @mac_set: whether @mac holds an address for the device
 * @mac: the MAC address of the device
 */
struct model_gem {
	uint16_t me_id;
	uint32_t gem_id;
	uint32_t dir;
	uint32_t ctp_dir;
	int tcont_index;
	uint32_t key_ring;
	uint8_t state;
	int8_t hwq;
	bool no_offload;
	struct model_push push;
	uint16_t flow_vid;
	bool police_us_set;
	bool police_ds_set;
	struct oa_police police_us;
	struct oa_police police_ds;
	bool netdev;
	bool flood;
	bool steered;
	bool veip_mcast;
	uint16_t bridge_me;
	bool ds_port_set;
	uint16_t ds_port;
	char ifname[IFNAMSIZ];
	char mapper[IFNAMSIZ];
	bool mac_set;
	uint8_t mac[6];
};

/**
 * struct model_mapdev - an 802.1p mapper of the kernel
 * @me_id: the 802.1p mapper service profile instance, 0 for the mapper of
 *	   the PON data interface
 * @ifname: the gem-mapper network device, empty for the PON data interface
 * @gem_of_pbit: the GEM port of each P-bit, MAPPER_GEM_NONE for none
 *
 * A tagged frame takes the P-bit of its outer tag, an untagged frame its
 * skb priority modulo 8.
 */
struct model_mapdev {
	uint16_t me_id;
	char ifname[IFNAMSIZ];
	uint32_t gem_of_pbit[MODEL_PBITS];
};

/**
 * struct model_map - a steering rule of the VEIP path
 * @gem_id: the GEM port the frames go to, MODEL_MAP_DISCARD, or
 *	    MODEL_MAP_SCOPE() for frames that go on to another scope
 * @tag: 0 untagged, 1 tagged, -1 either
 * @vid: the VID, or -1
 * @pbit: the P-bit, or -1
 * @dscp: the DSCP, or -1
 * @scope: the scope whose frames the rule takes, see struct model_scope
 */
struct model_map {
	uint32_t gem_id;
	int tag;
	int vid;
	int pbit;
	int dscp;
	uint8_t scope;
};

struct model_scope {
	bool tagging;
	bool rest;
	uint8_t bridge;
	uint8_t port;
	uint8_t next;
};

/**
 * struct model_mapper - the P-bit table of an 802.1p mapper
 * @present: whether the table was decoded
 * @unmarked: the unmarked frame option, MAPPER_UNMARKED_DSCP or
 *	      MAPPER_UNMARKED_DEFAULT_PBIT
 * @default_pbit: the default P-bit assumption
 * @dscp_set: whether @dscp_pbit holds a mapping
 * @dscp_pbit: the P-bit of each DSCP value
 * @gem_of_pbit: the GEM port of each P-bit, MODEL_MAP_DISCARD or
 *		 MAPPER_GEM_NONE
 */
struct model_mapper {
	bool present;
	uint8_t unmarked;
	uint8_t default_pbit;
	bool dscp_set;
	uint8_t dscp_pbit[64];
	uint32_t gem_of_pbit[8];
};

/**
 * struct model_sched - the scheduler of one T-CONT
 * @tcont_index: the index of the T-CONT
 * @nstrict: the number of strict priority hardware queues, the highest
 * @quanta: the weights; entry @nstrict + r holds that of the weighted
 *	    queue of rank r
 * @queue_me: the priority queue instance on each hardware queue, 0 for none
 * @shared_me: a priority queue instance that shares a hardware queue, or 0
 * @shared_hwq: the hardware queue of @shared_me
 */
struct model_sched {
	uint32_t tcont_index;
	uint8_t nstrict;
	uint8_t quanta[MODEL_QUEUES];
	uint16_t queue_me[MODEL_QUEUES];
	uint16_t shared_me;
	uint8_t shared_hwq;
};

/**
 * struct model_vlan_rule - one row of the tagging operation table
 * @f_outer_prio: the filter outer priority
 * @f_outer_vid: the filter outer VID
 * @f_outer_tpid: the filter outer TPID/DEI
 * @f_inner_prio: the filter inner priority
 * @f_inner_vid: the filter inner VID
 * @f_inner_tpid: the filter inner TPID/DEI
 * @f_ethertype: the filter Ethertype
 * @f_extended: the filter on extended criteria
 * @t_remove: the treatment tags to remove
 * @t_outer_prio: the treatment outer priority
 * @t_outer_vid: the treatment outer VID
 * @t_outer_tpid: the treatment outer TPID/DEI
 * @t_inner_prio: the treatment inner priority
 * @t_inner_vid: the treatment inner VID
 * @t_inner_tpid: the treatment inner TPID/DEI
 *
 * The fields are those of ITU-T G.988 Figure 9.3.13-1.
 */
struct model_vlan_rule {
	uint8_t f_outer_prio;
	uint16_t f_outer_vid;
	uint8_t f_outer_tpid;
	uint8_t f_inner_prio;
	uint16_t f_inner_vid;
	uint8_t f_inner_tpid;
	uint8_t f_ethertype;
	uint8_t f_extended;
	uint8_t t_remove;
	uint8_t t_outer_prio;
	uint16_t t_outer_vid;
	uint8_t t_outer_tpid;
	uint8_t t_inner_prio;
	uint16_t t_inner_vid;
	uint8_t t_inner_tpid;
};

/**
 * struct model_vlan - an extended VLAN tagging operation
 * @present: whether the slot holds an operation
 * @me_id: the extended VLAN tagging operation configuration data instance
 * @input_tpid: the input TPID
 * @output_tpid: the output TPID
 * @downstream_mode: the downstream mode
 * @dscp_map_set: whether @dscp_pbit holds a mapping
 * @dscp_pbit: the P-bit of each DSCP value
 * @n_rules: the number of rules in @rules
 * @rules_dropped: the rules beyond MODEL_VLAN_RULES_MAX
 * @rules: the rules, default rules last
 */
struct model_vlan {
	bool present;
	uint16_t me_id;
	uint16_t input_tpid;
	uint16_t output_tpid;
	uint8_t downstream_mode;
	bool dscp_map_set;
	uint8_t dscp_pbit[64];
	unsigned int n_rules;
	unsigned int rules_dropped;
	struct model_vlan_rule rules[MODEL_VLAN_RULES_MAX];
};

/**
 * struct model_vlan_filter - the VLAN tagging filter of a bridge port
 * @present: whether the port has one
 * @tagged: the action on tagged frames, enum model_filter_action
 * @field: the field compared, enum model_filter_field
 * @untagged: the action on untagged frames, enum model_filter_action
 * @reserved: whether clause 9.3.11 does not define the forward operation
 * @n_entries: the number of entries in @tci
 * @tci: the filter list
 */
struct model_vlan_filter {
	bool present;
	uint8_t tagged;
	uint8_t field;
	uint8_t untagged;
	bool reserved;
	unsigned int n_entries;
	uint16_t tci[MODEL_VID_MAX];
};

/**
 * struct model_mac_entry - one row of the MAC filter table of a bridge port
 * @filter: true to filter the frames of @mac, false to forward them
 * @source: true when @mac is a source address, false for a destination
 * @mac: the MAC address
 *
 * The fields are those of the filter byte of ITU-T G.988 clause 9.3.6.
 */
struct model_mac_entry {
	bool filter;
	bool source;
	uint8_t mac[6];
};

/**
 * struct model_mac_filter - the MAC filters of a bridge port
 * @preassign: the groups of the MAC bridge port filter pre-assign table
 *	       (ITU-T G.988 clause 9.3.7) that are filtered; bit 0 stands for
 *	       attribute 1, bit 9 for attribute 10
 * @n_entries: the number of entries in @entries
 * @entries: the rows of the MAC bridge port filter table data (clause
 *	     9.3.6), in table order
 *
 * Both filter the frames that leave the bridge through the port.
 */
struct model_mac_filter {
	uint16_t preassign;
	unsigned int n_entries;
	struct model_mac_entry entries[MODEL_MAC_ENTRIES_MAX];
};

/**
 * struct model_rate_limit - the dot1 rate limiter of a bridge or a mapper
 * @broadcast_set: whether @broadcast holds a policer
 * @multicast_set: whether @multicast holds a policer
 * @broadcast: the policer of the upstream broadcast frames
 * @multicast: the policer of the upstream multicast frames
 *
 * ITU-T G.988 clause 9.3.18.
 */
struct model_rate_limit {
	bool broadcast_set;
	bool multicast_set;
	struct oa_police broadcast;
	struct oa_police multicast;
};

/**
 * struct model_iphost - an IP host
 * @me_id: the IP host config data instance
 * @enabled: whether its IP options turn on DHCP or the IP stack
 * @dhcp: whether it takes its address by DHCP
 * @ping: whether it answers pings
 * @traceroute: whether it answers traceroute messages
 * @mac_set: whether @mac holds an address
 * @mac: the MAC address
 * @address: the static address
 * @mask: the static mask
 * @gateway: the static gateway
 * @dns: the primary and secondary DNS server
 * @device: the network device it sits on
 */
struct model_iphost {
	uint16_t me_id;
	bool enabled;
	bool dhcp;
	bool ping;
	bool traceroute;
	bool mac_set;
	uint8_t mac[6];
	uint32_t address;
	uint32_t mask;
	uint32_t gateway;
	uint32_t dns[2];
	char device[IFNAMSIZ];
};

/**
 * struct model_stp - the spanning tree of a MAC bridge
 * @enabled: whether the MAC bridge service profile enables it
 * @priority: the bridge priority
 * @max_age: the maximum age in seconds, 0 for the default
 * @hello_time: the hello time in seconds, 0 for the default
 * @forward_delay: the forward delay in seconds, 0 for the default
 *
 * ITU-T G.988 clause 9.3.1.
 */
struct model_stp {
	bool enabled;
	uint16_t priority;
	uint8_t max_age;
	uint8_t hello_time;
	uint8_t forward_delay;
};

/**
 * struct model_bridge_port - a MAC bridge port
 * @me_id: the MAC bridge port configuration data instance
 * @kind: enum model_port_kind
 * @tp_type: the termination point type
 * @tp_pointer: the termination point instance
 * @receive_only: whether the port only receives from the PON: its live GEM
 *		  ports carry downstream traffic only, or its GEM
 *		  interworking termination point serves downstream
 *		  broadcast (ITU-T G.988 clause 9.2.4 option 6)
 * @stp: its spanning tree ind, the topology change detection
 * @stp_cost: its path cost, 0 for none
 * @police_out_set: whether @police_out holds a policer
 * @police_in_set: whether @police_in holds a policer
 * @police_out: the policer of the frames that leave the bridge
 * @police_in: the policer of the frames that enter the bridge
 * @locked: whether a UNI port is locked
 * @mtu: the MTU of a UNI port
 * @autodetect: the auto detection configuration of a UNI port
 * @device: the network device of a UNI port
 * @n_gems: the number of GEM ports in @gem_ids
 * @gem_ids: the GEM ports of the port
 * @gem_dirs: the directions of the GEM port network CTPs behind each entry of
 *	      @gem_ids, a mask of GEM_DIR_UPSTREAM and GEM_DIR_DOWNSTREAM
 * @filter: its VLAN tagging filter
 * @mac: its MAC filters
 * @vlan: its extended VLAN tagging operation; none for the VEIP port, whose
 *	  operation is the uni_vlan of struct desired
 * @place: where an ANI-side port of a VEIP bridge sends and receives, enum
 *	   model_port_place
 * @mapper: the P-bit table of a mapper port
 * @rate: the dot1 rate limiter of a mapper port
 * @brport: its Linux bridge port flags
 * @mcast: the multicast tagging of a UNI port
 * @groups: the groups of a multicast GEM port, by enum mcast_family
 */
struct model_bridge_port {
	uint16_t me_id;
	uint8_t kind;
	uint8_t tp_type;
	uint16_t tp_pointer;
	bool receive_only;
	bool stp;
	uint16_t stp_cost;
	bool police_out_set;
	bool police_in_set;
	struct oa_police police_out;
	struct oa_police police_in;
	bool locked;
	unsigned int mtu;
	uint8_t autodetect;
	char device[IFNAMSIZ];
	unsigned int n_gems;
	uint32_t gem_ids[MODEL_PORT_GEMS_MAX];
	uint8_t gem_dirs[MODEL_PORT_GEMS_MAX];
	struct model_vlan_filter filter;
	struct model_mac_filter mac;
	struct model_vlan vlan;
	uint8_t place;
	struct model_mapper mapper;
	struct model_rate_limit rate;
	struct oa_brport brport;
	struct model_mcast_port mcast;
	struct model_mcast_groups groups[MCAST_FAMILY_COUNT];
};

/**
 * struct model_bridge - a MAC bridge
 * @me_id: the MAC bridge service profile instance, or the 802.1p mapper
 *	   service profile instance of a @uni_mapper
 * @sfu: whether the model builds it as a Linux bridge
 * @bridged: whether the Linux bridge device is built
 * @uni_mapper: whether it stands for an 802.1p mapper directly associated
 *		with a PPTP Ethernet UNI (ITU-T G.988 clause 9.3.10 TP type
 *		1): no MAC bridge, a UNI port and a mapper port
 * @learning: whether it learns MAC addresses
 * @unknown_discard: whether it discards unknown unicast frames
 * @unis_apart: whether it holds several UNI ports and forwards no frame from
 *		one to another
 * @stp: its spanning tree
 * @ageing: the MAC address aging time, in seconds
 * @mac_set: whether @mac holds an address
 * @mac: the bridge MAC address of its MAC bridge configuration data
 * @device: the name of the Linux bridge device
 * @n_ports: the number of ports in @ports
 * @ports: its ports
 * @iphost_set: whether @iphost holds an IP host
 * @iphost: the IP host of the bridge
 * @mcast: its multicast settings
 * @mcast_gated: whether filters at its UNI ports admit the multicast frames,
 *		 as a subscriber port has a multicast operations profile
 * @mcast_unsupported: the unsupported multicast features, enum
 *		       mcast_unsupported
 * @rate: its dot1 rate limiter, or that of the mapper of a VEIP bridge
 */
struct model_bridge {
	uint16_t me_id;
	bool sfu;
	bool bridged;
	bool uni_mapper;
	bool learning;
	bool unknown_discard;
	bool unis_apart;
	struct model_stp stp;
	uint32_t ageing;
	bool mac_set;
	uint8_t mac[6];
	char device[IFNAMSIZ];
	unsigned int n_ports;
	struct model_bridge_port ports[MODEL_BRIDGE_PORTS_MAX];
	bool iphost_set;
	struct model_iphost iphost;
	struct oa_bridge_mcast mcast;
	bool mcast_gated;
	uint32_t mcast_unsupported;
	struct model_rate_limit rate;
};

/**
 * struct desired - the desired system state, derived from the MIB
 * @tconts: the T-CONTs with an alloc-id
 * @gems: the GEM ports
 * @maps: the steering rules of the VEIP path, which tc on the PON data
 *	  interface matches to reach the queue, the policer and the device of
 *	  their GEM port
 * @drops: the upstream discards of the VEIP path
 * @scopes: the scopes of the steering rules and discards
 * @n_scopes: the number of scopes, MODEL_SCOPE_ROOT included
 * @veip_mapper: the mapper of the PON data interface, filled from the first
 *		 ANI-side port of the VEIP path that has steering rules
 * @mapdevs: the gem-mapper network devices of the further 802.1p mapper
 *	     ports of the VEIP path
 * @n_mapdevs: the number of entries of @mapdevs
 * @scheds: the schedulers, one per T-CONT
 * @bridges: the MAC bridges
 * @mcast_profiles: the multicast operations profiles that the subscriber
 *		    ports name
 * @n_mcast_profiles: the number of profiles in @mcast_profiles
 * @uni_vlan: the UNI-side extended VLAN tagging operation of the VEIP path
 * @mcast_report: whether a multicast operations profile rules the VEIP, which
 *		  needs the network device MCAST_REPORT_DEVICE
 * @mcast_report_ready: whether that device exists
 * @veip_device: the network device of the VEIP
 * @onu_locked: whether the ONU is locked
 * @veip_locked: whether the VEIP service is locked
 * @n_tconts: the number of T-CONTs
 * @n_gems: the number of GEM ports
 * @n_maps: the number of steering rules
 * @n_drops: the number of discards
 * @n_scheds: the number of schedulers
 * @n_bridges: the number of bridges
 * @maps_dropped: the rules and discards beyond MODEL_MAP_MAX
 * @gems_dropped: the GEM ports beyond MODEL_GEM_MAX
 * @scheds_unsupported: the schedulers the hardware cannot build as asked
 * @colors_unsupported: the upstream queues that ask for color marking
 * @bridges_unsupported: the bridge configurations the model cannot build
 * @mcast_subscribers_unsupported: the multicast subscriber config info
 *				    instances of no UNI or VEIP bridge port
 * @filters_unsupported: the MAC filter table rows (ITU-T G.988 clause
 *			 9.3.6) and filtered pre-assign groups (clause 9.3.7)
 *			 the model cannot apply
 * @rates_unsupported: the rate limits of the MAC bridge ports (clause
 *		       9.3.4) and of the dot1 rate limiters (clause 9.3.18)
 *		       the model cannot apply, among them those that point
 *		       to a traffic descriptor that does not exist
 */
struct desired {
	struct model_tcont tconts[MODEL_TCONT_MAX];
	struct model_gem gems[MODEL_GEM_MAX];
	struct model_map maps[MODEL_MAP_MAX];
	struct model_map drops[MODEL_MAP_MAX];
	struct model_scope scopes[MODEL_SCOPE_MAX];
	unsigned int n_scopes;
	struct model_mapdev veip_mapper;
	struct model_mapdev mapdevs[MODEL_MAPDEV_MAX];
	unsigned int n_mapdevs;
	struct model_sched scheds[MODEL_TCONT_MAX];
	struct model_bridge bridges[MODEL_BRIDGE_MAX];
	struct model_mcast_profile mcast_profiles[MODEL_MCAST_PROFILE_MAX];
	unsigned int n_mcast_profiles;
	struct model_vlan uni_vlan;
	bool mcast_report;
	bool mcast_report_ready;
	char veip_device[IFNAMSIZ];
	bool onu_locked;
	bool veip_locked;
	unsigned int n_tconts;
	unsigned int n_gems;
	unsigned int n_maps;
	unsigned int n_drops;
	unsigned int n_scheds;
	unsigned int n_bridges;
	unsigned int maps_dropped;
	unsigned int gems_dropped;
	unsigned int scheds_unsupported;
	unsigned int colors_unsupported;
	unsigned int bridges_unsupported;
	unsigned int mcast_subscribers_unsupported;
	unsigned int filters_unsupported;
	unsigned int rates_unsupported;
};

void model_build(struct mib *mib, const struct omcid_config *cfg,
		 enum omci_tc_layer tc_layer, struct desired *out);
bool model_map_equal(const struct model_map *first,
		     const struct model_map *second);
uint8_t model_map_scope(const struct model_map *map);
uint32_t model_veip_path(const struct desired *desired);
const struct model_gem *model_gem_find(const struct desired *desired,
				       uint32_t gem_id);
void model_vlan_rule_decode(const uint8_t *row, struct model_vlan_rule *rule);
unsigned int model_mapper_untagged_pbit(const struct model_mapper *mapper);
uint32_t model_mapper_dscp_gem(const struct model_mapper *mapper,
			       unsigned int dscp);
bool model_port_gem_bridged(const struct desired *desired,
			    const struct model_bridge_port *port,
			    uint32_t gem_id);
const char *model_port_netdev(const struct desired *desired,
			      const struct model_bridge_port *port);
const struct model_bridge *model_veip_bridge(const struct desired *desired);
const struct model_bridge_port *model_pon_port(const struct desired *desired);
const struct model_bridge_port *
model_veip_ani_port_next(const struct desired *desired,
			 const struct model_bridge_port *prev);
const struct model_bridge_port *
model_veip_port_next(const struct desired *desired,
		     const struct model_bridge_port *prev);
bool model_groups_limited(const struct model_bridge_port *port);
const struct model_bridge_port *
model_veip_mcast_port(const struct desired *desired);
const struct model_gem *model_mcast_gem_of(const struct desired *desired,
					   const struct model_bridge_port *port);
const struct model_mcast_profile *
model_mcast_profile_of(const struct desired *desired,
		       const struct model_bridge_port *port);
const struct model_vlan_filter *model_veip_filter(const struct desired *desired);
const struct model_bridge *
model_port_bridge(const struct desired *desired,
		  const struct model_bridge_port *port);
bool model_pon_shared(const struct desired *desired);
bool model_filter_admits_all(const struct model_vlan_filter *filter,
			     bool tagged);
const struct model_vlan *model_veip_mcast_vlan(const struct desired *desired);
bool model_gem_mapped(const struct desired *desired, uint32_t gem_id);
bool model_path_complete(const struct desired *desired);
const char *model_uni_device(const struct omcid_config *cfg, uint16_t uni_me);
bool model_uni_locked(struct mib *mib, uint16_t uni_me);
bool model_onu_locked(struct mib *mib);
bool model_veip_locked(struct mib *mib);
const struct model_mapdev *model_mapdev_find(const struct desired *desired,
					     const char *ifname);
const struct model_mapdev *model_gem_mapdev(const struct desired *desired,
					    const struct model_gem *gem);

#endif
