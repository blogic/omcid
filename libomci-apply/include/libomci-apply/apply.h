/* SPDX-License-Identifier: LGPL-2.1-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef LIBOMCI_APPLY_H
#define LIBOMCI_APPLY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <net/if.h>

#include <libpon/pon.h>

#define OA_BANDS			8
#define OA_PRIOMAP			16
#define OA_QDISC_SEEN_MAX		32
#define OA_FILTER_SEEN_MAX		1024
#define OA_VLAN_OPS_MAX			4
#define OA_COOKIE_MAX			16
#define OA_TC_MQ_HANDLE			0x00010000u
#define OA_TC_ETS_HANDLE_BASE		0x8000u
#define OA_TC_FQ_CODEL_HANDLE_BASE	0x9000u
#define OA_LINKS_MAX			64
#define OA_KIND_MAX			16
#define OA_IP_LEN			16
#define OA_PACKET_MAX			2048
#define OA_LINK_WORDS			8
#define OA_MAC_STATS			32
#define OA_RMON_STATS			8
#define OA_HIST_MAX			16
#define OA_STAT_UNSET			UINT64_MAX

/**
 * enum oa_dir - the side of the clsact qdisc a filter sits on
 * @OA_EGRESS: the frames the device sends
 * @OA_INGRESS: the frames the device receives
 */
enum oa_dir {
	OA_EGRESS,
	OA_INGRESS,
};

/**
 * enum oa_control - the verdict of a filter
 * @OA_CTL_PASS: the frame passes
 * @OA_CTL_DROP: the frame is dropped
 * @OA_CTL_CONTINUE: the next filter decides
 * @OA_CTL_GOTO_CHAIN: the filters of another chain decide
 */
enum oa_control {
	OA_CTL_PASS,
	OA_CTL_DROP,
	OA_CTL_CONTINUE,
	OA_CTL_GOTO_CHAIN,
};

/**
 * enum oa_mirred_kind - where a filter sends the frame besides its verdict
 * @OA_MIRRED_NONE: nowhere
 * @OA_MIRRED_EGRESS_MIRROR: a copy goes out of another device
 * @OA_MIRRED_INGRESS_REDIRECT: the frame goes into another device
 * @OA_MIRRED_EGRESS_REDIRECT: the frame goes out of another device
 * @OA_MIRRED_INGRESS_MIRROR: a copy goes into another device
 */
enum oa_mirred_kind {
	OA_MIRRED_NONE,
	OA_MIRRED_EGRESS_MIRROR,
	OA_MIRRED_INGRESS_REDIRECT,
	OA_MIRRED_EGRESS_REDIRECT,
	OA_MIRRED_INGRESS_MIRROR,
};

/**
 * enum oa_vlan_op_kind - what a tag operation does
 * @OA_VLAN_POP: remove the outer tag
 * @OA_VLAN_PUSH: add an outer tag
 * @OA_VLAN_MODIFY: change the outer tag
 */
enum oa_vlan_op_kind {
	OA_VLAN_POP,
	OA_VLAN_PUSH,
	OA_VLAN_MODIFY,
};

/**
 * enum oa_duplex - the duplex a link asks for
 * @OA_DUPLEX_ANY: either duplex
 * @OA_DUPLEX_HALF: half duplex
 * @OA_DUPLEX_FULL: full duplex
 */
enum oa_duplex {
	OA_DUPLEX_ANY,
	OA_DUPLEX_HALF,
	OA_DUPLEX_FULL,
};

/**
 * struct oa_ets - the scheduler of one T-CONT
 * @tcont_index: the T-CONT
 * @nstrict: the number of strict priority bands; they come first
 * @quanta: the quantum of each band from @nstrict up, in bytes
 * @priomap: the band of each skb priority
 */
struct oa_ets {
	uint32_t tcont_index;
	uint8_t nstrict;
	uint32_t quanta[OA_BANDS];
	uint8_t priomap[OA_PRIOMAP];
};

#define OA_POLICE_SHARE_MAX	0x1ffff

/**
 * struct oa_police - a policer
 * @cir: the committed rate in bytes per second
 * @pir: the peak rate in bytes per second
 * @cbs: the committed burst in bytes
 * @pbs: the peak burst in bytes
 * @pps: the rate in packets per second; when set, the policer polices
 *	 packets and ignores the byte rates
 * @share: the policers of the same non-zero number, OA_POLICE_SHARE_MAX at
 *	   the most, and the same rates share one token bucket on all
 *	   network devices
 */
struct oa_police {
	uint32_t cir;
	uint32_t pir;
	uint32_t cbs;
	uint32_t pbs;
	uint32_t pps;
	uint32_t share;
};

/**
 * struct oa_match - the keys of a flower filter
 * @vlans: the number of VLAN tags the frame carries, or -1 for any
 * @tagged: 1 matches the keys of the outer tag while @vlans is -1; any
 *	    other value adds no key
 * @outer_vid: the VLAN ID of the outer tag, or -1 for any
 * @outer_pbit: the priority of the outer tag, or -1 for any
 * @outer_tpid: the TPID of the outer tag, or 0 for 802.1Q
 * @inner_vid: the VLAN ID of the inner tag, or -1 for any
 * @inner_pbit: the priority of the inner tag, or -1 for any
 * @inner_tpid: the TPID of the inner tag, or 0 for any
 * @eth_type: the ethertype behind the tags, or 0 for any
 * @ppp_proto: the PPP protocol of a PPPoE session, or 0 for any
 * @dscp: the IP DSCP, or -1 for any
 * @dscp_mask: the bits of @dscp that must match
 * @ip_proto: the IP protocol, or 0 for any
 * @src_port: the TCP or UDP source port, or 0 for any
 * @dst_port: the TCP or UDP destination port, or 0 for any
 * @tcp_flags: the TCP flags that must be set, or 0 for any
 * @tcp_flags_clear: the TCP flags that must be clear, or 0 for any
 * @icmp_type: the ICMP or ICMPv6 type, or -1 for any
 * @dst: the destination MAC address
 * @dst_mask: the bits of @dst that must match; all zero for any address
 * @src: the source MAC address
 * @src_mask: the bits of @src that must match; all zero for any address
 * @ip_dst: the destination IP address, an IPv4 address in the first four
 *	    bytes
 * @ip_dst_mask: the bits of @ip_dst that must match; all zero for any
 *		 address
 * @ip_src: the source IP address, as @ip_dst
 * @ip_src_mask: the bits of @ip_src that must match; all zero for any
 *		 address
 * @indev: the network device the frame came in through, or empty for any;
 *	   it must exist when the filter is installed
 */
struct oa_match {
	int8_t vlans;
	int8_t tagged;
	int16_t outer_vid;
	int8_t outer_pbit;
	uint16_t outer_tpid;
	int16_t inner_vid;
	int8_t inner_pbit;
	uint16_t inner_tpid;
	uint16_t eth_type;
	uint16_t ppp_proto;
	int8_t dscp;
	uint8_t dscp_mask;
	uint8_t ip_proto;
	uint16_t src_port;
	uint16_t dst_port;
	uint8_t tcp_flags;
	uint8_t tcp_flags_clear;
	int16_t icmp_type;
	uint8_t dst[6];
	uint8_t dst_mask[6];
	uint8_t src[6];
	uint8_t src_mask[6];
	uint8_t ip_dst[OA_IP_LEN];
	uint8_t ip_dst_mask[OA_IP_LEN];
	uint8_t ip_src[OA_IP_LEN];
	uint8_t ip_src_mask[OA_IP_LEN];
	char indev[16];
};

/**
 * struct oa_vlan_op - one tag operation of a filter
 * @kind: what it does, an enum oa_vlan_op_kind value
 * @vid: the VLAN ID of a push or a modify
 * @pbit: the priority of a push or a modify, or -1 to send none
 * @tpid: the TPID of a push or a modify, or 0 for 802.1Q
 */
struct oa_vlan_op {
	uint8_t kind;
	uint16_t vid;
	int8_t pbit;
	uint16_t tpid;
};

/**
 * struct oa_filter - a flower filter with its actions
 * @dir: the side of the clsact qdisc, an enum oa_dir value
 * @chain: the chain
 * @prio: the priority, the lower the earlier
 * @handle: the handle, unique at its chain and priority
 * @match: the keys
 * @n_vlan_ops: the number of entries in @vlan_ops
 * @vlan_ops: the tag operations, in order
 * @priority: the skb priority to set, or -1 to leave it
 * @police_set: @police applies
 * @police: the policer
 * @mirred: where the frame goes besides its verdict, an enum
 *	    oa_mirred_kind value
 * @mirred_dev: the device of @mirred
 * @control: the verdict, an enum oa_control value
 * @goto_chain: the chain of OA_CTL_GOTO_CHAIN
 * @cookie_len: the length of @cookie, 0 for none
 * @cookie: the tag the kernel keeps with the actions of the filter and
 *	    reports in a dump
 */
struct oa_filter {
	uint8_t dir;
	uint8_t chain;
	uint16_t prio;
	uint32_t handle;
	struct oa_match match;
	uint8_t n_vlan_ops;
	struct oa_vlan_op vlan_ops[OA_VLAN_OPS_MAX];
	int8_t priority;
	bool police_set;
	struct oa_police police;
	uint8_t mirred;
	char mirred_dev[IFNAMSIZ];
	uint8_t control;
	uint8_t goto_chain;
	uint8_t cookie_len;
	uint8_t cookie[OA_COOKIE_MAX];
};

/**
 * struct oa_qdisc_seen - a child of the mq root as the kernel reports it
 * @tcont_index: the T-CONT whose transmit queue the qdisc sits on
 * @handle: the handle of the qdisc
 * @ets: the qdisc is an ets with options
 * @nbands: the number of bands of an ets
 * @nstrict: the number of strict priority bands of an ets
 * @offloaded: the hardware runs the qdisc
 * @quanta: the quantum of each band from @nstrict up of an ets
 * @priomap: the band of each skb priority of an ets
 */
struct oa_qdisc_seen {
	uint32_t tcont_index;
	uint32_t handle;
	bool ets;
	uint8_t nbands;
	uint8_t nstrict;
	bool offloaded;
	uint32_t quanta[OA_BANDS];
	uint8_t priomap[OA_PRIOMAP];
};

/**
 * struct oa_filter_seen - a filter as the kernel reports it
 * @dir: the side of the clsact qdisc, an enum oa_dir value
 * @chain: the chain
 * @prio: the priority
 * @handle: the handle
 * @flower: the filter is of kind flower
 * @cookie_len: the length of @cookie, 0 when no action of a flower filter
 *		carries one
 * @cookie: the cookie of the first action of a flower filter that carries
 *	    one
 */
struct oa_filter_seen {
	uint8_t dir;
	uint8_t chain;
	uint16_t prio;
	uint32_t handle;
	bool flower;
	uint8_t cookie_len;
	uint8_t cookie[OA_COOKIE_MAX];
};

/**
 * struct oa_tc_observed - the qdiscs and filters of a device
 * @mq_root: the mq root of the library is in place
 * @clsact: a clsact qdisc is in place
 * @n_qdiscs: the number of entries in @qdiscs
 * @qdiscs_dropped: the children of mq at a T-CONT index of
 *                  OA_QDISC_SEEN_MAX or above, which are not in @qdiscs
 * @qdiscs: the children of the mq root
 * @n_filters: the number of entries in @filters
 * @filters_dropped: the filters that did not fit in @filters
 * @filters: the filters on the clsact qdisc
 */
struct oa_tc_observed {
	bool mq_root;
	bool clsact;
	unsigned int n_qdiscs;
	unsigned int qdiscs_dropped;
	struct oa_qdisc_seen qdiscs[OA_QDISC_SEEN_MAX];
	unsigned int n_filters;
	unsigned int filters_dropped;
	struct oa_filter_seen filters[OA_FILTER_SEEN_MAX];
};

/**
 * struct oa_bridge_mcast - the multicast values of a bridge
 * @igmp_version: the IGMP version
 * @mld_version: the MLD version
 * @last_member_count: the last member query count
 * @query_interval: the query interval in centiseconds
 * @query_response_interval: the query response interval in centiseconds
 * @last_member_interval: the last member query interval in centiseconds
 * @membership_interval: the group membership interval in centiseconds
 */
struct oa_bridge_mcast {
	uint8_t igmp_version;
	uint8_t mld_version;
	uint32_t last_member_count;
	uint64_t query_interval;
	uint64_t query_response_interval;
	uint64_t last_member_interval;
	uint64_t membership_interval;
};

/**
 * struct oa_brport - the flags of a bridge port
 * @learning: the port learns source addresses
 * @unicast_flood: the port floods unknown unicast
 * @mcast_flood: the port floods unknown multicast
 * @bcast_flood: the port floods broadcast
 * @fast_leave: the port drops a group at the first leave
 * @isolated: the port does not forward to another isolated port
 * @mcast_router: the multicast router mode of the port
 * @mcast_max_groups: the most multicast groups the port joins, or 0
 *		      for no limit
 */
struct oa_brport {
	bool learning;
	bool unicast_flood;
	bool mcast_flood;
	bool bcast_flood;
	bool fast_leave;
	bool isolated;
	uint8_t mcast_router;
	uint32_t mcast_max_groups;
};

/**
 * struct oa_link - a network device as the dump reports it
 * @name: the name
 * @kind: the link kind, or empty for a device without one
 * @ifindex: the ifindex
 * @master: the ifindex of the master device, or 0 for none
 * @flags: the IFF_ flags
 * @mtu: the MTU
 * @gem_id: the GEM port of a device of kind gem
 * @addr_set: @addr holds the hardware address
 * @addr: the hardware address
 * @mcast_set: @mcast holds the values of a bridge
 * @mcast: the multicast values of a bridge
 * @brport_set: @brport holds the flags of a bridge port
 * @brport: the flags of a bridge port
 */
struct oa_link {
	char name[IFNAMSIZ];
	char kind[OA_KIND_MAX];
	unsigned int ifindex;
	unsigned int master;
	unsigned int flags;
	unsigned int mtu;
	uint32_t gem_id;
	bool addr_set;
	uint8_t addr[6];
	bool mcast_set;
	struct oa_bridge_mcast mcast;
	bool brport_set;
	struct oa_brport brport;
};

/**
 * struct oa_links - the network devices of a dump
 * @l: the devices
 * @n: the number of entries in @l
 * @dropped: the devices the caller wanted that did not fit in @l
 */
struct oa_links {
	struct oa_link l[OA_LINKS_MAX];
	unsigned int n;
	unsigned int dropped;
};

/**
 * typedef oa_link_keep - whether the caller wants a device of the dump
 * @link: the device
 * @priv: the argument the caller gave oa_links_dump()
 *
 * Return: true to keep the device.
 */
typedef bool (*oa_link_keep)(const struct oa_link *link, void *priv);

/**
 * struct oa_ethtool - a client of the ethtool family
 * @c: the client of the requests
 * @family: the ID of the ethtool family
 */
struct oa_ethtool {
	struct pon_nl c;
	int family;
};

/**
 * struct oa_link_want - the link an auto detection code asks for
 * @speed: the speed in Mb/s, or 0 for any
 * @duplex: the duplex
 */
struct oa_link_want {
	uint32_t speed;
	enum oa_duplex duplex;
};

/**
 * struct oa_link_modes - the link modes of a device
 * @autoneg: autonegotiation is on
 * @n_bits: the number of link modes the kernel knows
 * @supported: the modes the device supports, one bit each
 * @advertising: the modes the device advertises, one bit each
 */
struct oa_link_modes {
	bool autoneg;
	uint32_t n_bits;
	uint32_t supported[OA_LINK_WORDS];
	uint32_t advertising[OA_LINK_WORDS];
};

/**
 * struct oa_hist_bucket - one bucket of a frame size histogram
 * @low: the smallest frame size of the bucket
 * @high: the largest frame size of the bucket
 * @value: the frames counted in the bucket
 */
struct oa_hist_bucket {
	uint32_t low;
	uint32_t high;
	uint64_t value;
};

/**
 * struct oa_eth_stats - the counters of an Ethernet device
 * @mac: the IEEE 802.3 MAC counters, indexed by the
 *	 ETHTOOL_A_STATS_ETH_MAC_ attribute number
 * @rmon: the RMON counters, indexed by the ETHTOOL_A_STATS_RMON_
 *	  attribute number
 * @hist_rx: the buckets of the histogram of received frames
 * @hist_tx: the buckets of the histogram of sent frames
 * @n_hist_rx: the number of entries in @hist_rx
 * @n_hist_tx: the number of entries in @hist_tx
 * @hist_rx_set: the driver reported a histogram of received frames
 * @hist_tx_set: the driver reported a histogram of sent frames
 *
 * A counter the driver does not report holds OA_STAT_UNSET.
 */
struct oa_eth_stats {
	uint64_t mac[OA_MAC_STATS];
	uint64_t rmon[OA_RMON_STATS];
	struct oa_hist_bucket hist_rx[OA_HIST_MAX];
	struct oa_hist_bucket hist_tx[OA_HIST_MAX];
	unsigned int n_hist_rx;
	unsigned int n_hist_tx;
	bool hist_rx_set;
	bool hist_tx_set;
};

void oa_tc_init(void);
int oa_tc_observe(struct pon_nl *rtnl, unsigned int ifindex,
		  struct oa_tc_observed *observed);
int oa_tc_mq_root(struct pon_nl *rtnl, unsigned int ifindex);
int oa_tc_clsact(struct pon_nl *rtnl, unsigned int ifindex);
int oa_tc_clsact_del(struct pon_nl *rtnl, unsigned int ifindex);
int oa_tc_ets_replace(struct pon_nl *rtnl, unsigned int ifindex,
		      const struct oa_ets *ets);
int oa_tc_fq_codel_replace(struct pon_nl *rtnl, unsigned int ifindex,
			   uint32_t tcont_index);
int oa_tc_filter_replace(struct pon_nl *rtnl, unsigned int ifindex,
			 const struct oa_filter *filter);
int oa_tc_filter_del(struct pon_nl *rtnl, unsigned int ifindex,
		     const struct oa_filter_seen *seen);

int oa_links_dump(struct pon_nl *rtnl, oa_link_keep keep, void *priv,
		  struct oa_links *out);

int oa_membership_open(unsigned int ifindex, uint8_t dir);
int oa_membership_mac(int fd, uint8_t *mac);
int oa_membership_recv(int fd, uint8_t *frame);
int oa_membership_send(int fd, const uint8_t *frame, size_t len);

int oa_ethtool_open(struct oa_ethtool *ethtool);
void oa_ethtool_close(struct oa_ethtool *ethtool);
const char *oa_ethtool_error(const struct oa_ethtool *ethtool);
int oa_ethtool_link_get(struct oa_ethtool *ethtool, const char *dev,
			struct oa_link_modes *out);
int oa_ethtool_link_set(struct oa_ethtool *ethtool, const char *dev,
			const struct oa_link_want *want,
			const struct oa_link_modes *cur);
int oa_ethtool_stats_get(struct oa_ethtool *ethtool, const char *dev,
			 struct oa_eth_stats *out);

#endif
