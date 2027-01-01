// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include <errno.h>
#include <ifaddrs.h>
#include <string.h>
#include <unistd.h>

#include <net/if.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>

#include "libomci-apply/apply.h"
#include <linux/ethtool_netlink.h>

#include "test.h"
#include "fake.h"
#include "filter.h"

#define T_FAMILY	0x7000
#define T_LINK_WORDS	(OA_LINK_WORDS + 1)
#define T_DUMMY		"d0"
#define T_QUEUES	40
#define T_DUMMY_SMALL	"d1"
#define T_VETH		"v0"
#define T_TCONT		3
#define T_MATCHALL_PRIO	20
#define T_PEER		"v1"
#define T_BRIDGED	"d2"
#define T_NEIGHBOR	"10.9.0.3"
#define T_DISCARD_PORT	9
#define T_FRAMES	20
#define T_JUMBO		2100
#define T_BYTE_RATE	125000000
#define T_BURST		1000000
#define T_FRAME		1000
#define T_BYTE_RATE_LOW	1000
#define T_COOKIE	"t-cookie"
#define T_CHAIN		10
#define T_PACKET_RATE	20

static struct pon_nl rtnl;
static struct oa_tc_observed observed;

/**
 * t_filter_seen - find a filter of the last observation
 * @dir: its direction
 * @prio: its priority
 *
 * Return: the filter, or NULL.
 */
static const struct oa_filter_seen *t_filter_seen(uint8_t dir, uint16_t prio)
{
	unsigned int i;

	for (i = 0; i < observed.n_filters; i++) {
		if (observed.filters[i].dir == dir &&
		    observed.filters[i].prio == prio)
			return &observed.filters[i];
	}
	return NULL;
}

static void t_link_stats(const char *dev, struct rtnl_link_stats *out)
{
	struct ifaddrs *list, *entry;

	memset(out, 0, sizeof(*out));
	if (getifaddrs(&list))
		return;
	for (entry = list; entry; entry = entry->ifa_next) {
		if (!entry->ifa_addr || !entry->ifa_data)
			continue;
		if (entry->ifa_addr->sa_family != AF_PACKET ||
		    strcmp(entry->ifa_name, dev))
			continue;
		memcpy(out, entry->ifa_data, sizeof(*out));
	}
	freeifaddrs(list);
}

/**
 * t_packets - the frames a device received or sent
 * @dev: the device
 * @sent: whether to count the frames it sent
 *
 * Return: the count, or 0 when the device is not found.
 */
static unsigned long t_packets(const char *dev, bool sent)
{
	struct rtnl_link_stats stats;

	t_link_stats(dev, &stats);
	return sent ? stats.tx_packets : stats.rx_packets;
}

/**
 * t_udp_frames - send UDP datagrams out of T_VETH and count what arrives
 * @count: the number of datagrams
 * @size: the payload of each
 *
 * The neighbor is static, so each datagram leaves T_VETH at once and
 * reaches T_PEER unless a filter on the egress of T_VETH drops it.
 *
 * Return: the number of frames T_PEER received.
 */
static unsigned long t_udp_frames(unsigned int count, size_t size)
{
	static uint8_t payload[T_JUMBO];
	struct sockaddr_in to = {
		.sin_family = AF_INET,
		.sin_port = htons(T_DISCARD_PORT),
	};
	unsigned long before = t_packets(T_PEER, false);
	unsigned int i;
	int sock;

	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0)
		return 0;
	inet_pton(AF_INET, T_NEIGHBOR, &to.sin_addr);
	for (i = 0; i < count; i++)
		sendto(sock, payload, size, 0, (struct sockaddr *)&to,
		       sizeof(to));
	close(sock);
	return t_packets(T_PEER, false) - before;
}

/**
 * t_police_udp - police the UDP traffic that leaves T_VETH
 * @police: the policer
 *
 * Return: the result of oa_tc_filter_replace().
 */
static int t_police_udp(const struct oa_police *police)
{
	unsigned int ifindex = if_nametoindex(T_VETH);
	struct oa_filter filter;

	oa_tc_clsact(&rtnl, ifindex);
	t_filter(&filter, 10);
	filter.match.eth_type = 0x0800;
	filter.match.ip_proto = 17;
	filter.police_set = true;
	filter.police = *police;
	return oa_tc_filter_replace(&rtnl, ifindex, &filter);
}

/**
 * netns_qdisc_test - the schedulers put on a queue read back the same
 */
static void netns_qdisc_test(void)
{
	unsigned int ifindex = if_nametoindex(T_DUMMY_SMALL);
	struct oa_ets ets = { .tcont_index = T_TCONT, .nstrict = 2 };
	const struct oa_qdisc_seen *seen = NULL;
	unsigned int i;

	for (i = 0; i < OA_BANDS; i++)
		ets.quanta[i] = 1514 * (i + 1);
	for (i = 0; i < OA_PRIOMAP; i++)
		ets.priomap[i] = (OA_PRIOMAP - 1 - i) % OA_BANDS;
	CHECK_EQ(oa_tc_mq_root(&rtnl, ifindex), 0);
	CHECK_EQ(oa_tc_ets_replace(&rtnl, ifindex, &ets), 0);
	CHECK_EQ(oa_tc_fq_codel_replace(&rtnl, ifindex, T_TCONT - 1), 0);
	CHECK_EQ(oa_tc_observe(&rtnl, ifindex, &observed), 0);
	CHECK(observed.mq_root);
	for (i = 0; i < observed.n_qdiscs; i++) {
		if (observed.qdiscs[i].tcont_index == T_TCONT)
			seen = &observed.qdiscs[i];
	}
	CHECK(seen && seen->ets);
	if (!seen)
		return;
	CHECK_EQ(seen->nbands, OA_BANDS);
	CHECK_EQ(seen->nstrict, 2);
	CHECK(!seen->offloaded);
	CHECK_EQ(seen->quanta[7], 1514 * 8);
	CHECK(!memcmp(seen->priomap, ets.priomap, sizeof(ets.priomap)));
}

/**
 * netns_filter_test - a flower filter is installed and read back with its
 * cookie
 */
static void netns_filter_test(void)
{
	unsigned int ifindex = if_nametoindex(T_DUMMY);
	const struct oa_filter_seen *seen;
	struct oa_filter filter;

	CHECK_EQ(oa_tc_clsact(&rtnl, ifindex), 0);
	t_filter(&filter, 10);
	filter.match.eth_type = 0x0800;
	filter.match.dscp = 46;
	filter.match.dscp_mask = 0x3f;
	filter.control = OA_CTL_DROP;
	filter.cookie_len = strlen(T_COOKIE);
	memcpy(filter.cookie, T_COOKIE, filter.cookie_len);
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
	t_filter(&filter, 11);
	filter.police_set = true;
	filter.police.cir = 125000;
	filter.police.cbs = 10000;
	filter.police.pir = 250000;
	filter.police.pbs = 20000;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
	CHECK_EQ(oa_tc_observe(&rtnl, ifindex, &observed), 0);
	CHECK(observed.clsact);
	seen = t_filter_seen(OA_EGRESS, 10);
	CHECK(seen && seen->flower && seen->handle == 1);
	CHECK(seen && seen->cookie_len == strlen(T_COOKIE) &&
	      !memcmp(seen->cookie, T_COOKIE, seen->cookie_len));
	seen = t_filter_seen(OA_EGRESS, 11);
	CHECK(seen && !seen->cookie_len);
}

/**
 * netns_match_reach_test - IP keys behind IPv4, IPv6 or a PPPoE session are
 * installed
 */
static void netns_match_reach_test(void)
{
	unsigned int ifindex = if_nametoindex(T_DUMMY);
	struct oa_filter filter;

	t_filter(&filter, 20);
	filter.match.eth_type = 0x8864;
	filter.match.ppp_proto = 0x0021;
	filter.match.ip_proto = 1;
	filter.match.icmp_type = 8;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);

	t_filter(&filter, 21);
	filter.match.eth_type = 0x8864;
	filter.match.ppp_proto = 0x0057;
	filter.match.ip_proto = 58;
	filter.match.icmp_type = 135;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);

	t_filter(&filter, 22);
	filter.match.vlans = 1;
	filter.match.outer_vid = 100;
	filter.match.eth_type = 0x86dd;
	filter.match.ip_proto = 17;
	filter.match.dst_port = 547;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);

	t_filter(&filter, 23);
	filter.match.eth_type = 0x8864;
	filter.match.ppp_proto = 0xc021;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
}

/**
 * t_hwaddr - the hardware address of a device
 * @dev: the device
 * @mac: the address, written
 *
 * Return: true when the address was read.
 */
static bool t_hwaddr(const char *dev, uint8_t *mac)
{
	struct ifreq req = { 0 };
	int sock = socket(AF_INET, SOCK_DGRAM, 0);
	bool found;

	if (sock < 0)
		return false;
	snprintf(req.ifr_name, sizeof(req.ifr_name), "%s", dev);
	found = !ioctl(sock, SIOCGIFHWADDR, &req);
	close(sock);
	if (found)
		memcpy(mac, req.ifr_hwaddr.sa_data, 6);
	return found;
}

/**
 * netns_src_mac_test - a filter on the source address drops only that one
 *
 * A drop keyed on the address of T_VETH takes every frame it sends; the
 * same drop keyed on another address takes none. The filter goes at the
 * end of the case.
 */
static void netns_src_mac_test(void)
{
	unsigned int ifindex = if_nametoindex(T_VETH);
	const struct oa_filter_seen *seen;
	struct oa_filter filter;
	uint8_t mac[6];

	CHECK(t_hwaddr(T_VETH, mac));
	CHECK_EQ(oa_tc_clsact(&rtnl, ifindex), 0);
	t_filter(&filter, 5);
	memcpy(filter.match.src, mac, sizeof(mac));
	memset(filter.match.src_mask, 0xff, sizeof(filter.match.src_mask));
	filter.control = OA_CTL_DROP;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
	CHECK_EQ(t_udp_frames(T_FRAMES, T_FRAME), 0);

	filter.match.src[5] ^= 0xff;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
	CHECK_EQ(t_udp_frames(T_FRAMES, T_FRAME), T_FRAMES);

	CHECK_EQ(oa_tc_observe(&rtnl, ifindex, &observed), 0);
	seen = t_filter_seen(OA_EGRESS, 5);
	CHECK(seen);
	if (seen)
		CHECK_EQ(oa_tc_filter_del(&rtnl, ifindex, seen), 0);
}

static void t_frame_send(const char *dev, const uint8_t *frame, size_t len)
{
	struct sockaddr_ll to = {
		.sll_family = AF_PACKET,
		.sll_ifindex = if_nametoindex(dev),
		.sll_halen = 6,
	};
	int sock = socket(AF_PACKET, SOCK_RAW, 0);

	if (sock < 0)
		return;
	CHECK_EQ(sendto(sock, frame, len, 0, (struct sockaddr *)&to,
			sizeof(to)), (ssize_t)len);
	close(sock);
}

static void t_group_send(const char *dev, bool ipv6, uint8_t group,
			 uint8_t source, unsigned int tags)
{
	static const uint8_t tag[4] = { 0x81, 0x00, 0x00, 0x64 };
	uint8_t frame[128] = { 0x01, 0x00, 0x5e, 1, 0, 0, 0x02 };
	size_t len = 12;
	uint32_t sum;

	if (ipv6)
		memcpy(frame, (uint8_t[]){ 0x33, 0x33, 0, 5, 0 }, 5);
	frame[5] = group;
	while (tags--) {
		memcpy(frame + len, tag, sizeof(tag));
		len += sizeof(tag);
	}
	frame[len] = ipv6 ? 0x86 : 0x08;
	frame[len + 1] = ipv6 ? 0xdd : 0x00;
	len += 2;
	if (ipv6) {
		memcpy(frame + len, (uint8_t[]){ 0x60, 0, 0, 0, 0, 8, 17, 1 },
		       8);
		memcpy(frame + len + 8, (uint8_t[]){ 0x20, 0x01 }, 2);
		frame[len + 23] = source;
		memcpy(frame + len + 24, (uint8_t[]){ 0xff, 0x3e }, 2);
		frame[len + 37] = 5;
		frame[len + 39] = group;
		len += 48;
	} else {
		memcpy(frame + len,
		       (uint8_t[]){ 0x45, 0, 0, 28, 0, 0, 0, 0, 1, 17 }, 10);
		memcpy(frame + len + 12, (uint8_t[]){ 10, 9, 0, source }, 4);
		memcpy(frame + len + 16, (uint8_t[]){ 239, 1, 0, group }, 4);
		sum = 0x4500 + 28 + 0x0111 + 0x0a09 + source + 0xef01 + group;
		sum = ~((sum & 0xffff) + (sum >> 16));
		frame[len + 10] = sum >> 8;
		frame[len + 11] = sum;
		len += 28;
	}
	t_frame_send(dev, frame, len);
}

static void t_mld_send(uint8_t type, unsigned int tags, bool options)
{
	static const uint8_t macs[12] = { 0x33, 0x33, 0, 0, 0, 0x16, 0x02 };
	static const uint8_t tag[4] = { 0x81, 0x00, 0x00, 0x64 };
	static const uint8_t router_alert[8] = { 58, 0, 5, 2, 0, 0, 1, 0 };
	uint8_t frame[128] = { 0 };
	size_t len = sizeof(macs);

	memcpy(frame, macs, sizeof(macs));
	while (tags--) {
		memcpy(frame + len, tag, sizeof(tag));
		len += sizeof(tag);
	}
	frame[len++] = 0x86;
	frame[len++] = 0xdd;
	frame[len] = 0x60;
	frame[len + 5] = options ? 32 : 24;
	frame[len + 6] = options ? 0 : 58;
	frame[len + 7] = 1;
	frame[len + 8] = 0xfe;
	frame[len + 9] = 0x80;
	frame[len + 24] = 0xff;
	frame[len + 25] = 0x02;
	len += 40;
	if (options) {
		memcpy(frame + len, router_alert, sizeof(router_alert));
		len += sizeof(router_alert);
	}
	frame[len] = type;
	t_frame_send(T_VETH, frame, len + 24);
}

static void netns_mld_test(void)
{
	static const uint8_t types[] = { 130, 131, 132, 143 };
	unsigned int ifindex = if_nametoindex(T_PEER);
	unsigned long before;
	struct oa_filter filter;
	unsigned int i, tags;

	CHECK_EQ(oa_tc_clsact(&rtnl, ifindex), 0);
	for (i = 0; i < sizeof(types); i++) {
		t_filter(&filter, 1);
		filter.dir = OA_INGRESS;
		filter.handle = i + 1;
		filter.match.eth_type = 0x86dd;
		filter.match.ip_proto = 58;
		filter.match.icmp_type = types[i];
		filter.mirred = OA_MIRRED_EGRESS_REDIRECT;
		snprintf(filter.mirred_dev, sizeof(filter.mirred_dev),
			 T_DUMMY_SMALL);
		CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
	}
	for (tags = 0; tags <= 3; tags++) {
		for (i = 0; i < sizeof(types); i++) {
			before = t_packets(T_DUMMY_SMALL, true);
			t_mld_send(types[i], tags, true);
			CHECK_EQ(t_packets(T_DUMMY_SMALL, true) - before, 1);
		}
		before = t_packets(T_DUMMY_SMALL, true);
		t_mld_send(143, tags, false);
		CHECK_EQ(t_packets(T_DUMMY_SMALL, true) - before, 1);
		t_mld_send(135, tags, true);
		CHECK_EQ(t_packets(T_DUMMY_SMALL, true) - before, 1);
	}
	CHECK_EQ(oa_tc_clsact_del(&rtnl, ifindex), 0);
}

static void netns_police_continue_test(void)
{
	unsigned int ifindex = if_nametoindex(T_PEER);
	struct oa_filter filter;
	unsigned long before;
	unsigned int i;

	CHECK_EQ(oa_tc_clsact(&rtnl, ifindex), 0);
	t_filter(&filter, 1);
	filter.dir = OA_INGRESS;
	filter.match.eth_type = 0x86dd;
	filter.match.ip_proto = 58;
	filter.match.icmp_type = 143;
	filter.control = OA_CTL_GOTO_CHAIN;
	filter.goto_chain = T_CHAIN;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
	for (i = 0; i < 2; i++) {
		t_filter(&filter, 2 + i);
		filter.dir = OA_INGRESS;
		filter.chain = T_CHAIN;
		filter.match.vlans = i ? -1 : 0;
		filter.n_vlan_ops = 1;
		filter.vlan_ops[0].kind = i ? OA_VLAN_MODIFY : OA_VLAN_PUSH;
		filter.vlan_ops[0].vid = 300;
		filter.vlan_ops[0].pbit = 5;
		filter.vlan_ops[0].tpid = 0x8100;
		filter.mirred = OA_MIRRED_EGRESS_REDIRECT;
		snprintf(filter.mirred_dev, sizeof(filter.mirred_dev),
			 T_DUMMY_SMALL);
		CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
	}
	before = t_packets(T_DUMMY_SMALL, true);
	for (i = 0; i < 3 * T_PACKET_RATE; i++)
		t_mld_send(143, i % 3, true);
	CHECK_EQ(t_packets(T_DUMMY_SMALL, true) - before, 3 * T_PACKET_RATE);

	t_filter(&filter, 1);
	filter.dir = OA_INGRESS;
	filter.chain = T_CHAIN;
	filter.police_set = true;
	filter.police.pps = T_PACKET_RATE;
	filter.control = OA_CTL_CONTINUE;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
	before = t_packets(T_DUMMY_SMALL, true);
	for (i = 0; i < 3 * T_PACKET_RATE; i++)
		t_mld_send(143, i % 3, true);
	before = t_packets(T_DUMMY_SMALL, true) - before;
	CHECK(before > 0);
	CHECK(before <= 2 * T_PACKET_RATE);
	CHECK_EQ(oa_tc_clsact_del(&rtnl, ifindex), 0);
}

static void netns_ingress_mirror_test(void)
{
	unsigned int peer = if_nametoindex(T_PEER);
	unsigned int small = if_nametoindex(T_DUMMY_SMALL);
	unsigned long copies, frames;
	struct oa_filter filter;

	CHECK_EQ(oa_tc_clsact(&rtnl, peer), 0);
	CHECK_EQ(oa_tc_clsact(&rtnl, small), 0);
	t_filter(&filter, 1);
	filter.dir = OA_INGRESS;
	filter.mirred = OA_MIRRED_INGRESS_MIRROR;
	filter.control = OA_CTL_CONTINUE;
	snprintf(filter.mirred_dev, sizeof(filter.mirred_dev), T_DUMMY_SMALL);
	CHECK_EQ(oa_tc_filter_replace(&rtnl, peer, &filter), 0);
	filter.prio = 2;
	filter.mirred = OA_MIRRED_EGRESS_REDIRECT;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, peer, &filter), 0);
	filter.prio = 1;
	snprintf(filter.mirred_dev, sizeof(filter.mirred_dev), T_DUMMY);
	CHECK_EQ(oa_tc_filter_replace(&rtnl, small, &filter), 0);

	copies = t_packets(T_DUMMY, true);
	frames = t_packets(T_DUMMY_SMALL, true);
	t_mld_send(143, 0, true);
	t_mld_send(143, 1, true);
	CHECK_EQ(t_packets(T_DUMMY, true) - copies, 2);
	CHECK_EQ(t_packets(T_DUMMY_SMALL, true) - frames, 2);
	CHECK_EQ(oa_tc_clsact_del(&rtnl, peer), 0);
	CHECK_EQ(oa_tc_filter_del(&rtnl, small,
				  &(struct oa_filter_seen){
					.dir = OA_INGRESS,
					.prio = 1,
					.handle = 1,
				  }), 0);
}

static void netns_group_test(void)
{
	unsigned int ifindex = if_nametoindex(T_PEER);
	struct oa_filter filter;
	unsigned long before;
	unsigned int tags;
	int ipv6;

	CHECK_EQ(oa_tc_clsact(&rtnl, ifindex), 0);
	for (ipv6 = 0; ipv6 <= 1; ipv6++) {
		unsigned int last = ipv6 ? 15 : 3;

		t_filter(&filter, 1 + ipv6);
		filter.dir = OA_INGRESS;
		filter.match.eth_type = ipv6 ? 0x86dd : 0x0800;
		filter.match.ip_dst[0] = ipv6 ? 0xff : 239;
		filter.match.ip_dst[1] = ipv6 ? 0x3e : 1;
		filter.match.ip_dst[13] = ipv6 ? 5 : 0;
		filter.match.ip_dst[last] = 8;
		memset(filter.match.ip_dst_mask, 0xff, last);
		filter.match.ip_dst_mask[last] = 0xfe;
		filter.match.ip_src[last] = 7;
		filter.match.ip_src_mask[last] = 0xff;
		filter.mirred = OA_MIRRED_EGRESS_REDIRECT;
		snprintf(filter.mirred_dev, sizeof(filter.mirred_dev),
			 T_DUMMY_SMALL);
		CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
		for (tags = 0; tags <= 2; tags++) {
			before = t_packets(T_DUMMY_SMALL, true);
			t_group_send(T_VETH, ipv6, 8, 7, tags);
			t_group_send(T_VETH, ipv6, 9, 7, tags);
			CHECK_EQ(t_packets(T_DUMMY_SMALL, true) - before, 2);
			t_group_send(T_VETH, ipv6, 10, 7, tags);
			t_group_send(T_VETH, ipv6, 8, 6, tags);
			CHECK_EQ(t_packets(T_DUMMY_SMALL, true) - before, 2);
		}
	}
	CHECK_EQ(oa_tc_clsact_del(&rtnl, ifindex), 0);
}

static void t_igmp_send(bool tag)
{
	uint8_t frame[64] = { 0x01, 0, 0x5e, 1, 0, 8, 2, 0, 0, 0, 0, 1,
			      0x81, 0, 0xa0, 0x3c };
	size_t len = tag ? 16 : 12;

	memcpy(frame + len, (uint8_t[]){ 8, 0, 0x46, 0, 0, 32, 0, 0, 0, 0,
					 1, 2 }, 12);
	t_frame_send(T_VETH, frame, len + 34);
}

static void netns_membership_test(void)
{
	static const uint8_t types[] = { 130, 131, 132, 143 };
	int in = oa_membership_open(if_nametoindex(T_PEER), OA_INGRESS);
	int out = oa_membership_open(if_nametoindex(T_VETH), OA_EGRESS);
	int wrong = oa_membership_open(if_nametoindex(T_PEER), OA_EGRESS);
	uint8_t frame[OA_PACKET_MAX];
	unsigned int i, tags, n;

	CHECK(in >= 0 && out >= 0 && wrong >= 0);
	CHECK_EQ(oa_membership_recv(in, frame), -EAGAIN);
	for (tags = 0; tags <= 2; tags++) {
		for (i = 0; i < sizeof(types); i++) {
			t_mld_send(types[i], tags, i % 2);
			CHECK_EQ(oa_membership_recv(in, frame),
				 78 + 4 * tags + 8 * (i % 2));
			CHECK_EQ(frame[12], tags ? 0x81 : 0x86);
			CHECK_EQ(frame[54 + 4 * tags + 8 * (i % 2)], types[i]);
			CHECK_EQ(oa_membership_recv(out, frame),
				 78 + 4 * tags + 8 * (i % 2));
		}
		t_mld_send(135, tags, true);
		t_mld_send(129, tags, true);
		t_mld_send(133, tags, false);
		t_group_send(T_VETH, true, 8, 7, tags);
		t_group_send(T_VETH, false, 8, 7, tags);
	}
	t_igmp_send(false);
	CHECK_EQ(oa_membership_recv(in, frame), 46);
	t_igmp_send(true);
	CHECK_EQ(oa_membership_recv(in, frame), 50);
	CHECK_EQ(frame[15], 0x3c);
	CHECK_EQ(oa_membership_send(in, frame, 50), 0);
	CHECK_EQ(oa_membership_recv(in, frame), -EAGAIN);
	CHECK_EQ(oa_membership_recv(wrong, frame), 50);
	CHECK_EQ(oa_membership_recv(wrong, frame), -EAGAIN);

	for (i = 0; i < 5000; i++)
		t_igmp_send(false);
	for (n = 0; oa_membership_recv(in, frame) > 0; n++)
		;
	CHECK(n > 0 && n < 500);
	close(in);
	close(out);
	close(wrong);
	CHECK_EQ(oa_membership_open(0x7fffffff, OA_INGRESS), -ENODEV);
}

/**
 * netns_police_mtu_test - a policer without a peak passes a jumbo frame
 */
static void netns_police_mtu_test(void)
{
	struct oa_police police = { .cir = T_BYTE_RATE, .cbs = T_BURST };

	CHECK_EQ(t_police_udp(&police), 0);
	CHECK_EQ(t_udp_frames(T_FRAMES, T_JUMBO), T_FRAMES);
}

/**
 * netns_police_peak_test - a two-rate policer drops above PIR only
 */
static void netns_police_peak_test(void)
{
	struct oa_police police = {
		.cir = T_BYTE_RATE_LOW,
		.pir = T_BYTE_RATE,
		.pbs = T_BURST,
	};

	CHECK_EQ(t_police_udp(&police), 0);
	CHECK_EQ(t_udp_frames(T_FRAMES, T_FRAME), T_FRAMES);

	police.pir = 0;
	CHECK_EQ(t_police_udp(&police), 0);
	CHECK(t_udp_frames(T_FRAMES, T_FRAME) < T_FRAMES);
}

static unsigned long t_police_twice(const struct oa_police *police)
{
	unsigned int ifindex = if_nametoindex(T_VETH);
	struct oa_filter filter;

	CHECK_EQ(oa_tc_clsact_del(&rtnl, ifindex), 0);
	CHECK_EQ(oa_tc_clsact(&rtnl, ifindex), 0);
	t_filter(&filter, 10);
	filter.match.eth_type = 0x0800;
	filter.match.ip_proto = 17;
	filter.police_set = true;
	filter.police = *police;
	filter.chain = 1;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
	filter.chain = 0;
	filter.control = OA_CTL_GOTO_CHAIN;
	filter.goto_chain = 1;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
	return t_udp_frames(T_FRAMES, T_FRAME);
}

static void netns_police_share_test(void)
{
	struct oa_police police = {
		.cir = T_BYTE_RATE_LOW,
		.cbs = T_FRAMES * (T_FRAME + 100),
	};

	CHECK_EQ(t_police_twice(&police), T_FRAMES);
	police.share = OA_POLICE_SHARE_MAX;
	CHECK(t_police_twice(&police) < T_FRAMES * 3 / 4);
	police.cbs *= 2;
	CHECK_EQ(t_police_twice(&police), T_FRAMES);
}

static unsigned long t_forwarded_frames(void)
{
	struct rtnl_link_stats before, after;

	t_link_stats(T_BRIDGED, &before);
	t_udp_frames(T_FRAMES, T_FRAME);
	t_link_stats(T_BRIDGED, &after);
	return after.tx_packets - before.tx_packets;
}

static void netns_indev_test(void)
{
	unsigned int ifindex = if_nametoindex(T_BRIDGED);
	unsigned int veth = if_nametoindex(T_VETH);
	struct oa_filter filter;

	CHECK_EQ(oa_tc_clsact_del(&rtnl, veth), 0);
	CHECK_EQ(oa_tc_clsact(&rtnl, ifindex), 0);
	t_filter(&filter, 10);
	filter.chain = 0;
	filter.control = OA_CTL_DROP;
	strcpy(filter.match.indev, "none0");
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), -ENODEV);
	CHECK_EQ(t_forwarded_frames(), T_FRAMES);
	strcpy(filter.match.indev, T_VETH);
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
	CHECK_EQ(t_forwarded_frames(), T_FRAMES);
	strcpy(filter.match.indev, T_PEER);
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);
	CHECK_EQ(t_forwarded_frames(), 0);
	CHECK_EQ(oa_tc_clsact_del(&rtnl, ifindex), 0);
}

/**
 * netns_filter_del_test - a filter of any kind is deleted
 */
static void netns_filter_del_test(void)
{
	unsigned int ifindex = if_nametoindex(T_DUMMY_SMALL);
	const struct oa_filter_seen *seen;

	CHECK_EQ(oa_tc_observe(&rtnl, ifindex, &observed), 0);
	seen = t_filter_seen(OA_EGRESS, T_MATCHALL_PRIO);
	CHECK(seen && !seen->flower);
	if (!seen)
		return;
	CHECK_EQ(oa_tc_filter_del(&rtnl, ifindex, seen), 0);
	CHECK_EQ(oa_tc_observe(&rtnl, ifindex, &observed), 0);
	CHECK(!t_filter_seen(OA_EGRESS, T_MATCHALL_PRIO));

	ifindex = if_nametoindex(T_DUMMY);
	CHECK_EQ(oa_tc_observe(&rtnl, ifindex, &observed), 0);
	seen = t_filter_seen(OA_EGRESS, 11);
	CHECK(seen && seen->flower);
	if (!seen)
		return;
	CHECK_EQ(oa_tc_filter_del(&rtnl, ifindex, seen), 0);
	CHECK_EQ(oa_tc_observe(&rtnl, ifindex, &observed), 0);
	CHECK(!t_filter_seen(OA_EGRESS, 11));
}

/**
 * netns_qdisc_dropped_test - the children of mq above the last T-CONT index
 * that fits are counted; a replaced child at a low index is kept
 */
static void netns_qdisc_dropped_test(void)
{
	unsigned int ifindex = if_nametoindex(T_DUMMY);
	struct oa_ets ets = { .tcont_index = 0 };
	const struct oa_qdisc_seen *seen = NULL;
	unsigned int i;

	for (i = 0; i < OA_BANDS; i++)
		ets.quanta[i] = 1514;
	CHECK_EQ(oa_tc_mq_root(&rtnl, ifindex), 0);
	CHECK_EQ(oa_tc_ets_replace(&rtnl, ifindex, &ets), 0);
	CHECK_EQ(oa_tc_observe(&rtnl, ifindex, &observed), 0);
	CHECK_EQ(observed.n_qdiscs, OA_QDISC_SEEN_MAX);
	CHECK_EQ(observed.qdiscs_dropped, T_QUEUES - OA_QDISC_SEEN_MAX);
	for (i = 0; i < observed.n_qdiscs; i++) {
		if (observed.qdiscs[i].tcont_index == ets.tcont_index)
			seen = &observed.qdiscs[i];
	}
	CHECK(seen && seen->ets);
}

/**
 * netns_ethtool_modes_test - a reply without usable link modes has an
 * errno and a text
 */
static void netns_ethtool_modes_test(void)
{
	static const uint32_t words[T_LINK_WORDS];
	struct oa_link_modes modes;
	struct oa_ethtool ethtool;
	struct t_fake fake;
	struct nlattr *nest;
	struct nl_msg *msg;

	CHECK_EQ(pon_nl_open(&ethtool.c, NETLINK_GENERIC), 0);
	ethtool.family = T_FAMILY;
	CHECK_EQ(t_fake_open(&fake, ethtool.c.sock, T_FAMILY,
			     ETHTOOL_GENL_VERSION), 0);

	msg = t_fake_reply(&fake, ETHTOOL_MSG_LINKMODES_GET_REPLY, 0);
	nla_put_u8(msg, ETHTOOL_A_LINKMODES_AUTONEG, AUTONEG_ENABLE);
	t_fake_send(&fake, ethtool.c.sock, msg);
	t_fake_ack(&fake, 0, NULL);
	CHECK_EQ(oa_ethtool_link_get(&ethtool, T_VETH, &modes), -ENODATA);
	CHECK_STR(oa_ethtool_error(&ethtool), "the reply holds no link modes");
	t_fake_drain(&fake);

	msg = t_fake_reply(&fake, ETHTOOL_MSG_LINKMODES_GET_REPLY, 0);
	nest = nla_nest_start(msg, ETHTOOL_A_LINKMODES_OURS);
	nla_put_u32(msg, ETHTOOL_A_BITSET_SIZE, T_LINK_WORDS * 32);
	nla_put(msg, ETHTOOL_A_BITSET_VALUE, sizeof(words), words);
	nla_put(msg, ETHTOOL_A_BITSET_MASK, sizeof(words), words);
	nla_nest_end(msg, nest);
	t_fake_send(&fake, ethtool.c.sock, msg);
	t_fake_ack(&fake, 0, NULL);
	CHECK_EQ(oa_ethtool_link_get(&ethtool, T_VETH, &modes), -E2BIG);
	t_fake_drain(&fake);

	t_fake_close(&fake);
	oa_ethtool_close(&ethtool);
}

/**
 * t_bridge_keep - keep the bridge and its port
 * @link: a device
 * @priv: unused
 *
 * Return: true for br0 and d2.
 */
static bool t_bridge_keep(const struct oa_link *link, void *priv)
{
	return !strcmp(link->name, "br0") || !strcmp(link->name, "d2");
}

/**
 * netns_links_test - the dump reads the values of a bridge and its port
 */
static void netns_links_test(void)
{
	static struct oa_links links;
	unsigned int i;

	CHECK_EQ(oa_links_dump(&rtnl, t_bridge_keep, NULL, &links), 0);
	CHECK_EQ(links.n, 2);
	for (i = 0; i < links.n; i++) {
		if (!strcmp(links.l[i].name, "br0")) {
			CHECK_STR(links.l[i].kind, "bridge");
			CHECK(links.l[i].mcast_set);
			CHECK(links.l[i].mcast.query_interval > 0);
		} else {
			CHECK(links.l[i].brport_set);
			CHECK(links.l[i].brport.learning);
			CHECK(links.l[i].master == if_nametoindex("br0"));
		}
	}
}

/**
 * netns_ethtool_policy_test - a reply with an attribute of the wrong size
 * is refused
 */
static void netns_ethtool_policy_test(void)
{
	static const uint32_t words[OA_LINK_WORDS];
	struct oa_link_modes modes;
	struct oa_ethtool ethtool;
	struct t_fake fake;
	struct nlattr *nest;
	struct nl_msg *msg;

	CHECK_EQ(pon_nl_open(&ethtool.c, NETLINK_GENERIC), 0);
	ethtool.family = T_FAMILY;
	CHECK_EQ(t_fake_open(&fake, ethtool.c.sock, T_FAMILY,
			     ETHTOOL_GENL_VERSION), 0);

	msg = t_fake_reply(&fake, ETHTOOL_MSG_LINKMODES_GET_REPLY, 0);
	nest = nla_nest_start(msg, ETHTOOL_A_LINKMODES_OURS);
	nla_put_u16(msg, ETHTOOL_A_BITSET_SIZE, 64);
	nla_put(msg, ETHTOOL_A_BITSET_VALUE, sizeof(words), words);
	nla_put(msg, ETHTOOL_A_BITSET_MASK, sizeof(words), words);
	nla_nest_end(msg, nest);
	t_fake_send(&fake, ethtool.c.sock, msg);
	t_fake_ack(&fake, 0, NULL);
	CHECK_EQ(oa_ethtool_link_get(&ethtool, T_VETH, &modes), -ENODATA);
	t_fake_drain(&fake);

	msg = t_fake_reply(&fake, ETHTOOL_MSG_LINKMODES_GET_REPLY, 0);
	nest = nla_nest_start(msg, ETHTOOL_A_LINKMODES_OURS);
	nla_put_u32(msg, ETHTOOL_A_BITSET_SIZE, 64);
	nla_put(msg, ETHTOOL_A_BITSET_VALUE, sizeof(words), words);
	nla_put(msg, ETHTOOL_A_BITSET_MASK, sizeof(words), words);
	nla_nest_end(msg, nest);
	t_fake_send(&fake, ethtool.c.sock, msg);
	t_fake_ack(&fake, 0, NULL);
	CHECK_EQ(oa_ethtool_link_get(&ethtool, T_VETH, &modes), 0);
	CHECK_EQ(modes.n_bits, 64);
	t_fake_drain(&fake);

	t_fake_close(&fake);
	oa_ethtool_close(&ethtool);
}

/**
 * netns_actions_test - every action the library puts is installed
 */
static void netns_actions_test(void)
{
	unsigned int ifindex = if_nametoindex(T_DUMMY);
	struct oa_filter filter;

	t_filter(&filter, 30);
	filter.match.vlans = 2;
	filter.match.outer_vid = 100;
	filter.match.outer_pbit = 5;
	filter.match.inner_vid = 200;
	filter.match.eth_type = 0x0800;
	filter.n_vlan_ops = 2;
	filter.vlan_ops[0].kind = OA_VLAN_POP;
	filter.vlan_ops[1].kind = OA_VLAN_MODIFY;
	filter.vlan_ops[1].vid = 300;
	filter.vlan_ops[1].pbit = 5;
	filter.priority = 3;
	filter.control = OA_CTL_GOTO_CHAIN;
	filter.goto_chain = 1;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);

	t_filter(&filter, 31);
	filter.match.tagged = 0;
	filter.n_vlan_ops = 1;
	filter.vlan_ops[0].kind = OA_VLAN_PUSH;
	filter.vlan_ops[0].vid = 10;
	filter.vlan_ops[0].pbit = -1;
	filter.vlan_ops[0].tpid = 0x88a8;
	filter.police_set = true;
	filter.police.pps = 100;
	filter.mirred = OA_MIRRED_EGRESS_MIRROR;
	snprintf(filter.mirred_dev, sizeof(filter.mirred_dev), T_DUMMY_SMALL);
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);

	t_filter(&filter, 32);
	filter.chain = 1;
	filter.mirred = OA_MIRRED_INGRESS_REDIRECT;
	snprintf(filter.mirred_dev, sizeof(filter.mirred_dev), "none0");
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), -ENODEV);

	t_filter(&filter, 33);
	filter.chain = 1;
	filter.match.dst[0] = 0x01;
	filter.match.dst_mask[0] = 0x01;
	filter.control = OA_CTL_CONTINUE;
	CHECK_EQ(oa_tc_filter_replace(&rtnl, ifindex, &filter), 0);

	CHECK_EQ(oa_tc_observe(&rtnl, ifindex, &observed), 0);
	CHECK(t_filter_seen(OA_EGRESS, 30));
	CHECK(t_filter_seen(OA_EGRESS, 31));
	CHECK(t_filter_seen(OA_EGRESS, 33));
}

/**
 * netns_clsact_del_test - the clsact goes with every filter on it
 */
static void netns_clsact_del_test(void)
{
	unsigned int ifindex = if_nametoindex(T_DUMMY_SMALL);

	CHECK_EQ(oa_tc_clsact(&rtnl, ifindex), 0);
	CHECK_EQ(oa_tc_clsact_del(&rtnl, ifindex), 0);
	CHECK_EQ(oa_tc_observe(&rtnl, ifindex, &observed), 0);
	CHECK(!observed.clsact);
	CHECK_EQ(observed.n_filters, 0);
}

/**
 * netns_ethtool_stats_test - the counters of a device without MAC counters
 * are unset
 */
static void netns_ethtool_stats_test(void)
{
	struct oa_ethtool ethtool;
	struct oa_eth_stats stats;
	int err;

	if (oa_ethtool_open(&ethtool)) {
		fprintf(stderr,
			"test-netns: no ethtool family, case skipped\n");
		return;
	}
	err = oa_ethtool_stats_get(&ethtool, T_VETH, &stats);
	CHECK(err == 0 || err == -EOPNOTSUPP);
	CHECK_EQ(stats.mac[0], OA_STAT_UNSET);
	oa_ethtool_close(&ethtool);
}

/**
 * main - run the cases against the kernel in a network namespace
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	oa_tc_init();
	if (pon_nl_open(&rtnl, NETLINK_ROUTE)) {
		fprintf(stderr, "test-netns: no route netlink socket\n");
		return 1;
	}
	netns_qdisc_test();
	netns_qdisc_dropped_test();
	netns_filter_test();
	netns_filter_del_test();
	netns_match_reach_test();
	netns_src_mac_test();
	netns_mld_test();
	netns_police_continue_test();
	netns_ingress_mirror_test();
	netns_group_test();
	netns_membership_test();
	netns_police_mtu_test();
	netns_police_peak_test();
	netns_police_share_test();
	netns_indev_test();
	netns_ethtool_modes_test();
	netns_ethtool_policy_test();
	netns_links_test();
	netns_actions_test();
	netns_clsact_del_test();
	netns_ethtool_stats_test();
	pon_nl_close(&rtnl);
	return t_report("test-netns");
}
