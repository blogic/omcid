// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <dlfcn.h>
#include <errno.h>
#include <string.h>

#include <linux/netlink.h>

#include "libomci-apply/apply.h"
#include "test.h"
#include "filter.h"

#define T_NAME_LONG	5000

static bool t_alloc_fail;

/**
 * nlmsg_alloc_simple - nlmsg_alloc_simple() of libnl-tiny, or a failure
 * @type: the message type
 * @flags: the netlink flags
 *
 * The test program defines the symbol, so the calls of the library come
 * here; the one of libnl-tiny is found with RTLD_NEXT.
 *
 * Return: NULL while t_alloc_fail is set, else the message.
 */
struct nl_msg *nlmsg_alloc_simple(int type, int flags)
{
	struct nl_msg *(*real)(int, int);

	if (t_alloc_fail)
		return NULL;
	real = (struct nl_msg *(*)(int, int))dlsym(RTLD_NEXT,
						   "nlmsg_alloc_simple");
	return real(type, flags);
}

/**
 * t_refused - install a filter that the library must refuse unsent
 * @filter: the filter
 *
 * The socket is one of the caller's network namespace, where the kernel
 * refuses the request of a user without CAP_NET_ADMIN, so that a filter
 * the library sends fails the check too.
 *
 * Return: the result of oa_tc_filter_replace().
 */
static int t_refused(const struct oa_filter *filter)
{
	struct pon_nl client;
	int err;

	if (pon_nl_open(&client, NETLINK_ROUTE))
		return -ENOTCONN;
	err = oa_tc_filter_replace(&client, 1, filter);
	pon_nl_close(&client);
	return err;
}

/**
 * tc_police_rate_test - a policer without a rate is refused before a send
 */
static void tc_police_rate_test(void)
{
	struct oa_filter filter;

	t_filter(&filter, 10);
	filter.police_set = true;
	CHECK_EQ(t_refused(&filter), -EINVAL);
}

/**
 * tc_match_reach_test - a key behind a header the match does not reach is
 * refused
 */
static void tc_match_reach_test(void)
{
	struct oa_filter filter;

	t_filter(&filter, 10);
	filter.match.dscp = 46;
	filter.match.dscp_mask = 0x3f;
	filter.control = OA_CTL_DROP;
	CHECK_EQ(t_refused(&filter), -EINVAL);

	t_filter(&filter, 10);
	filter.match.ip_proto = 17;
	filter.match.dst_port = 53;
	CHECK_EQ(t_refused(&filter), -EINVAL);

	t_filter(&filter, 10);
	filter.match.vlans = 1;
	filter.match.outer_vid = 100;
	filter.match.ip_proto = 1;
	CHECK_EQ(t_refused(&filter), -EINVAL);

	t_filter(&filter, 10);
	filter.match.eth_type = 0x0800;
	filter.match.ip_proto = 1;
	filter.match.dst_port = 53;
	CHECK_EQ(t_refused(&filter), -EINVAL);

	t_filter(&filter, 10);
	filter.match.eth_type = 0x0800;
	filter.match.ip_proto = 17;
	filter.match.tcp_flags = 0x02;
	CHECK_EQ(t_refused(&filter), -EINVAL);

	t_filter(&filter, 10);
	filter.match.eth_type = 0x0800;
	filter.match.ip_proto = 17;
	filter.match.tcp_flags_clear = 0x01;
	CHECK_EQ(t_refused(&filter), -EINVAL);

	t_filter(&filter, 10);
	filter.match.eth_type = 0x86dd;
	filter.match.ip_proto = 1;
	filter.match.icmp_type = 8;
	CHECK_EQ(t_refused(&filter), -EINVAL);

	t_filter(&filter, 10);
	filter.match.eth_type = 0x8864;
	filter.match.ppp_proto = 0x0021;
	filter.match.ip_proto = 58;
	filter.match.icmp_type = 135;
	CHECK_EQ(t_refused(&filter), -EINVAL);

	t_filter(&filter, 10);
	filter.match.eth_type = 0x0800;
	filter.match.ppp_proto = 0x0021;
	CHECK_EQ(t_refused(&filter), -EINVAL);

	t_filter(&filter, 10);
	filter.match.eth_type = 0x8864;
	filter.match.ppp_proto = 0xc021;
	filter.match.dscp = 0;
	CHECK_EQ(t_refused(&filter), -EINVAL);

	t_filter(&filter, 10);
	filter.match.ip_dst_mask[0] = 0xf0;
	CHECK_EQ(t_refused(&filter), -EINVAL);

	t_filter(&filter, 10);
	filter.match.eth_type = 0x0806;
	filter.match.ip_src_mask[3] = 0xff;
	CHECK_EQ(t_refused(&filter), -EINVAL);
}

/**
 * tc_police_burst_test - a burst longer than 2^32 ticks at its rate is
 * refused
 */
static void tc_police_burst_test(void)
{
	struct oa_filter filter;

	t_filter(&filter, 10);
	filter.police_set = true;
	filter.police.cir = 1000;
	filter.police.cbs = 1000000;
	CHECK_EQ(t_refused(&filter), -ERANGE);

	filter.police.cbs = 0;
	filter.police.pir = 2000;
	filter.police.pbs = 1000000;
	CHECK_EQ(t_refused(&filter), -ERANGE);
}

/**
 * tc_cookie_test - a cookie longer than OA_COOKIE_MAX is refused
 */
static void tc_cookie_test(void)
{
	struct oa_filter filter;

	t_filter(&filter, 10);
	filter.cookie_len = OA_COOKIE_MAX + 1;
	CHECK_EQ(t_refused(&filter), -EINVAL);
}

/**
 * tc_refusal_count_test - a request the library refuses counts as a refusal
 */
static void tc_refusal_count_test(void)
{
	struct pon_nl client;
	struct oa_filter filter;

	CHECK_EQ(pon_nl_open(&client, NETLINK_ROUTE), 0);
	t_filter(&filter, 10);
	filter.police_set = true;
	CHECK_EQ(oa_tc_filter_replace(&client, 1, &filter), -EINVAL);
	CHECK_EQ(client.refusals, 1);
	CHECK_EQ(client.requests, 0);
	pon_nl_close(&client);
}

/**
 * tc_ethtool_put_test - a request that does not fit in its message is not
 * sent
 */
static void tc_ethtool_put_test(void)
{
	static char name[T_NAME_LONG];
	struct oa_link_modes modes;
	struct oa_eth_stats stats;
	struct oa_ethtool ethtool;

	memset(name, 'e', sizeof(name) - 1);
	if (oa_ethtool_open(&ethtool)) {
		fprintf(stderr, "test-tc: no ethtool family, case skipped\n");
		return;
	}
	CHECK_EQ(oa_ethtool_link_get(&ethtool, name, &modes), -EMSGSIZE);
	CHECK_EQ(oa_ethtool_stats_get(&ethtool, name, &stats), -EMSGSIZE);
	CHECK_STR(oa_ethtool_error(&ethtool),
		  "the request does not fit in a message");
	CHECK_EQ(ethtool.c.requests, 0);
	oa_ethtool_close(&ethtool);
}

/**
 * links_nomem_test - a link dump that cannot be built gives the text of
 * ENOMEM, not that of the request before
 */
static void links_nomem_test(void)
{
	static struct oa_links links;
	struct pon_nl client;

	memset(&client, 0, sizeof(client));
	t_alloc_fail = true;
	CHECK_EQ(oa_links_dump(&client, NULL, NULL, &links), -ENOMEM);
	t_alloc_fail = false;
	CHECK_STR(pon_nl_error(&client), strerror(ENOMEM));
}

/**
 * main - run the cases of traffic control that need no kernel
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	tc_police_rate_test();
	tc_match_reach_test();
	tc_police_burst_test();
	tc_cookie_test();
	tc_refusal_count_test();
	tc_ethtool_put_test();
	links_nomem_test();
	return t_report("test-tc");
}
