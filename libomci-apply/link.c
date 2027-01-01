// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <sys/socket.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <linux/if_link.h>
#include <linux/pon_link.h>
#include <linux/rtnetlink.h>

#include <netlink/netlink.h>
#include <netlink/msg.h>
#include <netlink/attr.h>

#include "internal.h"

/**
 * struct link_dump - the state of a link dump
 * @out: the devices, filled
 * @keep: says whether the caller wants a device, or NULL for every device
 * @priv: passed to @keep
 */
struct link_dump {
	struct oa_links *out;
	oa_link_keep keep;
	void *priv;
};

static const struct nla_policy ifla_policy[IFLA_MAX + 1] = {
	[IFLA_IFNAME] = LA_POLICY_STRING,
	[IFLA_MASTER] = LA_POLICY_U32,
	[IFLA_MTU] = LA_POLICY_U32,
	[IFLA_LINKINFO] = LA_POLICY_NESTED,
};

static const struct nla_policy info_policy[IFLA_INFO_MAX + 1] = {
	[IFLA_INFO_KIND] = LA_POLICY_STRING,
	[IFLA_INFO_DATA] = LA_POLICY_NESTED,
	[IFLA_INFO_SLAVE_KIND] = LA_POLICY_STRING,
	[IFLA_INFO_SLAVE_DATA] = LA_POLICY_NESTED,
};

static const struct nla_policy gem_policy[IFLA_GEM_MAX + 1] = {
	[IFLA_GEM_ID] = LA_POLICY_U32,
};

static const struct nla_policy bridge_policy[IFLA_BR_MAX + 1] = {
	[IFLA_BR_MCAST_IGMP_VERSION] = LA_POLICY_U8,
	[IFLA_BR_MCAST_MLD_VERSION] = LA_POLICY_U8,
	[IFLA_BR_MCAST_LAST_MEMBER_CNT] = LA_POLICY_U32,
	[IFLA_BR_MCAST_QUERY_INTVL] = LA_POLICY_U64,
	[IFLA_BR_MCAST_QUERY_RESPONSE_INTVL] = LA_POLICY_U64,
	[IFLA_BR_MCAST_LAST_MEMBER_INTVL] = LA_POLICY_U64,
	[IFLA_BR_MCAST_MEMBERSHIP_INTVL] = LA_POLICY_U64,
};

static const struct nla_policy brport_policy[IFLA_BRPORT_MAX + 1] = {
	[IFLA_BRPORT_LEARNING] = LA_POLICY_U8,
	[IFLA_BRPORT_UNICAST_FLOOD] = LA_POLICY_U8,
	[IFLA_BRPORT_MCAST_FLOOD] = LA_POLICY_U8,
	[IFLA_BRPORT_BCAST_FLOOD] = LA_POLICY_U8,
	[IFLA_BRPORT_FAST_LEAVE] = LA_POLICY_U8,
	[IFLA_BRPORT_ISOLATED] = LA_POLICY_U8,
	[IFLA_BRPORT_MULTICAST_ROUTER] = LA_POLICY_U8,
	[IFLA_BRPORT_MCAST_MAX_GROUPS] = LA_POLICY_U32,
};

/**
 * link_msg - a route netlink request for a network device
 * @type: the message type
 * @flags: the netlink flags besides NLM_F_REQUEST
 * @family: the address family of the request
 * @ifindex: the device, or 0 for none
 *
 * Return: the message, or NULL when out of memory.
 */
static struct nl_msg *link_msg(int type, int flags, unsigned char family,
			       unsigned int ifindex)
{
	struct nl_msg *msg = nlmsg_alloc_simple(type, NLM_F_REQUEST | flags);
	struct ifinfomsg ifi = {
		.ifi_family = family,
		.ifi_index = ifindex,
	};

	if (!msg)
		return NULL;
	if (nlmsg_append(msg, &ifi, sizeof(ifi), NLMSG_ALIGNTO) < 0) {
		nlmsg_free(msg);
		return NULL;
	}
	return msg;
}

/**
 * link_gem_parse - read the GEM port of a GEM network device
 * @link: the device, filled
 * @data: the data of its link kind
 */
static void link_gem_parse(struct oa_link *link, struct nlattr *data)
{
	struct nlattr *gd[IFLA_GEM_MAX + 1];

	if (nla_parse_nested(gd, IFLA_GEM_MAX, data, gem_policy))
		return;
	if (gd[IFLA_GEM_ID])
		link->gem_id = nla_get_u32(gd[IFLA_GEM_ID]);
}

/**
 * link_bridge_parse - read the multicast values of a bridge
 * @link: the device, filled only when every value is there with its size
 * @data: the data of its link kind
 */
static void link_bridge_parse(struct oa_link *link, struct nlattr *data)
{
	struct nlattr *bd[IFLA_BR_MAX + 1];
	struct oa_bridge_mcast *mcast = &link->mcast;

	if (nla_parse_nested(bd, IFLA_BR_MAX, data, bridge_policy) ||
	    !bd[IFLA_BR_MCAST_IGMP_VERSION] ||
	    !bd[IFLA_BR_MCAST_MLD_VERSION] ||
	    !bd[IFLA_BR_MCAST_LAST_MEMBER_CNT] ||
	    !bd[IFLA_BR_MCAST_QUERY_INTVL] ||
	    !bd[IFLA_BR_MCAST_QUERY_RESPONSE_INTVL] ||
	    !bd[IFLA_BR_MCAST_LAST_MEMBER_INTVL] ||
	    !bd[IFLA_BR_MCAST_MEMBERSHIP_INTVL])
		return;
	mcast->igmp_version = nla_get_u8(bd[IFLA_BR_MCAST_IGMP_VERSION]);
	mcast->mld_version = nla_get_u8(bd[IFLA_BR_MCAST_MLD_VERSION]);
	mcast->last_member_count =
		nla_get_u32(bd[IFLA_BR_MCAST_LAST_MEMBER_CNT]);
	mcast->query_interval = nla_get_u64(bd[IFLA_BR_MCAST_QUERY_INTVL]);
	mcast->query_response_interval =
		nla_get_u64(bd[IFLA_BR_MCAST_QUERY_RESPONSE_INTVL]);
	mcast->last_member_interval =
		nla_get_u64(bd[IFLA_BR_MCAST_LAST_MEMBER_INTVL]);
	mcast->membership_interval =
		nla_get_u64(bd[IFLA_BR_MCAST_MEMBERSHIP_INTVL]);
	link->mcast_set = true;
}

/**
 * link_brport_parse - read the flags of a bridge port
 * @link: the device, filled only when every flag is there with its size
 * @data: the data of its port kind
 */
static void link_brport_parse(struct oa_link *link, struct nlattr *data)
{
	struct nlattr *pd[IFLA_BRPORT_MAX + 1];
	struct oa_brport *brport = &link->brport;

	if (nla_parse_nested(pd, IFLA_BRPORT_MAX, data, brport_policy) ||
	    !pd[IFLA_BRPORT_LEARNING] ||
	    !pd[IFLA_BRPORT_UNICAST_FLOOD] || !pd[IFLA_BRPORT_MCAST_FLOOD] ||
	    !pd[IFLA_BRPORT_BCAST_FLOOD] || !pd[IFLA_BRPORT_FAST_LEAVE] ||
	    !pd[IFLA_BRPORT_ISOLATED] || !pd[IFLA_BRPORT_MULTICAST_ROUTER] ||
	    !pd[IFLA_BRPORT_MCAST_MAX_GROUPS])
		return;
	brport->learning = nla_get_u8(pd[IFLA_BRPORT_LEARNING]);
	brport->unicast_flood = nla_get_u8(pd[IFLA_BRPORT_UNICAST_FLOOD]);
	brport->mcast_flood = nla_get_u8(pd[IFLA_BRPORT_MCAST_FLOOD]);
	brport->bcast_flood = nla_get_u8(pd[IFLA_BRPORT_BCAST_FLOOD]);
	brport->fast_leave = nla_get_u8(pd[IFLA_BRPORT_FAST_LEAVE]);
	brport->isolated = nla_get_u8(pd[IFLA_BRPORT_ISOLATED]);
	brport->mcast_router = nla_get_u8(pd[IFLA_BRPORT_MULTICAST_ROUTER]);
	brport->mcast_max_groups =
		nla_get_u32(pd[IFLA_BRPORT_MCAST_MAX_GROUPS]);
	link->brport_set = true;
}

/**
 * link_info_parse - read the kind of a device and the data of the kind
 * @link: the device, filled
 * @info: its IFLA_LINKINFO
 */
static void link_info_parse(struct oa_link *link, struct nlattr *info)
{
	struct nlattr *li[IFLA_INFO_MAX + 1];

	if (nla_parse_nested(li, IFLA_INFO_MAX, info, info_policy))
		return;
	if (li[IFLA_INFO_SLAVE_KIND] && li[IFLA_INFO_SLAVE_DATA] &&
	    !strcmp(nla_get_string(li[IFLA_INFO_SLAVE_KIND]), "bridge"))
		link_brport_parse(link, li[IFLA_INFO_SLAVE_DATA]);
	if (!li[IFLA_INFO_KIND])
		return;
	snprintf(link->kind, sizeof(link->kind), "%s",
		 nla_get_string(li[IFLA_INFO_KIND]));
	if (!strcmp(link->kind, "gem") && li[IFLA_INFO_DATA])
		link_gem_parse(link, li[IFLA_INFO_DATA]);
	if (!strcmp(link->kind, "bridge") && li[IFLA_INFO_DATA])
		link_bridge_parse(link, li[IFLA_INFO_DATA]);
}

/**
 * link_show - note one device of the dump
 * @msg: the device
 * @arg: the struct link_dump
 *
 * Return: NL_OK, or NL_SKIP for a message that is not a valid device.
 */
static int link_show(struct nl_msg *msg, void *arg)
{
	struct link_dump *dump = arg;
	struct oa_links *out = dump->out;
	struct nlmsghdr *nlh = nlmsg_hdr(msg);
	struct ifinfomsg *ifi = nlmsg_data(nlh);
	struct nlattr *tb[IFLA_MAX + 1];
	struct oa_link link = {};

	if (nlh->nlmsg_type != RTM_NEWLINK)
		return NL_SKIP;
	if (nlmsg_parse(nlh, sizeof(*ifi), tb, IFLA_MAX, ifla_policy) ||
	    !tb[IFLA_IFNAME])
		return NL_SKIP;
	snprintf(link.name, sizeof(link.name), "%s",
		 nla_get_string(tb[IFLA_IFNAME]));
	link.ifindex = ifi->ifi_index;
	link.flags = ifi->ifi_flags;
	if (tb[IFLA_MASTER])
		link.master = nla_get_u32(tb[IFLA_MASTER]);
	if (tb[IFLA_MTU])
		link.mtu = nla_get_u32(tb[IFLA_MTU]);
	if (tb[IFLA_ADDRESS] &&
	    nla_len(tb[IFLA_ADDRESS]) == sizeof(link.addr)) {
		memcpy(link.addr, nla_data(tb[IFLA_ADDRESS]),
		       sizeof(link.addr));
		link.addr_set = true;
	}
	if (tb[IFLA_LINKINFO])
		link_info_parse(&link, tb[IFLA_LINKINFO]);

	if (dump->keep && !dump->keep(&link, dump->priv))
		return NL_OK;
	if (out->n >= OA_LINKS_MAX) {
		out->dropped++;
		return NL_OK;
	}
	out->l[out->n++] = link;
	return NL_OK;
}

/**
 * oa_links_dump - list the network devices
 * @rtnl: the route netlink client
 * @keep: says whether the caller wants a device, or NULL for every device
 * @priv: handed to @keep
 * @out: the devices, overwritten: for a device of kind gem its GEM port,
 *	 for a bridge its multicast values, for a bridge port its flags
 *
 * @out holds OA_LINKS_MAX devices. A device that @keep wants and that does
 * not fit is counted in the member dropped of @out.
 *
 * A GEM network device must be deleted before its GEM port: the kernel
 * refuses gem-del while the device exists. Drop a deleted device from
 * @out before the dump is used again.
 *
 * Return: 0, or a negative errno.
 */
int oa_links_dump(struct pon_nl *rtnl, oa_link_keep keep, void *priv,
		  struct oa_links *out)
{
	struct nl_msg *msg = link_msg(RTM_GETLINK, NLM_F_DUMP, AF_UNSPEC, 0);
	struct link_dump dump = {
		.out = out,
		.keep = keep,
		.priv = priv,
	};

	memset(out, 0, sizeof(*out));
	if (!msg)
		return la_refuse(rtnl, -ENOMEM, strerror(ENOMEM));
	return pon_nl_run(rtnl, msg, link_show, &dump);
}
