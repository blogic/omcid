// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <string.h>

#include <linux/ethtool.h>
#include <linux/ethtool_netlink.h>
#include <linux/netlink.h>

#include <netlink/netlink.h>
#include <netlink/genl/genl.h>
#include <netlink/genl/ctrl.h>

#include "internal.h"

static const struct nla_policy linkmodes_policy[ETHTOOL_A_LINKMODES_MAX + 1] = {
	[ETHTOOL_A_LINKMODES_AUTONEG] = LA_POLICY_U8,
	[ETHTOOL_A_LINKMODES_OURS] = LA_POLICY_NESTED,
};

static const struct nla_policy bitset_policy[ETHTOOL_A_BITSET_MAX + 1] = {
	[ETHTOOL_A_BITSET_SIZE] = LA_POLICY_U32,
};

static const struct nla_policy bucket_policy[ETHTOOL_A_STATS_GRP_MAX + 1] = {
	[ETHTOOL_A_STATS_GRP_HIST_BKT_LOW] = LA_POLICY_U32,
	[ETHTOOL_A_STATS_GRP_HIST_BKT_HI] = LA_POLICY_U32,
	[ETHTOOL_A_STATS_GRP_HIST_VAL] = LA_POLICY_U64,
};

/**
 * struct link_modes_get - the state of a link modes request
 * @out: the link modes, filled
 * @err: 0 once the reply decoded, else the negative errno it failed with
 */
struct link_modes_get {
	struct oa_link_modes *out;
	int err;
};

/**
 * msg_new - a request of the ethtool family with its generic header
 * @ethtool: the client
 * @cmd: the command
 *
 * Return: the message, or NULL when out of memory.
 */
static struct nl_msg *msg_new(struct oa_ethtool *ethtool, int cmd)
{
	struct nl_msg *msg = nlmsg_alloc();

	if (!msg)
		return NULL;
	if (!genlmsg_put(msg, 0, NL_AUTO_SEQ, ethtool->family, 0, 0, cmd,
			 ETHTOOL_GENL_VERSION)) {
		nlmsg_free(msg);
		return NULL;
	}
	return msg;
}

/**
 * header_put - add the request header of the family
 * @msg: the request
 * @attr: the attribute of the header in the request
 * @dev: the device
 * @flags: the ETHTOOL_FLAG_ flags, or 0
 *
 * Return: 0, or -EMSGSIZE when the header does not fit.
 */
static int header_put(struct nl_msg *msg, int attr, const char *dev,
		      uint32_t flags)
{
	struct nlattr *nest = nla_nest_start(msg, attr);

	if (!nest || nla_put_string(msg, ETHTOOL_A_HEADER_DEV_NAME, dev))
		return -EMSGSIZE;
	if (flags && nla_put_u32(msg, ETHTOOL_A_HEADER_FLAGS, flags))
		return -EMSGSIZE;
	nla_nest_end(msg, nest);
	return 0;
}

/**
 * reply_attrs - the attributes of a reply of the family
 * @msg: the reply
 * @len: their length, 0 for a reply shorter than its header
 *
 * Return: the first attribute.
 */
static struct nlattr *reply_attrs(struct nl_msg *msg, int *len)
{
	struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));

	*len = 0;
	if (genlmsg_valid_hdr(nlmsg_hdr(msg), 0))
		*len = genlmsg_attrlen(gnlh, 0);
	return genlmsg_attrdata(gnlh, 0);
}

/**
 * oa_ethtool_open - connect to the ethtool family
 * @ethtool: the client
 *
 * Return: 0, or a negative errno when the family is not registered.
 */
int oa_ethtool_open(struct oa_ethtool *ethtool)
{
	int err = pon_nl_open(&ethtool->c, NETLINK_GENERIC);

	if (err)
		return err;
	ethtool->family = genl_ctrl_resolve(ethtool->c.sock, ETHTOOL_GENL_NAME);
	if (ethtool->family < 0) {
		pon_nl_close(&ethtool->c);
		return -ENODEV;
	}
	return 0;
}

/**
 * oa_ethtool_close - release the socket
 * @ethtool: the client
 */
void oa_ethtool_close(struct oa_ethtool *ethtool)
{
	pon_nl_close(&ethtool->c);
}

/**
 * oa_ethtool_error - the text of the last refusal
 * @ethtool: the client
 *
 * Return: the kernel's extack message when it sent one, else strerror.
 */
const char *oa_ethtool_error(const struct oa_ethtool *ethtool)
{
	return pon_nl_error(&ethtool->c);
}

/**
 * bitset_words - copy the words of a compact bitset
 * @nla: the value or the mask of the bitset
 * @words: the words, OA_LINK_WORDS of them
 *
 * Return: 0, or -E2BIG for a bitset longer than @words.
 */
static int bitset_words(struct nlattr *nla, uint32_t *words)
{
	unsigned int count = nla_len(nla) / sizeof(uint32_t);

	if (count > OA_LINK_WORDS)
		return -E2BIG;
	memcpy(words, nla_data(nla), count * sizeof(uint32_t));
	return 0;
}

/**
 * link_show - decode the link modes of a device
 * @msg: the reply
 * @arg: the struct link_modes_get of the request
 *
 * Return: NL_OK.
 */
static int link_show(struct nl_msg *msg, void *arg)
{
	struct link_modes_get *get = arg;
	struct oa_link_modes *out = get->out;
	struct nlattr *tb[ETHTOOL_A_LINKMODES_MAX + 1];
	struct nlattr *bs[ETHTOOL_A_BITSET_MAX + 1];
	struct nlattr *attrs, *ours;
	int len;

	get->err = -ENODATA;
	attrs = reply_attrs(msg, &len);
	if (nla_parse(tb, ETHTOOL_A_LINKMODES_MAX, attrs, len,
		      linkmodes_policy))
		return NL_OK;
	if (tb[ETHTOOL_A_LINKMODES_AUTONEG])
		out->autoneg = nla_get_u8(tb[ETHTOOL_A_LINKMODES_AUTONEG]) ==
			       AUTONEG_ENABLE;
	ours = tb[ETHTOOL_A_LINKMODES_OURS];
	if (!ours ||
	    nla_parse_nested(bs, ETHTOOL_A_BITSET_MAX, ours, bitset_policy))
		return NL_OK;
	if (!bs[ETHTOOL_A_BITSET_SIZE] || !bs[ETHTOOL_A_BITSET_VALUE] ||
	    !bs[ETHTOOL_A_BITSET_MASK])
		return NL_OK;
	out->n_bits = nla_get_u32(bs[ETHTOOL_A_BITSET_SIZE]);
	get->err = 0;
	if (bitset_words(bs[ETHTOOL_A_BITSET_VALUE], out->advertising) ||
	    bitset_words(bs[ETHTOOL_A_BITSET_MASK], out->supported)) {
		out->n_bits = 0;
		get->err = -E2BIG;
	}
	return NL_OK;
}

/**
 * oa_ethtool_link_get - the autonegotiation state and link modes of a device
 * @ethtool: the client
 * @dev: the device
 * @out: autoneg, the supported and the advertised modes
 *
 * Return: 0, or a negative errno; -E2BIG when the device has more link
 * modes than the client holds, -ENODATA when the reply holds no link
 * modes. oa_ethtool_error() gives the text of each.
 */
int oa_ethtool_link_get(struct oa_ethtool *ethtool, const char *dev,
			struct oa_link_modes *out)
{
	struct nl_msg *msg = msg_new(ethtool, ETHTOOL_MSG_LINKMODES_GET);
	struct link_modes_get get = { .out = out, .err = -ENODATA };
	int err;

	memset(out, 0, sizeof(*out));
	if (!msg)
		return -ENOMEM;
	if (header_put(msg, ETHTOOL_A_LINKMODES_HEADER, dev,
		       ETHTOOL_FLAG_COMPACT_BITSETS))
		return la_msg_full(&ethtool->c, msg);
	err = pon_nl_run(&ethtool->c, msg, link_show, &get);
	if (err)
		return err;
	if (get.err == -E2BIG)
		return la_refuse(&ethtool->c, get.err, "too many link modes");
	if (get.err)
		return la_refuse(&ethtool->c, get.err,
				 "the reply holds no link modes");
	return 0;
}

/**
 * oa_ethtool_link_set - advertise the link an auto detection code asks for
 * @ethtool: the client
 * @dev: the device
 * @want: the speed (0 for any) and the duplex
 * @cur: the device's state from oa_ethtool_link_get()
 *
 * Autonegotiation stays on. A speed or a duplex limits the advertisement to
 * the supported modes that match; neither restores every supported mode.
 * The kernel leaves the link alone when nothing changes.
 *
 * Return: 0, or a negative errno.
 */
int oa_ethtool_link_set(struct oa_ethtool *ethtool, const char *dev,
			const struct oa_link_want *want,
			const struct oa_link_modes *cur)
{
	struct nl_msg *msg = msg_new(ethtool, ETHTOOL_MSG_LINKMODES_SET);
	size_t words = (cur->n_bits + 31) / 32 * sizeof(uint32_t);
	uint8_t duplex = DUPLEX_HALF;
	struct nlattr *nest;

	if (!msg)
		return -ENOMEM;
	if (want->duplex == OA_DUPLEX_FULL)
		duplex = DUPLEX_FULL;
	if (header_put(msg, ETHTOOL_A_LINKMODES_HEADER, dev, 0) ||
	    nla_put_u8(msg, ETHTOOL_A_LINKMODES_AUTONEG, AUTONEG_ENABLE))
		return la_msg_full(&ethtool->c, msg);
	if (want->speed &&
	    nla_put_u32(msg, ETHTOOL_A_LINKMODES_SPEED, want->speed))
		return la_msg_full(&ethtool->c, msg);
	if (want->duplex != OA_DUPLEX_ANY &&
	    nla_put_u8(msg, ETHTOOL_A_LINKMODES_DUPLEX, duplex))
		return la_msg_full(&ethtool->c, msg);
	if (!want->speed && want->duplex == OA_DUPLEX_ANY) {
		nest = nla_nest_start(msg, ETHTOOL_A_LINKMODES_OURS);
		if (!nest || nla_put_flag(msg, ETHTOOL_A_BITSET_NOMASK) ||
		    nla_put_u32(msg, ETHTOOL_A_BITSET_SIZE, cur->n_bits) ||
		    nla_put(msg, ETHTOOL_A_BITSET_VALUE, words, cur->supported))
			return la_msg_full(&ethtool->c, msg);
		nla_nest_end(msg, nest);
	}
	return pon_nl_run(&ethtool->c, msg, NULL, NULL);
}

/**
 * stat_store - keep the counters of one group
 * @out: the counters
 * @group: the ETHTOOL_STATS_ group
 * @stat: the counters of the group; one of the wrong size is skipped
 */
static void stat_store(struct oa_eth_stats *out, uint32_t group,
		       struct nlattr *stat)
{
	struct nlattr *attr;
	int rem;

	nla_for_each_nested(attr, stat, rem) {
		unsigned int type = nla_type(attr);

		if (nla_len(attr) != sizeof(uint64_t))
			continue;
		if (group == ETHTOOL_STATS_ETH_MAC && type < OA_MAC_STATS)
			out->mac[type] = nla_get_u64(attr);
		else if (group == ETHTOOL_STATS_RMON && type < OA_RMON_STATS)
			out->rmon[type] = nla_get_u64(attr);
	}
}

/**
 * hist_store - keep one bucket of a histogram
 * @hist: the buckets
 * @count: the number of buckets kept, moved on
 * @bucket: the bucket; one with a value of the wrong size is skipped
 */
static void hist_store(struct oa_hist_bucket *hist, unsigned int *count,
		       struct nlattr *bucket)
{
	struct nlattr *tb[ETHTOOL_A_STATS_GRP_MAX + 1];
	struct oa_hist_bucket *entry;

	if (nla_parse_nested(tb, ETHTOOL_A_STATS_GRP_MAX, bucket,
			     bucket_policy))
		return;
	if (!tb[ETHTOOL_A_STATS_GRP_HIST_BKT_LOW] ||
	    !tb[ETHTOOL_A_STATS_GRP_HIST_BKT_HI] ||
	    !tb[ETHTOOL_A_STATS_GRP_HIST_VAL] || *count >= OA_HIST_MAX)
		return;
	entry = &hist[(*count)++];
	entry->low = nla_get_u32(tb[ETHTOOL_A_STATS_GRP_HIST_BKT_LOW]);
	entry->high = nla_get_u32(tb[ETHTOOL_A_STATS_GRP_HIST_BKT_HI]);
	entry->value = nla_get_u64(tb[ETHTOOL_A_STATS_GRP_HIST_VAL]);
}

/**
 * group_store - keep the counters and histograms of one group
 * @out: the counters
 * @grp: the group
 */
static void group_store(struct oa_eth_stats *out, struct nlattr *grp)
{
	struct nlattr *id = nla_find(nla_data(grp), nla_len(grp),
				     ETHTOOL_A_STATS_GRP_ID);
	struct nlattr *attr;
	uint32_t group;
	int rem;

	if (!id || nla_len(id) != sizeof(uint32_t))
		return;
	group = nla_get_u32(id);
	nla_for_each_nested(attr, grp, rem) {
		switch (nla_type(attr)) {
		case ETHTOOL_A_STATS_GRP_STAT:
			stat_store(out, group, attr);
			break;
		case ETHTOOL_A_STATS_GRP_HIST_RX:
			hist_store(out->hist_rx, &out->n_hist_rx, attr);
			out->hist_rx_set = true;
			break;
		case ETHTOOL_A_STATS_GRP_HIST_TX:
			hist_store(out->hist_tx, &out->n_hist_tx, attr);
			out->hist_tx_set = true;
			break;
		}
	}
}

/**
 * stats_show - keep the counters of each group of a statistics reply
 * @msg: the reply
 * @arg: the struct oa_eth_stats to fill
 *
 * Return: NL_OK.
 */
static int stats_show(struct nl_msg *msg, void *arg)
{
	struct nlattr *attrs, *attr;
	int len, rem;

	attrs = reply_attrs(msg, &len);
	nla_for_each_attr(attr, attrs, len, rem) {
		if (nla_type(attr) == ETHTOOL_A_STATS_GRP)
			group_store(arg, attr);
	}
	return NL_OK;
}

/**
 * oa_ethtool_stats_get - the IEEE 802.3 MAC and the RMON counters of a device
 * @ethtool: the client
 * @dev: the device
 * @out: @mac and @rmon are indexed by the ETHTOOL_A_STATS_ETH_MAC_ and
 *	 ETHTOOL_A_STATS_RMON_ attribute numbers; a counter the driver
 *	 does not report holds OA_STAT_UNSET; the histograms hold the
 *	 driver's own buckets
 *
 * Return: 0, or a negative errno.
 */
int oa_ethtool_stats_get(struct oa_ethtool *ethtool, const char *dev,
			 struct oa_eth_stats *out)
{
	struct nl_msg *msg = msg_new(ethtool, ETHTOOL_MSG_STATS_GET);
	uint32_t groups = 1u << ETHTOOL_STATS_ETH_MAC |
			  1u << ETHTOOL_STATS_RMON;
	struct nlattr *nest;
	unsigned int i;

	memset(out, 0, sizeof(*out));
	for (i = 0; i < OA_MAC_STATS; i++)
		out->mac[i] = OA_STAT_UNSET;
	for (i = 0; i < OA_RMON_STATS; i++)
		out->rmon[i] = OA_STAT_UNSET;
	if (!msg)
		return -ENOMEM;
	if (header_put(msg, ETHTOOL_A_STATS_HEADER, dev, 0))
		return la_msg_full(&ethtool->c, msg);
	nest = nla_nest_start(msg, ETHTOOL_A_STATS_GROUPS);
	if (!nest || nla_put_flag(msg, ETHTOOL_A_BITSET_NOMASK) ||
	    nla_put_u32(msg, ETHTOOL_A_BITSET_SIZE, __ETHTOOL_STATS_CNT) ||
	    nla_put(msg, ETHTOOL_A_BITSET_VALUE, sizeof(groups), &groups))
		return la_msg_full(&ethtool->c, msg);
	nla_nest_end(msg, nest);
	return pon_nl_run(&ethtool->c, msg, stats_show, out);
}
