// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: PM counter sources
 *
 * Where the PM counters come from: the pon family for GEM ports, FEC and
 * the TC layer; the network device statistics for the Ethernet classes;
 * the core for the OMCI messages received.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <linux/ethtool_netlink.h>

#include "ethernet.h"
#include "log.h"
#include "model/model.h"
#include "omcid.h"
#include "optics_alarm.h"
#include "seed.h"

#define DS_MGMT_PM_RX_BASELINE	13
#define DS_MGMT_PM_RX_EXTENDED	14

static const uint8_t xgtc_pm_stats[ME_ATTR_MAX + 1] = {
	[3] = PON_A_XGTC_STATS_PSBD_HEC_ERRORS,
	[4] = PON_A_XGTC_STATS_XGTC_HEC_ERRORS,
	[5] = PON_A_XGTC_STATS_UNKNOWN_PROFILES,
	[6] = PON_A_XGTC_STATS_TX_XGEM_FRAMES,
	[7] = PON_A_XGTC_STATS_TX_XGEM_FRAGMENTS,
	[8] = PON_A_XGTC_STATS_XGEM_HEC_LOST_WORDS,
	[9] = PON_A_XGTC_STATS_XGEM_KEY_ERRORS,
	[10] = PON_A_XGTC_STATS_XGEM_HEC_ERRORS,
	[11] = PON_A_XGTC_STATS_TX_XGEM_BYTES,
	[12] = PON_A_XGTC_STATS_RX_XGEM_BYTES,
	[13] = PON_A_XGTC_STATS_LODS_EVENTS,
	[14] = PON_A_XGTC_STATS_LODS_RESTORED,
	[15] = PON_A_XGTC_STATS_LODS_REACTIVATIONS,
};

static const uint8_t ds_mgmt_pm_stats[ME_ATTR_MAX + 1] = {
	[3] = PON_A_PLOAM_DS_STATS_PLOAM_MIC_ERRORS,
	[4] = PON_A_PLOAM_DS_STATS_RX_PLOAM,
	[5] = PON_A_PLOAM_DS_STATS_RX_BURST_PROFILE,
	[6] = PON_A_PLOAM_DS_STATS_RX_RANGING_TIME,
	[7] = PON_A_PLOAM_DS_STATS_RX_DEACTIVATE_ONU_ID,
	[8] = PON_A_PLOAM_DS_STATS_RX_DISABLE_SERIAL_NUMBER,
	[9] = PON_A_PLOAM_DS_STATS_RX_REQUEST_REGISTRATION,
	[10] = PON_A_PLOAM_DS_STATS_RX_ASSIGN_ALLOC_ID,
	[11] = PON_A_PLOAM_DS_STATS_RX_KEY_CONTROL,
	[12] = PON_A_PLOAM_DS_STATS_RX_SLEEP_ALLOW,
	[15] = PON_A_PLOAM_DS_STATS_RX_ASSIGN_ONU_ID,
	[16] = PON_A_PLOAM_DS_STATS_OMCI_MIC_ERRORS,
};

static const uint8_t us_mgmt_pm_stats[ME_ATTR_MAX + 1] = {
	[3] = PON_A_PLOAM_US_STATS_TX_PLOAM,
	[4] = PON_A_PLOAM_US_STATS_TX_SERIAL_NUMBER_ONU,
	[5] = PON_A_PLOAM_US_STATS_TX_REGISTRATION,
	[6] = PON_A_PLOAM_US_STATS_TX_KEY_REPORT,
	[7] = PON_A_PLOAM_US_STATS_TX_ACKNOWLEDGE,
	[8] = PON_A_PLOAM_US_STATS_TX_SLEEP_REQUEST,
};

static const uint32_t gem_pm_flags[ME_ATTR_MAX + 1] = {
	[3] = PON_GEM_STATS_F_TX_FRAMES,
	[4] = PON_GEM_STATS_F_RX_FRAMES,
	[5] = PON_GEM_STATS_F_RX_BYTES,
	[6] = PON_GEM_STATS_F_TX_BYTES,
};

static const uint32_t fec_pm_flags[ME_ATTR_MAX + 1] = {
	[3] = PON_FEC_F_CORRECTED_BYTES,
	[4] = PON_FEC_F_CORRECTED,
	[5] = PON_FEC_F_UNCORRECTABLE,
	[6] = PON_FEC_F_TOTAL_CODEWORDS,
	[7] = PON_FEC_F_SECONDS,
};

static int flags_absent(uint32_t has, const uint32_t *flags)
{
	unsigned int n;
	int absent = 0;

	for (n = PM_COUNTER_FIRST; n <= ME_ATTR_MAX; n++) {
		if (flags[n] && !(has & flags[n]))
			absent |= ME_ATTR_MASK(n);
	}
	return absent;
}

/**
 * sysfs_stat - read one statistics file of a network device
 * @onu: the daemon
 * @dev: the device name
 * @name: the file in its statistics directory
 *
 * Return: the value, or 0 when the file cannot be read.
 */
static uint64_t sysfs_stat(const struct omcid *onu, const char *dev,
			   const char *name)
{
	unsigned long long value;
	char file[64], text[32];

	snprintf(file, sizeof(file), "statistics/%s", name);
	if (omcid_netdev_attr_read(onu, dev, file, text, sizeof(text)) ||
	    sscanf(text, "%llu", &value) != 1)
		return 0;
	return value;
}

/**
 * netdev_read - read the counters of a network device for one direction
 * @onu: the daemon
 * @dev: the device name
 * @rx: true for the frames the device receives
 * @stats: the counters, cleared first
 *
 * rx_crc_errors and rx_frame_errors are the FCS and alignment errors of
 * IEEE 802.3. rx_length_errors also counts frames that are too long, so it
 * is no count of undersize frames.
 *
 * Return: 0, or -1 when the device has no statistics.
 */
static int netdev_read(const struct omcid *onu, const char *dev, bool rx,
		       struct eth_counters *stats)
{
	char path[OMCID_SYSFS_PATH_MAX];

	snprintf(path, sizeof(path), "%s/%s/statistics/rx_packets",
		 omcid_sysfs_net(onu), dev);
	if (access(path, R_OK))
		return -1;
	memset(stats, 0, sizeof(*stats));
	if (rx) {
		stats->packets = sysfs_stat(onu, dev, "rx_packets");
		stats->bytes = sysfs_stat(onu, dev, "rx_bytes");
		stats->multicast = sysfs_stat(onu, dev, "multicast");
		stats->crc_errors = sysfs_stat(onu, dev, "rx_crc_errors");
		stats->alignment_errors = sysfs_stat(onu, dev,
						     "rx_frame_errors");
		stats->dropped = sysfs_stat(onu, dev, "rx_dropped");
		stats->known = ETH_COUNTER(multicast);
	} else {
		stats->packets = sysfs_stat(onu, dev, "tx_packets");
		stats->bytes = sysfs_stat(onu, dev, "tx_bytes");
		stats->dropped = sysfs_stat(onu, dev, "tx_dropped");
		stats->known = ETH_COUNTER(undersize) | ETH_COUNTER(fragments) |
			       ETH_COUNTER(jabbers);
	}
	stats->known |= ETH_COUNTER(packets) | ETH_COUNTER(bytes) |
			ETH_COUNTER(dropped) | ETH_COUNTER(crc_errors) |
			ETH_COUNTER(alignment_errors);
	return 0;
}

/**
 * stat_take - take a counter the driver keeps
 * @stats: the counters
 * @index: the counter, ETH_COUNTER_INDEX() of its member
 * @value: the value from the driver, or OA_STAT_UNSET
 *
 * The counter keeps its value and its state in @stats->known when the
 * driver does not keep it.
 */
static void stat_take(struct eth_counters *stats, unsigned int index,
		      uint64_t value)
{
	if (value == OA_STAT_UNSET)
		return;
	((uint64_t *)stats)[index] = value;
	stats->known |= 1u << index;
}

/**
 * hist_bin - sort the frame size histogram of a driver into the PM bins
 * @stats: the counters; their histogram is rebuilt
 * @buckets: the buckets of the driver
 * @count: the number of buckets
 *
 * A bucket that fits no bin of eth_hist_bin() is left out.
 */
static void hist_bin(struct eth_counters *stats,
		     const struct oa_hist_bucket *buckets, unsigned int count)
{
	unsigned int i;

	memset(stats->hist, 0, sizeof(stats->hist));
	for (i = 0; i < count; i++) {
		int bin = eth_hist_bin(buckets[i].low, buckets[i].high);

		if (bin < 0)
			continue;
		stats->hist[bin] += buckets[i].value;
		stats->known |= ETH_COUNTER_HIST(bin);
	}
}

/**
 * ethtool_merge - take the counters the driver keeps through ethtool
 * @onu: the daemon
 * @dev: the device name
 * @rx: true for the frames the device receives
 * @stats: the counters, overwritten where the driver keeps one
 *
 * The receive error counters count frames entering the device, so they
 * are taken only for the receive direction (ITU-T G.988 clause 9.3.30).
 * The transmit error counters serve ME 24, which reads the receive
 * direction of its UNI.
 */
static void ethtool_merge(struct omcid *onu, const char *dev, bool rx,
			  struct eth_counters *stats)
{
	struct oa_eth_stats eth;

	if (oa_ethtool_stats_get(&onu->ethtool, dev, &eth))
		return;
	stat_take(stats, ETH_COUNTER_INDEX(single_collisions),
		  eth.mac[ETHTOOL_A_STATS_ETH_MAC_3_SINGLE_COL]);
	stat_take(stats, ETH_COUNTER_INDEX(multiple_collisions),
		  eth.mac[ETHTOOL_A_STATS_ETH_MAC_4_MULTI_COL]);
	stat_take(stats, ETH_COUNTER_INDEX(deferred),
		  eth.mac[ETHTOOL_A_STATS_ETH_MAC_9_TX_DEFER]);
	stat_take(stats, ETH_COUNTER_INDEX(late_collisions),
		  eth.mac[ETHTOOL_A_STATS_ETH_MAC_10_LATE_COL]);
	stat_take(stats, ETH_COUNTER_INDEX(excessive_collisions),
		  eth.mac[ETHTOOL_A_STATS_ETH_MAC_11_XS_COL]);
	stat_take(stats, ETH_COUNTER_INDEX(internal_tx_errors),
		  eth.mac[ETHTOOL_A_STATS_ETH_MAC_12_TX_INT_ERR]);
	stat_take(stats, ETH_COUNTER_INDEX(carrier_sense_errors),
		  eth.mac[ETHTOOL_A_STATS_ETH_MAC_13_CS_ERR]);
	if (rx) {
		stat_take(stats, ETH_COUNTER_INDEX(crc_errors),
			  eth.mac[ETHTOOL_A_STATS_ETH_MAC_6_FCS_ERR]);
		stat_take(stats, ETH_COUNTER_INDEX(alignment_errors),
			  eth.mac[ETHTOOL_A_STATS_ETH_MAC_7_ALIGN_ERR]);
		stat_take(stats, ETH_COUNTER_INDEX(too_long),
			  eth.mac[ETHTOOL_A_STATS_ETH_MAC_25_TOO_LONG_ERR]);
		stat_take(stats, ETH_COUNTER_INDEX(internal_rx_errors),
			  eth.mac[ETHTOOL_A_STATS_ETH_MAC_15_RX_INT_ERR]);
		stat_take(stats, ETH_COUNTER_INDEX(multicast),
			  eth.mac[ETHTOOL_A_STATS_ETH_MAC_21_RX_MCAST]);
		stat_take(stats, ETH_COUNTER_INDEX(broadcast),
			  eth.mac[ETHTOOL_A_STATS_ETH_MAC_22_RX_BCAST]);
		stat_take(stats, ETH_COUNTER_INDEX(undersize),
			  eth.rmon[ETHTOOL_A_STATS_RMON_UNDERSIZE]);
		stat_take(stats, ETH_COUNTER_INDEX(oversize),
			  eth.rmon[ETHTOOL_A_STATS_RMON_OVERSIZE]);
		stat_take(stats, ETH_COUNTER_INDEX(fragments),
			  eth.rmon[ETHTOOL_A_STATS_RMON_FRAG]);
		stat_take(stats, ETH_COUNTER_INDEX(jabbers),
			  eth.rmon[ETHTOOL_A_STATS_RMON_JABBER]);
	} else {
		stat_take(stats, ETH_COUNTER_INDEX(multicast),
			  eth.mac[ETHTOOL_A_STATS_ETH_MAC_18_TX_MCAST]);
		stat_take(stats, ETH_COUNTER_INDEX(broadcast),
			  eth.mac[ETHTOOL_A_STATS_ETH_MAC_19_TX_BCAST]);
	}
	if (rx ? eth.hist_rx_set : eth.hist_tx_set)
		hist_bin(stats, rx ? eth.hist_rx : eth.hist_tx,
			 rx ? eth.n_hist_rx : eth.n_hist_tx);
}

/**
 * eth_counters_add - add the counters of one device to a sum
 * @sum: the sum
 * @add: the counters added
 */
static void eth_counters_add(struct eth_counters *sum,
			     const struct eth_counters *add)
{
	uint64_t *to = (uint64_t *)sum;
	const uint64_t *from = (const uint64_t *)add;
	size_t i;

	for (i = 0; i < ETH_COUNTER_INDEX(known); i++)
		to[i] += from[i];
	sum->known &= add->known;
}

/**
 * ani_port_matches - whether an ANI-side bridge port stands for a PM parent
 * @port: the bridge port of the model
 * @tp_type: the termination point type of the parent, or -1 for a MAC
 *	     bridge port
 * @instance: the parent instance
 *
 * Return: true for a port on the ANI side that is the parent, or that
 * points at it.
 */
static bool ani_port_matches(const struct model_bridge_port *port,
			     int tp_type, uint16_t instance)
{
	if (port->kind != PORT_GEM && port->kind != PORT_MCAST &&
	    port->kind != PORT_MAPPER)
		return false;
	if (tp_type < 0)
		return port->me_id == instance;
	return port->tp_type == tp_type && port->tp_pointer == instance;
}

/**
 * ani_port_of - the ANI-side bridge port of the model behind a PM parent
 * @onu: the daemon
 * @class_id: the class of the parent
 * @instance: the parent instance
 *
 * A MAC bridge port matches by its instance, a GEM interworking
 * termination point, a multicast GEM interworking termination point or an
 * 802.1p mapper by the bridge port that points at it. The model is the
 * desired state of the last run.
 *
 * Return: the bridge port, or NULL when the model has no ANI-side port for
 * the parent.
 */
static const struct model_bridge_port *ani_port_of(struct omcid *onu,
						   uint16_t class_id,
						   uint16_t instance)
{
	const struct desired *desired = &onu->apply.desired;
	unsigned int i, j;
	int tp_type;

	switch (class_id) {
	case ME_CLASS_BRIDGE_PORT:
		tp_type = -1;
		break;
	case ME_CLASS_GEM_IWTP:
		tp_type = BRIDGE_PORT_TP_GEM_IWTP;
		break;
	case ME_CLASS_MCAST_GEM_IWTP:
		tp_type = BRIDGE_PORT_TP_MCAST_IWTP;
		break;
	case ME_CLASS_MAPPER:
		tp_type = BRIDGE_PORT_TP_MAPPER;
		break;
	default:
		return NULL;
	}
	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		for (j = 0; j < bridge->n_ports; j++) {
			if (ani_port_matches(&bridge->ports[j], tp_type,
					     instance))
				return &bridge->ports[j];
		}
	}
	return NULL;
}

static int gem_port_read(struct omcid *onu, const struct model_gem *gem,
			 bool rx, struct eth_counters *stats)
{
	struct pon_gem_stats port;
	int err;

	if (gem->netdev) {
		if (netdev_read(onu, gem->ifname, rx, stats))
			return -ENOENT;
		ethtool_merge(onu, gem->ifname, rx, stats);
		return 0;
	}
	err = pon_stats_get(&onu->pon.lib, onu->pon.caps.dev_id, gem->gem_id,
			    &port);
	if (err)
		return err;
	memset(stats, 0, sizeof(*stats));
	stats->packets = rx ? port.rx_frames : port.tx_frames;
	stats->bytes = rx ? port.rx_bytes : port.tx_bytes;
	if (port.has & (rx ? PON_GEM_STATS_F_RX_FRAMES :
			PON_GEM_STATS_F_TX_FRAMES))
		stats->known |= ETH_COUNTER(packets);
	if (port.has & (rx ? PON_GEM_STATS_F_RX_BYTES :
			PON_GEM_STATS_F_TX_BYTES))
		stats->known |= ETH_COUNTER(bytes);
	return 0;
}

static int gem_ports_read(struct omcid *onu,
			  const struct model_bridge_port *port, bool rx,
			  struct eth_counters *stats)
{
	struct eth_counters one;
	unsigned int i, n = 0;
	int err;

	memset(stats, 0, sizeof(*stats));
	for (i = 0; i < port->n_gems; i++) {
		const struct model_gem *gem =
			model_gem_find(&onu->apply.desired, port->gem_ids[i]);

		if (!gem)
			continue;
		err = gem_port_read(onu, gem, rx, &one);
		if (err == -ENOENT)
			continue;
		if (err)
			return err;
		if (n++)
			eth_counters_add(stats, &one);
		else
			*stats = one;
	}
	return n;
}

/**
 * netdev_of - the network device behind a managed entity
 * @onu: the daemon
 * @class_id: the class of the managed entity
 * @instance: its instance
 * @uni_side: set true for a device on the UNI side, where downstream is
 *            what the device transmits; false for the VEIP device, whose
 *            receive direction is downstream
 *
 * The VEIP device is the WAN device of the host, by default the PON data
 * device. An entity of the ANI side has none: its counters are those of its
 * GEM ports (gem_ports_read()).
 *
 * Return: the device name, or NULL when the entity has none.
 */
static const char *netdev_of(struct omcid *onu, uint16_t class_id,
			     uint16_t instance, bool *uni_side)
{
	struct mib_inst *inst;

	switch (class_id) {
	case ME_CLASS_PPTP_ETH_UNI:
		*uni_side = true;
		return model_uni_device(&onu->cfg, instance);
	case ME_CLASS_VEIP:
		*uni_side = false;
		return onu->cfg.veip ? onu->cfg.veip_device : NULL;
	case ME_CLASS_BRIDGE_PORT:
		inst = mib_inst_find(&onu->omci.mib, ME_CLASS_BRIDGE_PORT,
				     instance);
		if (!inst)
			return NULL;
		switch (mib_attr_uint(inst, 3)) {
		case BRIDGE_PORT_TP_PPTP_UNI:
			return netdev_of(onu, ME_CLASS_PPTP_ETH_UNI,
					 mib_attr_uint(inst, 4), uni_side);
		case BRIDGE_PORT_TP_VEIP:
			return netdev_of(onu, ME_CLASS_VEIP,
					 mib_attr_uint(inst, 4), uni_side);
		default:
			return NULL;
		}
	default:
		return NULL;
	}
}

static int counters_all(const struct mib_inst *inst)
{
	unsigned int n;
	int mask = 0;

	for (n = PM_COUNTER_FIRST; n <= inst->cls->n_attrs; n++)
		mask |= ME_ATTR_MASK(n);
	return mask;
}

/**
 * ethernet_read - the counters of an Ethernet PM instance
 * @onu: the daemon
 * @inst: the PM instance
 * @counters: the totals, indexed by attribute number
 *
 * The direction comes from the class or from bit 2 of the control fields.
 * An ANI-side parent reads the sum over the GEM ports of its bridge port:
 * the network device of the GEM port, or the frames and the bytes that the
 * PON family counts for a GEM port without one. Any other parent reads the
 * device of netdev_of().
 *
 * Return: the counters that no source gave, as ME_ATTR_MASK() bits; that
 * is every counter when the parent has no device or no GEM port, or the
 * device has no statistics. -1 when a read of the PON family failed.
 */
static int ethernet_read(struct omcid *onu, struct mib_inst *inst,
			 uint64_t *counters)
{
	uint16_t parent_class = pm_parent_class(inst);
	uint16_t parent = pm_parent_instance(inst);
	const struct model_bridge_port *port;
	struct eth_counters stats;
	const char *dev;
	bool uni_side = false;
	bool upstream, rx;
	int n;

	switch (inst->class_id) {
	case ME_CLASS_ETH_PM:
	case ME_CLASS_ETH_PM_3:
	case ME_CLASS_ETH_FRAME_PM_US:
		upstream = true;
		break;
	case ME_CLASS_ETH_FRAME_PM_DS:
		upstream = false;
		break;
	default:
		upstream = pm_is_upstream(inst);
		break;
	}

	port = ani_port_of(onu, parent_class, parent);
	if (port) {
		n = gem_ports_read(onu, port, !upstream, &stats);
		if (n < 0)
			return -1;
		return n ? eth_pm_fill(inst->class_id, &stats, counters) :
			   counters_all(inst);
	}
	dev = netdev_of(onu, parent_class, parent, &uni_side);
	if (!dev)
		return counters_all(inst);
	rx = uni_side ? upstream : !upstream;
	if (netdev_read(onu, dev, rx, &stats))
		return counters_all(inst);
	ethtool_merge(onu, dev, rx, &stats);
	return eth_pm_fill(inst->class_id, &stats, counters);
}

/**
 * gem_read - the counters of a GEM port network CTP PM instance
 * @onu: the daemon
 * @inst: the PM instance, whose id is that of its GEM port network CTP
 * @counters: the totals, indexed by attribute number
 *
 * Return: the counters that the reply left out, as ME_ATTR_MASK() bits;
 * every counter when the pon family has no GEM port for the CTP; or -1 when
 * the read failed.
 */
static int gem_read(struct omcid *onu, struct mib_inst *inst,
		    uint64_t *counters)
{
	struct mib_inst *ctp = mib_inst_find(&onu->omci.mib, ME_CLASS_GEM_CTP,
					     inst->instance);
	struct pon_gem_stats stats;
	int err;

	err = pon_stats_get(&onu->pon.lib, onu->pon.caps.dev_id,
			    mib_attr_uint(ctp, GEM_CTP_PORT_ID), &stats);
	if (err == -ENOENT)
		return counters_all(inst);
	if (err)
		return -1;
	counters[3] = stats.tx_frames;
	counters[4] = stats.rx_frames;
	counters[5] = stats.rx_bytes;
	counters[6] = stats.tx_bytes;
	return flags_absent(stats.has, gem_pm_flags);
}

/**
 * fec_get - the FEC counters of the device
 * @onu: the daemon
 * @stats: the counters
 *
 * Within a PM sample the counters of omcid_pm_sample() are used; outside
 * one the device is read.
 *
 * Return: 0, or the error of the pon family.
 */
static int fec_get(struct omcid *onu, struct pon_fec_stats *stats)
{
	if (!onu->fec.sampled)
		return pon_fec_get(&onu->pon.lib, onu->pon.caps.dev_id, stats);
	*stats = onu->fec.sample;
	return 0;
}

/**
 * fec_read - the counters of a FEC PM instance
 * @onu: the daemon
 * @counters: the totals, indexed by attribute number
 *
 * Return: the counters that the reply left out, as ME_ATTR_MASK() bits, or
 * -1 when the FEC counters cannot be read.
 */
static int fec_read(struct omcid *onu, uint64_t *counters)
{
	struct pon_fec_stats stats;

	if (fec_get(onu, &stats))
		return -1;
	counters[3] = stats.corrected_bytes;
	counters[4] = stats.corrected;
	counters[5] = stats.uncorrectable;
	counters[6] = stats.total_codewords;
	counters[7] = stats.seconds;
	return flags_absent(stats.has, fec_pm_flags);
}

/**
 * tc_read - the counters of a TC layer PM instance
 * @onu: the daemon
 * @group: the group of tc-stats-get that holds the counters, an enum
 *         pon_tc_stats_group value
 * @stats: the attribute of each counter within the attribute set of @group,
 *         indexed by attribute number; 0 for none
 * @counters: the totals, indexed by attribute number
 *
 * Only @group is read. A kernel that does not know tc-stats-get keeps no
 * counter.
 *
 * Return: the counters the device does not keep, as ME_ATTR_MASK() bits,
 * or -1 when the read failed.
 */
static int tc_read(struct omcid *onu, unsigned int group,
		   const uint8_t *stats, uint64_t *counters)
{
	struct pon_tc_stats tc;
	unsigned int n;
	int absent = 0;
	int err;

	err = pon_tc_stats_get(&onu->pon.lib, onu->pon.caps.dev_id,
			       1u << group, &tc);
	if (err && err != -EOPNOTSUPP)
		return -1;
	for (n = PM_COUNTER_FIRST; n <= ME_ATTR_MAX; n++) {
		if (!stats[n])
			continue;
		if (pon_tc_stats_has(&tc, group, stats[n]))
			counters[n] = tc.group[group].counter[stats[n]];
		else
			absent |= ME_ATTR_MASK(n);
	}
	return absent;
}

/**
 * ds_mgmt_read - the counters of a downstream management PM instance
 * @onu: the daemon
 * @counters: the totals, indexed by attribute number
 *
 * The baseline and extended OMCI message counts are those of the core;
 * the others come from the TC layer.
 *
 * Return: as tc_read().
 */
static int ds_mgmt_read(struct omcid *onu, uint64_t *counters)
{
	counters[DS_MGMT_PM_RX_BASELINE] = onu->omci.stats.rx_baseline;
	counters[DS_MGMT_PM_RX_EXTENDED] = onu->omci.stats.rx_extended;
	return tc_read(onu, PON_TC_STATS_GROUP_PLOAM_DS, ds_mgmt_pm_stats,
		       counters);
}

static void ber_sample(struct omcid *onu)
{
	struct pon_tc_stats tc;

	onu->ber.source = BER_SOURCE_NONE;
	if (onu->pon.caps.mode != PON_MODE_GPON) {
		if (onu->fec.sampled)
			omcid_ber_update(onu, &onu->fec.sample);
		return;
	}
	if (!pon_tc_stats_get(&onu->pon.lib, onu->pon.caps.dev_id,
			      1u << PON_TC_STATS_GROUP_GTC, &tc))
		omcid_ber_gtc_update(onu, &tc);
}

/**
 * omcid_pm_sample - read the FEC counters once for a sample of PM counters
 * @omci: the core
 * @begin: true before the instances are sampled, false after the last
 *
 * The one read serves the FEC instances of the sample and the bit error
 * ratio behind signal fail and signal degrade, which a G-PON device takes
 * from the counters of its TC layer instead. The optical module is read at
 * the same time, for the optical alarms of the ANI-G.
 */
void omcid_pm_sample(struct omci *omci, bool begin)
{
	struct omcid *onu = omci->priv;

	onu->fec.sampled = false;
	if (!begin)
		return;
	omcid_optics_alarms_sample(onu);
	onu->fec.sampled = !pon_fec_get(&onu->pon.lib, onu->pon.caps.dev_id,
					&onu->fec.sample);
	ber_sample(onu);
}

/**
 * omcid_pm_read - supply the raw totals behind a PM managed entity
 * @omci: the core
 * @inst: the PM instance
 * @counters: the totals, indexed by attribute number
 *
 * The classes of the TC layer, 344, 345 and 346, read the counters that
 * tc-stats-get of the pon family carries, each class from the group of its
 * own managed entity. A counter that the reply leaves
 * out is a counter that the device does not keep; a kernel that does not
 * know the operation keeps none. The baseline and extended OMCI message
 * counts of class 345 are the counts of the core.
 *
 * Return: the counters that the source does not keep, as a mask of
 * ME_ATTR_MASK() bits and 0 when it keeps them all, or -1 when the read
 * of the source failed.
 */
int omcid_pm_read(struct omci *omci, struct mib_inst *inst,
		  uint64_t *counters)
{
	struct omcid *onu = omci->priv;

	if (!mib_inst_find(&omci->mib, pm_parent_class(inst),
			   pm_parent_instance(inst)))
		return counters_all(inst);
	switch (inst->class_id) {
	case ME_CLASS_GEM_CTP_PM:
		return gem_read(onu, inst, counters);
	case ME_CLASS_FEC_PM:
	case ME_CLASS_ENHANCED_FEC_PM:
		return fec_read(onu, counters);
	case ME_CLASS_XGTC_PM:
		return tc_read(onu, PON_TC_STATS_GROUP_XGTC, xgtc_pm_stats,
			       counters);
	case ME_CLASS_DS_MGMT_PM:
		return ds_mgmt_read(onu, counters);
	case ME_CLASS_US_MGMT_PM:
		return tc_read(onu, PON_TC_STATS_GROUP_PLOAM_US,
			       us_mgmt_pm_stats, counters);
	case ME_CLASS_ETH_PM:
	case ME_CLASS_ETH_PM_3:
	case ME_CLASS_ETH_FRAME_PM_DS:
	case ME_CLASS_ETH_FRAME_PM_US:
	case ME_CLASS_ETH_FRAME_EXT_PM:
	case ME_CLASS_ETH_FRAME_EXT_PM_64:
		return ethernet_read(onu, inst, counters);
	default:
		return counters_all(inst);
	}
}
