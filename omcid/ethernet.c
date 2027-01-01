// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stddef.h>

#include <libubox/utils.h>

#include "ethernet.h"
#include "omci/pm.h"

#define SPEED_10M	10
#define SPEED_100M	100
#define SPEED_1G	1000
#define SPEED_2G5	2500
#define SPEED_5G	5000
#define SPEED_10G	10000
#define SPEED_25G	25000
#define SPEED_40G	40000

/**
 * struct autodetect_code - one auto detection configuration code
 * @code: the value of PPTP Ethernet UNI attribute 3 (ITU-T G.988 clause
 *	  9.5.1)
 * @speed: the speed in Mbit/s, 0 for any
 * @duplex: the duplex
 */
struct autodetect_code {
	uint8_t code;
	uint32_t speed;
	enum oa_duplex duplex;
};

static const struct autodetect_code autodetect_codes[] = {
	{ 0x00, 0, OA_DUPLEX_ANY },
	{ 0x01, SPEED_10M, OA_DUPLEX_FULL },
	{ 0x02, SPEED_100M, OA_DUPLEX_FULL },
	{ 0x03, SPEED_1G, OA_DUPLEX_FULL },
	{ 0x04, 0, OA_DUPLEX_FULL },
	{ 0x05, SPEED_10G, OA_DUPLEX_FULL },
	{ 0x06, SPEED_2G5, OA_DUPLEX_FULL },
	{ 0x07, SPEED_5G, OA_DUPLEX_FULL },
	{ 0x08, SPEED_25G, OA_DUPLEX_FULL },
	{ 0x09, SPEED_40G, OA_DUPLEX_FULL },
	{ 0x10, SPEED_10M, OA_DUPLEX_ANY },
	{ 0x11, SPEED_10M, OA_DUPLEX_HALF },
	{ 0x12, SPEED_100M, OA_DUPLEX_HALF },
	{ 0x13, SPEED_1G, OA_DUPLEX_HALF },
	{ 0x14, 0, OA_DUPLEX_HALF },
	{ 0x20, SPEED_1G, OA_DUPLEX_ANY },
	{ 0x30, SPEED_100M, OA_DUPLEX_ANY },
};

/**
 * struct config_ind - the configuration indication codes of one speed
 * @speed: the speed in Mbit/s
 * @full: the code of PPTP Ethernet UNI attribute 7 (ITU-T G.988 clause
 *	  9.5.1) at full duplex
 * @half: the code at half duplex, 0 when the speed has none
 */
struct config_ind {
	uint32_t speed;
	uint8_t full;
	uint8_t half;
};

static const struct config_ind config_inds[] = {
	{ SPEED_10M, 0x01, 0x11 },
	{ SPEED_100M, 0x02, 0x12 },
	{ SPEED_1G, 0x03, 0x13 },
	{ SPEED_10G, 0x04, 0 },
	{ SPEED_2G5, 0x05, 0 },
	{ SPEED_5G, 0x06, 0 },
	{ SPEED_25G, 0x07, 0 },
	{ SPEED_40G, 0x08, 0 },
};

static const uint32_t hist_low[ETH_HIST_BINS] = { 0, 65, 128, 256, 512, 1024 };

#define ETH_PM_COUNTER_LAST	16
#define ETH_PM_HIST(first) \
	{ (first), ETH_COUNTER_HIST(0) }, \
	{ (first) + 1, ETH_COUNTER_HIST(1) }, \
	{ (first) + 2, ETH_COUNTER_HIST(2) }, \
	{ (first) + 3, ETH_COUNTER_HIST(3) }, \
	{ (first) + 4, ETH_COUNTER_HIST(4) }, \
	{ (first) + 5, ETH_COUNTER_HIST(5) }

struct eth_pm_counter {
	uint8_t attr;
	uint32_t sources;
};

static const struct eth_pm_counter eth_pm_counters[] = {
	{ 3, ETH_COUNTER(crc_errors) },
	{ 4, ETH_COUNTER(excessive_collisions) },
	{ 5, ETH_COUNTER(late_collisions) },
	{ 6, ETH_COUNTER(too_long) },
	{ 9, ETH_COUNTER(single_collisions) },
	{ 10, ETH_COUNTER(multiple_collisions) },
	{ 12, ETH_COUNTER(deferred) },
	{ 13, ETH_COUNTER(internal_tx_errors) },
	{ 14, ETH_COUNTER(carrier_sense_errors) },
	{ 15, ETH_COUNTER(alignment_errors) },
	{ 16, ETH_COUNTER(internal_rx_errors) },
};

static const struct eth_pm_counter eth_pm_3_counters[] = {
	{ 3, ETH_COUNTER(dropped) },
	{ 4, ETH_COUNTER(bytes) },
	{ 5, ETH_COUNTER(packets) },
	{ 6, ETH_COUNTER(broadcast) },
	{ 7, ETH_COUNTER(multicast) },
	{ 8, ETH_COUNTER(undersize) },
	{ 9, ETH_COUNTER(fragments) },
	{ 10, ETH_COUNTER(jabbers) },
	ETH_PM_HIST(11),
};

static const struct eth_pm_counter eth_frame_pm_counters[] = {
	{ 3, ETH_COUNTER(dropped) },
	{ 4, ETH_COUNTER(bytes) },
	{ 5, ETH_COUNTER(packets) },
	{ 6, ETH_COUNTER(broadcast) },
	{ 7, ETH_COUNTER(multicast) },
	{ 8, ETH_COUNTER(crc_errors) | ETH_COUNTER(alignment_errors) },
	{ 9, ETH_COUNTER(undersize) },
	{ 10, ETH_COUNTER(oversize) },
	ETH_PM_HIST(11),
};

/**
 * eth_autodetect_decode - the link an auto detection configuration asks for
 * @code: PPTP Ethernet UNI attribute 3, ITU-T G.988 clause 9.5.1
 * @want: the speed in Mbit/s (0 for any) and the duplex
 *
 * Return: 0, or -1 for a code the clause does not define.
 */
int eth_autodetect_decode(uint8_t code, struct oa_link_want *want)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(autodetect_codes); i++) {
		if (autodetect_codes[i].code != code)
			continue;
		want->speed = autodetect_codes[i].speed;
		want->duplex = autodetect_codes[i].duplex;
		return 0;
	}
	return -1;
}

/**
 * eth_config_ind - the configuration indication of a link
 * @speed: the negotiated speed in Mbit/s, 0 without link
 * @duplex: the negotiated duplex
 *
 * Return: PPTP Ethernet UNI attribute 7, ITU-T G.988 clause 9.5.1; 0 when
 * unknown.
 */
uint8_t eth_config_ind(uint32_t speed, enum oa_duplex duplex)
{
	size_t i;

	if (duplex == OA_DUPLEX_ANY)
		return 0;
	for (i = 0; i < ARRAY_SIZE(config_inds); i++) {
		if (config_inds[i].speed == speed)
			return duplex == OA_DUPLEX_FULL ? config_inds[i].full :
							  config_inds[i].half;
	}
	return 0;
}

/**
 * eth_hist_bin - the frame size bin of a driver histogram bucket
 * @low: the smallest frame size the bucket counts
 * @high: the largest
 *
 * The bins are those of ITU-T G.988 clause 9.3.32. A bucket belongs to the
 * bin its low bound falls in. A bucket that starts
 * at or below 1518 octets but ends above counts in the 1024 to 1518 bin.
 *
 * Return: 0 for 64 octets up to 5 for 1024 to 1518, or -1 for a bucket
 * above 1518 octets.
 */
int eth_hist_bin(uint32_t low, uint32_t high)
{
	int bin;

	if (low > ETH_HIST_MAX_OCTETS || high < low)
		return -1;
	for (bin = ETH_HIST_BINS - 1; bin > 0; bin--)
		if (low >= hist_low[bin])
			break;
	return bin;
}

static uint64_t sources_sum(const struct eth_counters *stats, uint32_t sources)
{
	const uint64_t *value = (const uint64_t *)stats;
	uint64_t sum = 0;
	unsigned int i;

	for (i = 0; i < ETH_COUNTER_INDEX(known); i++) {
		if (sources & (1u << i))
			sum += value[i];
	}
	return sum;
}

static int pm_counters_fill(const struct eth_pm_counter *map, size_t count,
			    const struct eth_counters *stats,
			    uint64_t *counters)
{
	int absent = 0;
	unsigned int n;
	size_t i;

	for (n = PM_COUNTER_FIRST; n <= ETH_PM_COUNTER_LAST; n++)
		absent |= ME_ATTR_MASK(n);
	for (i = 0; i < count; i++) {
		if ((stats->known & map[i].sources) != map[i].sources)
			continue;
		counters[map[i].attr] = sources_sum(stats, map[i].sources);
		absent &= ~ME_ATTR_MASK(map[i].attr);
	}
	return absent;
}

/**
 * eth_pm_fill - place the counters of a port into a PM class
 * @class_id: 24, 296, 321, 322, 334 or 425
 * @stats: the counters of the direction the class counts
 * @counters: the totals, indexed by attribute number
 *
 * The CRC errored frames of the Ethernet frame classes are the frames with
 * an FCS error or an alignment error (ITU-T G.988 clause 9.3.32).
 *
 * Return: the absent counter attributes as ME_ATTR_MASK() bits, or -1 for a
 * class that is not an Ethernet PM class.
 */
int eth_pm_fill(uint16_t class_id, const struct eth_counters *stats,
		uint64_t *counters)
{
	switch (class_id) {
	case ME_CLASS_ETH_PM:
		return pm_counters_fill(eth_pm_counters,
					ARRAY_SIZE(eth_pm_counters), stats,
					counters);
	case ME_CLASS_ETH_PM_3:
		return pm_counters_fill(eth_pm_3_counters,
					ARRAY_SIZE(eth_pm_3_counters), stats,
					counters);
	case ME_CLASS_ETH_FRAME_PM_DS:
	case ME_CLASS_ETH_FRAME_PM_US:
	case ME_CLASS_ETH_FRAME_EXT_PM:
	case ME_CLASS_ETH_FRAME_EXT_PM_64:
		return pm_counters_fill(eth_frame_pm_counters,
					ARRAY_SIZE(eth_frame_pm_counters),
					stats, counters);
	default:
		return -1;
	}
}
