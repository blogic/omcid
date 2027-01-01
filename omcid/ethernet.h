/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OMCID_ETHERNET_H
#define OMCID_ETHERNET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <libomci-apply/apply.h>

#include "omci/me_class.h"

#define ETH_HIST_BINS		6
#define ETH_HIST_MAX_OCTETS	1518

#define ETH_COUNTER_INDEX(field) \
	(offsetof(struct eth_counters, field) / sizeof(uint64_t))
#define ETH_COUNTER(field)	(1u << ETH_COUNTER_INDEX(field))
#define ETH_COUNTER_HIST(bin)	(1u << (ETH_COUNTER_INDEX(hist) + (bin)))

/**
 * struct eth_counters - the counters of one direction of an Ethernet port
 * @packets: the frames
 * @bytes: the octets
 * @multicast: the multicast frames
 * @broadcast: the broadcast frames
 * @dropped: the frames dropped for lack of resources
 * @crc_errors: the frames with an FCS error
 * @undersize: the well formed frames shorter than 64 octets
 * @oversize: the well formed frames longer than 1518 octets
 * @fragments: the frames shorter than 64 octets with a bad FCS
 * @jabbers: the frames longer than 1518 octets with a bad FCS
 * @excessive_collisions: the frames lost to excessive collisions
 * @late_collisions: the late collisions
 * @too_long: the frames longer than the maximum frame size
 * @single_collisions: the frames sent after one collision
 * @multiple_collisions: the frames sent after more than one collision
 * @deferred: the frames whose first transmission was deferred
 * @internal_tx_errors: the frames lost to an internal MAC transmit error
 * @carrier_sense_errors: the carrier sense errors
 * @alignment_errors: the frames with a non-integral number of octets and a
 *		      bad FCS
 * @internal_rx_errors: the frames lost to an internal MAC receive error
 * @hist: the frames per frame size bin of ITU-T G.988 clause 9.3.32, from
 *	  64 octets up to 1024 to 1518 octets
 * @known: the counters that a source gave, as ETH_COUNTER() and
 *	   ETH_COUNTER_HIST() bits; another counter has no value
 *
 * Each PM class takes the counters it carries (eth_pm_fill()).
 */
struct eth_counters {
	uint64_t packets;
	uint64_t bytes;
	uint64_t multicast;
	uint64_t broadcast;
	uint64_t dropped;
	uint64_t crc_errors;
	uint64_t undersize;
	uint64_t oversize;
	uint64_t fragments;
	uint64_t jabbers;
	uint64_t excessive_collisions;
	uint64_t late_collisions;
	uint64_t too_long;
	uint64_t single_collisions;
	uint64_t multiple_collisions;
	uint64_t deferred;
	uint64_t internal_tx_errors;
	uint64_t carrier_sense_errors;
	uint64_t alignment_errors;
	uint64_t internal_rx_errors;
	uint64_t hist[ETH_HIST_BINS];
	uint32_t known;
};

int eth_autodetect_decode(uint8_t code, struct oa_link_want *want);
uint8_t eth_config_ind(uint32_t speed, enum oa_duplex duplex);
int eth_hist_bin(uint32_t low, uint32_t high);
int eth_pm_fill(uint16_t class_id, const struct eth_counters *stats,
		uint64_t *counters);

#endif
