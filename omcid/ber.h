/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OMCID_BER_H
#define OMCID_BER_H

#include <stdbool.h>
#include <stdint.h>

#include <libpon/pon.h>

#define ANI_G_SF_THRESHOLD	6
#define ANI_G_SD_THRESHOLD	7
#define ANI_G_ALARM_SF		2
#define ANI_G_ALARM_SD		3
#define ANI_G_SF_MIN		3
#define ANI_G_SF_MAX		8
#define ANI_G_SD_MIN		4
#define ANI_G_SD_MAX		10

struct omcid;

enum ber_source {
	BER_SOURCE_NONE,
	BER_SOURCE_FEC,
	BER_SOURCE_GTC,
};

/**
 * struct ber_interval - the bit errors of one interval
 * @errors: the bit errors, as the FEC or the BIP counters estimate them
 * @bits: the bits received
 * @bip_frames: the frames that @errors counts BIP errors of, 0 for the FEC
 */
struct ber_interval {
	uint64_t errors;
	uint64_t bits;
	uint64_t bip_frames;
};

struct ber_counters {
	uint64_t blocks;
	uint64_t errors;
	uint64_t uncorrectable;
};

/**
 * struct omcid_ber - the state of the bit error alarms
 * @last: the counters of the call before
 * @last_set: whether @last holds a reading
 * @source: the counters of the last sample, none when it had no reading
 * @interval: the last interval compared with the thresholds
 * @intervals: the number of intervals compared since the start of omcid
 */
struct omcid_ber {
	struct ber_counters last;
	bool last_set;
	enum ber_source source;
	struct ber_interval interval;
	uint64_t intervals;
};

uint64_t omcid_decade(unsigned int exponent);
void omcid_ber_update(struct omcid *onu, const struct pon_fec_stats *fec);
void omcid_ber_gtc_update(struct omcid *onu, const struct pon_tc_stats *tc);
void omcid_ber_restart(struct omcid *onu);

#endif
