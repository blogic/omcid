// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <libubox/utils.h>

#include "ber.h"
#include "log.h"
#include "omcid.h"
#include "seed.h"

#define FEC_CODEWORD_BYTES		248
#define FEC_PARITY_BYTES		32
#define FEC_CODEWORD_BITS		(FEC_CODEWORD_BYTES * 8)
#define FEC_UNCORRECTABLE_ERRORS	(FEC_PARITY_BYTES / 2 + 1)
#define FEC_BER_COUNTERS \
	(PON_FEC_F_TOTAL_CODEWORDS | PON_FEC_F_CORRECTED_BYTES | \
	 PON_FEC_F_UNCORRECTABLE)
#define GTC_FRAME_BITS			(38880 * 8)
#define BIP_THRESHOLD_MIN		4
#define BIP_THRESHOLD_CURVED		5
#define BIP_FRAMES_SCALE		1000
#define BER_CLEAR_DECADES		1
#define BER_BITS_MIN_EXPONENT		ANI_G_SD_MAX

/**
 * struct ber_alarm - a bit error alarm of the ANI-G
 * @name: the name in the log
 * @alarm: the alarm number of ITU-T G.988 clause 9.2.1
 * @threshold_attr: the ANI-G attribute that holds the threshold
 * @threshold_min: the lowest valid threshold
 * @threshold_max: the highest valid threshold
 */
struct ber_alarm {
	const char *name;
	unsigned int alarm;
	unsigned int threshold_attr;
	unsigned int threshold_min;
	unsigned int threshold_max;
};

static const struct ber_alarm ber_alarms[] = {
	{ "signal fail", ANI_G_ALARM_SF, ANI_G_SF_THRESHOLD,
	  ANI_G_SF_MIN, ANI_G_SF_MAX },
	{ "signal degrade", ANI_G_ALARM_SD, ANI_G_SD_THRESHOLD,
	  ANI_G_SD_MIN, ANI_G_SD_MAX },
};

static const uint64_t bip_errors_min[] = {
	[BIP_THRESHOLD_MIN] = 3900,
	[BIP_THRESHOLD_CURVED] = 2162,
};

/**
 * omcid_decade - a power of ten
 * @exponent: the exponent, 19 at most
 *
 * Return: 10 to the power of @exponent.
 */
uint64_t omcid_decade(unsigned int exponent)
{
	uint64_t value = 1;

	while (exponent--)
		value *= 10;
	return value;
}

/**
 * ratio_reached - whether the bit error ratio of an interval reaches 10^-n
 * @iv: the interval
 * @exponent: n
 *
 * A BIP-8 has a mean of 4 errors in a frame at most, so the BIP errors do not
 * follow the ratio at 10^-5 and above. There bip_errors_min[] has the errors
 * for each BIP_FRAMES_SCALE frames.
 *
 * Return: true when the errors reach the bits divided by 10^n, rounded up, or
 * the BIP errors that stand for 10^-n.
 */
static bool ratio_reached(const struct ber_interval *iv,
			  unsigned int exponent)
{
	uint64_t bits_per_error = omcid_decade(exponent);

	if (iv->bip_frames && exponent <= BIP_THRESHOLD_CURVED)
		return iv->errors * BIP_FRAMES_SCALE >=
		       iv->bip_frames * bip_errors_min[exponent];
	return iv->errors >= (iv->bits + bits_per_error - 1) / bits_per_error;
}

/**
 * counters_went_back - whether a counter is lower than before
 * @last: the counters of the call before
 * @now: the counters read now
 *
 * Return: true when a counter went back, as after a reset of the device.
 */
static bool counters_went_back(const struct ber_counters *last,
			       const struct ber_counters *now)
{
	return now->blocks < last->blocks || now->errors < last->errors ||
	       now->uncorrectable < last->uncorrectable;
}

/**
 * interval_get - the bit errors between two readings of the counters
 * @last: the counters of the call before
 * @now: the counters read now
 * @mode: the PON mode, an enum pon_mode value
 * @iv: the interval, written
 *
 * Return: true when the interval is usable: no counter went back and it
 * holds 10^BER_BITS_MIN_EXPONENT bits or more.
 */
static bool interval_get(const struct ber_counters *last,
			 const struct ber_counters *now, uint32_t mode,
			 struct ber_interval *iv)
{
	uint64_t blocks = now->blocks - last->blocks;

	if (counters_went_back(last, now))
		return false;
	iv->bip_frames = mode == PON_MODE_GPON ? blocks : 0;
	iv->bits = blocks * (iv->bip_frames ? GTC_FRAME_BITS :
					      FEC_CODEWORD_BITS);
	iv->errors = now->errors - last->errors +
		     (now->uncorrectable - last->uncorrectable) *
		     FEC_UNCORRECTABLE_ERRORS;
	return iv->bits >= omcid_decade(BER_BITS_MIN_EXPONENT);
}

/**
 * fec_mode_served - whether the FEC constants of this file fit a PON mode
 * @mode: an enum pon_mode value
 *
 * Return: true for XG-PON and XGS-PON, whose downstream FEC is RS(248, 216).
 */
static bool fec_mode_served(uint32_t mode)
{
	return mode == PON_MODE_XG_PON || mode == PON_MODE_XGS_PON;
}

/**
 * alarm_set - raise or clear a bit error alarm
 * @onu: the daemon
 * @ani: the ANI-G
 * @desc: the alarm
 * @iv: the interval that decided, for the log
 * @raised: the new state
 *
 * An alarm that is already in the new state is left alone and not logged.
 */
static void alarm_set(struct omcid *onu, struct mib_inst *ani,
		      const struct ber_alarm *desc,
		      const struct ber_interval *iv, bool raised)
{
	if (omci_alarm_get(ani, desc->alarm) == raised)
		return;
	LOG_N("%s %s, %llu errors in %llu bits, threshold 1e-%llu",
	      desc->name, raised ? "raised" : "cleared",
	      (unsigned long long)iv->errors,
	      (unsigned long long)iv->bits,
	      (unsigned long long)mib_attr_uint(ani, desc->threshold_attr));
	omci_alarm_set(&onu->omci, ani, desc->alarm, raised);
}

/**
 * alarm_update - decide a bit error alarm on one interval
 * @onu: the daemon
 * @ani: the ANI-G
 * @desc: the alarm
 * @iv: the interval
 *
 * A threshold outside the valid range changes nothing. The alarm clears
 * only when the ratio is BER_CLEAR_DECADES decades below the threshold. The
 * BIP errors cannot tell 10^-3 from 10^-4, so 3 acts as BIP_THRESHOLD_MIN.
 */
static void alarm_update(struct omcid *onu, struct mib_inst *ani,
			 const struct ber_alarm *desc,
			 const struct ber_interval *iv)
{
	unsigned int threshold = mib_attr_uint(ani, desc->threshold_attr);

	if (threshold < desc->threshold_min || threshold > desc->threshold_max)
		return;
	if (iv->bip_frames && threshold < BIP_THRESHOLD_MIN)
		threshold = BIP_THRESHOLD_MIN;
	if (ratio_reached(iv, threshold)) {
		alarm_set(onu, ani, desc, iv, true);
		return;
	}
	if (!ratio_reached(iv, threshold + BER_CLEAR_DECADES))
		alarm_set(onu, ani, desc, iv, false);
}

static void counters_update(struct omcid *onu, const struct ber_counters *now)
{
	struct mib_inst *ani = mib_inst_find(&onu->omci.mib, ME_CLASS_ANI_G,
					     SEED_ANI_G);
	struct ber_counters last = onu->ber.last;
	bool last_set = onu->ber.last_set;
	struct ber_interval iv;
	unsigned int i;

	if (onu->pon.caps.ploam != PON_PLOAM_STATE_O5) {
		omcid_ber_restart(onu);
		return;
	}
	onu->ber.last = *now;
	onu->ber.last_set = true;
	if (!last_set || !ani)
		return;
	if (!interval_get(&last, now, onu->pon.caps.mode, &iv))
		return;
	onu->ber.interval = iv;
	onu->ber.intervals++;
	for (i = 0; i < ARRAY_SIZE(ber_alarms); i++)
		alarm_update(onu, ani, &ber_alarms[i], &iv);
}

/**
 * omcid_ber_update - raise and clear signal fail and signal degrade
 * @onu: the daemon
 * @fec: the FEC counters of the PON device, read now
 *
 * The interval runs from the call before to this one. Its bit error ratio
 * is the number of bit errors over the number of bits:
 *
 *	errors = corrected bytes + 17 * uncorrectable codewords
 *	bits = 1984 * total codewords
 *
 * An alarm with the threshold n (the value of its ANI-G attribute, see
 * ITU-T G.988 clause 9.2.1) is raised when the ratio is 10^-n or more and
 * cleared when it is below 10^-(n+1).
 * An interval changes no alarm when a counter went back or when it holds
 * less than 10^10 bits. Only an interval that the ONU spends in O5 counts:
 * a reading outside O5 starts no interval. omcid_ber_restart() ends the
 * interval at each change of the PLOAM state. The codeword of RS(248, 216)
 * is that of XG-PON and XGS-PON (ITU-T G.9807.1 clause C.10.1.3.1.1); in
 * another mode the counters change no alarm.
 */
void omcid_ber_update(struct omcid *onu, const struct pon_fec_stats *fec)
{
	const struct ber_counters now = {
		.blocks = fec->total_codewords,
		.errors = fec->corrected_bytes,
		.uncorrectable = fec->uncorrectable,
	};

	if (!fec_mode_served(onu->pon.caps.mode))
		return;
	if ((fec->has & FEC_BER_COUNTERS) != FEC_BER_COUNTERS)
		return;
	onu->ber.source = BER_SOURCE_FEC;
	counters_update(onu, &now);
}

/**
 * omcid_ber_gtc_update - raise and clear the bit error alarms of a G-PON
 * @onu: the daemon, of a device in the G-PON mode
 * @tc: the counters of the TC layer, read now
 *
 * The alarms and the interval are those of omcid_ber_update(). The errors are
 * the BIP errors of ITU-T G.984.3 clause 8.1.3.4 and a frame has 38880 bytes.
 * A device without the two counters changes no alarm.
 */
void omcid_ber_gtc_update(struct omcid *onu, const struct pon_tc_stats *tc)
{
	const uint64_t *counter = tc->group[PON_TC_STATS_GROUP_GTC].counter;
	const struct ber_counters now = {
		.blocks = counter[PON_A_GTC_STATS_RX_FRAMES],
		.errors = counter[PON_A_GTC_STATS_BIP_ERRORS],
	};

	if (!pon_tc_stats_has(tc, PON_TC_STATS_GROUP_GTC,
			      PON_A_GTC_STATS_RX_FRAMES) ||
	    !pon_tc_stats_has(tc, PON_TC_STATS_GROUP_GTC,
			      PON_A_GTC_STATS_BIP_ERRORS))
		return;
	onu->ber.source = BER_SOURCE_GTC;
	counters_update(onu, &now);
}

/**
 * omcid_ber_restart - drop the interval under way
 * @onu: the daemon
 *
 * The next reading of the counters in O5 starts a new interval and
 * changes no alarm.
 */
void omcid_ber_restart(struct omcid *onu)
{
	onu->ber.last_set = false;
}
