// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <string.h>

#include <libubox/utils.h>

#include "omcid.h"
#include "seed.h"
#include "test.h"
#include "test/fake_backend.h"
#include "test/fake_kernel.h"

#define FEC_PM_CLASS		312
#define FEC_PM_CORRECTED_BYTES	3
#define FEC_PM_TOTAL_CODEWORDS	6
#define START_MS		1000000

#define INTERVAL_CODEWORDS	50160000ull
#define INTERVAL_BITS		(INTERVAL_CODEWORDS * 1984)
#define CODEWORDS_MIN		5040323ull
#define UNCORRECTABLE_ERRORS	17

#define SD_RAISE		100
#define SD_CLEAR		9
#define SF_RAISE		995175
#define SF_CLEAR		99517
#define SD_10_RAISE		10
#define SF_3_RAISE		99517440

#define GTC_FRAMES		80000ull
#define GTC_BITS		(GTC_FRAMES * 311040)
#define GTC_FRAMES_MIN		32151ull
#define GTC_SD_RAISE		25
#define GTC_SD_CLEAR		2
#define GTC_SF_RAISE		172960
#define GTC_SF_CLEAR		24883
#define GTC_SATURATED		312000

#define ALARM_BYTE_SF		0x20
#define ALARM_BYTE_SD		0x10

static struct omcid onu;
static struct omcid_config cfg;
static struct pon_fec_stats fec;
static struct pon_tc_stats gtc;
static struct mib_inst *ani;
static uint8_t alarm_sent[MIB_ALARM_BYTES];
static unsigned int alarms_sent;
static uint64_t now;

static const struct seed_caps caps = {
	.max_tconts = 8,
	.max_gems = 32,
	.mode = PON_MODE_XGS_PON,
	.omcc_version = OMCC_VERSION_BASELINE,
};

/**
 * test_now - the clock of the core under test
 * @omci: the core, unused
 *
 * Return: the time the test set, in milliseconds.
 */
static uint64_t test_now(struct omci *omci)
{
	return now;
}

/**
 * test_tx - keep the alarm bitmap of each alarm the core sends
 * @omci: the core, unused
 * @pdu: the message
 * @len: its length, unused
 * @high: its priority, unused
 *
 * Return: 0.
 */
static int test_tx(struct omci *omci, const uint8_t *pdu, size_t len,
		   bool high)
{
	if (pdu[2] != OMCI_MT_ALARM)
		return 0;
	memcpy(alarm_sent, pdu + OMCI_BASELINE_HEADER, sizeof(alarm_sent));
	alarms_sent++;
	return 0;
}

/**
 * test_seed - build the MIB of the core as omcid does
 * @omci: the core
 */
static void test_seed(struct omci *omci)
{
	seed_mib(omci, &cfg, &caps);
}

static const struct omci_ops ops = {
	.now_ms = test_now,
	.tx = test_tx,
	.seed = test_seed,
	.pm_read = omcid_pm_read,
	.pm_sample = omcid_pm_sample,
};

/**
 * interval - add the FEC counts of one interval and evaluate them
 * @codewords: the codewords received
 * @corrected_bytes: the bytes the FEC corrected
 * @uncorrectable: the codewords the FEC could not correct
 */
static void interval(uint64_t codewords, uint64_t corrected_bytes,
		     uint64_t uncorrectable)
{
	fec.total_codewords += codewords;
	fec.corrected_bytes += corrected_bytes;
	fec.corrected += corrected_bytes;
	fec.uncorrectable += uncorrectable;
	omcid_ber_update(&onu, &fec);
}

/**
 * sf - whether the ANI-G raises the signal fail alarm
 *
 * Return: true while the alarm is raised.
 */
static bool sf(void)
{
	return omci_alarm_get(ani, ANI_G_ALARM_SF);
}

/**
 * sd - whether the ANI-G raises the signal degrade alarm
 *
 * Return: true while the alarm is raised.
 */
static bool sd(void)
{
	return omci_alarm_get(ani, ANI_G_ALARM_SD);
}

/**
 * setup - a core with a fresh MIB and a first FEC sample
 */
static void setup(void)
{
	if (onu.omci.ops)
		omci_free(&onu.omci);
	memset(&onu, 0, sizeof(onu));
	memset(&fec, 0, sizeof(fec));
	fec.has = FAKE_FEC_COUNTERS;
	fake_reset();
	now = START_MS;
	onu.pon.caps.ploam = PON_PLOAM_STATE_O5;
	onu.pon.caps.mode = PON_MODE_XGS_PON;
	CHECK_EQ(omci_init(&onu.omci, &ops, &onu), 0);
	omci_omcc_set(&onu.omci, true);
	ani = mib_inst_find(&onu.omci.mib, ME_CLASS_ANI_G, SEED_ANI_G);
	fec.total_codewords = 1000;
	fec.corrected_bytes = 1000000000;
	fec.uncorrectable = 1000;
	omcid_ber_update(&onu, &fec);
}

/**
 * test_defaults - the ANI-G starts with the SF threshold 5 and the SD
 * threshold 9, no alarm raised
 */
static void test_defaults(void)
{
	setup();
	CHECK(ani);
	CHECK_EQ(mib_attr_uint(ani, ANI_G_SF_THRESHOLD), 5);
	CHECK_EQ(mib_attr_uint(ani, ANI_G_SD_THRESHOLD), 9);
	CHECK(!sf());
	CHECK(!sd());
	CHECK_EQ(INTERVAL_BITS, 99517440000ull);
}

/**
 * test_levels - SD is raised at its threshold, SF at its own; each change
 * sends one alarm notification
 *
 * The log line gives the threshold as the bit error ratio it stands for.
 */
static void test_levels(void)
{
	const char *line =
		"<5>signal degrade raised, 100 errors in 99517440000 bits, threshold 1e-9\n";

	setup();
	interval(INTERVAL_CODEWORDS, 0, 0);
	CHECK(!sf());
	CHECK(!sd());
	interval(INTERVAL_CODEWORDS, SD_RAISE - 1, 0);
	CHECK(!sf());
	CHECK(!sd());

	alarms_sent = 0;
	fake_backend.log_text[0] = '\0';
	interval(INTERVAL_CODEWORDS, SD_RAISE, 0);
	CHECK(!sf());
	CHECK(sd());
	CHECK(fake_log_has(line));
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 1);
	CHECK_EQ(alarm_sent[0], ALARM_BYTE_SD);

	interval(INTERVAL_CODEWORDS, SF_RAISE - 1, 0);
	CHECK(!sf());
	CHECK(sd());

	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	CHECK(sf());
	CHECK(sd());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 2);
	CHECK_EQ(alarm_sent[0], ALARM_BYTE_SF | ALARM_BYTE_SD);
}

/**
 * test_hysteresis - an alarm clears only when the ratio falls below a tenth
 * of its threshold
 */
static void test_hysteresis(void)
{
	setup();
	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	CHECK(sf());
	CHECK(sd());

	interval(INTERVAL_CODEWORDS, SF_CLEAR + 1, 0);
	CHECK(sf());
	CHECK(sd());
	interval(INTERVAL_CODEWORDS, SF_CLEAR, 0);
	CHECK(!sf());
	CHECK(sd());

	interval(INTERVAL_CODEWORDS, SD_RAISE - 1, 0);
	CHECK(sd());
	interval(INTERVAL_CODEWORDS, SD_CLEAR + 1, 0);
	CHECK(sd());
	interval(INTERVAL_CODEWORDS, SD_CLEAR, 0);
	CHECK(!sf());
	CHECK(!sd());

	interval(INTERVAL_CODEWORDS, SD_RAISE - 1, 0);
	CHECK(!sd());
}

/**
 * test_uncorrectable - an uncorrectable codeword counts as
 * UNCORRECTABLE_ERRORS bit errors
 */
static void test_uncorrectable(void)
{
	setup();
	interval(INTERVAL_CODEWORDS, 0, (SD_RAISE - 1) / UNCORRECTABLE_ERRORS);
	CHECK(!sd());
	interval(INTERVAL_CODEWORDS, 0, SD_RAISE / UNCORRECTABLE_ERRORS + 1);
	CHECK(sd());
	CHECK(!sf());
	interval(INTERVAL_CODEWORDS, SF_RAISE - UNCORRECTABLE_ERRORS, 1);
	CHECK(sf());
}

/**
 * test_threshold_changed - a threshold the OLT writes applies to the next
 * interval; a value out of range leaves the alarm as it is
 */
static void test_threshold_changed(void)
{
	setup();
	interval(INTERVAL_CODEWORDS, SD_10_RAISE, 0);
	CHECK(!sd());
	mib_attr_uint_set(ani, ANI_G_SD_THRESHOLD, 10);
	interval(INTERVAL_CODEWORDS, SD_10_RAISE - 1, 0);
	CHECK(!sd());
	interval(INTERVAL_CODEWORDS, SD_10_RAISE, 0);
	CHECK(sd());
	interval(INTERVAL_CODEWORDS, 1, 0);
	CHECK(sd());
	interval(INTERVAL_CODEWORDS, 0, 0);
	CHECK(!sd());

	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	CHECK(sf());
	mib_attr_uint_set(ani, ANI_G_SF_THRESHOLD, 3);
	interval(INTERVAL_CODEWORDS, SF_3_RAISE / 10, 0);
	CHECK(sf());
	interval(INTERVAL_CODEWORDS, SF_3_RAISE / 10 - 1, 0);
	CHECK(!sf());
	interval(INTERVAL_CODEWORDS, SF_3_RAISE - 1, 0);
	CHECK(!sf());
	interval(INTERVAL_CODEWORDS, SF_3_RAISE, 0);
	CHECK(sf());

	mib_attr_uint_set(ani, ANI_G_SF_THRESHOLD, ANI_G_SF_MAX + 1);
	mib_attr_uint_set(ani, ANI_G_SD_THRESHOLD, ANI_G_SD_MIN - 1);
	interval(INTERVAL_CODEWORDS, 0, 0);
	CHECK(sf());
	CHECK(sd());
}

/**
 * test_too_few - an interval with fewer than CODEWORDS_MIN codewords
 * changes no alarm
 */
static void test_too_few(void)
{
	setup();
	interval(0, 0, 0);
	CHECK(!sd());
	interval(0, SF_RAISE, 0);
	CHECK(!sf());
	CHECK(!sd());
	interval(CODEWORDS_MIN - 1, SF_RAISE, 0);
	CHECK(!sf());
	CHECK(!sd());
	interval(CODEWORDS_MIN, SF_RAISE, 0);
	CHECK(sf());
	CHECK(sd());

	interval(0, 0, 0);
	CHECK(sf());
	CHECK(sd());
	interval(CODEWORDS_MIN - 1, 0, 0);
	CHECK(sf());
	CHECK(sd());
	interval(CODEWORDS_MIN, 0, 0);
	CHECK(!sf());
	CHECK(!sd());
}

/**
 * test_counters_reset - an interval in which a counter went back changes no
 * alarm
 */
static void test_counters_reset(void)
{
	setup();
	interval(INTERVAL_CODEWORDS, 0, 0);
	memset(&fec, 0, sizeof(fec));
	fec.has = FAKE_FEC_COUNTERS;
	interval(INTERVAL_CODEWORDS, 0, 0);
	CHECK(!sf());
	CHECK(!sd());
	interval(INTERVAL_CODEWORDS, SD_RAISE - 1, 0);
	CHECK(!sd());
	interval(INTERVAL_CODEWORDS, SD_RAISE, 0);
	CHECK(sd());

	setup();
	fec.corrected_bytes = 0;
	interval(INTERVAL_CODEWORDS, 0, 0);
	CHECK(!sf());
	CHECK(!sd());

	setup();
	onu.ber.source = BER_SOURCE_NONE;
	fec.has &= ~PON_FEC_F_UNCORRECTABLE;
	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	CHECK(!sf());
	CHECK(!sd());
	CHECK_EQ(onu.ber.source, BER_SOURCE_NONE);

	setup();
	fec.uncorrectable = 0;
	interval(INTERVAL_CODEWORDS, 0, 0);
	CHECK(!sf());
	CHECK(!sd());

	setup();
	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	CHECK(sf());
	CHECK(sd());
	fec.total_codewords = 0;
	interval(INTERVAL_CODEWORDS, 0, 0);
	CHECK(sf());
	CHECK(sd());
	interval(INTERVAL_CODEWORDS, 0, 0);
	CHECK(!sf());
	CHECK(!sd());
}

/**
 * test_mib_reset - an update without the ANI-G neither fails nor creates it
 * again
 */
static void test_mib_reset(void)
{
	setup();
	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	CHECK(sf());
	mib_inst_delete(&onu.omci.mib, ani);
	ani = NULL;
	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	CHECK(!mib_inst_find(&onu.omci.mib, ME_CLASS_ANI_G, SEED_ANI_G));
}

/**
 * test_outside_o5 - the errors of a loss of the downstream signal raise no
 * alarm
 *
 * A PLOAM state change between two readings ends the interval; readings
 * outside O5 start none. The first full interval in O5 counts.
 */
static void test_outside_o5(void)
{
	setup();
	interval(INTERVAL_CODEWORDS, 0, 0);
	omcid_ber_restart(&onu);
	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	CHECK(!sf());
	CHECK(!sd());

	onu.pon.caps.ploam = PON_PLOAM_STATE_O2;
	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	CHECK(!sf());
	CHECK(!sd());
	onu.pon.caps.ploam = PON_PLOAM_STATE_O5;
	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	CHECK(!sf());
	CHECK(!sd());
	interval(INTERVAL_CODEWORDS, SD_RAISE, 0);
	CHECK(!sf());
	CHECK(sd());
}

/**
 * test_mode - the RS(248, 216) estimate serves XG-PON and XGS-PON only
 *
 * In G-PON the same counters change no alarm; XG-PON raises as XGS-PON.
 */
static void test_mode(void)
{
	setup();
	onu.pon.caps.mode = PON_MODE_GPON;
	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	CHECK(!sf());
	CHECK(!sd());

	onu.pon.caps.mode = PON_MODE_XG_PON;
	interval(INTERVAL_CODEWORDS, 0, 0);
	interval(INTERVAL_CODEWORDS, SF_RAISE, 0);
	CHECK(sf());
}

static void gtc_set(unsigned int attr, uint64_t value)
{
	gtc.group[PON_TC_STATS_GROUP_GTC].counter[attr] = value;
	gtc.group[PON_TC_STATS_GROUP_GTC].has |= 1u << attr;
}

static void gtc_interval(uint64_t frames, uint64_t errors)
{
	const uint64_t *counter = gtc.group[PON_TC_STATS_GROUP_GTC].counter;

	gtc_set(PON_A_GTC_STATS_RX_FRAMES,
		counter[PON_A_GTC_STATS_RX_FRAMES] + frames);
	gtc_set(PON_A_GTC_STATS_BIP_ERRORS,
		counter[PON_A_GTC_STATS_BIP_ERRORS] + errors);
	omcid_ber_gtc_update(&onu, &gtc);
}

static void gtc_setup(void)
{
	setup();
	onu.pon.caps.mode = PON_MODE_GPON;
	omcid_ber_restart(&onu);
	memset(&gtc, 0, sizeof(gtc));
	gtc_interval(1000, 1000000);
}

static void gtc_thresholds(unsigned int sf_threshold,
			   unsigned int sd_threshold)
{
	mib_attr_uint_set(ani, ANI_G_SF_THRESHOLD, sf_threshold);
	mib_attr_uint_set(ani, ANI_G_SD_THRESHOLD, sd_threshold);
}

static void test_gtc_levels(void)
{
	const char *line =
		"<5>signal degrade raised, 25 errors in 24883200000 bits, threshold 1e-9\n";

	gtc_setup();
	CHECK_EQ(GTC_BITS, 24883200000ull);
	gtc_interval(GTC_FRAMES, GTC_SD_RAISE - 1);
	CHECK(!sd());
	fake_backend.log_text[0] = '\0';
	gtc_interval(GTC_FRAMES, GTC_SD_RAISE);
	CHECK(sd());
	CHECK(!sf());
	CHECK(fake_log_has(line));
	gtc_interval(GTC_FRAMES, GTC_SF_RAISE - 1);
	CHECK(!sf());
	gtc_interval(GTC_FRAMES, GTC_SF_RAISE);
	CHECK(sf());
	gtc_interval(GTC_FRAMES, GTC_SF_CLEAR + 1);
	CHECK(sf());
	gtc_interval(GTC_FRAMES, GTC_SF_CLEAR);
	CHECK(!sf());
	CHECK(sd());
	gtc_interval(GTC_FRAMES, GTC_SD_CLEAR + 1);
	CHECK(sd());
	gtc_interval(GTC_FRAMES, GTC_SD_CLEAR);
	CHECK(!sd());
}

static void test_gtc_saturation(void)
{
	unsigned int threshold;

	for (threshold = 3; threshold <= 4; threshold++) {
		gtc_setup();
		gtc_thresholds(threshold, 5);
		gtc_interval(GTC_FRAMES, GTC_SATURATED - 1);
		CHECK(!sf());
		CHECK(sd());
		gtc_interval(GTC_FRAMES, GTC_SATURATED);
		CHECK(sf());
		gtc_interval(GTC_FRAMES, GTC_SF_RAISE);
		CHECK(sf());
		gtc_interval(GTC_FRAMES, GTC_SF_RAISE - 1);
		CHECK(!sf());
	}
}

static void test_gtc_interval(void)
{
	gtc_setup();
	gtc_interval(GTC_FRAMES_MIN - 1, GTC_FRAMES_MIN * 4);
	CHECK(!sf());
	CHECK(!sd());
	gtc_interval(GTC_FRAMES_MIN, GTC_FRAMES_MIN * 4);
	CHECK(sf());
	CHECK(sd());

	gtc_set(PON_A_GTC_STATS_BIP_ERRORS, 0);
	gtc_interval(GTC_FRAMES, 0);
	CHECK(sf());
	gtc_set(PON_A_GTC_STATS_RX_FRAMES, 0);
	gtc_interval(GTC_FRAMES_MIN, 0);
	CHECK(sf());
	gtc_interval(GTC_FRAMES, 0);
	CHECK(!sf());
	CHECK(!sd());

	omcid_ber_restart(&onu);
	gtc_interval(GTC_FRAMES, GTC_SATURATED);
	CHECK(!sd());
	onu.pon.caps.ploam = PON_PLOAM_STATE_O1;
	gtc_interval(GTC_FRAMES, GTC_SATURATED);
	gtc_interval(GTC_FRAMES, GTC_SATURATED);
	CHECK(!sd());
}

static void test_gtc_absent(void)
{
	static const uint64_t has[] = {
		0,
		1u << PON_A_GTC_STATS_RX_FRAMES,
		1u << PON_A_GTC_STATS_BIP_ERRORS,
	};
	struct pon_tc_group *group = &gtc.group[PON_TC_STATS_GROUP_GTC];
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(has); i++) {
		gtc_setup();
		group->has = has[i];
		group->counter[PON_A_GTC_STATS_RX_FRAMES] += GTC_FRAMES;
		group->counter[PON_A_GTC_STATS_BIP_ERRORS] += GTC_SATURATED;
		omcid_ber_gtc_update(&onu, &gtc);
		CHECK(!sd());
	}
}

/**
 * sample_run - advance the clock by one sample period and poll the core
 */
static void sample_run(void)
{
	now += PM_SAMPLE_MS;
	omci_poll(&onu.omci);
}

/**
 * test_sample - the core reads the FEC counters once in each sample period;
 * a PM read inside a sample takes the sampled counters, one outside reads
 * them; a failed read keeps the alarms and fails the PM read
 */
static void test_sample(void)
{
	uint64_t counters[ME_ATTR_MAX + 1] = { 0 };
	struct mib_inst *pm;

	setup();
	pm = mib_inst_create(&onu.omci.mib, me_class_find(FEC_PM_CLASS),
			     SEED_ANI_G, ME_CREATED_BY_OLT);
	CHECK(pm);
	if (!pm)
		return;

	sample_run();
	CHECK_EQ(fake.n_fec_get, 1);
	CHECK(!onu.fec.sampled);
	CHECK(!sd());

	fake.fec.total_codewords += INTERVAL_CODEWORDS;
	fake.fec.corrected_bytes += SD_RAISE;
	now += PM_SAMPLE_MS - 1;
	omci_poll(&onu.omci);
	CHECK_EQ(fake.n_fec_get, 1);
	now += 1;
	omci_poll(&onu.omci);
	CHECK_EQ(fake.n_fec_get, 2);
	CHECK(sd());
	CHECK(!sf());

	omcid_pm_sample(&onu.omci, true);
	CHECK_EQ(fake.n_fec_get, 3);
	fake.fec.total_codewords += INTERVAL_CODEWORDS;
	CHECK_EQ(omcid_pm_read(&onu.omci, pm, counters), 0);
	CHECK_EQ(fake.n_fec_get, 3);
	CHECK_EQ(counters[FEC_PM_TOTAL_CODEWORDS], INTERVAL_CODEWORDS);
	CHECK_EQ(counters[FEC_PM_CORRECTED_BYTES], SD_RAISE);
	omcid_pm_sample(&onu.omci, false);
	CHECK_EQ(omcid_pm_read(&onu.omci, pm, counters), 0);
	CHECK_EQ(fake.n_fec_get, 4);
	CHECK_EQ(counters[FEC_PM_TOTAL_CODEWORDS], 2 * INTERVAL_CODEWORDS);

	fake.fec_err = -EIO;
	fake.fec.total_codewords += INTERVAL_CODEWORDS;
	sample_run();
	CHECK(sd());
	CHECK(!onu.fec.sampled);
	CHECK_EQ(omcid_pm_read(&onu.omci, pm, counters), -1);

	fake.fec_err = 0;
	sample_run();
	CHECK(!sd());
}

static void test_gtc_sample(void)
{
	static const int refused[] = { -EINVAL, -EOPNOTSUPP };
	unsigned int i;

	setup();
	onu.pon.caps.mode = PON_MODE_GPON;
	omcid_ber_restart(&onu);
	fake.fec_err = -EOPNOTSUPP;
	fake_tc_stat_set(FAKE_TC_KEY(PON_TC_STATS_GROUP_GTC,
				     PON_A_GTC_STATS_RX_FRAMES), 1);
	fake_tc_stat_set(FAKE_TC_KEY(PON_TC_STATS_GROUP_GTC,
				     PON_A_GTC_STATS_BIP_ERRORS), 0);
	sample_run();
	CHECK_EQ(fake.n_tc_stats_get, 1);
	CHECK_EQ(fake.tc_stats_groups, 1u << PON_TC_STATS_GROUP_GTC);
	fake_tc_stat_set(FAKE_TC_KEY(PON_TC_STATS_GROUP_GTC,
				     PON_A_GTC_STATS_RX_FRAMES),
			 1 + GTC_FRAMES);
	fake_tc_stat_set(FAKE_TC_KEY(PON_TC_STATS_GROUP_GTC,
				     PON_A_GTC_STATS_BIP_ERRORS),
			 GTC_SD_RAISE);
	sample_run();
	CHECK(sd());
	CHECK(!sf());
	for (i = 0; i < ARRAY_SIZE(refused); i++) {
		fake.tc_stats_err = refused[i];
		sample_run();
		CHECK(sd());
	}

	setup();
	fake.fec_err = 0;
	sample_run();
	CHECK_EQ(fake.n_tc_stats_get, 0);
}

/**
 * main - run every case
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	test_sample();
	test_defaults();
	test_levels();
	test_hysteresis();
	test_uncorrectable();
	test_threshold_changed();
	test_too_few();
	test_counters_reset();
	test_mib_reset();
	test_outside_o5();
	test_mode();
	test_gtc_levels();
	test_gtc_saturation();
	test_gtc_interval();
	test_gtc_absent();
	test_gtc_sample();
	omci_free(&onu.omci);
	return test_report("test-ber");
}
