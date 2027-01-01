// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <string.h>

#include "omcid.h"
#include "optics_alarm.h"
#include "seed.h"
#include "test.h"
#include "test/fake_kernel.h"

#define START_MS		1000000

#define ANI_G_ARC		8
#define ONU_G_ADMIN_STATE	7

#define CODE_0_DBM		0
#define CODE_MINUS_8_DBM	16
#define CODE_MINUS_18_5_DBM	37
#define CODE_MINUS_20_DBM	40
#define CODE_MINUS_127_DBM	254

#define UW_AT_0_DBM		1000
#define UW_BELOW_MINUS_8_DBM	158
#define UW_BELOW_MINUS_18_5_DBM	14
#define UW_AT_MINUS_20_DBM	10

#define CODE_PLUS_2_DBM		0x04
#define CODE_PLUS_7_DBM		0x0e
#define CODE_MINUS_2_DBM	0xfc
#define CODE_MINUS_0_5_DBM	0xff
#define CODE_MINUS_64_DBM	0x80
#define CODE_PLUS_63_5_DBM	0x7f

#define UW_BELOW_PLUS_2_DBM	1584
#define UW_BELOW_PLUS_7_DBM	5011
#define UW_BELOW_MINUS_2_DBM	630
#define UW_BELOW_MINUS_0_5_DBM	891
#define UW_NEAR_PLUS_63_5_DBM	2238721000u
#define UW_NEAR_MARGIN		1000

#define ALARM_BYTE_RX_LOW	0x80
#define ALARM_BYTE_RX_HIGH	0x40
#define ALARM_BYTE_TX_LOW	0x08
#define ALARM_BYTE_TX_HIGH	0x04
#define ALARM_BYTE_BIAS		0x02

static struct omcid onu;
static struct omcid_config cfg;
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
 * setup - a core with a fresh MIB, no alarm sent
 */
static void setup(void)
{
	if (onu.omci.ops)
		omci_free(&onu.omci);
	memset(&onu, 0, sizeof(onu));
	memset(alarm_sent, 0, sizeof(alarm_sent));
	alarms_sent = 0;
	fake_reset();
	now = START_MS;
	CHECK_EQ(omci_init(&onu.omci, &ops, &onu), 0);
	omci_omcc_set(&onu.omci, true);
	ani = mib_inst_find(&onu.omci.mib, ME_CLASS_ANI_G, SEED_ANI_G);
}

/**
 * received - evaluate a received optical power
 * @uw: the power, in microwatts
 */
static void received(uint32_t uw)
{
	struct optics optics = { .rx_uw = uw, .rx_known = true, .valid = true };

	omcid_optics_alarms_update(&onu, &optics);
}

/**
 * transmitted - evaluate a transmit optical power
 * @uw: the power, in microwatts
 */
static void transmitted(uint32_t uw)
{
	struct optics optics = { .tx_uw = uw, .tx_known = true, .valid = true };

	omcid_optics_alarms_update(&onu, &optics);
}

/**
 * tx_low - whether the ANI-G raises the low transmit optical power alarm
 *
 * Return: true while the alarm is raised.
 */
static bool tx_low(void)
{
	return omci_alarm_get(ani, ANI_G_ALARM_TX_LOW);
}

/**
 * tx_high - whether the ANI-G raises the high transmit optical power alarm
 *
 * Return: true while the alarm is raised.
 */
static bool tx_high(void)
{
	return omci_alarm_get(ani, ANI_G_ALARM_TX_HIGH);
}

/**
 * rx_low - whether the ANI-G raises the low received optical power alarm
 *
 * Return: true while the alarm is raised.
 */
static bool rx_low(void)
{
	return omci_alarm_get(ani, ANI_G_ALARM_RX_LOW);
}

/**
 * rx_high - whether the ANI-G raises the high received optical power alarm
 *
 * Return: true while the alarm is raised.
 */
static bool rx_high(void)
{
	return omci_alarm_get(ani, ANI_G_ALARM_RX_HIGH);
}

/**
 * bias - whether the ANI-G raises the laser bias current alarm
 *
 * Return: true while the alarm is raised.
 */
static bool bias(void)
{
	return omci_alarm_get(ani, ANI_G_ALARM_BIAS);
}

/**
 * test_defaults - the received power thresholds start at the policy of the ONU,
 * which raises no alarm
 */
static void test_defaults(void)
{
	setup();
	CHECK(ani);
	CHECK_EQ(mib_attr_uint(ani, ANI_G_RX_THRESHOLD_LOW), ANI_G_RX_POLICY);
	CHECK_EQ(mib_attr_uint(ani, ANI_G_RX_THRESHOLD_HIGH), ANI_G_RX_POLICY);
	received(1);
	CHECK(!rx_low());
	CHECK(!rx_high());
	received(UINT32_MAX);
	CHECK(!rx_low());
	CHECK(!rx_high());
	CHECK(!bias());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 0);
}

/**
 * test_received_low - the low received power alarm is raised below its
 * threshold and cleared at or above it; each change sends one notification
 */
static void test_received_low(void)
{
	setup();
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_LOW, CODE_MINUS_18_5_DBM);
	received(UW_BELOW_MINUS_18_5_DBM + 1);
	CHECK(!rx_low());

	received(UW_BELOW_MINUS_18_5_DBM);
	CHECK(rx_low());
	CHECK(!rx_high());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 1);
	CHECK_EQ(alarm_sent[0], ALARM_BYTE_RX_LOW);

	received(UW_BELOW_MINUS_18_5_DBM);
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 1);

	received(UW_BELOW_MINUS_18_5_DBM + 1);
	CHECK(!rx_low());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 2);
	CHECK_EQ(alarm_sent[0], 0);
}

/**
 * test_received_high - the high received power alarm is raised above its
 * threshold and cleared at or below it
 */
static void test_received_high(void)
{
	setup();
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_HIGH, CODE_MINUS_8_DBM);
	received(UW_BELOW_MINUS_8_DBM);
	CHECK(!rx_high());

	received(UW_BELOW_MINUS_8_DBM + 1);
	CHECK(rx_high());
	CHECK(!rx_low());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 1);
	CHECK_EQ(alarm_sent[0], ALARM_BYTE_RX_HIGH);

	received(UW_BELOW_MINUS_8_DBM);
	CHECK(!rx_high());
}

/**
 * test_threshold_itself - a power equal to the threshold raises neither alarm
 */
static void test_threshold_itself(void)
{
	setup();
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_LOW, CODE_MINUS_20_DBM);
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_HIGH, CODE_MINUS_20_DBM);
	received(UW_AT_MINUS_20_DBM);
	CHECK(!rx_low());
	CHECK(!rx_high());
	received(UW_AT_MINUS_20_DBM - 1);
	CHECK(rx_low());
	CHECK(!rx_high());
	received(UW_AT_MINUS_20_DBM + 1);
	CHECK(!rx_low());
	CHECK(rx_high());
}

/**
 * test_range - the thresholds 0 dBm and -127 dBm, the ends of the range, work
 */
static void test_range(void)
{
	setup();
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_LOW, CODE_0_DBM);
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_HIGH, CODE_0_DBM);
	received(UW_AT_0_DBM);
	CHECK(!rx_low());
	CHECK(!rx_high());
	received(UW_AT_0_DBM - 1);
	CHECK(rx_low());
	received(UW_AT_0_DBM + 1);
	CHECK(!rx_low());
	CHECK(rx_high());

	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_LOW, CODE_MINUS_127_DBM);
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_HIGH, CODE_MINUS_127_DBM);
	received(1);
	CHECK(!rx_low());
	CHECK(rx_high());
}

/**
 * test_no_light - a received power of zero changes no alarm
 */
static void test_no_light(void)
{
	setup();
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_LOW, CODE_MINUS_20_DBM);
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_HIGH, CODE_MINUS_20_DBM);
	received(0);
	CHECK(!rx_low());
	CHECK(!rx_high());

	received(UW_AT_MINUS_20_DBM + 1);
	CHECK(rx_high());
	received(0);
	CHECK(!rx_low());
	CHECK(rx_high());
}

static void test_power_unknown(void)
{
	struct optics optics = { .rx_uw = UW_AT_MINUS_20_DBM - 1,
				 .tx_uw = 1, .valid = true };

	setup();
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_LOW, CODE_MINUS_20_DBM);
	mib_attr_uint_set(ani, ANI_G_TX_THRESHOLD_LOW, CODE_PLUS_2_DBM);
	omcid_optics_alarms_update(&onu, &optics);
	CHECK(!rx_low());
	CHECK(!tx_low());

	optics.rx_known = true;
	omcid_optics_alarms_update(&onu, &optics);
	CHECK(rx_low());
	CHECK(!tx_low());
}

/**
 * test_policy_clears - a threshold set back to the policy of the ONU clears its
 * alarm
 */
static void test_policy_clears(void)
{
	setup();
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_LOW, CODE_MINUS_20_DBM);
	received(UW_AT_MINUS_20_DBM - 1);
	CHECK(rx_low());
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_LOW, ANI_G_RX_POLICY);
	received(UW_AT_MINUS_20_DBM - 1);
	CHECK(!rx_low());

	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_HIGH, CODE_MINUS_20_DBM);
	received(UW_AT_MINUS_20_DBM + 1);
	CHECK(rx_high());
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_HIGH, ANI_G_RX_POLICY);
	received(0);
	CHECK(!rx_high());
}

/**
 * test_transmit_defaults - the transmit power thresholds start at the policy of
 * the ONU, which raises no alarm
 */
static void test_transmit_defaults(void)
{
	setup();
	CHECK_EQ(mib_attr_uint(ani, ANI_G_TX_THRESHOLD_LOW), ANI_G_TX_POLICY);
	CHECK_EQ(mib_attr_uint(ani, ANI_G_TX_THRESHOLD_HIGH), ANI_G_TX_POLICY);
	transmitted(1);
	CHECK(!tx_low());
	CHECK(!tx_high());
	transmitted(UINT32_MAX);
	CHECK(!tx_low());
	CHECK(!tx_high());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 0);
}

/**
 * test_transmit_low - the low transmit power alarm is raised below its
 * threshold and cleared at or above it; each change sends one
 * notification
 */
static void test_transmit_low(void)
{
	setup();
	mib_attr_uint_set(ani, ANI_G_TX_THRESHOLD_LOW, CODE_PLUS_2_DBM);
	transmitted(UW_BELOW_PLUS_2_DBM + 1);
	CHECK(!tx_low());

	transmitted(UW_BELOW_PLUS_2_DBM);
	CHECK(tx_low());
	CHECK(!tx_high());
	CHECK(!rx_low());
	CHECK(!rx_high());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 1);
	CHECK_EQ(alarm_sent[0], ALARM_BYTE_TX_LOW);

	transmitted(UW_BELOW_PLUS_2_DBM + 1);
	CHECK(!tx_low());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 2);
	CHECK_EQ(alarm_sent[0], 0);
}

/**
 * test_transmit_high - the high transmit power alarm is raised above its
 * threshold and cleared at or below it
 */
static void test_transmit_high(void)
{
	setup();
	mib_attr_uint_set(ani, ANI_G_TX_THRESHOLD_HIGH, CODE_PLUS_7_DBM);
	transmitted(UW_BELOW_PLUS_7_DBM);
	CHECK(!tx_high());

	transmitted(UW_BELOW_PLUS_7_DBM + 1);
	CHECK(tx_high());
	CHECK(!tx_low());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 1);
	CHECK_EQ(alarm_sent[0], ALARM_BYTE_TX_HIGH);

	transmitted(UW_BELOW_PLUS_7_DBM);
	CHECK(!tx_high());
}

/**
 * test_transmit_negative - transmit power thresholds below 0 dBm and the ends
 * of the range work
 */
static void test_transmit_negative(void)
{
	setup();
	mib_attr_uint_set(ani, ANI_G_TX_THRESHOLD_LOW, CODE_MINUS_2_DBM);
	transmitted(UW_BELOW_MINUS_2_DBM + 1);
	CHECK(!tx_low());
	transmitted(UW_BELOW_MINUS_2_DBM);
	CHECK(tx_low());

	mib_attr_uint_set(ani, ANI_G_TX_THRESHOLD_LOW, CODE_MINUS_0_5_DBM);
	transmitted(UW_BELOW_MINUS_0_5_DBM + 1);
	CHECK(!tx_low());
	transmitted(UW_BELOW_MINUS_0_5_DBM);
	CHECK(tx_low());

	mib_attr_uint_set(ani, ANI_G_TX_THRESHOLD_LOW, CODE_MINUS_64_DBM);
	mib_attr_uint_set(ani, ANI_G_TX_THRESHOLD_HIGH, CODE_MINUS_64_DBM);
	transmitted(1);
	CHECK(!tx_low());
	CHECK(tx_high());

	mib_attr_uint_set(ani, ANI_G_TX_THRESHOLD_LOW, CODE_PLUS_63_5_DBM);
	mib_attr_uint_set(ani, ANI_G_TX_THRESHOLD_HIGH, CODE_PLUS_63_5_DBM);
	transmitted(UW_NEAR_PLUS_63_5_DBM - UW_NEAR_MARGIN);
	CHECK(tx_low());
	CHECK(!tx_high());
	transmitted(UW_NEAR_PLUS_63_5_DBM + UW_NEAR_MARGIN);
	CHECK(!tx_low());
	CHECK(tx_high());
}

/**
 * test_transmitter_off - a transmit power of zero changes no alarm
 */
static void test_transmitter_off(void)
{
	setup();
	mib_attr_uint_set(ani, ANI_G_TX_THRESHOLD_LOW, CODE_PLUS_2_DBM);
	transmitted(0);
	CHECK(!tx_low());

	transmitted(UW_BELOW_PLUS_2_DBM);
	CHECK(tx_low());
	transmitted(0);
	CHECK(tx_low());

	mib_attr_uint_set(ani, ANI_G_TX_THRESHOLD_LOW, ANI_G_TX_POLICY);
	transmitted(0);
	CHECK(!tx_low());
}

/**
 * test_bias - the laser bias current alarm follows the high alarm flag of the
 * module
 */
static void test_bias(void)
{
	struct optics optics = {
		.bias_ma = 90,
		.bias_high_alarm = true,
		.bias_high_alarm_known = true,
		.valid = true,
	};

	setup();
	omcid_optics_alarms_update(&onu, &optics);
	CHECK(bias());
	CHECK(!rx_low());
	CHECK(!rx_high());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 1);
	CHECK_EQ(alarm_sent[0], ALARM_BYTE_BIAS);

	optics.bias_high_alarm = false;
	omcid_optics_alarms_update(&onu, &optics);
	CHECK(!bias());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 2);
	CHECK_EQ(alarm_sent[0], 0);
}

/**
 * test_bias_unknown - a module without the high alarm flag changes no laser
 * bias current alarm
 */
static void test_bias_unknown(void)
{
	struct optics optics = {
		.bias_ma = 90,
		.bias_high_alarm = true,
		.bias_high_alarm_known = true,
		.valid = true,
	};

	setup();
	omcid_optics_alarms_update(&onu, &optics);
	CHECK(bias());

	optics.bias_high_alarm = false;
	optics.bias_high_alarm_known = false;
	omcid_optics_alarms_update(&onu, &optics);
	CHECK(bias());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 1);
}

/**
 * test_suppressed - an alarm raised while the ARC of the ANI-G is set, or while
 * the ONU-G is locked, sends no notification
 */
static void test_suppressed(void)
{
	struct mib_inst *onu_g;

	setup();
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_LOW, CODE_MINUS_20_DBM);
	mib_attr_uint_set(ani, ANI_G_ARC, 1);
	received(UW_AT_MINUS_20_DBM - 1);
	CHECK(rx_low());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 0);

	setup();
	onu_g = mib_inst_find(&onu.omci.mib, ME_CLASS_ONU_G, 0);
	CHECK(onu_g);
	if (!onu_g)
		return;
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_LOW, CODE_MINUS_20_DBM);
	mib_attr_uint_set(onu_g, ONU_G_ADMIN_STATE, 1);
	received(UW_AT_MINUS_20_DBM - 1);
	CHECK(rx_low());
	omci_flush(&onu.omci);
	CHECK_EQ(alarms_sent, 0);
}

/**
 * test_mib_reset - an update without the ANI-G neither fails nor creates it
 * again
 */
static void test_mib_reset(void)
{
	setup();
	mib_inst_delete(&onu.omci.mib, ani);
	ani = NULL;
	received(UW_AT_MINUS_20_DBM);
	CHECK(!mib_inst_find(&onu.omci.mib, ME_CLASS_ANI_G, SEED_ANI_G));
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
 * test_sample - the core reads the optical module once in each sample period; a
 * failed read, of the module or of the FEC counters, changes no optical alarm
 */
static void test_sample(void)
{
	setup();
	mib_attr_uint_set(ani, ANI_G_RX_THRESHOLD_LOW, CODE_MINUS_20_DBM);
	fake.optics.rx_uw = UW_AT_MINUS_20_DBM;
	fake.optics.rx_known = true;
	sample_run();
	CHECK_EQ(fake.n_optics_read, 1);
	CHECK(!rx_low());

	fake.optics.rx_uw = UW_AT_MINUS_20_DBM - 1;
	now += PM_SAMPLE_MS - 1;
	omci_poll(&onu.omci);
	CHECK_EQ(fake.n_optics_read, 1);
	CHECK(!rx_low());
	now += 1;
	omci_poll(&onu.omci);
	CHECK_EQ(fake.n_optics_read, 2);
	CHECK(rx_low());

	fake.optics_err = -ENOENT;
	fake.optics.rx_uw = UW_AT_MINUS_20_DBM;
	fake.optics.bias_high_alarm = true;
	fake.optics.bias_high_alarm_known = true;
	sample_run();
	CHECK_EQ(fake.n_optics_read, 3);
	CHECK(rx_low());
	CHECK(!bias());

	fake.optics_err = 0;
	sample_run();
	CHECK(!rx_low());
	CHECK(bias());

	fake.fec_err = -EIO;
	fake.optics.bias_high_alarm = false;
	sample_run();
	CHECK_EQ(fake.n_optics_read, 5);
	CHECK(!bias());
}

/**
 * main - run every case
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	test_defaults();
	test_received_low();
	test_received_high();
	test_threshold_itself();
	test_range();
	test_no_light();
	test_power_unknown();
	test_policy_clears();
	test_transmit_defaults();
	test_transmit_low();
	test_transmit_high();
	test_transmit_negative();
	test_transmitter_off();
	test_bias();
	test_bias_unknown();
	test_suppressed();
	test_mib_reset();
	test_sample();
	omci_free(&onu.omci);
	return test_report("test-optics");
}
