// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <libubox/utils.h>

#include "ber.h"
#include "log.h"
#include "omcid.h"
#include "optics.h"
#include "optics_alarm.h"
#include "seed.h"

#define HALF_DB_PER_DECADE	20
#define PW_PER_UW		1000000ull
#define UW_DECADES_AT_0_DBM	3
#define TX_CODE_SIGN		0x80
#define TX_CODE_MODULUS		0x100

/**
 * struct power_alarm - an optical power alarm of the ANI-G
 * @name: the name in the log
 * @alarm: the alarm number of ITU-T G.988 clause 9.2.1
 * @threshold_attr: the ANI-G attribute that holds the threshold
 * @transmit: true for the transmit power, false for the received power
 * @upper: true for an alarm above the threshold, false for one below it
 */
struct power_alarm {
	const char *name;
	unsigned int alarm;
	unsigned int threshold_attr;
	bool transmit;
	bool upper;
};

static const struct power_alarm power_alarms[] = {
	{ "low received optical power", ANI_G_ALARM_RX_LOW,
	  ANI_G_RX_THRESHOLD_LOW, false, false },
	{ "high received optical power", ANI_G_ALARM_RX_HIGH,
	  ANI_G_RX_THRESHOLD_HIGH, false, true },
	{ "low transmit optical power", ANI_G_ALARM_TX_LOW,
	  ANI_G_TX_THRESHOLD_LOW, true, false },
	{ "high transmit optical power", ANI_G_ALARM_TX_HIGH,
	  ANI_G_TX_THRESHOLD_HIGH, true, true },
};

static const uint32_t half_db_pw[HALF_DB_PER_DECADE] = {
	1000000, 1122018, 1258925, 1412538, 1584893, 1778279, 1995262,
	2238721, 2511886, 2818383, 3162278, 3548134, 3981072, 4466836,
	5011872, 5623413, 6309573, 7079458, 7943282, 8912509,
};

/**
 * half_db_to_pw - the power of a level in half decibels referred to 1 mW
 * @half_db: the level, in half decibels
 *
 * Return: the power in picowatts.
 */
static uint64_t half_db_to_pw(int half_db)
{
	int decades = half_db / HALF_DB_PER_DECADE;
	int step = half_db % HALF_DB_PER_DECADE;

	if (step < 0) {
		step += HALF_DB_PER_DECADE;
		decades--;
	}
	decades += UW_DECADES_AT_0_DBM;
	if (decades < 0)
		return half_db_pw[step] / omcid_decade(-decades);
	return half_db_pw[step] * omcid_decade(decades);
}

/**
 * alarm_set - raise or clear an optical alarm of the ANI-G
 * @onu: the daemon
 * @ani: the ANI-G
 * @alarm: the alarm number
 * @name: the name in the log
 * @raised: the new state
 * @reading: the reading of the module that decided, for the log
 * @unit: the unit of @reading
 *
 * An alarm that is already in the new state is left alone and not logged.
 */
static void alarm_set(struct omcid *onu, struct mib_inst *ani,
		      unsigned int alarm, const char *name, bool raised,
		      uint32_t reading, const char *unit)
{
	if (omci_alarm_get(ani, alarm) == raised)
		return;
	LOG_N("%s %s, the module reads %u %s", name,
	      raised ? "raised" : "cleared", reading, unit);
	omci_alarm_set(&onu->omci, ani, alarm, raised);
}

/**
 * threshold_half_db - the level an ANI-G power threshold sets
 * @desc: the alarm
 * @code: the value of the threshold attribute
 * @half_db: the level in half decibels referred to 1 mW, written
 *
 * A received power threshold counts half decibels below 0 dBm; a transmit
 * power threshold is a 2s complement number of half decibels (ITU-T G.988
 * clause 9.2.1).
 *
 * Return: false when the code selects the internal policy of the ONU.
 */
static bool threshold_half_db(const struct power_alarm *desc,
			      unsigned int code, int *half_db)
{
	if (!desc->transmit) {
		*half_db = -(int)code;
		return code != ANI_G_RX_POLICY;
	}
	*half_db = code & TX_CODE_SIGN ? (int)code - TX_CODE_MODULUS :
					 (int)code;
	return code != ANI_G_TX_POLICY;
}

/**
 * power_alarm_update - decide an optical power alarm on one reading
 * @onu: the daemon
 * @ani: the ANI-G
 * @desc: the alarm
 * @optics: the diagnostics of the optical module
 *
 * A threshold that selects the internal policy clears the alarm. A power
 * of zero changes nothing.
 */
static void power_alarm_update(struct omcid *onu, struct mib_inst *ani,
			       const struct power_alarm *desc,
			       const struct optics *optics)
{
	uint32_t uw = desc->transmit ? optics->tx_uw : optics->rx_uw;
	bool known = desc->transmit ? optics->tx_known : optics->rx_known;
	uint64_t pw = uw * PW_PER_UW;
	uint64_t limit;
	int half_db;

	if (!threshold_half_db(desc, mib_attr_uint(ani, desc->threshold_attr),
			       &half_db)) {
		alarm_set(onu, ani, desc->alarm, desc->name, false, uw,
			  "uW");
		return;
	}
	if (!known || !uw)
		return;
	limit = half_db_to_pw(half_db);
	alarm_set(onu, ani, desc->alarm, desc->name,
		  desc->upper ? pw > limit : pw < limit, uw, "uW");
}

/**
 * omcid_optics_alarms_update - raise and clear the optical alarms of the ANI-G
 * @onu: the daemon
 * @optics: the diagnostics of the optical module, read now
 *
 * A threshold of the received power counts half decibels below 0 dBm. A
 * threshold of the transmit power is a 2s complement number of half decibels
 * referred to 0 dBm. The alarm of the lower threshold is raised while the
 * power is below it, the alarm of the upper threshold while the power is
 * above it. A threshold that selects the internal policy of the ONU clears
 * its alarm; a power of zero or one that was not read changes no alarm. The
 * laser bias current alarm is the high alarm flag of the module; a module
 * without the flag changes no laser bias current alarm.
 */
void omcid_optics_alarms_update(struct omcid *onu,
				const struct optics *optics)
{
	struct mib_inst *ani = mib_inst_find(&onu->omci.mib, ME_CLASS_ANI_G,
					     SEED_ANI_G);
	unsigned int i;

	if (!ani)
		return;
	for (i = 0; i < ARRAY_SIZE(power_alarms); i++)
		power_alarm_update(onu, ani, &power_alarms[i], optics);
	if (optics->bias_high_alarm_known)
		alarm_set(onu, ani, ANI_G_ALARM_BIAS, "laser bias current",
			  optics->bias_high_alarm, optics->bias_ma, "mA");
}

/**
 * omcid_optics_alarms_sample - read the optical module and update the alarms
 * @onu: the daemon
 *
 * A read that fails changes no alarm.
 */
void omcid_optics_alarms_sample(struct omcid *onu)
{
	struct optics optics;

	if (optics_read(onu->cfg.optics_hwmon, &optics))
		return;
	omcid_optics_alarms_update(onu, &optics);
}
