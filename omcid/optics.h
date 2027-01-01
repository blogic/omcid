/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OMCID_OPTICS_H
#define OMCID_OPTICS_H

#include <stdbool.h>
#include <stdint.h>

/**
 * struct optics - the diagnostics of the optical module, read through hwmon
 * @temperature_mc: thousandths of a degree Celsius, as hwmon reports
 *		    temp1_input
 * @voltage_mv: millivolts, as hwmon reports in0_input
 * @bias_ma: milliamps, as hwmon reports curr1_input
 * @tx_uw: microwatts, as hwmon reports power1_input
 * @rx_uw: microwatts, as hwmon reports power2_input
 * @bias_high_alarm: the high alarm flag of the laser bias, curr1_crit_alarm
 * @temperature_known: @temperature_mc was read
 * @voltage_known: @voltage_mv was read
 * @bias_known: @bias_ma was read
 * @tx_known: @tx_uw was read
 * @rx_known: @rx_uw was read
 * @bias_high_alarm_known: @bias_high_alarm was read
 * @valid: the hwmon of the module was found
 *
 * A value that was not read is 0.
 *
 * The module on this board is soldered and its A0h page is not an SFF-8472
 * identifier. ethtool reports no module diagnostics for it; hwmon is what
 * the driver publishes instead.
 */
struct optics {
	int32_t temperature_mc;
	uint32_t voltage_mv;
	uint32_t bias_ma;
	uint32_t tx_uw;
	uint32_t rx_uw;
	bool bias_high_alarm;
	bool temperature_known;
	bool voltage_known;
	bool bias_known;
	bool tx_known;
	bool rx_known;
	bool bias_high_alarm_known;
	bool valid;
};

int optics_hwmon_read(const char *root, const char *name, struct optics *out);
int optics_read(const char *name, struct optics *out);

#endif
