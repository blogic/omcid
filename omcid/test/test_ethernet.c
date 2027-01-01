// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include "ethernet.h"
#include "omci/me_tables.h"
#include "test.h"

/**
 * test_autodetect - eth_autodetect_decode() turns each auto detection code
 * into a speed and a duplex mode and refuses the codes it does not know
 */
static void test_autodetect(void)
{
	struct oa_link_want want;

	CHECK_EQ(eth_autodetect_decode(0x00, &want), 0);
	CHECK_EQ(want.speed, 0);
	CHECK_EQ(want.duplex, OA_DUPLEX_ANY);
	CHECK_EQ(eth_autodetect_decode(0x03, &want), 0);
	CHECK_EQ(want.speed, 1000);
	CHECK_EQ(want.duplex, OA_DUPLEX_FULL);
	CHECK_EQ(eth_autodetect_decode(0x04, &want), 0);
	CHECK_EQ(want.speed, 0);
	CHECK_EQ(want.duplex, OA_DUPLEX_FULL);
	CHECK_EQ(eth_autodetect_decode(0x06, &want), 0);
	CHECK_EQ(want.speed, 2500);
	CHECK_EQ(eth_autodetect_decode(0x12, &want), 0);
	CHECK_EQ(want.speed, 100);
	CHECK_EQ(want.duplex, OA_DUPLEX_HALF);
	CHECK_EQ(eth_autodetect_decode(0x30, &want), 0);
	CHECK_EQ(want.speed, 100);
	CHECK_EQ(want.duplex, OA_DUPLEX_ANY);
	CHECK_EQ(eth_autodetect_decode(0x0a, &want), -1);
	CHECK_EQ(eth_autodetect_decode(0x15, &want), -1);
	CHECK_EQ(eth_autodetect_decode(0x40, &want), -1);
}

/**
 * test_config_ind - eth_config_ind() reports the configuration indication of
 * a speed and a duplex mode, 0 for a pair without one
 */
static void test_config_ind(void)
{
	CHECK_EQ(eth_config_ind(1000, OA_DUPLEX_FULL), 0x03);
	CHECK_EQ(eth_config_ind(100, OA_DUPLEX_HALF), 0x12);
	CHECK_EQ(eth_config_ind(10000, OA_DUPLEX_FULL), 0x04);
	CHECK_EQ(eth_config_ind(2500, OA_DUPLEX_FULL), 0x05);
	CHECK_EQ(eth_config_ind(2500, OA_DUPLEX_HALF), 0);
	CHECK_EQ(eth_config_ind(1000, OA_DUPLEX_ANY), 0);
	CHECK_EQ(eth_config_ind(0, OA_DUPLEX_FULL), 0);
}

/**
 * test_hist_bin - eth_hist_bin() puts each frame size range into its bin of
 * the histogram and refuses a range without a bin
 */
static void test_hist_bin(void)
{
	CHECK_EQ(eth_hist_bin(0, 64), 0);
	CHECK_EQ(eth_hist_bin(64, 64), 0);
	CHECK_EQ(eth_hist_bin(65, 127), 1);
	CHECK_EQ(eth_hist_bin(128, 255), 2);
	CHECK_EQ(eth_hist_bin(256, 511), 3);
	CHECK_EQ(eth_hist_bin(512, 1023), 4);
	CHECK_EQ(eth_hist_bin(1024, 1518), 5);
	CHECK_EQ(eth_hist_bin(1024, 9216), 5);
	CHECK_EQ(eth_hist_bin(1519, 10239), -1);
}

/**
 * test_pm_fill - eth_pm_fill() puts the counters into the attributes of each
 * Ethernet PM class and refuses another class
 *
 * An attribute whose counter no source gave, and an attribute for which the
 * class has no counter, are in the mask that it returns.
 */
static void test_pm_fill(void)
{
	struct eth_counters stats = { 0 };
	uint64_t counters[17];
	unsigned int i;

	stats.packets = 100;
	stats.bytes = 6400;
	stats.broadcast = 3;
	stats.multicast = 7;
	stats.dropped = 1;
	stats.crc_errors = 2;
	stats.undersize = 4;
	stats.oversize = 5;
	stats.fragments = 6;
	stats.jabbers = 8;
	stats.alignment_errors = 9;
	stats.late_collisions = 11;
	for (i = 0; i < ETH_HIST_BINS; i++)
		stats.hist[i] = 20 + i;
	stats.known = ETH_COUNTER(known) - 1;

	memset(counters, 0, sizeof(counters));
	CHECK_EQ(eth_pm_fill(ME_CLASS_ETH_PM_3, &stats, counters), 0);
	CHECK_EQ(counters[3], 1);
	CHECK_EQ(counters[4], 6400);
	CHECK_EQ(counters[5], 100);
	CHECK_EQ(counters[6], 3);
	CHECK_EQ(counters[7], 7);
	CHECK_EQ(counters[8], 4);
	CHECK_EQ(counters[9], 6);
	CHECK_EQ(counters[10], 8);
	CHECK_EQ(counters[11], 20);
	CHECK_EQ(counters[16], 25);

	memset(counters, 0, sizeof(counters));
	CHECK_EQ(eth_pm_fill(ME_CLASS_ETH_FRAME_EXT_PM_64, &stats, counters),
		 0);
	CHECK_EQ(counters[8], 11);
	CHECK_EQ(counters[9], 4);
	CHECK_EQ(counters[10], 5);
	CHECK_EQ(counters[12], 21);

	memset(counters, 0, sizeof(counters));
	CHECK_EQ(eth_pm_fill(ME_CLASS_ETH_PM, &stats, counters),
		 ME_ATTR_MASK(7) | ME_ATTR_MASK(8) | ME_ATTR_MASK(11));
	CHECK_EQ(counters[3], 2);
	CHECK_EQ(counters[5], 11);
	CHECK_EQ(counters[15], 9);

	memset(counters, 0, sizeof(counters));
	stats.known &= ~(ETH_COUNTER(alignment_errors) | ETH_COUNTER(broadcast) |
			 ETH_COUNTER_HIST(2));
	CHECK_EQ(eth_pm_fill(ME_CLASS_ETH_FRAME_PM_DS, &stats, counters),
		 ME_ATTR_MASK(6) | ME_ATTR_MASK(8) | ME_ATTR_MASK(13));
	CHECK_EQ(counters[6], 0);
	CHECK_EQ(counters[8], 0);
	CHECK_EQ(counters[12], 21);
	CHECK_EQ(counters[13], 0);

	CHECK_EQ(eth_pm_fill(341, &stats, counters), -1);
}

/**
 * main - run every case
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	test_autodetect();
	test_config_ind();
	test_hist_bin();
	test_pm_fill();
	return test_report("test-ethernet");
}
