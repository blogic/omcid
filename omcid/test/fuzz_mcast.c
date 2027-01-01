// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: random IGMP and MLD frames
 *
 * A subscriber writes the frames that the join table reads. The fuzzer gives
 * it whole reports, reports with changed bytes and random bytes, and checks
 * the table after each: the number of members of each flow, the share of a
 * port and the right to each flow.
 */
#include <stdio.h>
#include <stdlib.h>

#include <libubox/utils.h>

#include "mcast/table.h"
#include "test/mcast_frames.h"

#define FUZZ_ROUNDS	200000
#define FUZZ_PORTS	3

static struct mcast_table table;
static struct model_mcast_profile profile;
static struct mcast_port ports[MCAST_PORT_MAX];
static uint64_t rng = 0x5eed;

/**
 * fuzz_rand - the next random number
 *
 * Return: 32 random bits.
 */
static uint32_t fuzz_rand(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return rng >> 16;
}

static void fuzz_report(struct t_report *report)
{
	static const uint8_t types[2][4] = {
		{ 0x16, 0x17, 0x22, 0x11 }, { 131, 132, 143, 130 },
	};
	bool ipv6 = fuzz_rand() % 2;
	uint8_t type = types[ipv6][fuzz_rand() % 4];
	unsigned int n = fuzz_rand() % 8;

	t_report_begin(report, ipv6, fuzz_rand() % 2 ? 4096 : fuzz_rand() % 9,
		       1 + fuzz_rand() % 40, type);
	if (type == 0x22 || type == 143) {
		while (n--)
			t_report_record(report, fuzz_rand() % 8,
					ipv6 ? 0xff0e : 0,
					(ipv6 ? 0 : 0xe8000000) |
					fuzz_rand() % 80, fuzz_rand() % 3);
	} else {
		report->len += ipv6 ? 16 : 0;
		omci_set_u32(report->data + report->msg + (ipv6 ? 20 : 4),
			     (ipv6 ? 0 : 0xe8000000) | fuzz_rand() % 80);
		if (ipv6)
			omci_set_u16(report->data + report->msg + 8, 0xff0e);
	}
	n = fuzz_rand() % 4 ? 0 : 1 + fuzz_rand() % 8;
	while (n--)
		report->data[fuzz_rand() % report->len] = fuzz_rand();
	if (fuzz_rand() % 2)
		t_report_seal(report);
	if (fuzz_rand() % 16 == 0)
		report->len = fuzz_rand() % (report->len + 1);
}

static void fuzz_rx(const uint8_t *data, size_t len, uint64_t now)
{
	uint8_t *copy = malloc(len ? len : 1);
	unsigned int port = fuzz_rand() % (FUZZ_PORTS + 1);
	struct mcast_record record;
	struct mcast_frame frame;

	if (!copy)
		exit(2);
	memcpy(copy, data, len);
	if (mcast_frame_parse(copy, len, &frame)) {
		mcast_table_query(&table, &frame);
		while (mcast_record_next(&frame, &record))
			mcast_table_record(&table, port, &frame, &record, now);
	}
	free(copy);
}

static void fuzz_path(uint64_t now)
{
	unsigned int n = fuzz_rand() % 8;
	int index;

	while (n--) {
		index = mcast_flow_next(&table, now);
		if (index < 0)
			return;
		if (fuzz_rand() % 8)
			mcast_flow_done(&table, index,
					table.flow[index].members,
					fuzz_rand() % 8 == 0, now);
	}
	if (fuzz_rand() % 64 == 0)
		mcast_flows_unknown(&table);
}

static bool fuzz_check(void)
{
	unsigned int members[MCAST_FLOW_MAX] = { 0 }, share[MCAST_PORT_MAX];
	unsigned int counts[MCAST_PORT_MAX] = { 0 }, i;

	memset(share, 0, sizeof(share));
	for (i = 0; i < MCAST_MEMBER_MAX; i++) {
		const struct mcast_member *member = &table.member[i];
		const struct mcast_flow *flow = &table.flow[member->flow];

		if (!member->used)
			continue;
		members[member->flow]++;
		share[member->port]++;
		counts[member->port] += member->counts;
		if (!ports[member->port].used || flow->port != member->port ||
		    flow->family != member->family ||
		    memcmp(flow->group, member->group, MCAST_IP_LEN))
			return false;
	}
	for (i = 0; i < MCAST_FLOW_MAX; i++)
		if (members[i] != table.flow[i].members)
			return false;
	for (i = 0; i < MCAST_PORT_MAX; i++)
		if (share[i] > MCAST_MEMBER_MAX / 2 ||
		    (ports[i].max_groups && counts[i] > ports[i].max_groups))
			return false;
	return true;
}

/**
 * main - feed random frames to the join table
 * @argc: the argument count
 * @argv: optional round count and seed
 *
 * The seed is fixed, so that a failure repeats.
 *
 * Return: 0 when no rule was broken, 1 otherwise.
 */
int main(int argc, char **argv)
{
	unsigned long rounds = argc > 1 ? strtoul(argv[1], NULL, 0) :
					  FUZZ_ROUNDS;
	struct t_report report;
	uint64_t now = 1000;
	unsigned long i;
	unsigned int j;

	if (argc > 2)
		rng = strtoull(argv[2], NULL, 0) | 1;
	profile.timers.query_interval = 12500;
	profile.timers.query_response_interval = 1000;
	profile.timers.last_member_interval = 100;
	profile.dynamic_acl.n = 2;
	profile.dynamic_acl.ranges[0] = (struct acl_range) {
		.valid = true, .source_any = true, .gem_port = 1,
		.first = 0xe8000000, .last = 0xe800003f,
	};
	profile.dynamic_acl.ranges[1] = (struct acl_range) {
		.valid = true, .source_any = true, .gem_port = 1,
		.lead = { 0xff, 0x0e }, .last = 0x3f,
	};
	mcast_table_init(&table);
	for (j = 0; j < FUZZ_PORTS - 1; j++) {
		ports[j].used = true;
		ports[j].package_vid = MCAST_VID_UNSPECIFIED;
	}
	ports[0].profile = &profile;
	ports[0].max_groups = 20;
	mcast_table_ports_set(&table, ports);

	for (i = 0; i < rounds; i++) {
		if (fuzz_rand() % 8) {
			fuzz_report(&report);
		} else {
			report.len = fuzz_rand() % 128;
			for (j = 0; j < report.len; j++)
				report.data[j] = fuzz_rand();
		}
		fuzz_rx(report.data, report.len, now);
		fuzz_path(now);
		now += fuzz_rand() % 2000;
		mcast_table_expire(&table, now);
		if (fuzz_rand() % 1024 == 0) {
			profile.immediate_leave = !profile.immediate_leave;
			profile.dynamic_acl.ranges[0].last ^= 0x20;
			mcast_table_ports_set(&table, ports);
		}
		if (fuzz_rand() % 2048 == 0)
			mcast_table_port_clear(&table, fuzz_rand() % FUZZ_PORTS);
		if (!fuzz_check()) {
			printf("fuzz-mcast: a rule is broken in round %lu\n",
			       i);
			return 1;
		}
	}
	printf("fuzz-mcast: %lu rounds, %llu joins, %llu refused, %llu unauthorised\n",
	       rounds, (unsigned long long)table.stats.joins,
	       (unsigned long long)table.stats.refused,
	       (unsigned long long)table.stats.unauthorised);
	return 0;
}
