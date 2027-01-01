// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <libubox/utils.h>

#include "mcast/table.h"
#include "test.h"
#include "test/mcast_frames.h"

#define T_GROUP		0xe8010203
#define T_AGE		(2 * 125000 + 10000)

static struct mcast_table table;
static struct model_mcast_profile profile;
static struct mcast_port ports[MCAST_PORT_MAX];

static void t_range(uint32_t first, uint32_t last, uint16_t gem_port,
		    uint16_t vlan, uint8_t source)
{
	struct model_mcast_acl *acl = &profile.dynamic_acl;
	struct acl_range *range = &acl->ranges[acl->n++];

	memset(range, 0, sizeof(*range));
	range->valid = true;
	range->source_any = !source;
	range->gem_port = gem_port;
	range->vlan = vlan;
	range->first = first;
	range->last = last;
	if (source)
		omci_set_u32(range->source + 12, 0x0a090000 | source);
}

/**
 * t_setup - a table with two ports of one profile
 *
 * The profile lets the ports join 232.1.2.0/24 on GEM port 4095.
 */
static void t_setup(void)
{
	unsigned int i;

	memset(&profile, 0, sizeof(profile));
	memset(ports, 0, sizeof(ports));
	profile.timers.query_interval = 12500;
	profile.timers.query_response_interval = 1000;
	profile.timers.last_member_interval = 100;
	t_range(0xe8010200, 0xe80102ff, 4095, 0, 0);
	for (i = 0; i < 2; i++) {
		ports[i].used = true;
		ports[i].profile = &profile;
		ports[i].package_vid = MCAST_VID_UNSPECIFIED;
	}
	mcast_table_init(&table);
	mcast_table_ports_set(&table, ports);
}

static int t_rx(unsigned int port, const struct t_report *report, uint64_t now)
{
	struct mcast_record record;
	struct mcast_frame frame;
	int verdict = -1;

	if (!mcast_frame_parse(report->data, report->len, &frame))
		return -1;
	while (mcast_record_next(&frame, &record))
		verdict = mcast_table_record(&table, port, &frame, &record,
					     now);
	return verdict;
}

static int t_tell(unsigned int port, uint8_t client, uint8_t type,
		  uint32_t group, uint64_t now)
{
	struct t_report report;

	t_report_one(&report, client, type, group);
	return t_rx(port, &report, now);
}

static unsigned int t_open(void)
{
	unsigned int i, count = 0;

	for (i = 0; i < MCAST_FLOW_MAX; i++)
		count += !!table.flow[i].members;
	return count;
}

static int t_sync(uint64_t now)
{
	int index, count = 0;

	for (index = mcast_flow_next(&table, now); index >= 0;
	     index = mcast_flow_next(&table, now)) {
		bool open = table.flow[index].members;

		count += open ? 1 : -1;
		mcast_flow_done(&table, index, open, false, now);
	}
	return count;
}

static void test_frames(void)
{
	struct mcast_record record;
	struct mcast_frame frame;
	struct t_report report;
	size_t len;

	t_report_begin(&report, false, 60, 7, 0x16);
	omci_set_u32(report.data + report.msg + 4, T_GROUP);
	t_report_seal(&report);
	CHECK(mcast_frame_parse(report.data, report.len, &frame));
	CHECK_EQ(frame.kind, MCAST_KIND_REPORT);
	CHECK_EQ(frame.family, MCAST_FAMILY_IPV4);
	CHECK_EQ(frame.vid, 60);
	CHECK_EQ(frame.client[3], 7);
	CHECK(mcast_record_next(&frame, &record));
	CHECK_EQ(record.type, MCAST_RECORD_IS_EX);
	CHECK_EQ(omci_get_u32(record.group), T_GROUP);
	CHECK(!mcast_record_next(&frame, &record));

	report.data[report.msg] = 0x17;
	t_report_seal(&report);
	CHECK(mcast_frame_parse(report.data, report.len, &frame));
	CHECK(mcast_record_next(&frame, &record));
	CHECK_EQ(record.type, MCAST_RECORD_TO_IN);

	t_report_begin(&report, true, 4096, 7, 132);
	report.len += 16;
	omci_set_u16(report.data + report.msg + 8, 0xff0e);
	report.data[report.msg + 23] = 5;
	t_report_seal(&report);
	CHECK(mcast_frame_parse(report.data, report.len, &frame));
	CHECK_EQ(frame.family, MCAST_FAMILY_IPV6);
	CHECK_EQ(frame.vid, MCAST_VID_UNTAGGED);
	CHECK(mcast_record_next(&frame, &record));
	CHECK_EQ(record.type, MCAST_RECORD_TO_IN);
	CHECK_EQ(record.group[0], 0xff);
	CHECK_EQ(record.group[15], 5);

	t_report_begin(&report, true, 4096, 7, 143);
	t_report_record(&report, MCAST_RECORD_TO_EX, 0xff0e, 5, 0);
	t_report_record(&report, MCAST_RECORD_ALLOW, 0xff0e, 6, 3);
	CHECK(mcast_frame_parse(report.data, report.len, &frame));
	CHECK_EQ(frame.records, 2);
	CHECK(mcast_record_next(&frame, &record));
	CHECK_EQ(record.n_sources, 0);
	CHECK(mcast_record_next(&frame, &record));
	CHECK_EQ(record.n_sources, 1);
	CHECK_EQ(record.sources[15], 3);
	CHECK(!mcast_record_next(&frame, &record));

	for (len = 0; len < report.len; len++)
		CHECK(!mcast_frame_parse(report.data, len, &frame));
	report.data[report.len - 1] ^= 1;
	CHECK(!mcast_frame_parse(report.data, report.len, &frame));
}

static void test_record_short(void)
{
	struct mcast_record record;
	struct mcast_frame frame;
	struct t_report report;

	t_report_one(&report, 1, MCAST_RECORD_TO_EX, T_GROUP);
	omci_set_u16(report.data + report.msg + 6, 0xffff);
	t_report_seal(&report);
	CHECK(mcast_frame_parse(report.data, report.len, &frame));
	CHECK(mcast_record_next(&frame, &record));
	CHECK(!mcast_record_next(&frame, &record));

	t_report_one(&report, 1, MCAST_RECORD_TO_IN, T_GROUP);
	omci_set_u16(report.data + report.msg + 10, 0xffff);
	t_report_seal(&report);
	CHECK(mcast_frame_parse(report.data, report.len, &frame));
	CHECK(!mcast_record_next(&frame, &record));
}

static void test_queries(void)
{
	static const uint8_t mac[] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
	static const size_t lens[] = { 50, 90 };
	static const uint16_t vids[] = { 60, MCAST_VID_UNSPECIFIED,
					 MCAST_VID_UNTAGGED };
	uint8_t data[MCAST_QUERY_MAX];
	struct mcast_frame frame;
	unsigned int family, i;
	size_t len;

	for (family = 0; family < MCAST_FAMILY_COUNT; family++) {
		for (i = 0; i < ARRAY_SIZE(vids); i++) {
			len = mcast_query_write(data, family, vids[i], mac, 10);
			CHECK_EQ(len, lens[family] + (i ? 0 : 4));
			CHECK(mcast_frame_parse(data, len, &frame));
			CHECK_EQ(frame.kind, MCAST_KIND_QUERY);
			CHECK_EQ(frame.family, family);
			CHECK_EQ(frame.vid, i ? MCAST_VID_UNTAGGED : 60);
			CHECK_EQ(frame.qrv, 0);
		}
	}
	CHECK(!memcmp(data + 14 + 8,
		      "\xfe\x80\0\0\0\0\0\0\x00\x11\x22\xff\xfe\x33\x44\x55",
		      16));
}

static void test_join_leave(void)
{
	t_setup();
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, T_GROUP, 1000),
		 MCAST_ACCEPTED);
	CHECK_EQ(t_open(), 1);
	CHECK_EQ(table.flow[0].gem_port, 4095);
	CHECK_EQ(table.flow[0].vlan, 0);
	CHECK_EQ(t_sync(1000), 1);
	CHECK_EQ(t_tell(1, 1, MCAST_RECORD_TO_EX, T_GROUP, 1000),
		 MCAST_ACCEPTED);
	CHECK_EQ(t_open(), 2);

	CHECK_EQ(t_tell(0, 2, MCAST_RECORD_TO_EX, T_GROUP, 2000),
		 MCAST_ACCEPTED);
	CHECK_EQ(t_open(), 2);
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_IN, T_GROUP, 3000),
		 MCAST_ACCEPTED);
	mcast_table_expire(&table, 4999);
	CHECK_EQ(table.flow[0].members, 2);
	mcast_table_expire(&table, 5000);
	CHECK_EQ(table.flow[0].members, 1);

	profile.immediate_leave = true;
	CHECK_EQ(t_tell(0, 2, MCAST_RECORD_TO_IN, T_GROUP, 6000),
		 MCAST_ACCEPTED);
	CHECK_EQ(table.flow[0].members, 0);
	CHECK_EQ(t_open(), 1);

	mcast_table_expire(&table, 1000 + T_AGE - 1);
	CHECK_EQ(t_open(), 1);
	mcast_table_expire(&table, 1000 + T_AGE);
	CHECK_EQ(t_open(), 0);
}

static void test_acl(void)
{
	struct t_report report;

	t_setup();
	t_range(0xe9000001, 0xe9000001, 4094, 8, 9);
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, 0xe8010300, 0),
		 MCAST_UNAUTHORISED);
	CHECK_EQ(t_open(), 0);
	CHECK_EQ(table.stats.unauthorised, 1);
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, 0xe0000005, 0),
		 MCAST_ACCEPTED);
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, 0x0a000001, 0),
		 MCAST_REFUSED);
	CHECK_EQ(t_open(), 0);

	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, 0xe9000001, 0),
		 MCAST_ACCEPTED);
	CHECK_EQ(table.flow[0].gem_port, 4094);
	CHECK_EQ(table.flow[0].vlan, 8);
	CHECK_EQ(omci_get_u32(table.flow[0].source), 0x0a090009);
	t_report_begin(&report, false, 4096, 1, 0x22);
	t_report_record(&report, MCAST_RECORD_ALLOW, 0, 0xe9000001, 8);
	CHECK_EQ(t_rx(0, &report, 0), MCAST_UNAUTHORISED);

	profile.dynamic_acl.n = 1;
	mcast_table_ports_set(&table, ports);
	CHECK_EQ(t_open(), 0);
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, T_GROUP, 0), MCAST_ACCEPTED);
	profile.dynamic_acl.ranges[0].vlan = 9;
	mcast_table_ports_set(&table, ports);
	CHECK_EQ(t_open(), 1);
	CHECK_EQ(table.flow[1].members, 1);
	CHECK_EQ(table.flow[1].vlan, 9);

	ports[0].profile = NULL;
	ports[0].gem_port = 77;
	mcast_table_ports_set(&table, ports);
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, 0xef010101, 0),
		 MCAST_ACCEPTED);
	CHECK_EQ(t_open(), 2);
	ports[0].used = false;
	mcast_table_ports_set(&table, ports);
	CHECK_EQ(t_open(), 0);
}

static void test_package_vid(void)
{
	static const struct {
		uint16_t package;
		uint16_t vid;
		int verdict;
	} cases[] = {
		{ MCAST_VID_UNSPECIFIED, 60, MCAST_ACCEPTED },
		{ MCAST_VID_UNTAGGED, 60, MCAST_UNAUTHORISED },
		{ MCAST_VID_UNTAGGED, 4096, MCAST_ACCEPTED },
		{ MCAST_VID_TAGGED, 60, MCAST_ACCEPTED },
		{ MCAST_VID_TAGGED, 4096, MCAST_UNAUTHORISED },
		{ 60, 60, MCAST_ACCEPTED },
		{ 60, 61, MCAST_UNAUTHORISED },
	};
	struct t_report report;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		t_setup();
		ports[0].package_vid = cases[i].package;
		mcast_table_ports_set(&table, ports);
		t_report_begin(&report, false, cases[i].vid, 1, 0x22);
		t_report_record(&report, MCAST_RECORD_TO_EX, 0, T_GROUP, 0);
		CHECK_EQ(t_rx(0, &report, 0), cases[i].verdict);
	}
}

static void test_sources(void)
{
	struct t_report report;

	t_setup();
	profile.immediate_leave = true;
	t_report_begin(&report, false, 4096, 1, 0x22);
	t_report_record(&report, MCAST_RECORD_ALLOW, 0, T_GROUP, 1);
	t_report_record(&report, MCAST_RECORD_ALLOW, 0, T_GROUP, 2);
	CHECK_EQ(t_rx(0, &report, 0), MCAST_ACCEPTED);
	CHECK_EQ(t_open(), 2);

	t_report_begin(&report, false, 4096, 1, 0x22);
	t_report_record(&report, MCAST_RECORD_BLOCK, 0, T_GROUP, 1);
	CHECK_EQ(t_rx(0, &report, 0), MCAST_ACCEPTED);
	CHECK_EQ(t_open(), 1);

	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, T_GROUP, 0), MCAST_ACCEPTED);
	CHECK_EQ(t_open(), 1);
	t_report_begin(&report, false, 4096, 1, 0x22);
	t_report_record(&report, MCAST_RECORD_TO_IN, 0, T_GROUP, 3);
	CHECK_EQ(t_rx(0, &report, 0), MCAST_ACCEPTED);
	CHECK_EQ(t_open(), 1);
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_IN, T_GROUP, 0), MCAST_ACCEPTED);
	CHECK_EQ(t_open(), 0);
}

static void test_limits(void)
{
	unsigned int i;

	t_setup();
	ports[0].max_groups = 2;
	mcast_table_ports_set(&table, ports);
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, T_GROUP, 0), MCAST_ACCEPTED);
	CHECK_EQ(t_tell(0, 2, MCAST_RECORD_TO_EX, T_GROUP, 0), MCAST_ACCEPTED);
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, T_GROUP + 1, 0),
		 MCAST_ACCEPTED);
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, T_GROUP + 2, 0),
		 MCAST_REFUSED);
	CHECK_EQ(t_tell(1, 1, MCAST_RECORD_TO_EX, T_GROUP + 2, 0),
		 MCAST_ACCEPTED);
	profile.immediate_leave = true;
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_IN, T_GROUP, 0), MCAST_ACCEPTED);
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, T_GROUP + 2, 0),
		 MCAST_REFUSED);
	CHECK_EQ(t_tell(0, 2, MCAST_RECORD_TO_IN, T_GROUP, 0), MCAST_ACCEPTED);
	CHECK_EQ(t_tell(0, 1, MCAST_RECORD_TO_EX, T_GROUP + 2, 0),
		 MCAST_ACCEPTED);

	t_setup();
	for (i = 0; i < 256; i++)
		CHECK_EQ(t_tell(0, i, MCAST_RECORD_TO_EX, T_GROUP, 0),
			 i < 128 ? MCAST_ACCEPTED : MCAST_REFUSED);
	CHECK_EQ(table.stats.refused, 128);
	CHECK_EQ(t_tell(1, 1, MCAST_RECORD_TO_EX, T_GROUP, 0), MCAST_ACCEPTED);
	mcast_table_port_clear(&table, 0);
	CHECK_EQ(t_open(), 1);
}

static void test_robustness(void)
{
	struct mcast_frame frame = { .kind = MCAST_KIND_QUERY, .qrv = 5 };

	t_setup();
	mcast_table_query(&table, &frame);
	frame.qrv = 0;
	mcast_table_query(&table, &frame);
	t_tell(0, 1, MCAST_RECORD_TO_EX, T_GROUP, 0);
	mcast_table_expire(&table, 5 * 125000 + 9999);
	CHECK_EQ(t_open(), 1);
	mcast_table_expire(&table, 5 * 125000 + 10000);
	CHECK_EQ(t_open(), 0);

	profile.robustness = 3;
	t_tell(0, 1, MCAST_RECORD_TO_EX, T_GROUP, 0);
	mcast_table_expire(&table, 3 * 125000 + 9999);
	CHECK_EQ(t_open(), 1);
	mcast_table_expire(&table, 3 * 125000 + 10000);
	CHECK_EQ(t_open(), 0);
}

static void test_flows(void)
{
	int index;

	t_setup();
	profile.immediate_leave = true;
	t_tell(0, 1, MCAST_RECORD_TO_EX, T_GROUP, 0);
	index = mcast_flow_next(&table, 0);
	CHECK(index >= 0);
	CHECK_EQ(mcast_flow_next(&table, 0), MCAST_FLOW_NONE);
	t_tell(0, 1, MCAST_RECORD_TO_IN, T_GROUP, 0);
	CHECK(mcast_flow_known(&table, index));
	t_tell(0, 1, MCAST_RECORD_TO_EX, T_GROUP + 1, 0);
	CHECK_EQ(table.flow[index].members, 0);
	mcast_flow_done(&table, index, true, false, 0);
	CHECK_EQ(t_sync(0), 0);
	CHECK(!mcast_flow_known(&table, index));
	CHECK_EQ(t_open(), 1);

	mcast_flows_unknown(&table);
	index = mcast_flow_next(&table, 0);
	CHECK(index >= 0);
	mcast_flow_done(&table, index, true, true, 0);
	CHECK_EQ(mcast_flow_next(&table, MCAST_RETRY_MS - 1), MCAST_FLOW_NONE);
	CHECK_EQ(mcast_flow_next(&table, MCAST_RETRY_MS), index);
	mcast_flow_done(&table, index, true, false, MCAST_RETRY_MS);
	CHECK_EQ(t_sync(MCAST_RETRY_MS), 0);
	mcast_table_port_clear(&table, 0);
	CHECK_EQ(t_sync(MCAST_RETRY_MS), -1);
}

static void test_report_write(void)
{
	static const uint16_t leads[] = { 0, 0xff0e };
	static struct mcast_report out;
	struct mcast_record record;
	struct mcast_frame frame;
	struct t_report report;
	unsigned int family, keep, n;
	size_t len;

	for (family = 0; family < 2; family++) {
		uint8_t type = family ? 143 : 0x22;

		t_report_begin(&report, family, 60, 1, type);
		for (n = 0; n < 3; n++)
			t_report_record(&report, MCAST_RECORD_TO_EX,
					leads[family], T_GROUP + n, n);
		for (keep = 0; keep < 8; keep++) {
			CHECK(mcast_frame_parse(report.data, report.len,
						&frame));
			mcast_report_begin(&out, report.data, report.len,
					   &frame);
			for (n = 0; mcast_record_next(&frame, &record); n++)
				if (keep & 1 << n)
					mcast_report_add(&out, &record);
			len = mcast_report_end(&out);
			CHECK_EQ(!len, !keep);
			if (!keep)
				continue;
			CHECK(mcast_frame_parse(out.data, len, &frame));
			CHECK_EQ(frame.vid, 60);
			CHECK_EQ(frame.records, __builtin_popcount(keep));
			for (n = 0; n < 3; n++) {
				if (!(keep & 1 << n))
					continue;
				CHECK(mcast_record_next(&frame, &record));
				CHECK_EQ(record.group[family ? 15 : 3],
					 (T_GROUP + n) & 0xff);
				CHECK_EQ(record.n_sources, n ? 1 : 0);
			}
			CHECK_EQ(frame.left, 0);
		}
		CHECK_EQ(len, report.len);
		CHECK(!memcmp(out.data, report.data, len));
	}
}

/**
 * main - run every case
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	test_frames();
	test_record_short();
	test_queries();
	test_report_write();
	test_join_leave();
	test_acl();
	test_package_vid();
	test_sources();
	test_limits();
	test_robustness();
	test_flows();
	return test_report("test-mcast");
}
