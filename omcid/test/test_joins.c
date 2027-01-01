// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: Tests of the multicast control function
 *
 * The control function against a fake kernel, with the worker in a process of
 * its own that shares the fake kernel with the test.
 */
#include <sys/socket.h>
#include <sys/wait.h>

#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <libubox/utils.h>

#include "omcid.h"
#include "seed.h"
#include "test.h"
#include "test/fake_backend.h"
#include "test/fake_kernel.h"
#include "test/fixtures.h"
#include "test/mcast_frames.h"

#define T_GROUP		0xe8010200
#define T_WAIT_MS	5000
#define T_ANSWER_MS	100

static struct omcid onu;
static uint64_t t_now;

/**
 * omcid_now - the time of the test
 *
 * Return: the time in milliseconds.
 */
uint64_t omcid_now(void)
{
	return t_now;
}

static uint64_t t_clock(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000;
}

static void t_row_add(uint16_t ops, uint8_t list, uint16_t gem_port,
		      uint32_t first, uint32_t last)
{
	uint8_t row[24] = { 0x40, 0x02 };

	omci_set_u16(row + 2, gem_port);
	omci_set_u16(row + 4, ACL_VLAN_ANY);
	omci_set_u32(row + 10, first);
	omci_set_u32(row + 14, last);
	mib_row_add(mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, ops), list, row,
		    sizeof(row));
}

static void t_acl_add(uint8_t list, uint32_t first, uint32_t last)
{
	t_row_add(1, list, 4000, first, last);
}

static void t_release(void)
{
	fake.join_hangs = false;
	mcast_free(&onu);
	while (wait(NULL) > 0)
		;
	apply_done(&onu);
	if (onu.omci.mib.count)
		mib_clear(&onu.omci.mib);
}

/**
 * setup - a daemon with a gated SFU bridge
 */
static void setup(void)
{
	t_release();
	fake_reset();
	memset(&onu, 0, sizeof(onu));
	onu.pon.caps.ifindex = fake_link_add("pon0", "pon");
	fake_link_add("lan1", "");
	onu.cfg = fx_cfg;
	fx_mib = &onu.omci.mib;
	onu.pon.caps.max_tconts = FAKE_TCONTS;
	CHECK_EQ(mcast_init(&onu), 0);
	apply_init(&onu);
	onu.operational = true;
	mcast_fill();
	t_acl_add(MCAST_OPS_DYNAMIC_ACL, T_GROUP, T_GROUP + 255);
	CHECK_EQ(apply_run(&onu), 0);
}

static struct mcast_tap *t_tap(uint8_t kind)
{
	return &onu.mcast.listener[0].tap[kind];
}

static void t_send(uint8_t client, uint8_t type, uint32_t group)
{
	int fd = fake_tap_fd(if_nametoindex("lan1"), OA_INGRESS);
	struct t_report report;

	t_report_one(&report, client, type, group);
	CHECK_EQ(send(fd, report.data, report.len, 0), report.len);
}

static void t_tell(uint8_t client, uint8_t type, uint32_t group)
{
	t_send(client, type, group);
	fake_fd_fire(t_tap(MCAST_TAP_REPORTS)->watch, OB_READ);
}

static void t_worker_wait(void)
{
	uint64_t end = t_clock() + T_WAIT_MS;

	while (onu.mcast.jobs && t_clock() < end) {
		struct pollfd pfd = { .fd = onu.mcast.worker_fd,
				      .events = POLLIN };

		if (poll(&pfd, 1, T_WAIT_MS) > 0)
			fake_fd_fire(onu.mcast.worker, OB_READ);
	}
	CHECK_EQ(onu.mcast.jobs, 0);
}

static unsigned int t_filters(const char *device)
{
	unsigned int i, j, count = 0;

	for (i = 0; i < FAKE_LINKS; i++) {
		if (fake.tc[i].ifindex != if_nametoindex(device))
			continue;
		for (j = 0; j < fake.tc[i].n_filters; j++)
			count += tcrules_flow_index(&fake.tc[i].filters[j]) >=
				 0;
	}
	return count;
}

static void test_query(void)
{
	uint8_t data[OA_PACKET_MAX];
	struct mcast_frame frame;
	unsigned int family;
	int fd;

	setup();
	fd = fake_tap_fd(if_nametoindex("lan1"), OA_EGRESS);
	for (family = 0; family < MCAST_FAMILY_COUNT; family++) {
		ssize_t len = recv(fd, data, sizeof(data), 0);

		CHECK(len > 0 && mcast_frame_parse(data, len, &frame));
		CHECK_EQ(frame.kind, MCAST_KIND_QUERY);
		CHECK_EQ(frame.family, family);
	}
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(recv(fd, data, sizeof(data), 0) < 0);
}

static void test_join(void)
{
	setup();
	CHECK(onu.mcast.worker);
	t_tell(1, MCAST_RECORD_TO_EX, T_GROUP + 1);
	CHECK_EQ(onu.mcast.jobs, 1);
	t_worker_wait();
	CHECK_EQ(t_filters("lan1"), 1);
	CHECK_EQ(onu.mcast.stats.job_errors, 0);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(apply_audit(&onu), 0);
	CHECK_EQ(onu.mcast.jobs, 0);
	CHECK_EQ(t_filters("lan1"), 1);

	t_tell(1, MCAST_RECORD_TO_EX, 0xe9000001);
	CHECK_EQ(onu.mcast.jobs, 0);
	CHECK_EQ(onu.mcast.table.stats.unauthorised, 1);
	t_tell(1, MCAST_RECORD_TO_IN, T_GROUP + 1);
	t_worker_wait();
	CHECK_EQ(t_filters("lan1"), 0);
}

static void test_ends(void)
{
	setup();
	t_tell(1, MCAST_RECORD_TO_EX, T_GROUP + 1);
	t_worker_wait();
	CHECK_EQ(t_filters("lan1"), 1);
	mcast_uni_down(&onu, 0);
	t_worker_wait();
	CHECK_EQ(t_filters("lan1"), 0);

	t_tell(1, MCAST_RECORD_TO_EX, T_GROUP + 1);
	t_worker_wait();
	mib_clear(fx_mib);
	CHECK_EQ(apply_run(&onu), 0);
	t_worker_wait();
	CHECK_EQ(t_filters("lan1"), 0);
	CHECK(!t_tap(MCAST_TAP_REPORTS)->ifindex);
}

static void t_filter_leave(unsigned int index, unsigned int i)
{
	struct oa_filter_seen stale = tcrules_flow_seen(OA_EGRESS, index, i);

	stale.cookie_len = TC_COOKIE_LEN;
	memcpy(stale.cookie, TC_COOKIE, TC_COOKIE_LEN);
	CHECK_EQ(fake_filter_add(if_nametoindex("lan1"), &stale), 0);
}

static void test_filters_repair(void)
{
	struct oa_filter_seen seen = tcrules_flow_seen(OA_EGRESS, 0, 0);

	setup();
	t_filter_leave(77, 0);
	t_filter_leave(0, 1);
	t_tell(1, MCAST_RECORD_TO_EX, T_GROUP + 1);
	t_worker_wait();
	CHECK_EQ(t_filters("lan1"), 3);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(t_filters("lan1"), 1);

	CHECK_EQ(oa_tc_filter_del(NULL, if_nametoindex("lan1"), &seen), 0);
	CHECK_EQ(apply_audit(&onu), 0);
	mcast_poll(&onu);
	t_worker_wait();
	CHECK_EQ(t_filters("lan1"), 1);
}

static void t_link_again(const char *name)
{
	unsigned int i;

	for (i = 0; i < fake.n_links; i++)
		if (!strcmp(fake.links[i].name, name))
			fake.links[i].ifindex = fake.next_ifindex++;
}

static void test_device_again(void)
{
	unsigned int replaces;

	setup();
	t_tell(1, MCAST_RECORD_TO_EX, T_GROUP);
	t_worker_wait();
	CHECK_EQ(t_filters("lan1"), 1);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.mcast.jobs, 0);
	replaces = onu.mcast.stats.jobs;
	t_link_again("gem4000");
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.mcast.jobs, 1);
	t_worker_wait();
	CHECK_EQ(onu.mcast.stats.jobs, replaces + 1);
	CHECK_EQ(t_filters("lan1"), 1);

	t_link_again("gem4000");
	mcast_settled(&onu);
	CHECK_EQ(onu.mcast.jobs, 1);
	t_worker_wait();
	CHECK_EQ(t_filters("lan1"), 1);
}

static void test_queue(void)
{
	unsigned int i;

	setup();
	attr(mib_inst_find(fx_mib, ME_CLASS_MCAST_SUBSCR_CFG, 0x0101),
	     MCAST_SUBSCR_MAX_GROUPS, 0);
	CHECK_EQ(apply_run(&onu), 0);
	for (i = 0; i < 100; i++)
		t_send(1, MCAST_RECORD_TO_EX, T_GROUP + i);
	while (fake_timer_armed(onu.mcast.rest) ||
	       onu.mcast.table.stats.joins < 100) {
		fake_fd_fire(t_tap(MCAST_TAP_REPORTS)->watch, OB_READ);
		CHECK(onu.mcast.jobs <= MCAST_JOBS_MAX);
		fake_timer_fire(onu.mcast.rest);
	}
	t_worker_wait();
	CHECK_EQ(t_filters("lan1"), 100);
	mcast_uni_down(&onu, 0);
	t_worker_wait();
	CHECK_EQ(t_filters("lan1"), 0);
}

static void test_flood(void)
{
	struct t_report report;
	unsigned int i, sent = 0;
	uint64_t start;
	int fd;

	setup();
	fd = fake_tap_fd(if_nametoindex("lan1"), OA_INGRESS);
	t_report_begin(&report, false, 4096, 1, 0x22);
	for (i = 0; i < 100; i++)
		t_report_record(&report, MCAST_RECORD_TO_EX, 0, T_GROUP + i, 0);
	while (send(fd, report.data, report.len, MSG_DONTWAIT) > 0)
		sent++;
	CHECK(sent > 4);
	start = t_clock();
	fake_fd_fire(t_tap(MCAST_TAP_REPORTS)->watch, OB_READ);
	CHECK(t_clock() - start < T_ANSWER_MS);
	CHECK(onu.mcast.stats.frames <= 3);
	CHECK_EQ(onu.mcast.stats.rests, 1);
	CHECK_EQ(fake_fd_events(t_tap(MCAST_TAP_REPORTS)->watch), 0);
	CHECK(fake_timer_ms(onu.mcast.rest) == MCAST_REST_MS);
	fake_timer_fire(onu.mcast.rest);
	CHECK_EQ(fake_fd_events(t_tap(MCAST_TAP_REPORTS)->watch), OB_READ);
}

static void t_sources_report(struct t_report *report, unsigned int records,
			     unsigned int sources)
{
	uint8_t *msg;
	unsigned int i, j;

	t_report_begin(report, false, 4096, 1, 0x22);
	msg = report->data + report->msg;
	for (i = 0; i < records; i++) {
		uint8_t *at = report->data + report->len;

		at[0] = MCAST_RECORD_IS_IN;
		omci_set_u16(at + 2, sources);
		omci_set_u32(at + 4, T_GROUP + i);
		for (j = 0; j < sources; j++)
			omci_set_u32(at + 8 + 4 * j, 0x0a090001 + j);
		report->len += 8 + 4 * sources;
	}
	omci_set_u16(msg + 6, records);
	t_report_seal(report);
}

static void test_flood_sources(void)
{
	struct t_report report;
	unsigned int i;
	int fd;

	setup();
	fd = fake_tap_fd(if_nametoindex("lan1"), OA_INGRESS);
	t_sources_report(&report, 10, 32);
	for (i = 0; i < 4; i++)
		CHECK_EQ(send(fd, report.data, report.len, MSG_DONTWAIT),
			 report.len);
	fake_fd_fire(t_tap(MCAST_TAP_REPORTS)->watch, OB_READ);
	CHECK_EQ(onu.mcast.stats.frames, 1);
	CHECK_EQ(onu.mcast.stats.rests, 1);
}

static void test_flood_ports(void)
{
	struct mcast_tap *lan2 = &onu.mcast.listener[1].tap[MCAST_TAP_REPORTS];
	struct t_report report;
	struct mib_inst *me;
	unsigned int i;
	int fd;

	setup();
	fake_link_add("lan2", "");
	snprintf(onu.cfg.uni[1].device, sizeof(onu.cfg.uni[1].device), "lan2");
	onu.cfg.n_uni = 2;
	me = inst(ME_CLASS_BRIDGE_PORT, 0x0104);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 1);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_PPTP_UNI);
	attr(me, BRIDGE_PORT_TP_POINTER, seed_uni_instance(1));
	CHECK_EQ(apply_run(&onu), 0);
	fake_timer_fire(onu.mcast.rest);
	for (i = 0; i < MCAST_WORK_MAX; i++)
		t_send(1, MCAST_RECORD_TO_EX, T_GROUP);
	fake_fd_fire(t_tap(MCAST_TAP_REPORTS)->watch, OB_READ);
	CHECK_EQ(onu.mcast.stats.frames, MCAST_WORK_MAX / 4);
	CHECK_EQ(fake_fd_events(t_tap(MCAST_TAP_REPORTS)->watch), 0);

	CHECK_EQ(fake_fd_events(lan2->watch), OB_READ);
	fd = fake_tap_fd(if_nametoindex("lan2"), OA_INGRESS);
	t_report_one(&report, 1, MCAST_RECORD_TO_EX, T_GROUP);
	CHECK_EQ(send(fd, report.data, report.len, 0), report.len);
	fake_fd_fire(lan2->watch, OB_READ);
	CHECK_EQ(onu.mcast.stats.frames, MCAST_WORK_MAX / 4 + 1);
}

static void test_worker_hangs(void)
{
	uint64_t start;
	unsigned int i;

	setup();
	fake.join_hangs = true;
	start = t_clock();
	for (i = 0; i < 50; i++) {
		t_tell(1, MCAST_RECORD_TO_EX, T_GROUP + i % 8);
		t_tell(1, MCAST_RECORD_TO_IN, T_GROUP + i % 8);
		mcast_poll(&onu);
	}
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(onu.mcast.jobs <= MCAST_JOBS_MAX);
	mcast_free(&onu);
	CHECK(t_clock() - start < T_ANSWER_MS);
	CHECK_EQ(mcast_init(&onu), 0);
}

static void test_worker_ends(void)
{
	struct pollfd pfd = { .events = POLLIN };

	setup();
	t_tell(1, MCAST_RECORD_TO_EX, T_GROUP + 1);
	t_worker_wait();
	fake.join_exits = 1;
	t_tell(1, MCAST_RECORD_TO_EX, T_GROUP + 2);
	pfd.fd = onu.mcast.worker_fd;
	CHECK_EQ(poll(&pfd, 1, T_WAIT_MS), 1);
	fake_fd_fire(onu.mcast.worker, OB_READ);
	CHECK(!onu.mcast.worker);
	mcast_poll(&onu);
	CHECK(!onu.mcast.worker);
	t_now += MCAST_WORKER_RETRY_MS;
	mcast_poll(&onu);
	CHECK(onu.mcast.worker);
	CHECK_EQ(onu.mcast.jobs, 2);
	t_worker_wait();
	CHECK_EQ(t_filters("lan1"), 2);
	CHECK_EQ(onu.mcast.stats.worker_starts, 2);
}

static void t_veip_setup(void)
{
	uint8_t row[24] = { 0x40, 0x01 };
	struct mib_inst *ops;

	setup();
	mib_clear(fx_mib);
	veip_mcast_fill(1);
	ops = inst(ME_CLASS_MCAST_OPS, 9);
	attr(inst(ME_CLASS_MCAST_SUBSCR_CFG, 513), MCAST_SUBSCR_PROFILE, 9);
	omci_set_u16(row + 2, 4095);
	omci_set_u32(row + 10, T_GROUP);
	omci_set_u32(row + 14, T_GROUP + 255);
	mib_row_add(ops, MCAST_OPS_DYNAMIC_ACL, row, sizeof(row));
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(onu.apply.desired.mcast_report);
	CHECK(!onu.mcast.listener[MCAST_LISTENER_VEIP].query_due);
	CHECK(!fake_timer_armed(onu.apply.run));
	fake_link_add(MCAST_REPORT_DEVICE, "bridge");
	mcast_poll(&onu);
	CHECK(fake_timer_armed(onu.apply.run));
	fake_timer_fire(onu.apply.run);
	CHECK(onu.apply.desired.mcast_report_ready);
}

static void test_veip(void)
{
	struct mcast_tap *tap =
		&onu.mcast.listener[MCAST_LISTENER_VEIP].tap[MCAST_TAP_REPORTS];
	uint8_t data[OA_PACKET_MAX];
	struct mcast_frame frame;
	struct t_report report;
	unsigned int family;
	int fd;

	t_veip_setup();
	fd = fake_tap_fd(if_nametoindex(MCAST_REPORT_DEVICE), OA_EGRESS);
	for (family = 0; family < MCAST_FAMILY_COUNT; family++) {
		ssize_t len = recv(fd, data, sizeof(data), 0);

		CHECK(len > 0 && mcast_frame_parse(data, len, &frame));
		CHECK_EQ(frame.kind, MCAST_KIND_QUERY);
	}
	t_report_one(&report, 1, MCAST_RECORD_TO_EX, T_GROUP + 1);
	CHECK_EQ(send(fd, report.data, report.len, 0), report.len);
	fake_fd_fire(tap->watch, OB_READ);
	t_worker_wait();
	CHECK_EQ(t_filters("gem4095"), 1);
	CHECK_EQ(recv(fd, data, sizeof(data), 0), report.len);
	CHECK(!memcmp(data, report.data, report.len));
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(t_filters("gem4095"), 1);

	t_report_one(&report, 1, MCAST_RECORD_TO_IN, T_GROUP + 1);
	CHECK_EQ(send(fd, report.data, report.len, 0), report.len);
	fake_fd_fire(tap->watch, OB_READ);
	t_now += 2000;
	mcast_poll(&onu);
	t_worker_wait();
	CHECK_EQ(t_filters("gem4095"), 0);
}

static void t_router_tell(uint8_t type, uint32_t group)
{
	struct mcast_tap *tap =
		&onu.mcast.listener[MCAST_LISTENER_VEIP].tap[MCAST_TAP_REPORTS];
	int fd = fake_tap_fd(if_nametoindex(MCAST_REPORT_DEVICE), OA_EGRESS);
	struct t_report report;

	t_report_one(&report, 1, type, group);
	CHECK_EQ(send(fd, report.data, report.len, 0), report.len);
	fake_fd_fire(tap->watch, OB_READ);
}

static void t_both(bool shared)
{
	const char *device = shared ? "gem4000" : "gem4095";

	setup();
	mib_clear(fx_mib);
	mcast_both_fill(shared);
	t_acl_add(MCAST_OPS_DYNAMIC_ACL, T_GROUP, T_GROUP);
	t_row_add(9, MCAST_OPS_DYNAMIC_ACL, shared ? 4000 : 4095, T_GROUP,
		  T_GROUP);
	CHECK_EQ(apply_run(&onu), 0);
	fake_link_add(MCAST_REPORT_DEVICE, "bridge");
	mcast_poll(&onu);
	fake_timer_fire(onu.apply.run);
	CHECK(onu.apply.desired.mcast_report_ready);

	t_router_tell(MCAST_RECORD_TO_EX, T_GROUP);
	t_worker_wait();
	CHECK_EQ(t_filters(device), 1);
	CHECK_EQ(t_filters("lan1"), 0);
	t_tell(1, MCAST_RECORD_TO_EX, T_GROUP);
	t_worker_wait();
	CHECK_EQ(t_filters(device), 1);
	CHECK_EQ(t_filters("lan1"), 1);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(t_filters(device), 1);
	CHECK_EQ(t_filters("lan1"), 1);

	t_router_tell(MCAST_RECORD_TO_IN, T_GROUP);
	t_now += 2000;
	mcast_poll(&onu);
	t_worker_wait();
	CHECK_EQ(t_filters(device), 0);
	CHECK_EQ(t_filters("lan1"), 1);
}

static void test_both(void)
{
	t_both(true);
	t_both(false);
}

static unsigned int t_forwarded(int fd, int out, struct mcast_tap *tap)
{
	uint8_t data[OA_PACKET_MAX];
	struct mcast_frame frame;
	struct t_report report;
	ssize_t len;

	while (recv(out, data, sizeof(data), 0) > 0)
		;
	t_report_begin(&report, false, 4096, 1, 0x22);
	t_report_record(&report, MCAST_RECORD_TO_EX, 0, 0xe9000001, 0);
	t_report_record(&report, MCAST_RECORD_TO_EX, 0, T_GROUP + 1, 0);
	CHECK_EQ(send(fd, report.data, report.len, 0), report.len);
	fake_fd_fire(tap->watch, OB_READ);
	len = recv(out, data, sizeof(data), 0);
	if (len <= 0)
		return 0;
	CHECK(mcast_frame_parse(data, len, &frame));
	return frame.records;
}

static void test_unauthorised(void)
{
	unsigned int lan1;
	struct mcast_tap *veip =
		&onu.mcast.listener[MCAST_LISTENER_VEIP].tap[MCAST_TAP_REPORTS];
	int fd;

	setup();
	lan1 = if_nametoindex("lan1");
	CHECK_EQ(t_forwarded(fake_tap_fd(lan1, OA_INGRESS),
			     fake_tap_fd(lan1, OA_EGRESS),
			     t_tap(MCAST_TAP_REPORTS)), 1);
	attr(mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 1),
	     MCAST_OPS_UNAUTHORISED, 1);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(t_forwarded(fake_tap_fd(lan1, OA_INGRESS),
			     fake_tap_fd(lan1, OA_EGRESS),
			     t_tap(MCAST_TAP_REPORTS)), 2);
	CHECK_EQ(onu.mcast.table.stats.unauthorised, 2);

	t_veip_setup();
	fd = fake_tap_fd(if_nametoindex(MCAST_REPORT_DEVICE), OA_EGRESS);
	CHECK_EQ(t_forwarded(fd, fd, veip), 1);
	attr(mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 9),
	     MCAST_OPS_UNAUTHORISED, 1);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(t_forwarded(fd, fd, veip), 2);
}

/**
 * main - run every case
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	if (!fake_share())
		return 1;
	test_query();
	test_join();
	test_ends();
	test_filters_repair();
	test_device_again();
	test_queue();
	test_flood();
	test_flood_sources();
	test_flood_ports();
	test_worker_hangs();
	test_worker_ends();
	test_veip();
	test_both();
	test_unauthorised();
	t_release();
	return test_report("test-joins");
}
