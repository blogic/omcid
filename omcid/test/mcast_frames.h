/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: IGMP and MLD frames of a subscriber
 *
 * A test begins a report and adds its records; t_report_record() keeps the
 * lengths and the checksums right.
 */
#ifndef OMCID_TEST_MCAST_FRAMES_H
#define OMCID_TEST_MCAST_FRAMES_H

#include <string.h>

#include "mcast/frame.h"
#include "omci/frame.h"

#define T_REPORT_MAX	2048

/**
 * struct t_report - a report of a host
 * @data: the frame
 * @len: its length
 * @ip: the offset of the IP header
 * @msg: the offset of the IGMP or MLD message
 */
struct t_report {
	uint8_t data[T_REPORT_MAX];
	size_t len;
	size_t ip;
	size_t msg;
};

static inline uint16_t t_sum(uint32_t sum, const uint8_t *data, size_t len)
{
	size_t i;

	for (i = 0; i < len; i += 2)
		sum += omci_get_u16(data + i);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return ~sum;
}

static inline void t_report_seal(struct t_report *report)
{
	uint8_t *ip = report->data + report->ip;
	uint8_t *msg = report->data + report->msg;
	size_t len = report->len - report->msg;

	omci_set_u16(msg + 2, 0);
	if (ip[0] >> 4 == 4) {
		omci_set_u16(ip + 2, report->len - report->ip);
		omci_set_u16(ip + 10, 0);
		omci_set_u16(ip + 10, t_sum(0, ip, report->msg - report->ip));
		omci_set_u16(msg + 2, t_sum(0, msg, len));
		return;
	}
	omci_set_u16(ip + 4, report->len - report->ip - 40);
	omci_set_u16(msg + 2, t_sum(58 + len + (uint16_t)~t_sum(0, ip + 8, 32),
				    msg, len));
}

static inline void t_report_begin(struct t_report *report, bool ipv6,
				  uint16_t vid, uint8_t client, uint8_t type)
{
	uint8_t *ip;

	memset(report, 0, sizeof(*report));
	memcpy(report->data, "\x01\x00\x5e\x00\x00\x16\x02\x00\x00\x00\x00",
	       11);
	report->data[11] = client;
	report->len = 12;
	if (vid < 4096) {
		omci_set_u16(report->data + 12, 0x8100);
		omci_set_u16(report->data + 14, vid);
		report->len += 4;
	}
	omci_set_u16(report->data + report->len, ipv6 ? 0x86dd : 0x0800);
	report->ip = report->len + 2;
	ip = report->data + report->ip;
	if (ipv6) {
		ip[0] = 0x60;
		ip[7] = 1;
		omci_set_u16(ip + 8, 0xfe80);
		ip[23] = client;
		omci_set_u16(ip + 24, 0xff02);
		ip[39] = 0x16;
		ip[40] = 58;
		omci_set_u32(ip + 42, 0x05020000);
		report->msg = report->ip + 48;
	} else {
		memcpy(ip, "\x46\xc0\0\0\0\0\0\0\x01\x02\0\0\x0a\0\0\0\xe0\0\0"
		       "\x16\x94\x04\0", 24);
		ip[15] = client;
		report->msg = report->ip + 24;
	}
	report->data[report->msg] = type;
	report->len = report->msg + 8;
}

static inline void t_report_record(struct t_report *report, uint8_t type,
				   uint16_t lead, uint32_t group,
				   uint8_t source)
{
	uint8_t *msg = report->data + report->msg;
	uint8_t *at = report->data + report->len;
	size_t len = lead ? 16 : 4;

	at[0] = type;
	omci_set_u16(at + 2, !!source);
	if (lead)
		omci_set_u16(at + 4, lead);
	omci_set_u32(at + len, group);
	if (source) {
		omci_set_u16(at + 4 + len, lead ? 0xfd00 : 0x0a09);
		at[3 + 2 * len] = source;
	}
	report->len += 4 + len + (source ? len : 0);
	omci_set_u16(msg + 6, omci_get_u16(msg + 6) + 1);
	t_report_seal(report);
}

static inline void t_report_one(struct t_report *report, uint8_t client,
				uint8_t type, uint32_t group)
{
	t_report_begin(report, false, 4096, client, 0x22);
	t_report_record(report, type, 0, group, 0);
}

#endif
