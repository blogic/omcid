// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <string.h>

#include "mcast/frame.h"
#include "model/model.h"
#include "omci/frame.h"

#define ETH_MACS_LEN		12
#define ETH_TAG_LEN		4
#define ETH_TAGS_MAX		3
#define ETH_TYPE_IPV4		0x0800
#define ETH_TYPE_IPV6		0x86dd
#define ETH_TYPE_8021Q		0x8100
#define ETH_TYPE_8021AD		0x88a8
#define IPV4_HEADER_MIN		20
#define IPV4_FRAGMENT		0x3fff
#define IPV6_HEADER		40
#define IP_PROTO_HOPOPTS	0
#define IP_PROTO_IGMP		2
#define IP_PROTO_ICMPV6		58
#define MSG_MIN			8
#define MLD_V1_LEN		24
#define IGMP_QUERY		0x11
#define IGMP_V1_REPORT		0x12
#define IGMP_V2_REPORT		0x16
#define IGMP_LEAVE		0x17
#define IGMP_V3_REPORT		0x22
#define MLD_QUERY		130
#define MLD_V1_REPORT		131
#define MLD_DONE		132
#define MLD_V2_REPORT		143
#define IGMP_V3_QUERY_LEN	12
#define MLD_V2_QUERY_LEN	28
#define QRV_MASK		0x07
#define VID_MAX			4095

/**
 * mcast_ip_len - the length of an address
 * @family: enum mcast_family
 *
 * Return: the length in bytes.
 */
unsigned int mcast_ip_len(uint8_t family)
{
	return family == MCAST_FAMILY_IPV4 ? 4 : MCAST_IP_LEN;
}

static uint32_t sum_add(uint32_t sum, const uint8_t *data, size_t len)
{
	size_t i;

	for (i = 0; i + 1 < len; i += 2)
		sum += omci_get_u16(data + i);
	if (len & 1)
		sum += data[len - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return sum;
}

static bool ipv4_open(struct mcast_frame *frame, const uint8_t **data,
		      size_t *len)
{
	const uint8_t *ip = *data;
	size_t header, total;

	if (*len < IPV4_HEADER_MIN || ip[0] >> 4 != 4)
		return false;
	header = (ip[0] & 0x0f) * 4;
	total = omci_get_u16(ip + 2);
	if (header < IPV4_HEADER_MIN || total > *len ||
	    total < header + MSG_MIN || ip[9] != IP_PROTO_IGMP ||
	    omci_get_u16(ip + 6) & IPV4_FRAGMENT ||
	    sum_add(0, ip, header) != 0xffff)
		return false;
	memcpy(frame->client, ip + 12, 4);
	*data = ip + header;
	*len = total - header;
	return sum_add(0, *data, *len) == 0xffff;
}

static bool ipv6_open(struct mcast_frame *frame, const uint8_t **data,
		      size_t *len)
{
	static const uint8_t unspecified[MCAST_IP_LEN];
	const uint8_t *ip = *data, *at = ip + IPV6_HEADER;
	size_t left, options;
	uint8_t next;
	uint32_t sum;

	if (*len < IPV6_HEADER + MSG_MIN || ip[0] >> 4 != 6)
		return false;
	left = omci_get_u16(ip + 4);
	next = ip[6];
	if (left > *len - IPV6_HEADER || left < MSG_MIN)
		return false;
	if ((ip[8] != 0xfe || (ip[9] & 0xc0) != 0x80) &&
	    memcmp(ip + 8, unspecified, sizeof(unspecified)))
		return false;
	if (next == IP_PROTO_HOPOPTS) {
		options = (at[1] + 1) * 8;
		next = at[0];
		if (left < options + MSG_MIN)
			return false;
		at += options;
		left -= options;
	}
	if (next != IP_PROTO_ICMPV6)
		return false;
	sum = sum_add(IP_PROTO_ICMPV6 + left, ip + 8, 2 * MCAST_IP_LEN);
	if (sum_add(sum, at, left) != 0xffff)
		return false;
	memcpy(frame->client, ip + 8, MCAST_IP_LEN);
	*data = at;
	*len = left;
	return true;
}

static bool igmp_open(struct mcast_frame *frame, const uint8_t *msg, size_t len)
{
	frame->kind = MCAST_KIND_REPORT;
	frame->records = 1;
	frame->msg = msg;
	frame->at = msg;
	frame->left = len;
	switch (msg[0]) {
	case IGMP_QUERY:
		frame->kind = MCAST_KIND_QUERY;
		frame->records = 0;
		if (len >= IGMP_V3_QUERY_LEN)
			frame->qrv = msg[8] & QRV_MASK;
		return true;
	case IGMP_V1_REPORT:
	case IGMP_V2_REPORT:
	case IGMP_LEAVE:
		return true;
	case IGMP_V3_REPORT:
		frame->listed = true;
		frame->records = omci_get_u16(msg + 6);
		frame->at += MSG_MIN;
		frame->left -= MSG_MIN;
		return true;
	default:
		return false;
	}
}

static bool mld_open(struct mcast_frame *frame, const uint8_t *msg, size_t len)
{
	frame->kind = MCAST_KIND_REPORT;
	frame->records = 1;
	frame->msg = msg;
	frame->at = msg;
	frame->left = len;
	switch (msg[0]) {
	case MLD_QUERY:
		frame->kind = MCAST_KIND_QUERY;
		frame->records = 0;
		if (len >= MLD_V2_QUERY_LEN)
			frame->qrv = msg[24] & QRV_MASK;
		return len >= MLD_V1_LEN;
	case MLD_V1_REPORT:
	case MLD_DONE:
		return len >= MLD_V1_LEN;
	case MLD_V2_REPORT:
		frame->listed = true;
		frame->records = omci_get_u16(msg + 6);
		frame->at += MSG_MIN;
		frame->left -= MSG_MIN;
		return true;
	default:
		return false;
	}
}

/**
 * mcast_frame_parse - read an IGMP or MLD frame
 * @data: the frame, with its MAC header and its tags
 * @len: its length
 * @frame: the result, written; it points into @data
 *
 * A frame with a wrong checksum, a fragment and a frame that is shorter
 * than its headers tell are no IGMP or MLD frame.
 *
 * Return: true for an IGMP or MLD frame.
 */
bool mcast_frame_parse(const uint8_t *data, size_t len,
		       struct mcast_frame *frame)
{
	unsigned int tags = 0;
	uint16_t type = 0;
	size_t at = ETH_MACS_LEN;
	bool ipv6;

	memset(frame, 0, sizeof(*frame));
	frame->vid = MCAST_VID_UNTAGGED;
	for (; at + 2 <= len; at += ETH_TAG_LEN) {
		type = omci_get_u16(data + at);
		if (type != ETH_TYPE_8021Q && type != ETH_TYPE_8021AD)
			break;
		if (at + ETH_TAG_LEN > len || tags == ETH_TAGS_MAX)
			return false;
		if (!tags++)
			frame->vid = omci_get_u16(data + at + 2) & 0xfff;
	}
	ipv6 = type == ETH_TYPE_IPV6;
	if (at + 2 > len || (!ipv6 && type != ETH_TYPE_IPV4))
		return false;
	frame->family = ipv6 ? MCAST_FAMILY_IPV6 : MCAST_FAMILY_IPV4;
	data += at + 2;
	len -= at + 2;
	frame->ip = data;
	if (ipv6)
		return ipv6_open(frame, &data, &len) &&
		       mld_open(frame, data, len);
	return ipv4_open(frame, &data, &len) && igmp_open(frame, data, len);
}

static void sum_write(uint8_t *at, uint32_t sum)
{
	omci_set_u16(at, ~sum & 0xffff);
}

static size_t igmp_query_write(uint8_t *ip, unsigned int response_ds)
{
	static const uint8_t header[] = {
		0x46, 0xc0, 0, 0, 0, 0, 0, 0, 1, IP_PROTO_IGMP, 0, 0,
		0, 0, 0, 0, 224, 0, 0, 1, 0x94, 4, 0, 0,
	};
	uint8_t *msg = ip + sizeof(header);

	memcpy(ip, header, sizeof(header));
	omci_set_u16(ip + 2, sizeof(header) + IGMP_V3_QUERY_LEN);
	sum_write(ip + 10, sum_add(0, ip, sizeof(header)));
	msg[0] = IGMP_QUERY;
	msg[1] = response_ds < 128 ? response_ds : 127;
	sum_write(msg + 2, sum_add(0, msg, IGMP_V3_QUERY_LEN));
	return sizeof(header) + IGMP_V3_QUERY_LEN;
}

static size_t mld_query_write(uint8_t *ip, const uint8_t *mac,
			      unsigned int response_ds)
{
	static const uint8_t options[] = {
		IP_PROTO_ICMPV6, 0, 5, 2, 0, 0, 1, 0,
	};
	size_t len = MLD_V2_QUERY_LEN;
	uint8_t *msg = ip + IPV6_HEADER + sizeof(options);

	ip[0] = 0x60;
	omci_set_u16(ip + 4, sizeof(options) + len);
	ip[6] = IP_PROTO_HOPOPTS;
	ip[7] = 1;
	omci_set_u16(ip + 8, 0xfe80);
	memcpy(ip + 16, mac, 3);
	ip[16] ^= 0x02;
	omci_set_u16(ip + 19, 0xfffe);
	memcpy(ip + 21, mac + 3, 3);
	omci_set_u16(ip + 24, 0xff02);
	ip[39] = 1;
	memcpy(ip + IPV6_HEADER, options, sizeof(options));
	msg[0] = MLD_QUERY;
	omci_set_u16(msg + 4, response_ds < 328 ? response_ds * 100 : 0x7fff);
	sum_write(msg + 2, sum_add(sum_add(IP_PROTO_ICMPV6 + len, ip + 8,
					   2 * MCAST_IP_LEN), msg, len));
	return IPV6_HEADER + sizeof(options) + len;
}

/**
 * mcast_query_write - write a general query
 * @data: MCAST_QUERY_MAX bytes for the frame
 * @family: enum mcast_family
 * @vid: the VLAN ID of its tag, or a value above 4095 for a frame without one
 * @mac: the MAC address of the sender
 * @response_ds: the maximum response time in units of 0.1 s
 *
 * The query is one of IGMPv3 or MLDv2, which the hosts of the older versions
 * take too. Its robustness value is 0, which tells nothing.
 *
 * Return: the length of the frame.
 */
size_t mcast_query_write(uint8_t *data, uint8_t family, uint16_t vid,
			 const uint8_t *mac, unsigned int response_ds)
{
	static const uint8_t all_ipv4[] = { 0x01, 0x00, 0x5e, 0, 0, 1 };
	static const uint8_t all_ipv6[] = { 0x33, 0x33, 0, 0, 0, 1 };
	bool ipv6 = family == MCAST_FAMILY_IPV6;
	uint8_t *at = data + ETH_MACS_LEN;

	memset(data, 0, MCAST_QUERY_MAX);
	memcpy(data, ipv6 ? all_ipv6 : all_ipv4, sizeof(all_ipv4));
	memcpy(data + 6, mac, 6);
	if (vid <= VID_MAX) {
		omci_set_u16(at, ETH_TYPE_8021Q);
		omci_set_u16(at + 2, vid);
		at += ETH_TAG_LEN;
	}
	omci_set_u16(at, ipv6 ? ETH_TYPE_IPV6 : ETH_TYPE_IPV4);
	at += 2;
	return at - data + (ipv6 ? mld_query_write(at, mac, response_ds) :
				   igmp_query_write(at, response_ds));
}

/**
 * mcast_record_next - take the next group record of a report
 * @frame: the report, moved on
 * @record: the record, written; it points into the frame
 *
 * Return: false when the report has no whole record left.
 */
bool mcast_record_next(struct mcast_frame *frame, struct mcast_record *record)
{
	unsigned int ip_len = mcast_ip_len(frame->family);
	const uint8_t *at = frame->at;
	size_t size;

	if (!frame->records)
		return false;
	frame->records--;
	memset(record, 0, sizeof(*record));
	if (!frame->listed) {
		memcpy(record->group, at + (ip_len == 4 ? 4 : 8), ip_len);
		record->type = at[0] == IGMP_LEAVE || at[0] == MLD_DONE ?
			       MCAST_RECORD_TO_IN : MCAST_RECORD_IS_EX;
		return true;
	}
	if (frame->left < 4 + ip_len)
		return false;
	record->type = at[0];
	record->n_sources = omci_get_u16(at + 2);
	memcpy(record->group, at + 4, ip_len);
	record->sources = at + 4 + ip_len;
	size = 4 + ip_len + (size_t)record->n_sources * ip_len + at[1] * 4;
	if (size > frame->left)
		return false;
	record->data = at;
	record->size = size;
	frame->at += size;
	frame->left -= size;
	return true;
}

/**
 * mcast_report_begin - start a report from the frame of another one
 * @report: the report
 * @data: the frame of the other report
 * @len: its length, at most MCAST_FRAME_MAX
 * @frame: that frame as mcast_frame_parse() read it
 *
 * It takes the headers of an IGMPv3 or MLDv2 report without a record. An
 * older report has one record, which is the message, so the whole frame is
 * taken.
 */
void mcast_report_begin(struct mcast_report *report, const uint8_t *data,
			size_t len, const struct mcast_frame *frame)
{
	report->ip = frame->ip - data;
	report->msg = frame->msg - data;
	report->records = 0;
	report->len = frame->listed ? report->msg + MSG_MIN : len;
	memcpy(report->data, data, report->len);
}

/**
 * mcast_report_add - give a report one more record
 * @report: the report
 * @record: a record of the frame that the report started from
 */
void mcast_report_add(struct mcast_report *report,
		      const struct mcast_record *record)
{
	report->records++;
	if (!record->data)
		return;
	memcpy(report->data + report->len, record->data, record->size);
	report->len += record->size;
	omci_set_u16(report->data + report->msg + 6, report->records);
}

/**
 * mcast_report_end - finish a report
 * @report: the report
 *
 * The lengths and the checksums follow the records.
 *
 * Return: the length of the frame, or 0 for a report without a record.
 */
size_t mcast_report_end(struct mcast_report *report)
{
	uint8_t *ip = report->data + report->ip;
	uint8_t *msg = report->data + report->msg;
	size_t len = report->len - report->msg;
	size_t header = report->msg - report->ip;
	uint32_t sum = 0;

	if (!report->records)
		return 0;
	if (msg[0] != IGMP_V3_REPORT && msg[0] != MLD_V2_REPORT)
		return report->len;
	if (msg[0] == IGMP_V3_REPORT) {
		omci_set_u16(ip + 2, header + len);
		omci_set_u16(ip + 10, 0);
		sum_write(ip + 10, sum_add(0, ip, header));
	} else {
		omci_set_u16(ip + 4, header - IPV6_HEADER + len);
		sum = sum_add(IP_PROTO_ICMPV6 + len, ip + 8, 2 * MCAST_IP_LEN);
	}
	omci_set_u16(msg + 2, 0);
	sum_write(msg + 2, sum_add(sum, msg, len));
	return report->len;
}
