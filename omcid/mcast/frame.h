/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: IGMP and MLD frames
 *
 * From the bytes of a frame to the groups it names: IGMPv1 to v3 (RFC 2236,
 * RFC 3376), MLDv1 and v2 (RFC 2710, RFC 3810). A subscriber writes these
 * bytes, so every field is checked against the length. Nothing here
 * touches the system.
 */
#ifndef OMCID_MCAST_FRAME_H
#define OMCID_MCAST_FRAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MCAST_IP_LEN		16
#define MCAST_SOURCES_MAX	32
#define MCAST_QUERY_MAX		94
#define MCAST_FRAME_MAX		2048

/**
 * enum mcast_kind - what a frame is
 * @MCAST_KIND_QUERY: a query
 * @MCAST_KIND_REPORT: a report, a leave or a done
 */
enum mcast_kind {
	MCAST_KIND_QUERY,
	MCAST_KIND_REPORT,
};

/**
 * enum mcast_record_type - what a group record tells
 * @MCAST_RECORD_IS_IN: the host listens to the sources of the record only
 * @MCAST_RECORD_IS_EX: the host listens to every source but those
 * @MCAST_RECORD_TO_IN: the host changed to listen to the sources only
 * @MCAST_RECORD_TO_EX: the host changed to listen to every source but those
 * @MCAST_RECORD_ALLOW: the host listens to the sources too
 * @MCAST_RECORD_BLOCK: the host no longer listens to the sources
 *
 * The values are those of RFC 3376 clause 4.2.12 and RFC 3810 clause 5.2.12.
 * A report of the older versions reads as MCAST_RECORD_IS_EX and a leave as
 * MCAST_RECORD_TO_IN, both without a source.
 */
enum mcast_record_type {
	MCAST_RECORD_IS_IN = 1,
	MCAST_RECORD_IS_EX,
	MCAST_RECORD_TO_IN,
	MCAST_RECORD_TO_EX,
	MCAST_RECORD_ALLOW,
	MCAST_RECORD_BLOCK,
};

/**
 * struct mcast_frame - an IGMP or MLD frame
 * @kind: enum mcast_kind
 * @family: enum mcast_family
 * @vid: the VLAN ID of the outer tag, or MCAST_VID_UNTAGGED
 * @client: the source address, an IPv4 address in the first four bytes
 * @qrv: the robustness value of a query, 0 when it has none
 * @listed: whether the records are those of an IGMPv3 or MLDv2 report
 * @ip: the IP header
 * @msg: the IGMP or MLD message
 * @at: the bytes of the next record
 * @left: the length from @at to the end of the message
 * @records: the number of records from @at on
 */
struct mcast_frame {
	uint8_t kind;
	uint8_t family;
	uint16_t vid;
	uint8_t client[MCAST_IP_LEN];
	uint8_t qrv;
	bool listed;
	const uint8_t *ip;
	const uint8_t *msg;
	const uint8_t *at;
	size_t left;
	unsigned int records;
};

/**
 * struct mcast_record - what a report tells about one group
 * @type: enum mcast_record_type
 * @group: the group address, an IPv4 address in the first four bytes
 * @n_sources: the number of addresses at @sources
 * @sources: the source addresses, of 4 or 16 bytes each
 * @data: the record in an IGMPv3 or MLDv2 report, NULL in another one
 * @size: its length
 */
struct mcast_record {
	uint8_t type;
	uint8_t group[MCAST_IP_LEN];
	unsigned int n_sources;
	const uint8_t *sources;
	const uint8_t *data;
	size_t size;
};

/**
 * struct mcast_report - a report with some of the records of another one
 * @data: the frame
 * @ip: the offset of the IP header
 * @msg: the offset of the message
 * @len: the length of the frame
 * @records: the number of records
 */
struct mcast_report {
	uint8_t data[MCAST_FRAME_MAX];
	size_t ip;
	size_t msg;
	size_t len;
	unsigned int records;
};

unsigned int mcast_ip_len(uint8_t family);
bool mcast_frame_parse(const uint8_t *data, size_t len,
		       struct mcast_frame *frame);
size_t mcast_query_write(uint8_t *data, uint8_t family, uint16_t vid,
			 const uint8_t *mac, unsigned int response_ds);
bool mcast_record_next(struct mcast_frame *frame, struct mcast_record *record);
void mcast_report_begin(struct mcast_report *report, const uint8_t *data,
			size_t len, const struct mcast_frame *frame);
void mcast_report_add(struct mcast_report *report,
		      const struct mcast_record *record);
size_t mcast_report_end(struct mcast_report *report);

#endif
