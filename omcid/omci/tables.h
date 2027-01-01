/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: table attribute conventions
 *
 * The row conventions of the table attributes: which bytes key a row;
 * which content deletes it; which rows a class predefines.
 */
#ifndef OMCI_TABLES_H
#define OMCI_TABLES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mib.h"

#define EVTOCD_ROW_SIZE		16
#define EVTOCD_ROW_KEY		8
#define EVTOCD_ATTR_MAX_SIZE	2
#define EVTOCD_ATTR_ROWS	6
#define EVTOCD_ROWS_MAX		32

#define MCAST_IWTP_CTP		1
#define MCAST_IWTP_ATTR_IPV4	9
#define MCAST_IWTP_ATTR_IPV6	10
#define MCAST_IWTP_ROWS_MAX	16
#define MCAST_IWTP_ROW_KEY	4
#define MCAST_IWTP_ROW_FIRST	4
#define MCAST_IWTP_ROW_LAST	8

#define MCAST_OPS_ATTR_LAST_MEMBER	14
#define MCAST_OPS_LAST_MEMBER_DEFAULT	10

#define ACL_LEAD_SIZE		12
#define ACL_VLAN_UNTAGGED	0
#define ACL_VLAN_TAGGED		4097
#define ACL_VLAN_ANY		0xffff

#define FILTER_ROW_KEY		0
#define FILTER_ROW_OP		1
#define FILTER_OP_MASK		0xc0
#define FILTER_OP_WRITE		0x40
#define FILTER_OP_DELETE	0x00
#define FILTER_OP_CLEAR		0x80
#define FILTER_ROWS_MAX		17

/**
 * enum evtocd_row - the kinds of row of the extended VLAN tagging table
 * @EVTOCD_ROW_RULE: a rule of the OLT
 * @EVTOCD_ROW_DEFAULT: a default rule whose treatment the OLT changed
 * @EVTOCD_ROW_DEFAULT_PASS: a default rule that still forwards unmodified
 */
enum evtocd_row {
	EVTOCD_ROW_RULE,
	EVTOCD_ROW_DEFAULT,
	EVTOCD_ROW_DEFAULT_PASS,
};

/**
 * struct acl_range - the downstream flow that an access control list row
 *		      names
 * @valid: whether the row holds a range of group addresses
 * @source_any: whether the row ignores the source address
 * @gem_port: the GEM port-ID
 * @vlan: the VLAN ID (ANI)
 * @source: the source address, without the ::ffff:0:0 prefix of an IPv4
 *	    address
 * @lead: the leading bytes of the group addresses, 0 for IPv4
 * @first: the last four bytes of the first group address
 * @last: the last four bytes of the last group address
 */
struct acl_range {
	bool valid;
	bool source_any;
	uint16_t gem_port;
	uint16_t vlan;
	uint8_t source[ACL_LEAD_SIZE + 4];
	uint8_t lead[ACL_LEAD_SIZE];
	uint32_t first;
	uint32_t last;
};

unsigned int omci_acl_ranges_read(struct mib_inst *inst, unsigned int attr_num,
				  struct acl_range *ranges, unsigned int max);
int omci_table_row_set(struct mib_inst *inst, const struct me_attr *attr,
		       const uint8_t *row, const uint8_t *later,
		       size_t later_len);
bool omci_table_row_deletes(uint16_t class_id, const struct me_attr *attr,
			    const uint8_t *row);
void omci_table_defaults(struct mib_inst *inst);
enum evtocd_row omci_evtocd_row_default(const uint8_t *row);

#endif
