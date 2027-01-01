// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdbool.h>
#include <string.h>

#include <libubox/utils.h>

#include "frame.h"
#include "tables.h"

#define ROW_CTRL_SET		0xc000
#define ROW_CTRL_WRITE		0x4000
#define ROW_CTRL_DELETE		0x8000
#define ROW_CTRL_CLEAR		0xc000
#define ROW_CTRL_PART		0x3800
#define ROW_CTRL_PART_1		0x0800
#define ROW_CTRL_PART_2		0x1000
#define ROW_CTRL_TEST		0x0400
#define ROW_CTRL_KEY		0x03ff
#define ROW_CTRL_ID		(ROW_CTRL_PART | ROW_CTRL_KEY)

#define ACL_ROW_SIZE		24
#define ACL_LEAD_ZERO		10
#define ACL_IPV4_FIRST		0xe0000000
#define ACL_IPV4_LAST		0xefffffff
#define ACL_IPV6_LEAD		0xff

#define KEY_ROW_KEY		1
#define KEY_ROW_OP		0
#define KEY_OP_MASK		0x03
#define KEY_OP_WRITE		0x00
#define KEY_OP_DELETE		0x01
#define KEY_OP_CLEAR		0x02

/**
 * enum table_kind - the row conventions of the table attributes
 * @TABLE_KEYED: the first bytes of a row are its key; a row whose other
 *               bytes all hold the delete fill deletes the row with its
 *               key
 * @TABLE_CONTROLLED: the first two bytes of a row are a row control
 *                    field: two bits select write, delete or clear; the
 *                    low bits are the key
 * @TABLE_OP_BYTE: some bits of one byte of a row select write, delete or
 *                 clear; another byte is the key
 * @TABLE_ROW_NUMBER: the first byte of a row is its key; a row number of
 *                    0 clears the table
 */
enum table_kind {
	TABLE_KEYED,
	TABLE_CONTROLLED,
	TABLE_OP_BYTE,
	TABLE_ROW_NUMBER,
};

/**
 * struct table_rule - the row convention of one table attribute
 * @class_id: the managed entity class
 * @attr_num: the attribute mask number
 * @kind: enum table_kind
 * @key_len: TABLE_KEYED: the number of key bytes
 * @delete_fill: TABLE_KEYED: the byte that fills the rest of a row that
 *               deletes
 * @keep: TABLE_CONTROLLED: the bits of the row control field that the
 *        stored row keeps; those of ROW_CTRL_ID among them form its key
 * @part_max: TABLE_CONTROLLED: the highest row part that a row can have,
 *            in the bits of ROW_CTRL_PART; 0 for a table without row parts
 * @ranges: TABLE_CONTROLLED: the rows are those of an access control list,
 *          whose group address ranges must not overlap
 * @key_at: TABLE_OP_BYTE: the offset of the key byte
 * @op_at: TABLE_OP_BYTE: the offset of the operation byte
 * @op_mask: TABLE_OP_BYTE: the operation bits of that byte
 * @op_write: TABLE_OP_BYTE: the operation that writes a row
 * @op_delete: TABLE_OP_BYTE: the operation that deletes a row
 * @op_clear: TABLE_OP_BYTE: the operation that clears the table
 * @rows_max: TABLE_KEYED and TABLE_OP_BYTE: the most rows the table holds,
 *            predefined rows included; 0 for no limit of its own
 */
struct table_rule {
	uint16_t class_id;
	uint8_t attr_num;
	uint8_t kind;
	uint8_t key_len;
	uint8_t delete_fill;
	uint16_t keep;
	uint8_t key_at;
	uint8_t op_at;
	uint8_t op_mask;
	uint8_t op_write;
	uint8_t op_delete;
	uint8_t op_clear;
	uint16_t rows_max;
	uint16_t part_max;
	bool ranges;
};

static const struct table_rule table_rules[] = {
	{
		.class_id = ME_CLASS_EVTOCD,
		.attr_num = EVTOCD_ATTR_ROWS,
		.kind = TABLE_KEYED,
		.key_len = EVTOCD_ROW_KEY,
		.delete_fill = 0xff,
		.rows_max = EVTOCD_ROWS_MAX,
	},
	{
		.class_id = ME_CLASS_MCAST_GEM_IWTP,
		.attr_num = MCAST_IWTP_ATTR_IPV4,
		.kind = TABLE_KEYED,
		.key_len = MCAST_IWTP_ROW_KEY,
		.rows_max = MCAST_IWTP_ROWS_MAX,
	},
	{
		.class_id = ME_CLASS_MCAST_GEM_IWTP,
		.attr_num = MCAST_IWTP_ATTR_IPV6,
		.kind = TABLE_KEYED,
		.key_len = MCAST_IWTP_ROW_KEY,
		.rows_max = MCAST_IWTP_ROWS_MAX,
	},
	{
		.class_id = ME_CLASS_MCAST_OPS,
		.attr_num = 7,
		.kind = TABLE_CONTROLLED,
		.keep = ROW_CTRL_PART | ROW_CTRL_TEST | ROW_CTRL_KEY,
		.part_max = ROW_CTRL_PART_2,
		.ranges = true,
	},
	{
		.class_id = ME_CLASS_MCAST_OPS,
		.attr_num = 8,
		.kind = TABLE_CONTROLLED,
		.keep = ROW_CTRL_PART | ROW_CTRL_TEST | ROW_CTRL_KEY,
		.part_max = ROW_CTRL_PART_2,
		.ranges = true,
	},
	{ ME_CLASS_MCAST_SUBSCR_CFG, 6, TABLE_CONTROLLED, 0, 0, ROW_CTRL_KEY },
	{
		.class_id = ME_CLASS_MCAST_SUBSCR_CFG,
		.attr_num = 7,
		.kind = TABLE_CONTROLLED,
		.keep = ROW_CTRL_PART | ROW_CTRL_KEY,
		.part_max = ROW_CTRL_PART_1,
	},
	{
		.class_id = ME_CLASS_PORT_FILTER_TABLE,
		.attr_num = 1,
		.kind = TABLE_OP_BYTE,
		.key_at = FILTER_ROW_KEY,
		.op_at = FILTER_ROW_OP,
		.op_mask = FILTER_OP_MASK,
		.op_write = FILTER_OP_WRITE,
		.op_delete = FILTER_OP_DELETE,
		.op_clear = FILTER_OP_CLEAR,
		.rows_max = FILTER_ROWS_MAX,
	},
	{ ME_CLASS_ENHANCED_SECURITY, 2, TABLE_ROW_NUMBER },
	{ ME_CLASS_ENHANCED_SECURITY, 7, TABLE_ROW_NUMBER },
	{
		.class_id = ME_CLASS_ENHANCED_SECURITY,
		.attr_num = 11,
		.kind = TABLE_OP_BYTE,
		.key_at = KEY_ROW_KEY,
		.op_at = KEY_ROW_OP,
		.op_mask = KEY_OP_MASK,
		.op_write = KEY_OP_WRITE,
		.op_delete = KEY_OP_DELETE,
		.op_clear = KEY_OP_CLEAR,
	},
};

static const uint8_t evtocd_defaults[][EVTOCD_ROW_SIZE] = {
	{ 0xf8, 0, 0, 0, 0xf8, 0, 0, 0, 0, 0x0f, 0, 0, 0, 0x0f, 0, 0 },
	{ 0xf8, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x0f, 0, 0, 0, 0x0f, 0, 0 },
	{ 0xe8, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x0f, 0, 0, 0, 0x0f, 0, 0 },
};

/**
 * struct attr_default - a value the ONU gives an attribute on create
 * @class_id: the managed entity class
 * @attr_num: the attribute mask number, not set-by-create
 * @value: the value
 */
struct attr_default {
	uint16_t class_id;
	uint8_t attr_num;
	uint64_t value;
};

static const struct attr_default attr_defaults[] = {
	{ ME_CLASS_EVTOCD, EVTOCD_ATTR_MAX_SIZE, EVTOCD_ROWS_MAX },
	{ ME_CLASS_MCAST_OPS, MCAST_OPS_ATTR_LAST_MEMBER,
	  MCAST_OPS_LAST_MEMBER_DEFAULT },
};

/**
 * rule_find - the row convention of a table attribute
 * @class_id: the managed entity class
 * @attr_num: the attribute mask number
 *
 * Return: the rule, or NULL when the attribute has no convention.
 */
static const struct table_rule *rule_find(uint16_t class_id,
					  unsigned int attr_num)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(table_rules); i++)
		if (table_rules[i].class_id == class_id &&
		    table_rules[i].attr_num == attr_num)
			return &table_rules[i];
	return NULL;
}

/**
 * bytes_all - whether every byte of a buffer holds one value
 * @bytes: the buffer
 * @len: its length
 * @value: the value
 *
 * Return: true when all @len bytes equal @value; true for an empty buffer.
 */
static bool bytes_all(const uint8_t *bytes, size_t len, uint8_t value)
{
	while (len--)
		if (*bytes++ != value)
			return false;
	return true;
}

/**
 * row_store - write a row over an existing one or add it
 * @inst: the instance
 * @attr: the table attribute
 * @existing: the row with the same key, or NULL
 * @row: the row, attr->size bytes
 *
 * Return: the stored row, or NULL when there is no memory for it.
 */
static struct mib_row *row_store(struct mib_inst *inst,
				 const struct me_attr *attr,
				 struct mib_row *existing, const uint8_t *row)
{
	if (!existing)
		return mib_row_add(inst, attr->n, row, attr->size);
	memcpy(existing->data, row, attr->size);
	return existing;
}

static bool rows_full(struct mib_inst *inst, const struct table_rule *rule,
		      const struct me_attr *attr)
{
	return rule->rows_max &&
	       mib_rows_size(inst, attr->n) / attr->size >= rule->rows_max;
}

static bool keyed_deletes(const struct table_rule *rule,
			  const struct me_attr *attr, const uint8_t *row)
{
	return bytes_all(row + rule->key_len, attr->size - rule->key_len,
			 rule->delete_fill);
}

/**
 * keyed_set - apply a row keyed on its first bytes
 * @inst: the instance
 * @rule: the rule of the attribute
 * @attr: the table attribute
 * @row: the row as received
 *
 * A new row beyond the rows_max of @rule is refused; a row that replaces
 * or deletes one with its key is not.
 *
 * Return: 0 when applied, -1 for a new row of a full table or when there
 * is no memory for the row.
 */
static int keyed_set(struct mib_inst *inst, const struct table_rule *rule,
		     const struct me_attr *attr, const uint8_t *row)
{
	struct mib_row *existing = mib_row_find(inst, attr->n, row,
						rule->key_len);

	if (keyed_deletes(rule, attr, row)) {
		if (existing)
			mib_row_del(existing);
		return 0;
	}
	if (!existing && rows_full(inst, rule, attr))
		return -1;
	return row_store(inst, attr, existing, row) ? 0 : -1;
}

/**
 * row_at_find - the row whose key byte holds a value
 * @inst: the instance
 * @attr_num: the table attribute
 * @at: the offset of the key byte in the row
 * @key: the value
 *
 * Return: the row, or NULL when no row has the key.
 */
static struct mib_row *row_at_find(struct mib_inst *inst,
				   unsigned int attr_num, unsigned int at,
				   uint8_t key)
{
	struct mib_row *row;

	list_for_each_entry(row, &inst->rows[attr_num - 1], list)
		if (row->len > at && row->data[at] == key)
			return row;
	return NULL;
}

/**
 * row_number_set - apply a row keyed on its first byte, where 0 clears
 * @inst: the instance
 * @attr: the table attribute
 * @row: the row as received
 *
 * Return: 0 when applied, -1 when there is no memory for the row.
 */
static int row_number_set(struct mib_inst *inst, const struct me_attr *attr,
			  const uint8_t *row)
{
	struct mib_row *existing;

	if (!row[0]) {
		mib_rows_clear(inst, attr->n);
		return 0;
	}
	existing = row_at_find(inst, attr->n, 0, row[0]);
	return row_store(inst, attr, existing, row) ? 0 : -1;
}

/**
 * op_byte_set - apply a row that carries its operation in some bits
 * @inst: the instance
 * @rule: the rule of the attribute: the offsets of the key byte and of the
 *        operation bits; the values that write, delete or clear
 * @attr: the table attribute
 * @row: the row as received
 *
 * A written row is stored with its operation bits at 0. A new row beyond
 * the rows_max of @rule is refused; a row that replaces one with its key is
 * not.
 *
 * Return: 0 when applied, -1 for an operation the rule does not name, for a
 * new row of a full table or when there is no memory for the row.
 */
static int op_byte_set(struct mib_inst *inst, const struct table_rule *rule,
		       const struct me_attr *attr, const uint8_t *row)
{
	uint8_t op = row[rule->op_at] & rule->op_mask;
	struct mib_row *existing;

	if (op == rule->op_clear) {
		mib_rows_clear(inst, attr->n);
		return 0;
	}
	existing = row_at_find(inst, attr->n, rule->key_at,
			       row[rule->key_at]);
	if (op == rule->op_delete) {
		if (existing)
			mib_row_del(existing);
		return 0;
	}
	if (op != rule->op_write)
		return -1;
	if (!existing && rows_full(inst, rule, attr))
		return -1;
	existing = row_store(inst, attr, existing, row);
	if (!existing)
		return -1;
	existing->data[rule->op_at] &= ~rule->op_mask;
	return 0;
}

static struct mib_row *controlled_find(struct mib_inst *inst,
				       unsigned int attr_num, uint16_t id)
{
	struct mib_row *row;

	list_for_each_entry(row, &inst->rows[attr_num - 1], list)
		if (row->len >= 2 &&
		    (omci_get_u16(row->data) & ROW_CTRL_ID) == id)
			return row;
	return NULL;
}

/**
 * controlled_delete - delete the rows of a row control key
 * @inst: the instance
 * @attr_num: the table attribute
 * @key: the key bits of the row control field
 *
 * Every row whose row control field holds @key is deleted, whatever its
 * other bits.
 */
static void controlled_delete(struct mib_inst *inst, unsigned int attr_num,
			      uint16_t key)
{
	struct mib_row *row, *tmp;

	list_for_each_entry_safe(row, tmp, &inst->rows[attr_num - 1], list)
		if (row->len >= 2 &&
		    (omci_get_u16(row->data) & ROW_CTRL_KEY) == key)
			mib_row_del(row);
}

static bool acl_lead_read(uint8_t *lead, const uint8_t *part)
{
	memset(lead, 0, ACL_LEAD_SIZE);
	if (!part)
		return true;
	part += 2;
	if (bytes_all(part, ACL_LEAD_ZERO, 0) &&
	    (bytes_all(part + ACL_LEAD_ZERO, 2, 0) ||
	     bytes_all(part + ACL_LEAD_ZERO, 2, 0xff)))
		return true;
	memcpy(lead, part, ACL_LEAD_SIZE);
	return false;
}

static const uint8_t *acl_part(struct mib_inst *inst, unsigned int attr_num,
			       uint16_t id, const uint8_t *written)
{
	struct mib_row *row;

	if (written && (omci_get_u16(written) & ROW_CTRL_ID) == id)
		return written;
	row = controlled_find(inst, attr_num, id);
	return row ? row->data : NULL;
}

static void acl_range_read(struct mib_inst *inst, unsigned int attr_num,
			   uint16_t key, const uint8_t *written,
			   struct acl_range *range)
{
	const uint8_t *row = acl_part(inst, attr_num, key, written);
	bool ipv4;

	memset(range, 0, sizeof(*range));
	if (!row)
		return;
	range->gem_port = omci_get_u16(row + 2);
	range->vlan = omci_get_u16(row + 4);
	acl_lead_read(range->source, acl_part(inst, attr_num,
					      key | ROW_CTRL_PART_1, written));
	memcpy(range->source + ACL_LEAD_SIZE, row + 6, 4);
	range->source_any = bytes_all(range->source, sizeof(range->source), 0);
	range->first = omci_get_u32(row + 10);
	range->last = omci_get_u32(row + 14);
	ipv4 = acl_lead_read(range->lead, acl_part(inst, attr_num,
						   key | ROW_CTRL_PART_2,
						   written));
	if (ipv4)
		range->valid = range->first >= ACL_IPV4_FIRST &&
			       range->last <= ACL_IPV4_LAST;
	else
		range->valid = range->lead[0] == ACL_IPV6_LEAD;
	range->valid &= range->first <= range->last;
}

/**
 * omci_acl_ranges_read - the downstream flows of an access control list
 * @inst: the multicast operations profile
 * @attr_num: the access control list table
 * @ranges: the flows, written
 * @max: the size of @ranges
 *
 * A row that holds no range of group addresses does not count.
 *
 * Return: the number of flows of the list, which can be more than @max.
 */
unsigned int omci_acl_ranges_read(struct mib_inst *inst, unsigned int attr_num,
				  struct acl_range *ranges, unsigned int max)
{
	unsigned int count = 0;
	struct acl_range range;
	struct mib_row *row;

	list_for_each_entry(row, &inst->rows[attr_num - 1], list) {
		uint16_t id = omci_get_u16(row->data) & ROW_CTRL_ID;

		if (id & ROW_CTRL_PART)
			continue;
		acl_range_read(inst, attr_num, id, NULL, &range);
		if (!range.valid)
			continue;
		if (count < max)
			ranges[count] = range;
		count++;
	}
	return count;
}

static bool acl_vlans_meet(uint16_t one, uint16_t other)
{
	if (one == other || one == ACL_VLAN_ANY || other == ACL_VLAN_ANY)
		return true;
	if (one == ACL_VLAN_TAGGED)
		return other != ACL_VLAN_UNTAGGED;
	return other == ACL_VLAN_TAGGED && one != ACL_VLAN_UNTAGGED;
}

static bool acl_ranges_overlap(const struct acl_range *one,
			       const struct acl_range *other)
{
	return one->valid && other->valid && one->gem_port == other->gem_port &&
	       acl_vlans_meet(one->vlan, other->vlan) &&
	       (one->source_any || other->source_any ||
		!memcmp(one->source, other->source, sizeof(one->source))) &&
	       !memcmp(one->lead, other->lead, sizeof(one->lead)) &&
	       one->first <= other->last && other->first <= one->last;
}

static bool acl_row_replaced(uint16_t key, const uint8_t *later,
			     size_t later_len)
{
	size_t at;

	for (at = 0; at + ACL_ROW_SIZE <= later_len; at += ACL_ROW_SIZE) {
		uint16_t ctrl = omci_get_u16(later + at);

		if ((ctrl & ROW_CTRL_SET) == ROW_CTRL_CLEAR)
			return true;
		if (ctrl & ROW_CTRL_SET && (ctrl & ROW_CTRL_KEY) == key)
			return true;
	}
	return false;
}

static bool acl_row_apart(const struct acl_range *range, const uint8_t *row)
{
	return omci_get_u16(row + 2) != range->gem_port ||
	       !acl_vlans_meet(omci_get_u16(row + 4), range->vlan) ||
	       omci_get_u32(row + 10) > range->last ||
	       omci_get_u32(row + 14) < range->first;
}

static bool acl_write_overlaps(struct mib_inst *inst,
			       const struct me_attr *attr,
			       const uint8_t *written, const uint8_t *later,
			       size_t later_len)
{
	uint16_t key = omci_get_u16(written) & ROW_CTRL_KEY;
	struct acl_range range, other;
	struct mib_row *row;

	acl_range_read(inst, attr->n, key, written, &range);
	if (!range.valid)
		return false;
	list_for_each_entry(row, &inst->rows[attr->n - 1], list) {
		uint16_t id = omci_get_u16(row->data) & ROW_CTRL_ID;

		if (id & ROW_CTRL_PART || id == key ||
		    acl_row_apart(&range, row->data) ||
		    acl_row_replaced(id, later, later_len))
			continue;
		acl_range_read(inst, attr->n, id, written, &other);
		if (acl_ranges_overlap(&range, &other))
			return true;
	}
	return false;
}

/**
 * controlled_set - apply a row that starts with a row control field
 * @inst: the instance
 * @rule: the rule of the attribute
 * @attr: the table attribute
 * @row: the row as received
 * @later: the rows of the same command that follow
 * @later_len: their length
 *
 * A written row is stored with the bits of the row control field that
 * @rule keeps; the other bits are 0.
 *
 * Return: 0 when applied, -1 for an operation that does not exist, a write
 * of a row part above the highest of @rule, a write that makes two ranges
 * of an access control list overlap, a row shorter than the field, or no
 * memory for the row.
 */
static int controlled_set(struct mib_inst *inst,
			  const struct table_rule *rule,
			  const struct me_attr *attr, const uint8_t *row,
			  const uint8_t *later, size_t later_len)
{
	uint16_t ctrl = omci_get_u16(row);
	struct mib_row *existing;

	if (attr->size < 2)
		return -1;
	switch (ctrl & ROW_CTRL_SET) {
	case ROW_CTRL_WRITE:
		break;
	case ROW_CTRL_DELETE:
		controlled_delete(inst, attr->n, ctrl & ROW_CTRL_KEY);
		return 0;
	case ROW_CTRL_CLEAR:
		mib_rows_clear(inst, attr->n);
		return 0;
	default:
		return -1;
	}
	if ((ctrl & ROW_CTRL_PART) > rule->part_max)
		return -1;
	if (rule->ranges && attr->size == ACL_ROW_SIZE &&
	    acl_write_overlaps(inst, attr, row, later, later_len))
		return -1;

	ctrl &= rule->keep;
	existing = controlled_find(inst, attr->n, ctrl & ROW_CTRL_ID);
	existing = row_store(inst, attr, existing, row);
	if (!existing)
		return -1;
	omci_set_u16(existing->data, ctrl);
	return 0;
}

/**
 * omci_table_row_set - apply one row of a set to a table with a convention
 * @inst: the instance
 * @attr: the table attribute
 * @row: the row as received, attr->size bytes
 * @later: the rows of the same command that follow, or NULL
 * @later_len: their length
 *
 * Return: 0 when applied, -1 when refused, 1 when the attribute has no
 * convention and the caller writes the row keyed on its whole length.
 */
int omci_table_row_set(struct mib_inst *inst, const struct me_attr *attr,
		       const uint8_t *row, const uint8_t *later,
		       size_t later_len)
{
	const struct table_rule *rule = rule_find(inst->class_id, attr->n);

	if (!rule)
		return 1;
	switch (rule->kind) {
	case TABLE_KEYED:
		return attr->size > rule->key_len ?
		       keyed_set(inst, rule, attr, row) : -1;
	case TABLE_OP_BYTE:
		if (attr->size <= rule->key_at || attr->size <= rule->op_at)
			return -1;
		return op_byte_set(inst, rule, attr, row);
	case TABLE_ROW_NUMBER:
		return row_number_set(inst, attr, row);
	default:
		return controlled_set(inst, rule, attr, row, later, later_len);
	}
}

/**
 * omci_table_row_deletes - whether a row of a keyed table deletes a row
 * @class_id: the managed entity class
 * @attr: the table attribute
 * @row: the row as received, attr->size bytes
 *
 * Return: true when it does, false when it writes one or when the rows of
 * the attribute are not keyed on their first bytes.
 */
bool omci_table_row_deletes(uint16_t class_id, const struct me_attr *attr,
			    const uint8_t *row)
{
	const struct table_rule *rule = rule_find(class_id, attr->n);

	return rule && rule->kind == TABLE_KEYED &&
	       attr->size > rule->key_len && keyed_deletes(rule, attr, row);
}

/**
 * omci_table_defaults - install the rows and values a class predefines on
 *			 create
 * @inst: the new instance
 *
 * An attribute of attr_defaults[] that the OLT does not set by create
 * gets its value there. The extended VLAN tagging operation reports the
 * capacity of its table, EVTOCD_ROWS_MAX rows, in attribute 2; the last
 * member query interval of the multicast operations profile starts at the
 * default of clause 9.3.27, 1 second. The table of the tagging operation
 * starts with the three default rules of ITU-T G.988 clause 9.3.13:
 * untagged, single-tagged and double-tagged frames forwarded unmodified.
 */
void omci_table_defaults(struct mib_inst *inst)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(attr_defaults); i++) {
		if (attr_defaults[i].class_id == inst->class_id)
			mib_attr_uint_set(inst, attr_defaults[i].attr_num,
					  attr_defaults[i].value);
	}
	if (inst->class_id != ME_CLASS_EVTOCD)
		return;
	for (i = 0; i < ARRAY_SIZE(evtocd_defaults); i++)
		mib_row_add(inst, EVTOCD_ATTR_ROWS, evtocd_defaults[i],
			    EVTOCD_ROW_SIZE);
}

/**
 * omci_evtocd_row_default - classify a row of the tagging operation table
 * @row: the 16 bytes
 *
 * Return: EVTOCD_ROW_RULE for an OLT rule; EVTOCD_ROW_DEFAULT for one of
 * the three default rules with a treatment the OLT changed;
 * EVTOCD_ROW_DEFAULT_PASS for a default rule that still forwards
 * unmodified.
 */
enum evtocd_row omci_evtocd_row_default(const uint8_t *row)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(evtocd_defaults); i++) {
		if (memcmp(row, evtocd_defaults[i], EVTOCD_ROW_KEY))
			continue;
		if (!memcmp(row, evtocd_defaults[i], EVTOCD_ROW_SIZE))
			return EVTOCD_ROW_DEFAULT_PASS;
		return EVTOCD_ROW_DEFAULT;
	}
	return EVTOCD_ROW_RULE;
}
