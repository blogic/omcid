// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdlib.h>
#include <string.h>

#include "frame.h"
#include "mib.h"

/**
 * mib_key_cmp - order two instance keys
 * @k1: the first key, a uint32_t
 * @k2: the second key, a uint32_t
 * @ptr: unused
 *
 * Return: less than, equal to or greater than 0 as @k1 sorts before, with
 * or after @k2.
 */
static int mib_key_cmp(const void *k1, const void *k2, void *ptr)
{
	uint32_t left = *(const uint32_t *)k1;
	uint32_t right = *(const uint32_t *)k2;

	if (left < right)
		return -1;
	return left > right;
}

/**
 * mib_key - the AVL key of an instance
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 *
 * Return: the class value in the upper 16 bits, the instance in the lower.
 */
static uint32_t mib_key(uint16_t class_id, uint16_t instance)
{
	return ((uint32_t)class_id << 16) | instance;
}

/**
 * mib_init - prepare an empty MIB
 * @mib: the MIB
 */
void mib_init(struct mib *mib)
{
	avl_init(&mib->instances, mib_key_cmp, false, NULL);
	mib->count = 0;
}

/**
 * mib_clear - delete every instance
 * @mib: the MIB
 */
void mib_clear(struct mib *mib)
{
	struct mib_inst *inst, *tmp;

	mib_for_each_inst_safe(mib, inst, tmp)
		mib_inst_delete(mib, inst);
}

/**
 * mib_inst_find - look up an instance
 * @mib: the MIB
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 *
 * Return: the instance, or NULL.
 */
struct mib_inst *mib_inst_find(struct mib *mib, uint16_t class_id,
			       uint16_t instance)
{
	uint32_t key = mib_key(class_id, instance);
	struct mib_inst *inst;

	return avl_find_element(&mib->instances, &key, inst, node);
}

/**
 * mib_inst_create - create an instance with zeroed attributes
 * @mib: the MIB
 * @cls: the class
 * @instance: the managed entity instance
 * @creator: ME_CREATED_BY_ONU or ME_CREATED_BY_OLT
 *
 * Return: the instance, or NULL when it exists already or memory is short.
 */
struct mib_inst *mib_inst_create(struct mib *mib, const struct me_class *cls,
				 uint16_t instance, uint8_t creator)
{
	struct mib_inst *inst;
	unsigned int i;

	if (mib_inst_find(mib, cls->id, instance))
		return NULL;

	inst = calloc(1, sizeof(*inst) + cls->blob_size);
	if (!inst)
		return NULL;

	inst->cls = cls;
	inst->class_id = cls->id;
	inst->instance = instance;
	inst->creator = creator;
	inst->key = mib_key(cls->id, instance);
	inst->node.key = &inst->key;
	for (i = 0; i < ME_ATTR_MAX; i++)
		INIT_LIST_HEAD(&inst->rows[i]);

	avl_insert(&mib->instances, &inst->node);
	mib->count++;
	return inst;
}

/**
 * mib_inst_delete - remove an instance and free it
 * @mib: the MIB
 * @inst: the instance
 */
void mib_inst_delete(struct mib *mib, struct mib_inst *inst)
{
	unsigned int i;

	for (i = 0; i < ME_ATTR_MAX; i++)
		mib_rows_clear(inst, i + 1);
	avl_delete(&mib->instances, &inst->node);
	mib->count--;
	free(inst);
}

/**
 * attr_value - look up a non-table attribute and its stored value
 * @inst: the instance
 * @attr_num: the attribute mask number
 * @attr: set to the attribute, or NULL for an unknown number
 *
 * Return: a pointer to the value in wire byte order, or NULL for a table
 * attribute or an unknown number.
 */
static uint8_t *attr_value(struct mib_inst *inst, unsigned int attr_num,
			   const struct me_attr **attr)
{
	*attr = me_class_attr(inst->cls, attr_num);
	if (!*attr || ((*attr)->flags & ME_ATTR_TABLE))
		return NULL;
	return inst->blob + (*attr)->offset;
}

/**
 * mib_attr_ptr - the stored value of a non-table attribute
 * @inst: the instance
 * @attr_num: the attribute mask number
 *
 * Return: a pointer to the value in wire byte order, or NULL for a table
 * attribute or an unknown number.
 */
uint8_t *mib_attr_ptr(struct mib_inst *inst, unsigned int attr_num)
{
	const struct me_attr *attr;

	return attr_value(inst, attr_num, &attr);
}

/**
 * mib_attr_uint - read an unsigned attribute of 1, 2, 4 or 8 bytes
 * @inst: the instance
 * @attr_num: the attribute mask number
 *
 * Return: the value, or 0 for a table attribute or another size.
 */
uint64_t mib_attr_uint(struct mib_inst *inst, unsigned int attr_num)
{
	const struct me_attr *attr;
	uint8_t *stored = attr_value(inst, attr_num, &attr);

	if (!stored)
		return 0;
	switch (attr->size) {
	case 1:
		return stored[0];
	case 2:
		return omci_get_u16(stored);
	case 4:
		return omci_get_u32(stored);
	case 8:
		return omci_get_u64(stored);
	default:
		return 0;
	}
}

/**
 * mib_attr_uint_set - write an unsigned attribute of 1, 2, 4 or 8 bytes
 * @inst: the instance
 * @attr_num: the attribute mask number
 * @value: the value
 *
 * Return: 0, or -1 for a table attribute or another size.
 */
int mib_attr_uint_set(struct mib_inst *inst, unsigned int attr_num,
		      uint64_t value)
{
	const struct me_attr *attr;
	uint8_t *stored = attr_value(inst, attr_num, &attr);

	if (!stored)
		return -1;
	switch (attr->size) {
	case 1:
		stored[0] = value;
		return 0;
	case 2:
		omci_set_u16(stored, value);
		return 0;
	case 4:
		omci_set_u32(stored, value);
		return 0;
	case 8:
		omci_set_u64(stored, value);
		return 0;
	default:
		return -1;
	}
}

/**
 * mib_attr_set - copy a value into a non-table attribute
 * @inst: the instance
 * @attr_num: the attribute mask number
 * @data: the value, in wire byte order, of the attribute's size
 *
 * Return: 0, or -1 for a table attribute or an unknown number.
 */
int mib_attr_set(struct mib_inst *inst, unsigned int attr_num,
		 const void *data)
{
	const struct me_attr *attr;
	uint8_t *stored = attr_value(inst, attr_num, &attr);

	if (!stored)
		return -1;
	memcpy(stored, data, attr->size);
	return 0;
}

/**
 * mib_rows_count - the number of rows of a table attribute
 * @inst: the instance
 * @attr_num: the attribute mask number, 1 to 16
 *
 * Return: the row count.
 */
static unsigned int mib_rows_count(struct mib_inst *inst,
				   unsigned int attr_num)
{
	struct mib_row *row;
	unsigned int count = 0;

	list_for_each_entry(row, &inst->rows[attr_num - 1], list)
		count++;
	return count;
}

/**
 * mib_row_add - append a row to a table attribute
 * @inst: the instance
 * @attr_num: the attribute mask number
 * @data: the row
 * @len: the row length
 *
 * Return: the row, or NULL when the attribute is not a table, the table
 * is full or memory is short.
 */
struct mib_row *mib_row_add(struct mib_inst *inst, unsigned int attr_num,
			    const void *data, size_t len)
{
	const struct me_attr *attr = me_class_attr(inst->cls, attr_num);
	struct mib_row *row;

	if (!attr || !(attr->flags & ME_ATTR_TABLE))
		return NULL;
	if (mib_rows_count(inst, attr_num) >= MIB_ROW_MAX)
		return NULL;

	row = malloc(sizeof(*row) + len);
	if (!row)
		return NULL;
	row->len = len;
	memcpy(row->data, data, len);
	list_add_tail(&row->list, &inst->rows[attr_num - 1]);
	return row;
}

/**
 * mib_row_del - remove a row from its table
 * @row: the row
 */
void mib_row_del(struct mib_row *row)
{
	list_del(&row->list);
	free(row);
}

/**
 * mib_row_find - find the row whose leading bytes match a key
 * @inst: the instance
 * @attr_num: the attribute mask number
 * @key: the key bytes
 * @key_len: how many leading bytes form the key
 *
 * Return: the row, or NULL.
 */
struct mib_row *mib_row_find(struct mib_inst *inst, unsigned int attr_num,
			     const void *key, size_t key_len)
{
	struct mib_row *row;

	if (attr_num < 1 || attr_num > ME_ATTR_MAX)
		return NULL;
	list_for_each_entry(row, &inst->rows[attr_num - 1], list) {
		if (row->len >= key_len && !memcmp(row->data, key, key_len))
			return row;
	}
	return NULL;
}

/**
 * mib_rows_clear - delete every row of a table attribute
 * @inst: the instance
 * @attr_num: the attribute mask number
 */
void mib_rows_clear(struct mib_inst *inst, unsigned int attr_num)
{
	struct mib_row *row, *tmp;

	if (attr_num < 1 || attr_num > ME_ATTR_MAX)
		return;
	list_for_each_entry_safe(row, tmp, &inst->rows[attr_num - 1], list)
		mib_row_del(row);
}

/**
 * mib_rows_size - total bytes of a table attribute
 * @inst: the instance
 * @attr_num: the attribute mask number
 *
 * Return: the sum of the row lengths.
 */
size_t mib_rows_size(struct mib_inst *inst, unsigned int attr_num)
{
	struct mib_row *row;
	size_t size = 0;

	if (attr_num < 1 || attr_num > ME_ATTR_MAX)
		return 0;
	list_for_each_entry(row, &inst->rows[attr_num - 1], list)
		size += row->len;
	return size;
}

/**
 * mib_rows_copy - serialize a table attribute, rows back to back
 * @inst: the instance
 * @attr_num: the attribute mask number
 * @buf: the destination
 * @max: its size
 *
 * Return: the bytes written; rows that do not fit are left out.
 */
size_t mib_rows_copy(struct mib_inst *inst, unsigned int attr_num, uint8_t *buf,
		     size_t max)
{
	struct mib_row *row;
	size_t len = 0;

	if (attr_num < 1 || attr_num > ME_ATTR_MAX)
		return 0;
	list_for_each_entry(row, &inst->rows[attr_num - 1], list) {
		if (len + row->len > max)
			break;
		memcpy(buf + len, row->data, row->len);
		len += row->len;
	}
	return len;
}

/**
 * mib_onu_data - the ONU data instance
 * @mib: the MIB
 *
 * Return: ME 2 instance 0, or NULL when it is absent.
 */
static struct mib_inst *mib_onu_data(struct mib *mib)
{
	return mib_inst_find(mib, ME_CLASS_ONU_DATA, 0);
}

/**
 * mib_mds_get - the MIB data sync counter, ONU data attribute 1
 * @mib: the MIB
 *
 * Return: the counter, 0 when the ONU data instance is absent.
 */
uint8_t mib_mds_get(struct mib *mib)
{
	struct mib_inst *inst = mib_onu_data(mib);

	return inst ? inst->blob[0] : 0;
}

/**
 * mib_mds_set - write the MIB data sync counter
 * @mib: the MIB
 * @value: the value
 */
void mib_mds_set(struct mib *mib, uint8_t value)
{
	struct mib_inst *inst = mib_onu_data(mib);

	if (inst)
		inst->blob[0] = value;
}

/**
 * mib_mds_bump - increment the MIB data sync counter, 255 wraps to 1
 * @mib: the MIB
 */
void mib_mds_bump(struct mib *mib)
{
	uint8_t value = mib_mds_get(mib);

	mib_mds_set(mib, value == 255 ? 1 : value + 1);
}
