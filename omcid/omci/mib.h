/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: management information base
 *
 * The managed entity instances with their attribute values and table
 * rows; also the MIB data sync counter.
 */
#ifndef OMCI_MIB_H
#define OMCI_MIB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <libubox/avl.h>
#include <libubox/list.h>

#include "me_class.h"
#include "me_tables.h"

#define MIB_ALARM_BITS		224
#define MIB_ALARM_BYTES		28
#define MIB_ROW_MAX		1024

/**
 * struct mib_row - one row of a table attribute
 * @list: the entry in &mib_inst.rows
 * @len: the length of @data
 * @data: the row in wire byte order
 */
struct mib_row {
	struct list_head list;
	uint16_t len;
	uint8_t data[];
};

/**
 * struct mib_inst - a managed entity instance
 * @node: the entry in &mib.instances, keyed by @key
 * @cls: the class
 * @key: the class value in the upper 16 bits, the instance in the lower
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 * @creator: enum me_creator
 * @alarms: the bitmap of the active alarms, alarm 0 in the MSB of byte 0
 * @alarms_reported: the alarm bitmap the OLT last received, in an alarm
 *                   message or a get all alarms snapshot
 * @arc_deadline: when the alarm-reporting control ends, in ms of
 *                omci_now(); 0 when it is not running, UINT64_MAX when
 *                it never ends
 * @avc_pending: the attributes whose value change the notification queue
 *               could not take, as ME_ATTR_MASK() bits
 * @alarm_pending: the notification queue could not take an alarm message
 * @rows: the rows of each table attribute, index mask number minus 1
 * @blob: the values of the non-table attributes in wire byte order, each
 *        at &me_attr.offset
 */
struct mib_inst {
	struct avl_node node;
	const struct me_class *cls;
	uint32_t key;
	uint16_t class_id;
	uint16_t instance;
	uint8_t creator;
	uint8_t alarms[MIB_ALARM_BYTES];
	uint8_t alarms_reported[MIB_ALARM_BYTES];
	uint64_t arc_deadline;
	uint16_t avc_pending;
	bool alarm_pending;
	struct list_head rows[ME_ATTR_MAX];
	uint8_t blob[];
};

/**
 * struct mib - the management information base
 * @instances: the instances, ordered by class and instance
 * @count: the number of instances
 */
struct mib {
	struct avl_tree instances;
	unsigned int count;
};

#define mib_for_each_inst(mib, inst) \
	list_for_each_entry(inst, &(mib)->instances.list_head, node.list)

#define mib_for_each_inst_safe(mib, inst, tmp) \
	list_for_each_entry_safe(inst, tmp, &(mib)->instances.list_head, \
				 node.list)

void mib_init(struct mib *mib);
void mib_clear(struct mib *mib);
struct mib_inst *mib_inst_find(struct mib *mib, uint16_t class_id,
			       uint16_t instance);
struct mib_inst *mib_inst_create(struct mib *mib, const struct me_class *cls,
				 uint16_t instance, uint8_t creator);
void mib_inst_delete(struct mib *mib, struct mib_inst *inst);

uint8_t *mib_attr_ptr(struct mib_inst *inst, unsigned int attr_num);
uint64_t mib_attr_uint(struct mib_inst *inst, unsigned int attr_num);
int mib_attr_uint_set(struct mib_inst *inst, unsigned int attr_num,
		      uint64_t value);
int mib_attr_set(struct mib_inst *inst, unsigned int attr_num,
		 const void *data);

struct mib_row *mib_row_add(struct mib_inst *inst, unsigned int attr_num,
			    const void *data, size_t len);
void mib_row_del(struct mib_row *row);
struct mib_row *mib_row_find(struct mib_inst *inst, unsigned int attr_num,
			     const void *key, size_t key_len);
void mib_rows_clear(struct mib_inst *inst, unsigned int attr_num);
size_t mib_rows_size(struct mib_inst *inst, unsigned int attr_num);
size_t mib_rows_copy(struct mib_inst *inst, unsigned int attr_num,
		     uint8_t *buf, size_t max);

uint8_t mib_mds_get(struct mib *mib);
void mib_mds_set(struct mib *mib, uint8_t value);
void mib_mds_bump(struct mib *mib);

#endif
