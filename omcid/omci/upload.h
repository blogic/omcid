/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: latched copies
 *
 * The latched copies the OLT retrieves in pieces: the MIB upload
 * snapshot, the get all alarms snapshot and the table latches behind get
 * next.
 */
#ifndef OMCI_UPLOAD_H
#define OMCI_UPLOAD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "frame.h"
#include "mib.h"

#define OMCI_LATCH_MAX			8
#define OMCI_LATCH_TIMEOUT_MS		60000
#define OMCI_SNAPSHOT_TIMEOUT_MS	60000
#define OMCI_UPLOAD_VALUES_BASELINE	26
#define OMCI_GET_NEXT_BASELINE		29
#define OMCI_UPLOAD_RECORD_HEADER	8

struct omci;

/**
 * struct omci_latch - a table attribute latched for get next
 * @data: the rows back to back
 * @expiry: when the latch expires, in ms of omci_now()
 * @len: the length of @data
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 * @attr_num: the attribute mask number
 * @valid: the slot holds a latch
 */
struct omci_latch {
	uint8_t *data;
	uint64_t expiry;
	uint32_t len;
	uint16_t class_id;
	uint16_t instance;
	uint8_t attr_num;
	bool valid;
};

/**
 * struct upload_inst - the uploaded attributes of one instance
 * @cls: the class
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 * @mask: the attributes in @values, as ME_ATTR_MASK() bits
 * @len: the length of @values
 * @values: the attribute values back to back, in mask number order
 */
struct upload_inst {
	const struct me_class *cls;
	uint16_t class_id;
	uint16_t instance;
	uint16_t mask;
	uint16_t len;
	uint8_t values[];
};

/**
 * struct upload_segment - the contents of one baseline MIB upload next
 * @inst: the instance copy
 * @mask: the attributes of the segment, as ME_ATTR_MASK() bits
 * @offset: the offset of the first of them in &upload_inst.values
 * @len: their length
 */
struct upload_segment {
	const struct upload_inst *inst;
	uint16_t mask;
	uint16_t offset;
	uint16_t len;
};

/**
 * struct omci_upload - the MIB upload snapshot
 * @insts: the instance copies, @n_insts of them
 * @segments: the baseline segments, @n_segments of them; NULL for an
 *            extended upload
 * @groups: the extended responses, @n_groups of them: the index in
 *          @insts of the first instance each carries; NULL for a baseline
 *          upload
 * @n_insts: the number of instance copies
 * @n_segments: the number of baseline segments
 * @n_groups: the number of extended responses
 * @expiry: when the snapshot expires, in ms of omci_now()
 * @valid: a snapshot is latched
 * @extended: the snapshot is laid out for the extended message set
 */
struct omci_upload {
	struct upload_inst **insts;
	struct upload_segment *segments;
	unsigned int *groups;
	unsigned int n_insts;
	unsigned int n_segments;
	unsigned int n_groups;
	uint64_t expiry;
	bool valid;
	bool extended;
};

/**
 * struct alarm_entry - one instance of the get all alarms snapshot
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 * @bitmap: its alarm bitmap
 */
struct alarm_entry {
	uint16_t class_id;
	uint16_t instance;
	uint8_t bitmap[MIB_ALARM_BYTES];
};

/**
 * struct omci_alarm_snapshot - the get all alarms snapshot
 * @entries: the instances with an active alarm, @count of them
 * @count: the number of entries
 * @expiry: when the snapshot expires, in ms of omci_now()
 * @valid: a snapshot is latched
 */
struct omci_alarm_snapshot {
	struct alarm_entry *entries;
	unsigned int count;
	uint64_t expiry;
	bool valid;
};

int upload_build(struct omci *omci, bool extended);
int upload_next(struct omci *omci, unsigned int seq, bool extended,
		struct omci_msg *msg);
void upload_free(struct omci *omci);

int alarms_build(struct omci *omci, bool include_arc);
int alarms_next(struct omci *omci, unsigned int seq, struct omci_msg *msg);
void alarms_free(struct omci *omci);

int latch_set(struct omci *omci, struct mib_inst *inst, unsigned int attr_num);
struct omci_latch *latch_find(struct omci *omci, uint16_t class_id,
			      uint16_t instance, unsigned int attr_num);
void latch_drop(struct omci *omci, uint16_t class_id, uint16_t instance);
void latches_free(struct omci *omci);

void upload_poll(struct omci *omci, uint64_t now);

#endif
