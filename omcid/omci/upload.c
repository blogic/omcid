// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdlib.h>
#include <string.h>

#include "omci.h"

/**
 * upload_mask - the attributes of a class that a MIB upload carries
 * @cls: the class
 *
 * Return: the supported attributes marked for upload, as ME_ATTR_MASK()
 * bits.
 */
static uint16_t upload_mask(const struct me_class *cls)
{
	uint16_t mask = 0;
	unsigned int i;

	for (i = 0; i < cls->n_attrs; i++) {
		const struct me_attr *attr = &cls->attrs[i];
		uint8_t need = ME_ATTR_UPLOAD | ME_ATTR_SUPPORTED;

		if ((attr->flags & need) == need)
			mask |= ME_ATTR_MASK(attr->n);
	}
	return mask;
}

/**
 * upload_inst_copy - copy the uploaded attributes of one instance
 * @omci: the core
 * @inst: the instance
 *
 * The get_live hook of the class sees the upload mask. A PM instance is
 * not sampled: its upload mask holds only the threshold data pointer, as
 * ITU-T G.988 clause I.1.3.2 leaves PM measurements out of the upload.
 *
 * Return: the copy, or NULL when memory is short.
 */
static struct upload_inst *upload_inst_copy(struct omci *omci,
					    struct mib_inst *inst)
{
	const struct me_class *cls = inst->cls;
	const struct me_ops *hooks = omci_hooks_find(omci, cls->id);
	uint16_t mask = upload_mask(cls);
	struct upload_inst *copy;
	unsigned int i;
	size_t len = 0;

	if (hooks && hooks->get_live)
		hooks->get_live(omci, inst, mask);

	for (i = 0; i < cls->n_attrs; i++) {
		if (mask & ME_ATTR_MASK(cls->attrs[i].n))
			len += cls->attrs[i].size;
	}

	copy = malloc(sizeof(*copy) + len);
	if (!copy)
		return NULL;
	copy->cls = cls;
	copy->class_id = inst->class_id;
	copy->instance = inst->instance;
	copy->mask = mask;
	copy->len = len;
	len = 0;
	for (i = 0; i < cls->n_attrs; i++) {
		const struct me_attr *attr = &cls->attrs[i];

		if (!(mask & ME_ATTR_MASK(attr->n)))
			continue;
		memcpy(copy->values + len, inst->blob + attr->offset,
		       attr->size);
		len += attr->size;
	}
	return copy;
}

/**
 * upload_segments_of - split an instance copy into baseline segments
 * @inst: the instance copy
 * @out: the segments, or NULL to count them only
 *
 * A segment holds the attributes that follow one another in @inst and fit
 * into the OMCI_UPLOAD_VALUES_BASELINE bytes of one baseline MIB upload
 * next response. An attribute larger than that is left out.
 *
 * Return: the number of segments; an instance with no attribute that fits
 * gives one empty segment.
 */
static unsigned int upload_segments_of(const struct upload_inst *inst,
				       struct upload_segment *out)
{
	const struct me_class *cls = inst->cls;
	unsigned int count = 0;
	unsigned int i;
	uint16_t offset = 0;
	struct upload_segment seg = { .inst = inst, .offset = 0 };

	for (i = 0; i < cls->n_attrs; i++) {
		const struct me_attr *attr = &cls->attrs[i];

		if (!(inst->mask & ME_ATTR_MASK(attr->n)))
			continue;
		if (attr->size > OMCI_UPLOAD_VALUES_BASELINE) {
			offset += attr->size;
			continue;
		}
		if (seg.mask &&
		    (seg.offset + seg.len != offset ||
		     seg.len + attr->size > OMCI_UPLOAD_VALUES_BASELINE)) {
			if (out)
				out[count] = seg;
			count++;
			seg.mask = 0;
			seg.len = 0;
		}
		if (!seg.mask)
			seg.offset = offset;
		seg.mask |= ME_ATTR_MASK(attr->n);
		seg.len += attr->size;
		offset += attr->size;
	}
	if (out)
		out[count] = seg;
	return count + 1;
}

/**
 * upload_groups_fill - group the instance copies into extended responses
 * @up: the snapshot, with its instance copies
 * @groups: the index of the first instance of each response, or NULL to
 *          count them only
 *
 * A response of the extended set carries any number of whole instance
 * records (ITU-T G.988 clause A.2.16); as the vendor stack does, one holds
 * consecutive instances of one class, as many as fit into its contents.
 *
 * Return: the number of responses.
 */
static unsigned int upload_groups_fill(const struct omci_upload *up,
				       unsigned int *groups)
{
	unsigned int count = 0, i;
	size_t used = 0;

	for (i = 0; i < up->n_insts; i++) {
		size_t record = OMCI_UPLOAD_RECORD_HEADER + up->insts[i]->len;

		if (!count || up->insts[i]->class_id !=
			      up->insts[i - 1]->class_id ||
		    used + record > OMCI_EXTENDED_CONTENTS_MAX) {
			if (groups)
				groups[count] = i;
			count++;
			used = 0;
		}
		used += record;
	}
	return count;
}

/**
 * upload_build - latch a copy of the MIB for a MIB upload
 * @omci: the core
 * @extended: the OLT uses the extended message set for the upload
 *
 * Return: the number of MIB upload next commands the OLT must issue, or
 * -1 when memory is short.
 */
int upload_build(struct omci *omci, bool extended)
{
	struct omci_upload *up = &omci->upload;
	struct mib_inst *inst;
	unsigned int n = 0, segments = 0, i;

	upload_free(omci);

	mib_for_each_inst(&omci->mib, inst) {
		if (inst->cls->flags & ME_CLASS_UPLOAD)
			n++;
	}

	up->insts = calloc(n ? n : 1, sizeof(*up->insts));
	if (!up->insts)
		return -1;

	mib_for_each_inst(&omci->mib, inst) {
		struct upload_inst *copy;

		if (!(inst->cls->flags & ME_CLASS_UPLOAD))
			continue;
		copy = upload_inst_copy(omci, inst);
		if (!copy) {
			upload_free(omci);
			return -1;
		}
		up->insts[up->n_insts++] = copy;
		segments += upload_segments_of(copy, NULL);
	}

	if (extended) {
		up->groups = calloc(up->n_insts ? up->n_insts : 1,
				    sizeof(*up->groups));
		if (!up->groups) {
			upload_free(omci);
			return -1;
		}
		up->n_groups = upload_groups_fill(up, up->groups);
	} else {
		up->segments = calloc(segments ? segments : 1,
				      sizeof(*up->segments));
		if (!up->segments) {
			upload_free(omci);
			return -1;
		}
		for (i = 0; i < up->n_insts; i++)
			up->n_segments +=
				upload_segments_of(up->insts[i],
						   up->segments +
						   up->n_segments);
	}

	up->extended = extended;
	up->valid = true;
	up->expiry = omci_now(omci) + OMCI_SNAPSHOT_TIMEOUT_MS;
	return extended ? (int)up->n_groups : (int)up->n_segments;
}

/**
 * upload_next - answer one MIB upload next command
 * @omci: the core
 * @seq: the command sequence number
 * @extended: the command uses the extended message set
 * @msg: the reply, positioned at the start of the contents
 *
 * The snapshot holds the layout of the message set of the MIB upload
 * (ITU-T G.988 clauses A.2.16 and A.3.16). A command in the other set is
 * answered as out of range.
 *
 * Return: 0, or -1 when there is no snapshot for the message set of the
 * command or @seq is out of range; the caller then answers with zeroed
 * contents.
 */
int upload_next(struct omci *omci, unsigned int seq, bool extended,
		struct omci_msg *msg)
{
	struct omci_upload *up = &omci->upload;

	if (!up->valid || up->extended != extended)
		return -1;
	up->expiry = omci_now(omci) + OMCI_SNAPSHOT_TIMEOUT_MS;

	if (up->extended) {
		unsigned int i, end;

		if (seq >= up->n_groups)
			return -1;
		end = seq + 1 < up->n_groups ? up->groups[seq + 1] :
					       up->n_insts;
		for (i = up->groups[seq]; i < end; i++) {
			const struct upload_inst *inst = up->insts[i];

			omci_msg_put_u16(msg, inst->len);
			omci_msg_put_u16(msg, inst->class_id);
			omci_msg_put_u16(msg, inst->instance);
			omci_msg_put_u16(msg, inst->mask);
			omci_msg_put(msg, inst->values, inst->len);
		}
		return 0;
	}

	if (seq >= up->n_segments)
		return -1;
	{
		const struct upload_segment *seg = &up->segments[seq];

		omci_msg_put_u16(msg, seg->inst->class_id);
		omci_msg_put_u16(msg, seg->inst->instance);
		omci_msg_put_u16(msg, seg->mask);
		omci_msg_put(msg, seg->inst->values + seg->offset, seg->len);
	}
	return 0;
}

/**
 * upload_free - drop the MIB upload snapshot
 * @omci: the core
 */
void upload_free(struct omci *omci)
{
	struct omci_upload *up = &omci->upload;
	unsigned int i;

	for (i = 0; i < up->n_insts; i++)
		free(up->insts[i]);
	free(up->insts);
	free(up->segments);
	free(up->groups);
	memset(up, 0, sizeof(*up));
}

/**
 * alarms_build - latch the alarm state for a get all alarms
 * @omci: the core
 * @include_arc: include instances under alarm-reporting control
 *
 * The snapshot becomes the alarm state the OLT knows (ITU-T G.988 clause
 * A.1.4.2): the bitmap of an instance in it, no alarm for an instance
 * left out because none is active. An instance left out because it or an
 * entity it depends on is under alarm-reporting control keeps what the OLT
 * knew before.
 *
 * Return: the number of get all alarms next commands, or -1 when memory
 * is short.
 */
int alarms_build(struct omci *omci, bool include_arc)
{
	struct omci_alarm_snapshot *snap = &omci->alarm_snapshot;
	struct mib_inst *inst;
	unsigned int n = 0;

	alarms_free(omci);

	mib_for_each_inst(&omci->mib, inst) {
		if (omci_alarms_active(inst))
			n++;
	}
	snap->entries = calloc(n ? n : 1, sizeof(*snap->entries));
	if (!snap->entries)
		return -1;

	mib_for_each_inst(&omci->mib, inst) {
		struct alarm_entry *entry;

		if (!include_arc && notify_arc_suppressed(omci, inst))
			continue;
		memcpy(inst->alarms_reported, inst->alarms, MIB_ALARM_BYTES);
		if (!omci_alarms_active(inst))
			continue;
		entry = &snap->entries[snap->count++];
		entry->class_id = inst->class_id;
		entry->instance = inst->instance;
		memcpy(entry->bitmap, inst->alarms, MIB_ALARM_BYTES);
	}
	snap->valid = true;
	snap->expiry = omci_now(omci) + OMCI_SNAPSHOT_TIMEOUT_MS;
	return snap->count;
}

/**
 * alarms_next - answer one get all alarms next command
 * @omci: the core
 * @seq: the command sequence number
 * @msg: the reply, positioned at the start of the contents
 *
 * Return: 0, or -1 when there is no snapshot or @seq is out of range.
 */
int alarms_next(struct omci *omci, unsigned int seq, struct omci_msg *msg)
{
	struct omci_alarm_snapshot *snap = &omci->alarm_snapshot;
	const struct alarm_entry *entry;

	if (!snap->valid || seq >= snap->count)
		return -1;
	snap->expiry = omci_now(omci) + OMCI_SNAPSHOT_TIMEOUT_MS;
	entry = &snap->entries[seq];
	omci_msg_put_u16(msg, entry->class_id);
	omci_msg_put_u16(msg, entry->instance);
	omci_msg_put(msg, entry->bitmap, MIB_ALARM_BYTES);
	return 0;
}

/**
 * alarms_free - drop the alarm snapshot
 * @omci: the core
 */
void alarms_free(struct omci *omci)
{
	struct omci_alarm_snapshot *snap = &omci->alarm_snapshot;

	free(snap->entries);
	memset(snap, 0, sizeof(*snap));
}

/**
 * latch_free - free the rows of a latch and empty its slot
 * @latch: the latch
 */
static void latch_free(struct omci_latch *latch)
{
	free(latch->data);
	memset(latch, 0, sizeof(*latch));
}

/**
 * latch_find - the latched copy of a table attribute
 * @omci: the core
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 * @attr_num: the attribute mask number
 *
 * Return: the latch, or NULL.
 */
struct omci_latch *latch_find(struct omci *omci, uint16_t class_id,
			      uint16_t instance, unsigned int attr_num)
{
	unsigned int i;

	for (i = 0; i < OMCI_LATCH_MAX; i++) {
		struct omci_latch *slot = &omci->latches[i];

		if (slot->valid && slot->class_id == class_id &&
		    slot->instance == instance && slot->attr_num == attr_num)
			return slot;
	}
	return NULL;
}

/**
 * latch_set - latch a table attribute for retrieval with get next
 * @omci: the core
 * @inst: the instance
 * @attr_num: the attribute mask number
 *
 * An existing latch of the same attribute is replaced; otherwise a free
 * slot or the oldest latch is taken.
 *
 * Return: 0, or -1 when memory is short.
 */
int latch_set(struct omci *omci, struct mib_inst *inst, unsigned int attr_num)
{
	struct omci_latch *latch = latch_find(omci, inst->class_id,
					      inst->instance, attr_num);
	size_t len = mib_rows_size(inst, attr_num);
	unsigned int i;

	if (!latch) {
		latch = &omci->latches[0];
		for (i = 0; i < OMCI_LATCH_MAX; i++) {
			struct omci_latch *slot = &omci->latches[i];

			if (!slot->valid) {
				latch = slot;
				break;
			}
			if (slot->expiry < latch->expiry)
				latch = slot;
		}
	}
	latch_free(latch);

	latch->data = malloc(len ? len : 1);
	if (!latch->data)
		return -1;
	latch->len = mib_rows_copy(inst, attr_num, latch->data, len);
	latch->class_id = inst->class_id;
	latch->instance = inst->instance;
	latch->attr_num = attr_num;
	latch->expiry = omci_now(omci) + OMCI_LATCH_TIMEOUT_MS;
	latch->valid = true;
	return 0;
}

/**
 * latch_drop - forget the latches of an instance that is going away
 * @omci: the core
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 */
void latch_drop(struct omci *omci, uint16_t class_id, uint16_t instance)
{
	unsigned int i;

	for (i = 0; i < OMCI_LATCH_MAX; i++) {
		struct omci_latch *slot = &omci->latches[i];

		if (slot->valid && slot->class_id == class_id &&
		    slot->instance == instance)
			latch_free(slot);
	}
}

/**
 * latches_free - drop every latch
 * @omci: the core
 */
void latches_free(struct omci *omci)
{
	unsigned int i;

	for (i = 0; i < OMCI_LATCH_MAX; i++)
		latch_free(&omci->latches[i]);
}

/**
 * upload_poll - expire snapshots and latches the OLT stopped reading
 * @omci: the core
 * @now: the current time in milliseconds
 */
void upload_poll(struct omci *omci, uint64_t now)
{
	unsigned int i;

	if (omci->upload.valid && now >= omci->upload.expiry)
		upload_free(omci);
	if (omci->alarm_snapshot.valid && now >= omci->alarm_snapshot.expiry)
		alarms_free(omci);
	for (i = 0; i < OMCI_LATCH_MAX; i++) {
		struct omci_latch *slot = &omci->latches[i];

		if (slot->valid && now >= slot->expiry)
			latch_free(slot);
	}
}
