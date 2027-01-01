// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdlib.h>
#include <string.h>

#include "omci.h"

/**
 * omci_alarm_get - whether an alarm is active on an instance
 * @inst: the instance
 * @alarm: the alarm number, 0 to 223
 *
 * Return: true when active.
 */
bool omci_alarm_get(const struct mib_inst *inst, unsigned int alarm)
{
	if (alarm >= MIB_ALARM_BITS)
		return false;
	return inst->alarms[alarm / 8] & (0x80 >> (alarm % 8));
}

/**
 * omci_alarms_active - whether any alarm is active on an instance
 * @inst: the instance
 *
 * Return: true when at least one bit of the alarm bitmap is set.
 */
bool omci_alarms_active(const struct mib_inst *inst)
{
	unsigned int i;

	for (i = 0; i < MIB_ALARM_BYTES; i++) {
		if (inst->alarms[i])
			return true;
	}
	return false;
}

/**
 * notify_arc_active - whether alarm-reporting control of an instance is on
 * @inst: the instance
 *
 * Return: true when the class has an ARC attribute and it is not 0.
 */
bool notify_arc_active(const struct mib_inst *inst)
{
	const struct me_class *cls = inst->cls;

	if (!cls->arc_attr)
		return false;
	return mib_attr_uint((struct mib_inst *)inst, cls->arc_attr) != 0;
}

#define CARDHOLDER_INTEGRATED	0x0100

static struct mib_inst *slot_inst_find(struct mib *mib, uint16_t class_id,
				       uint8_t slot)
{
	struct mib_inst *inst;

	inst = mib_inst_find(mib, class_id, CARDHOLDER_INTEGRATED | slot);
	return inst ? inst : mib_inst_find(mib, class_id, slot);
}

static struct mib_inst *parent_find(struct omci *omci, struct mib_inst *inst)
{
	struct mib *mib = &omci->mib;
	struct mib_inst *port;
	uint16_t parent_class;

	switch (inst->class_id) {
	case ME_CLASS_CIRCUIT_PACK:
		return mib_inst_find(mib, ME_CLASS_CARDHOLDER, inst->instance);
	case ME_CLASS_PPTP_ETH_UNI:
	case ME_CLASS_VEIP:
	case ME_CLASS_ANI_G:
		return slot_inst_find(mib, ME_CLASS_CIRCUIT_PACK,
				      inst->instance >> 8);
	case ME_CLASS_UNI_G:
		port = mib_inst_find(mib, ME_CLASS_PPTP_ETH_UNI,
				     inst->instance);
		return port ? port : mib_inst_find(mib, ME_CLASS_VEIP,
						   inst->instance);
	}
	parent_class = inst->cls->pm ? pm_parent_class(inst) : 0;
	if (!parent_class)
		return NULL;
	return mib_inst_find(mib, parent_class, pm_parent_instance(inst));
}

/**
 * notify_arc_suppressed - whether alarm-reporting control suppresses an
 *                         instance
 * @omci: the core
 * @inst: the instance
 *
 * Return: true when @inst or an entity above it has ARC on.
 */
bool notify_arc_suppressed(struct omci *omci, struct mib_inst *inst)
{
	for (; inst; inst = parent_find(omci, inst)) {
		if (notify_arc_active(inst))
			return true;
	}
	return false;
}

/**
 * notify_locked - whether the administrative state suppresses an instance
 * @omci: the core
 * @inst: the instance
 *
 * A locked ONU-G suppresses everything; otherwise the administrative
 * state of the instance and of the entities above it decides (ITU-T G.988
 * clause A.1.6, notify_arc_suppressed()).
 *
 * Return: true when notifications from @inst are suppressed.
 */
bool notify_locked(struct omci *omci, struct mib_inst *inst)
{
	struct mib_inst *onu = mib_inst_find(&omci->mib, ME_CLASS_ONU_G, 0);

	if (onu && onu->cls->admin_attr &&
	    mib_attr_uint(onu, onu->cls->admin_attr) == 1)
		return true;
	for (; inst; inst = parent_find(omci, inst)) {
		if (inst->cls->admin_attr &&
		    mib_attr_uint(inst, inst->cls->admin_attr) == 1)
			return true;
	}
	return false;
}

/**
 * alarm_seq_next - the alarm sequence number that follows the last one
 * @omci: the core
 *
 * Return: 1 to 255; 255 is followed by 1 (ITU-T G.988 clause A.1.4.1).
 */
static uint8_t alarm_seq_next(const struct omci *omci)
{
	return omci->alarm_seq == 255 ? 1 : omci->alarm_seq + 1;
}

/**
 * notify_add - queue a notification
 * @omci: the core
 * @kind: alarm, attribute value change or test result
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 * @data: the contents, or NULL
 * @len: their length
 *
 * Return: the queued notification, or NULL when the queue is full or
 * memory is short.
 */
static struct omci_notify *notify_add(struct omci *omci,
				      enum notify_kind kind,
				      uint16_t class_id, uint16_t instance,
				      const void *data, size_t len)
{
	struct omci_notify *notify = NULL;

	if (omci->notify_count < OMCI_NOTIFY_QUEUE_MAX)
		notify = calloc(1, sizeof(*notify) + len);
	if (!notify) {
		omci->stats.notify_dropped++;
		return NULL;
	}
	notify->kind = kind;
	notify->class_id = class_id;
	notify->instance = instance;
	notify->len = len;
	notify->extended = omci->extended_seen;
	if (len)
		memcpy(notify->data, data, len);
	list_add_tail(&notify->list, &omci->notify_queue);
	omci->notify_count++;
	return notify;
}

/**
 * notify_del - remove a notification from the queue and free it
 * @omci: the core
 * @notify: the notification
 */
static void notify_del(struct omci *omci, struct omci_notify *notify)
{
	list_del(&notify->list);
	omci->notify_count--;
	free(notify);
}

/**
 * alarm_queue - queue an alarm message with the bitmap of an instance
 * @omci: the core
 * @inst: the instance, with its new alarm bitmap
 *
 * An alarm message carries the bitmap of the moment it was queued. A change
 * before it is sent updates the last queued message of the instance, unless
 * that would take back an alarm the message raises: a raise the OLT has not
 * seen yet. Then a second message follows with the new bitmap, so the OLT
 * sees the raise and its clear (ITU-T G.988 clause I.4). What the OLT knows
 * before the last queued message is the message queued before it, or the
 * bitmap it last received.
 */
static void alarm_queue(struct omci *omci, struct mib_inst *inst)
{
	const uint8_t *known = inst->alarms_reported;
	struct omci_notify *notify, *last = NULL;
	unsigned int i;

	list_for_each_entry(notify, &omci->notify_queue, list) {
		if (notify->kind != NOTIFY_ALARM ||
		    notify->class_id != inst->class_id ||
		    notify->instance != inst->instance)
			continue;
		if (last)
			known = last->data;
		last = notify;
	}
	if (last) {
		for (i = 0; i < MIB_ALARM_BYTES; i++) {
			if (last->data[i] & ~known[i] & ~inst->alarms[i])
				break;
		}
		if (i == MIB_ALARM_BYTES) {
			memcpy(last->data, inst->alarms, MIB_ALARM_BYTES);
			return;
		}
	}
	if (!notify_add(omci, NOTIFY_ALARM, inst->class_id, inst->instance,
			inst->alarms, MIB_ALARM_BYTES))
		inst->alarm_pending = true;
}

/**
 * omci_alarm_set - raise or clear an alarm on an instance
 * @omci: the core
 * @inst: the instance
 * @alarm: the alarm number of the class's alarm table
 * @active: the new level
 *
 * A change queues an alarm message (alarm_queue()); a second change before
 * it is sent updates the same message, so the sequence skips only for an
 * alarm that the queue could not take.
 */
void omci_alarm_set(struct omci *omci, struct mib_inst *inst,
		    unsigned int alarm, bool active)
{
	uint8_t bit;

	if (alarm >= MIB_ALARM_BITS)
		return;
	bit = 0x80 >> (alarm % 8);
	if (!!(inst->alarms[alarm / 8] & bit) == active)
		return;
	if (active)
		inst->alarms[alarm / 8] |= bit;
	else
		inst->alarms[alarm / 8] &= ~bit;

	notify_arc_update(omci, inst);
	if (notify_locked(omci, inst) || notify_arc_suppressed(omci, inst))
		return;
	alarm_queue(omci, inst);
}

/**
 * omci_alarms_clear - clear every alarm of an instance
 * @omci: the core
 * @inst: the instance
 */
void omci_alarms_clear(struct omci *omci, struct mib_inst *inst)
{
	if (!omci_alarms_active(inst))
		return;
	memset(inst->alarms, 0, MIB_ALARM_BYTES);
	notify_arc_update(omci, inst);
	if (notify_locked(omci, inst) || notify_arc_suppressed(omci, inst))
		return;
	alarm_queue(omci, inst);
}

/**
 * omci_avc - report an autonomous attribute value change
 * @omci: the core
 * @inst: the instance
 * @attr_num: the attribute mask number; a table attribute sends the mask
 *            only
 */
void omci_avc(struct omci *omci, struct mib_inst *inst, unsigned int attr_num)
{
	const struct me_attr *attr = me_class_attr(inst->cls, attr_num);
	struct omci_notify *notify;

	if (!attr || !(attr->flags & ME_ATTR_AVC))
		return;
	if (notify_locked(omci, inst))
		return;
	if (attr->flags & ME_ATTR_TABLE)
		notify = notify_add(omci, NOTIFY_AVC, inst->class_id,
				    inst->instance, NULL, 0);
	else
		notify = notify_add(omci, NOTIFY_AVC, inst->class_id,
				    inst->instance, inst->blob + attr->offset,
				    attr->size);
	if (notify)
		notify->attr_num = attr_num;
	else
		inst->avc_pending |= ME_ATTR_MASK(attr_num);
}

/**
 * omci_test_result - queue a test result message
 * @omci: the core
 * @class_id: the tested managed entity class
 * @instance: the tested instance
 * @tci: the TCI of the test command, 0 for a self-triggered test
 * @extended: the test command used the extended message set
 * @contents: the message contents laid out per ITU-T G.988 clause A.3.39
 *            or A.2.39
 * @len: their length
 *
 * The test result closes the transaction of its test command, so it goes
 * out in the message set of that command (clause 11.1, Figure 11.1-1).
 *
 * Return: 0, or -1 when the queue is full or @len exceeds the contents of
 * that message set.
 */
int omci_test_result(struct omci *omci, uint16_t class_id, uint16_t instance,
		     uint16_t tci, bool extended, const uint8_t *contents,
		     size_t len)
{
	size_t max = extended ? OMCI_EXTENDED_CONTENTS_MAX :
				OMCI_BASELINE_CONTENTS;
	struct omci_notify *notify;

	if (len > max)
		return -1;
	notify = notify_add(omci, NOTIFY_TEST_RESULT, class_id, instance,
			    contents, len);
	if (!notify)
		return -1;
	notify->tci = tci;
	notify->extended = extended;
	return 0;
}

/**
 * notify_build - lay out a queued notification for transmission
 * @omci: the core
 * @notify: the queued notification
 * @msg: the message to build
 *
 * An alarm or an attribute value change queued in the extended format
 * goes out in it only while the OLT has sent an extended message in the
 * current session; otherwise it goes out in the baseline format
 * (ITU-T G.988 clause 11.1). A test result keeps the format of its test
 * command; notify_session_end() drops it when its session ends.
 *
 * A suppression that started after the notification was queued holds it
 * back as one that was in force at the time (ITU-T G.988 clauses A.1.4.1,
 * A.1.4.3 and A.1.6): an alarm under ARC or a lock is not sent and takes
 * no sequence number, notify_resume_one() reports the difference when the
 * suppression ends; an attribute value change under a lock is lost, as one
 * raised under the lock is.
 *
 * Return: 0, or -1 when the notification is not sent: the instance of an
 * alarm no longer exists, or a suppression holds it back.
 */
static int notify_build(struct omci *omci, struct omci_notify *notify,
			struct omci_msg *msg)
{
	bool extended = notify->extended && omci->extended_seen;
	struct mib_inst *inst;
	uint8_t seq;

	switch (notify->kind) {
	case NOTIFY_ALARM:
		inst = mib_inst_find(&omci->mib, notify->class_id,
				     notify->instance);
		if (!inst || notify_locked(omci, inst) ||
		    notify_arc_suppressed(omci, inst))
			return -1;
		omci_msg_init(msg, extended, 0, OMCI_MT_ALARM, notify->class_id,
			      notify->instance);
		omci_msg_put(msg, notify->data, MIB_ALARM_BYTES);
		seq = alarm_seq_next(omci);
		if (extended) {
			omci_msg_put_u8(msg, seq);
		} else {
			omci_msg_put_zero(msg, 3);
			omci_msg_put_u8(msg, seq);
		}
		return 0;
	case NOTIFY_AVC:
		inst = mib_inst_find(&omci->mib, notify->class_id,
				     notify->instance);
		if (inst && notify_locked(omci, inst))
			return -1;
		omci_msg_init(msg, extended, 0, OMCI_MT_AVC, notify->class_id,
			      notify->instance);
		omci_msg_put_u16(msg, ME_ATTR_MASK(notify->attr_num));
		omci_msg_put(msg, notify->data, notify->len);
		return 0;
	case NOTIFY_TEST_RESULT:
		omci_msg_init(msg, notify->extended, notify->tci,
			      OMCI_MT_TEST_RESULT, notify->class_id,
			      notify->instance);
		omci_msg_put(msg, notify->data, notify->len);
		return 0;
	}
	return -1;
}

/**
 * notify_sent - account for a notification the transport took
 * @omci: the core
 * @notify: the notification
 *
 * An alarm message records the bitmap it carried as the one the OLT
 * knows.
 */
static void notify_sent(struct omci *omci, struct omci_notify *notify)
{
	struct mib_inst *inst;

	switch (notify->kind) {
	case NOTIFY_ALARM:
		omci->alarm_seq = alarm_seq_next(omci);
		omci->stats.alarms++;
		inst = mib_inst_find(&omci->mib, notify->class_id,
				     notify->instance);
		if (inst)
			memcpy(inst->alarms_reported, notify->data,
			       MIB_ALARM_BYTES);
		break;
	case NOTIFY_AVC:
		omci->stats.avcs++;
		break;
	case NOTIFY_TEST_RESULT:
		omci->stats.test_results++;
		break;
	}
	omci->stats.tx++;
}

/**
 * notify_send - hand one queued notification to the transport
 * @omci: the core
 * @notify: the notification; freed unless the transport refuses it
 *
 * A notification that can no longer be built is dropped.
 *
 * Return: 0, or -1 when the transport refused it and it stays queued.
 */
static int notify_send(struct omci *omci, struct omci_notify *notify)
{
	struct omci_msg msg;
	size_t len;

	if (notify_build(omci, notify, &msg) < 0) {
		notify_del(omci, notify);
		return 0;
	}
	len = omci_msg_finish(&msg);
	if (omci->ops->tx(omci, msg.buf, len, false) < 0)
		return -1;
	notify_sent(omci, notify);
	notify_del(omci, notify);
	return 0;
}

/**
 * omci_flush - send queued notifications while the transport takes them
 * @omci: the core
 *
 * Return: the number still queued.
 */
int omci_flush(struct omci *omci)
{
	struct omci_notify *notify, *tmp;

	if (!omci->omcc_up)
		return omci->notify_count;

	list_for_each_entry_safe(notify, tmp, &omci->notify_queue, list) {
		if (notify_send(omci, notify) < 0)
			break;
	}
	return omci->notify_count;
}

/**
 * notify_arc_update - re-arm the alarm-reporting control timer of an instance
 * @omci: the core
 * @inst: the instance
 *
 * Called after its alarms or its ARC attributes changed. With ARC set and
 * no alarm outstanding the interval runs; an alarm pauses it; interval 0
 * ends ARC at the next poll and 255 never (ITU-T G.988 clause A.1.4.3).
 */
void notify_arc_update(struct omci *omci, struct mib_inst *inst)
{
	const struct me_class *cls = inst->cls;
	uint64_t interval;

	if (!cls->arc_attr)
		return;
	if (!mib_attr_uint(inst, cls->arc_attr) || omci_alarms_active(inst)) {
		inst->arc_deadline = 0;
		return;
	}
	interval = mib_attr_uint(inst, cls->arc_attr + 1);
	if (interval == OMCI_ARC_NEVER) {
		inst->arc_deadline = UINT64_MAX;
		return;
	}
	inst->arc_deadline = omci_now(omci) + interval * 60000;
}

/**
 * notify_resume_one - report the alarm changes one instance kept while
 *                     suppressed
 * @omci: the core
 * @inst: the instance
 *
 * Suppression holds back the alarm messages, not the alarms (ITU-T G.988
 * clauses A.1.4.3 and A.1.6). Once it ends, an alarm message goes out only
 * when the bitmap differs from the one the OLT last received; an alarm
 * that the OLT knows from before the suppression is not reported again,
 * a clear that the suppression held is. Nothing is sent while the
 * suppression still holds.
 */
static void notify_resume_one(struct omci *omci, struct mib_inst *inst)
{
	if (!memcmp(inst->alarms, inst->alarms_reported, MIB_ALARM_BYTES))
		return;
	if (notify_locked(omci, inst) || notify_arc_suppressed(omci, inst))
		return;
	alarm_queue(omci, inst);
}

/**
 * notify_resume - report the alarms kept while notifications were suppressed
 * @omci: the core
 * @inst: the instance whose ARC or administrative state just changed
 *
 * A suppression holds the notifications of the instance and of the
 * entities that depend on it (notify_locked(), notify_arc_suppressed()),
 * so its end resumes every instance that has a change to report.
 */
void notify_resume(struct omci *omci, struct mib_inst *inst)
{
	struct mib_inst *each;

	mib_for_each_inst(&omci->mib, each)
		notify_resume_one(omci, each);
}

/**
 * notify_inst_deleted - drop queued messages of an instance going away
 * @omci: the core
 * @inst: the instance
 */
void notify_inst_deleted(struct omci *omci, struct mib_inst *inst)
{
	struct omci_notify *notify, *tmp;

	list_for_each_entry_safe(notify, tmp, &omci->notify_queue, list) {
		if (notify->class_id == inst->class_id &&
		    notify->instance == inst->instance)
			notify_del(omci, notify);
	}
}

/**
 * notify_session_end - drop the test results of the session that ended
 * @omci: the core
 *
 * Called when the management channel goes down. A test result answers a
 * test command with the transaction correlation identifier and in the
 * message set of that command (ITU-T G.988 clauses A.2.39 and 11.1). The
 * command belongs to the session that ended, and the next session knows
 * no transaction of it. Each queued test result is dropped and counted in
 * &omci_stats.notify_dropped.
 */
void notify_session_end(struct omci *omci)
{
	struct omci_notify *notify, *tmp;

	list_for_each_entry_safe(notify, tmp, &omci->notify_queue, list) {
		if (notify->kind != NOTIFY_TEST_RESULT)
			continue;
		notify_del(omci, notify);
		omci->stats.notify_dropped++;
	}
}

/**
 * notify_queue_clear - drop the queued messages that a MIB reset ends
 * @omci: the core
 */
void notify_queue_clear(struct omci *omci)
{
	struct omci_notify *notify, *tmp;

	list_for_each_entry_safe(notify, tmp, &omci->notify_queue, list) {
		if (notify->kind != NOTIFY_TEST_RESULT)
			notify_del(omci, notify);
	}
}

/**
 * notify_queue_free - drop every queued message
 * @omci: the core
 */
void notify_queue_free(struct omci *omci)
{
	struct omci_notify *notify, *tmp;

	list_for_each_entry_safe(notify, tmp, &omci->notify_queue, list)
		notify_del(omci, notify);
}

static bool queue_has_room(const struct omci *omci)
{
	return omci->notify_count < OMCI_NOTIFY_QUEUE_MAX;
}

static void pending_queue(struct omci *omci, struct mib_inst *inst)
{
	unsigned int n;

	if (inst->alarm_pending && queue_has_room(omci)) {
		inst->alarm_pending = false;
		notify_resume_one(omci, inst);
	}
	for (n = 1; inst->avc_pending && n <= ME_ATTR_MAX; n++) {
		if (!(inst->avc_pending & ME_ATTR_MASK(n)) ||
		    !queue_has_room(omci))
			continue;
		inst->avc_pending &= ~ME_ATTR_MASK(n);
		omci_avc(omci, inst, n);
	}
}

/**
 * notify_poll - expire alarm-reporting control and flush the queue
 * @omci: the core
 * @now: the current time in milliseconds
 *
 * An expired alarm-reporting control ends as a Set of ARC 0 does: an
 * attribute value change of ARC, then the alarm changes it held
 * (notify_resume()).
 */
void notify_poll(struct omci *omci, uint64_t now)
{
	struct mib_inst *inst;

	mib_for_each_inst(&omci->mib, inst) {
		const struct me_class *cls = inst->cls;

		if (!cls->arc_attr || !inst->arc_deadline ||
		    now < inst->arc_deadline)
			continue;
		mib_attr_uint_set(inst, cls->arc_attr, 0);
		inst->arc_deadline = 0;
		omci_avc(omci, inst, cls->arc_attr);
		notify_resume(omci, inst);
	}
	omci_flush(omci);
	mib_for_each_inst(&omci->mib, inst) {
		if (inst->alarm_pending || inst->avc_pending)
			pending_queue(omci, inst);
	}
	omci_flush(omci);
}
