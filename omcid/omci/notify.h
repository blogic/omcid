/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: autonomous messages
 *
 * Alarms, attribute value changes and test results, with the alarm
 * sequence number and the alarm-reporting control of ITU-T G.988 clause
 * A.1.4.
 */
#ifndef OMCI_NOTIFY_H
#define OMCI_NOTIFY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <libubox/list.h>

#include "mib.h"

#define OMCI_NOTIFY_QUEUE_MAX	64
#define OMCI_ARC_NEVER		255

struct omci;

/**
 * enum notify_kind - the kinds of autonomous message
 * @NOTIFY_ALARM: an alarm
 * @NOTIFY_AVC: an attribute value change
 * @NOTIFY_TEST_RESULT: a test result
 */
enum notify_kind {
	NOTIFY_ALARM,
	NOTIFY_AVC,
	NOTIFY_TEST_RESULT,
};

/**
 * struct omci_notify - a queued autonomous message
 * @list: the entry in &omci.notify_queue
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 * @tci: the TCI of the test command a test result answers, else 0
 * @len: the length of @data
 * @kind: enum notify_kind
 * @attr_num: the attribute mask number of an attribute value change
 * @extended: send it in the extended format; an alarm or an attribute
 *            value change only when the session allows
 * @data: the attribute value, the test result contents, or the alarm
 *        bitmap of the moment an alarm was queued
 */
struct omci_notify {
	struct list_head list;
	uint16_t class_id;
	uint16_t instance;
	uint16_t tci;
	uint16_t len;
	uint8_t kind;
	uint8_t attr_num;
	bool extended;
	uint8_t data[];
};

bool omci_alarm_get(const struct mib_inst *inst, unsigned int alarm);
bool omci_alarms_active(const struct mib_inst *inst);
void omci_alarm_set(struct omci *omci, struct mib_inst *inst,
		    unsigned int alarm, bool active);
void omci_alarms_clear(struct omci *omci, struct mib_inst *inst);
void omci_avc(struct omci *omci, struct mib_inst *inst, unsigned int attr_num);
int omci_test_result(struct omci *omci, uint16_t class_id, uint16_t instance,
		     uint16_t tci, bool extended, const uint8_t *contents,
		     size_t len);
int omci_flush(struct omci *omci);

bool notify_locked(struct omci *omci, struct mib_inst *inst);
bool notify_arc_active(const struct mib_inst *inst);
bool notify_arc_suppressed(struct omci *omci, struct mib_inst *inst);
void notify_arc_update(struct omci *omci, struct mib_inst *inst);
void notify_resume(struct omci *omci, struct mib_inst *inst);
void notify_inst_deleted(struct omci *omci, struct mib_inst *inst);
void notify_session_end(struct omci *omci);
void notify_queue_clear(struct omci *omci);
void notify_queue_free(struct omci *omci);
void notify_poll(struct omci *omci, uint64_t now);

#endif
