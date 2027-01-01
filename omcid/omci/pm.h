/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: performance monitoring
 *
 * Performance monitoring as ITU-T G.988 clause I.4 describes it: the
 * ONU-wide 15-minute interval; the current and history bins of every PM
 * managed entity; thresholds and threshold crossing alerts.
 */
#ifndef OMCI_PM_H
#define OMCI_PM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <libubox/list.h>

#include "frame.h"
#include "mib.h"

#define PM_INTERVAL_MS		(15 * 60 * 1000)
#define PM_SAMPLE_MS		10000
#define PM_SYNC_TIME_LEN	7
#define PM_COUNTER_FIRST	3
#define GEM_CTP_PORT_ID		1

#define PM_CONTROL_BLOCK_LEN	16
#define PM_CONTROL_THRESHOLD	0
#define PM_CONTROL_PARENT_CLASS	2
#define PM_CONTROL_PARENT_INST	4
#define PM_CONTROL_ACCUM_DISABLE 6
#define PM_CONTROL_TCA_DISABLE	8
#define PM_CONTROL_FIELDS	10
#define PM_CONTROL_CONTINUOUS	0x0001
#define PM_CONTROL_DOWNSTREAM	0x0002
#define PM_CONTROL_PBIT_FILTER	0x4000
#define PM_CONTROL_VID_FILTER	0x8000
#define PM_ACCUM_GLOBAL_DISABLE	0x4000
#define PM_ACCUM_GLOBAL_CLEAR	0x8000
#define PM_TCA_GLOBAL_DISABLE	0x4000

struct omci;

/**
 * struct pm_entry - the bins of one PM instance
 * @list: the entry in &omci_pm.entries
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 * @last_raw: the source totals of the last read, by attribute number
 * @current: the current bin, by attribute number
 * @history: the history bin, by attribute number
 * @sampled: when the source was last read, in ms of omci_now(); 0 before
 *           the first read
 * @source: the source of @last_raw, as pm_source_key() gives it
 * @tca_active: the outstanding TCAs, one bit per alarm number
 * @absent: the counters the source did not keep at the last read, as
 *          ME_ATTR_MASK() bits
 * @history_absent: @absent at the end of the history interval
 * @have_raw: @last_raw holds a read
 * @have_history: @history holds a finished interval
 */
struct pm_entry {
	struct list_head list;
	uint16_t class_id;
	uint16_t instance;
	uint64_t last_raw[ME_ATTR_MAX + 1];
	uint64_t current[ME_ATTR_MAX + 1];
	uint64_t history[ME_ATTR_MAX + 1];
	uint64_t sampled;
	uint64_t source;
	uint32_t tca_active;
	uint16_t absent;
	uint16_t history_absent;
	bool have_raw;
	bool have_history;
};

/**
 * struct omci_pm - the performance monitoring state of the core
 * @entries: the bins of the PM instances, struct pm_entry
 * @interval_start: when the current 15 min interval began, in ms of
 *                  omci_now()
 * @last_sample: when the instances were last sampled, in ms of omci_now()
 * @interval_end_time: the number of the last finished interval, modulo
 *                     256
 */
struct omci_pm {
	struct list_head entries;
	uint64_t interval_start;
	uint64_t last_sample;
	uint8_t interval_end_time;
};

void pm_init(struct omci *omci);
void pm_free(struct omci *omci);
int pm_sync_time(struct omci *omci, const uint8_t *time, size_t len);
void pm_poll(struct omci *omci, uint64_t now);
uint16_t pm_fill(struct omci *omci, struct mib_inst *inst, uint16_t mask);
void pm_absent_mark(const struct me_attr *attr, uint16_t *opt_mask,
		    uint16_t *exec_mask);
int pm_get_current(struct omci *omci, struct mib_inst *inst, uint16_t mask,
		   struct omci_msg *reply, bool extended);
bool pm_attr_refused(struct mib_inst *inst, unsigned int attr_num,
		     const uint8_t *value);
int pm_create_check(struct mib_inst *inst, uint16_t *exec_mask);
void pm_inst_created(struct omci *omci, struct mib_inst *inst);
void pm_inst_set(struct omci *omci, struct mib_inst *inst, uint16_t applied);
void pm_inst_deleted(struct omci *omci, struct mib_inst *inst);
bool pm_is_upstream(struct mib_inst *inst);
uint16_t pm_parent_class(struct mib_inst *inst);
uint16_t pm_parent_instance(struct mib_inst *inst);

#endif
