// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdlib.h>
#include <string.h>

#include <libubox/utils.h>

#include "omci.h"

/**
 * entry_find - look up the bins of a PM instance
 * @omci: the core
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 *
 * Return: the entry, or NULL.
 */
static struct pm_entry *entry_find(struct omci *omci, uint16_t class_id,
				   uint16_t instance)
{
	struct pm_entry *entry;

	list_for_each_entry(entry, &omci->pm.entries, list) {
		if (entry->class_id == class_id && entry->instance == instance)
			return entry;
	}
	return NULL;
}

/**
 * entry_get - the bins of a PM instance, created when missing
 * @omci: the core
 * @inst: the PM instance
 *
 * Return: the entry, or NULL when memory is short.
 */
static struct pm_entry *entry_get(struct omci *omci, struct mib_inst *inst)
{
	struct pm_entry *entry = entry_find(omci, inst->class_id,
					    inst->instance);

	if (entry)
		return entry;
	entry = calloc(1, sizeof(*entry));
	if (!entry)
		return NULL;
	entry->class_id = inst->class_id;
	entry->instance = inst->instance;
	list_add_tail(&entry->list, &omci->pm.entries);
	return entry;
}

/**
 * entry_free - remove the bins of a PM instance and free them
 * @entry: the entry
 */
static void entry_free(struct pm_entry *entry)
{
	list_del(&entry->list);
	free(entry);
}

/**
 * counter_max - the largest value a counter attribute holds
 * @attr: the counter
 *
 * Return: all 1s over the size of @attr.
 */
static uint64_t counter_max(const struct me_attr *attr)
{
	if (attr->size >= 8)
		return UINT64_MAX;
	return (1ull << (attr->size * 8)) - 1;
}

/**
 * control_block - the control block of an extended PM instance
 * @inst: the PM instance
 *
 * Return: attribute 2 in wire byte order, or NULL for a classical PM
 * instance.
 */
static uint8_t *control_block(struct mib_inst *inst)
{
	if (inst->cls->pm != ME_PM_EXTENDED)
		return NULL;
	return mib_attr_ptr(inst, 2);
}

/**
 * is_continuous - whether a PM instance accumulates continuously
 * @inst: the PM instance
 *
 * Return: true when bit 1 of the control fields of an extended control
 * block selects continuous accumulation (ITU-T G.988 clause 9.3.32).
 */
static bool is_continuous(struct mib_inst *inst)
{
	uint8_t *block = control_block(inst);

	return block && (omci_get_u16(block + PM_CONTROL_FIELDS) &
			 PM_CONTROL_CONTINUOUS);
}

/**
 * counter_inhibited - whether the OLT disabled the collection of a counter
 * @inst: the PM instance
 * @attr_num: the attribute number of the counter
 *
 * Bit 15 of the accumulation disable field of an extended control block
 * disables every counter; bits 14 to 1 disable PM14 to PM1, the counters
 * from attribute 3 on (ITU-T G.988 clause I.4.2).
 *
 * Return: true when the counter is not collected.
 */
static bool counter_inhibited(struct mib_inst *inst, unsigned int attr_num)
{
	uint8_t *block = control_block(inst);
	uint16_t disable;

	if (!block)
		return false;
	disable = omci_get_u16(block + PM_CONTROL_ACCUM_DISABLE);
	if (disable & PM_ACCUM_GLOBAL_DISABLE)
		return true;
	return disable & 1u << (attr_num - PM_COUNTER_FIRST);
}

/**
 * pm_is_upstream - the direction an extended PM instance monitors
 * @inst: the PM instance
 *
 * Bit 2 of the control fields set means downstream (ITU-T G.988 clause
 * 9.3.32). A classical class carries the direction in its class value,
 * which the caller knows.
 *
 * Return: true for upstream.
 */
bool pm_is_upstream(struct mib_inst *inst)
{
	uint8_t *block = control_block(inst);

	return block && !(omci_get_u16(block + PM_CONTROL_FIELDS) &
			  PM_CONTROL_DOWNSTREAM);
}

/**
 * pm_parent_class - the class of the monitored entity
 * @inst: the PM instance
 *
 * Return: the parent class from an extended control block, or the class
 * that a classical instance shares its instance id with; 0 for a classical
 * class whose parent the core does not know.
 */
uint16_t pm_parent_class(struct mib_inst *inst)
{
	uint8_t *block = control_block(inst);

	if (block)
		return omci_get_u16(block + PM_CONTROL_PARENT_CLASS);
	switch (inst->class_id) {
	case ME_CLASS_ETH_PM:
	case ME_CLASS_ETH_PM_3:
		return ME_CLASS_PPTP_ETH_UNI;
	case ME_CLASS_ETH_FRAME_PM_DS:
	case ME_CLASS_ETH_FRAME_PM_US:
		return ME_CLASS_BRIDGE_PORT;
	case ME_CLASS_GEM_CTP_PM:
		return ME_CLASS_GEM_CTP;
	case ME_CLASS_FEC_PM:
	case ME_CLASS_ENHANCED_FEC_PM:
	case ME_CLASS_XGTC_PM:
	case ME_CLASS_DS_MGMT_PM:
	case ME_CLASS_US_MGMT_PM:
		return ME_CLASS_ANI_G;
	default:
		return 0;
	}
}

/**
 * pm_parent_instance - the instance of the monitored entity
 * @inst: the PM instance
 *
 * Return: the parent instance from an extended control block, else the
 * PM instance id itself.
 */
uint16_t pm_parent_instance(struct mib_inst *inst)
{
	uint8_t *block = control_block(inst);

	return block ? omci_get_u16(block + PM_CONTROL_PARENT_INST) :
		       inst->instance;
}

/**
 * threshold_64_used - whether a PM class points to threshold data 64 bit
 * @cls: the PM class
 *
 * ME 425 and ME 453 point to an instance of the threshold data 64 bit ME
 * (ITU-T G.988 clauses 9.3.34 and 9.2.22). Every other PM class points to
 * threshold data 1 and 2, whose instance ids are of another class.
 *
 * Return: true for a class that reads ME 426.
 */
static bool threshold_64_used(const struct me_class *cls)
{
	return cls->id == ME_CLASS_ETH_FRAME_EXT_PM_64 ||
	       cls->id == ME_CLASS_ENHANCED_FEC_PM;
}

/**
 * threshold_value - the threshold of a PM instance for a threshold number
 * @omci: the core
 * @inst: the PM instance
 * @number: the threshold number of the TCA, 1 to 14
 *
 * Return: the threshold, or 0 when the instance has none.
 */
static uint64_t threshold_value(struct omci *omci, struct mib_inst *inst,
				unsigned int number)
{
	uint8_t *block = control_block(inst);
	struct mib_inst *td;
	uint16_t pointer;

	if (block)
		pointer = omci_get_u16(block + PM_CONTROL_THRESHOLD);
	else
		pointer = mib_attr_uint(inst, 2);
	if (pointer == 0xffff || number < 1 || number > 14)
		return 0;

	if (threshold_64_used(inst->cls)) {
		td = mib_inst_find(&omci->mib, ME_CLASS_THRESHOLD_64, pointer);
		return td ? mib_attr_uint(td, number) : 0;
	}
	if (number <= 7) {
		td = mib_inst_find(&omci->mib, ME_CLASS_THRESHOLD_1, pointer);
		return td ? mib_attr_uint(td, number) : 0;
	}
	td = mib_inst_find(&omci->mib, ME_CLASS_THRESHOLD_2, pointer);
	return td ? mib_attr_uint(td, number - 7) : 0;
}

/**
 * threshold_enabled - whether a threshold value asks for TCAs
 * @threshold: the threshold
 *
 * A threshold of 0 or 0xFFFF is disabled (ITU-T G.988 clause I.4). All 1s,
 * the default of threshold data 64 bit, exceeds every counter.
 *
 * Return: true when the threshold is compared with its counter.
 */
static bool threshold_enabled(uint64_t threshold)
{
	return threshold != 0 && threshold != 0xffff &&
	       threshold != UINT64_MAX;
}

/**
 * tca_disabled - whether the OLT disabled the TCAs of a threshold
 * @inst: the PM instance
 * @threshold: the threshold number, 1 to 14
 *
 * Bit 15 of the TCA disable field of an extended control block disables
 * every TCA; bits 14 to 1 disable the TCAs of thresholds 14 to 1
 * (ITU-T G.988 clause I.4.2).
 *
 * Return: true when no TCA is reported for the threshold.
 */
static bool tca_disabled(struct mib_inst *inst, unsigned int threshold)
{
	uint8_t *block = control_block(inst);
	uint16_t disable;

	if (!block || !threshold)
		return false;
	disable = omci_get_u16(block + PM_CONTROL_TCA_DISABLE);
	if (disable & PM_TCA_GLOBAL_DISABLE)
		return true;
	return disable & 1u << (threshold - 1);
}

/**
 * tca_check - raise the TCAs of the counters that reached their threshold
 * @omci: the core
 * @inst: the PM instance
 * @entry: its bins
 */
static void tca_check(struct omci *omci, struct mib_inst *inst,
		      struct pm_entry *entry)
{
	const struct me_class *cls = inst->cls;
	unsigned int i;

	for (i = 0; i < cls->n_tcas; i++) {
		const struct me_tca *tca = &cls->tcas[i];
		unsigned int attr_num = tca->attr;
		uint64_t limit;

		if (!tca->threshold || tca->n >= 32 ||
		    entry->tca_active & (1u << tca->n))
			continue;
		if (!me_class_attr(cls, attr_num))
			continue;
		if (tca_disabled(inst, tca->threshold))
			continue;
		limit = threshold_value(omci, inst, tca->threshold);
		if (!threshold_enabled(limit) ||
		    entry->current[attr_num] < limit)
			continue;
		entry->tca_active |= 1u << tca->n;
		omci_alarm_set(omci, inst, tca->n, true);
	}
}

/**
 * tca_clear - clear every outstanding TCA of a PM instance
 * @omci: the core
 * @inst: the PM instance
 * @entry: its bins
 */
static void tca_clear(struct omci *omci, struct mib_inst *inst,
		      struct pm_entry *entry)
{
	unsigned int n;

	for (n = 0; n < 32 && entry->tca_active; n++) {
		if (!(entry->tca_active & (1u << n)))
			continue;
		omci_alarm_set(omci, inst, n, false);
	}
	entry->tca_active = 0;
}

/**
 * counter_add - add the events of one sample to a counter
 * @inst: the PM instance
 * @attr: the counter
 * @value: the value accumulated so far
 * @delta: the events since the last sample
 *
 * A counter stays at its maximum in interval mode and rolls over from its
 * maximum to 0 in continuous accumulation mode (ITU-T G.988 clause I.4.2).
 *
 * Return: the new value.
 */
static uint64_t counter_add(struct mib_inst *inst, const struct me_attr *attr,
			    uint64_t value, uint64_t delta)
{
	uint64_t max = counter_max(attr);

	if (is_continuous(inst))
		return (value + delta) & max;
	if (delta > max - value)
		return max;
	return value + delta;
}

/**
 * gem_port_of - the GEM port a PM instance counts
 * @omci: the core
 * @inst: the PM instance
 *
 * Return: the Port-ID of the GEM port network CTP that shares the instance
 * id of a GEM port network CTP PM instance, or 0 for any other class and
 * for a CTP that does not exist.
 */
static uint16_t gem_port_of(struct omci *omci, struct mib_inst *inst)
{
	struct mib_inst *ctp;

	if (inst->class_id != ME_CLASS_GEM_CTP_PM)
		return 0;
	ctp = mib_inst_find(&omci->mib, ME_CLASS_GEM_CTP, inst->instance);
	return ctp ? mib_attr_uint(ctp, GEM_CTP_PORT_ID) : 0;
}

/**
 * pm_source_key - the source a PM instance reads
 * @omci: the core
 * @inst: the PM instance
 *
 * Return: the GEM port, the parent class, the parent instance and the
 * direction in one value; two instances with the same key read the same
 * totals.
 */
static uint64_t pm_source_key(struct omci *omci, struct mib_inst *inst)
{
	return (uint64_t)gem_port_of(omci, inst) << 48 |
	       (uint64_t)pm_parent_class(inst) << 32 |
	       (uint64_t)pm_parent_instance(inst) << 16 | pm_is_upstream(inst);
}

/**
 * accumulate - read the source and add its events to the current bin
 * @omci: the core
 * @inst: the PM instance
 * @entry: its bins
 *
 * The events are counted from the totals of the last read, so that no
 * event is lost at an interval end. A source total that went down restarted
 * from 0. A counter whose collection is disabled keeps its value. When the
 * control block names another parent or direction than the last read, or
 * the GEM port network CTP another Port-ID, the totals of the last read
 * belong to another source: the read becomes the new baseline and adds
 * nothing.
 *
 * Return: true when the source was read.
 */
static bool accumulate(struct omci *omci, struct mib_inst *inst,
		       struct pm_entry *entry)
{
	const struct me_class *cls = inst->cls;
	uint64_t raw[ME_ATTR_MAX + 1];
	uint64_t source;
	uint16_t appeared;
	unsigned int n;
	int absent;

	memset(raw, 0, sizeof(raw));
	if (!omci->ops->pm_read)
		return false;
	absent = omci->ops->pm_read(omci, inst, raw);
	if (absent < 0)
		return false;

	source = pm_source_key(omci, inst);
	if (entry->source != source) {
		entry->have_raw = false;
		entry->source = source;
	}

	appeared = entry->absent & ~absent;
	entry->absent = absent;
	for (n = PM_COUNTER_FIRST; n <= cls->n_attrs; n++) {
		const struct me_attr *attr = me_class_attr(cls, n);
		uint64_t delta;

		delta = raw[n] - entry->last_raw[n];
		if (raw[n] < entry->last_raw[n])
			delta = raw[n];
		if (entry->have_raw && !(appeared & ME_ATTR_MASK(n)) &&
		    !counter_inhibited(inst, n))
			entry->current[n] = counter_add(inst, attr,
							entry->current[n],
							delta);
		entry->last_raw[n] = raw[n];
	}
	entry->have_raw = true;
	entry->sampled = omci_now(omci);
	return true;
}

/**
 * sample - accumulate the events of a PM instance and check its thresholds
 * @omci: the core
 * @inst: the PM instance
 * @entry: its bins
 */
static void sample(struct omci *omci, struct mib_inst *inst,
		   struct pm_entry *entry)
{
	if (accumulate(omci, inst, entry) && !is_continuous(inst))
		tca_check(omci, inst, entry);
}

/**
 * counters_reset - start the bins of a PM instance again from 0
 * @omci: the core
 * @inst: the PM instance
 * @entry: its bins
 *
 * The source is read first, so that the events before the reset are
 * dropped and those after it are counted. Outstanding TCAs are cleared.
 */
static void counters_reset(struct omci *omci, struct mib_inst *inst,
			   struct pm_entry *entry)
{
	accumulate(omci, inst, entry);
	memset(entry->current, 0, sizeof(entry->current));
	memset(entry->history, 0, sizeof(entry->history));
	tca_clear(omci, inst, entry);
}

/**
 * tca_disabled_clear - clear the outstanding TCAs the OLT disabled
 * @omci: the core
 * @inst: the PM instance, with the TCA disable field the OLT wrote
 * @entry: its bins
 *
 * A TCA whose disable bit changes from 0 to 1 is cleared (ITU-T G.988
 * clause I.4.2). An outstanding TCA was raised while its bit was 0.
 */
static void tca_disabled_clear(struct omci *omci, struct mib_inst *inst,
			       struct pm_entry *entry)
{
	const struct me_class *cls = inst->cls;
	unsigned int i;

	for (i = 0; i < cls->n_tcas; i++) {
		const struct me_tca *tca = &cls->tcas[i];

		if (tca->n >= 32 || !(entry->tca_active & (1u << tca->n)))
			continue;
		if (!tca_disabled(inst, tca->threshold))
			continue;
		entry->tca_active &= ~(1u << tca->n);
		omci_alarm_set(omci, inst, tca->n, false);
	}
}

/**
 * control_apply - act on the disable fields of a control block
 * @omci: the core
 * @inst: the PM instance, with the fields the OLT wrote
 * @entry: its bins
 *
 * Bit 16 of the accumulation disable field is an action bit that always
 * reads back as 0: written to 1, it resets every counter and clears the
 * outstanding TCAs (ITU-T G.988 clause I.4.2). The TCAs that the TCA
 * disable field now disables are cleared.
 */
static void control_apply(struct omci *omci, struct mib_inst *inst,
			  struct pm_entry *entry)
{
	uint8_t *block = control_block(inst);
	uint16_t disable;

	if (!block)
		return;
	disable = omci_get_u16(block + PM_CONTROL_ACCUM_DISABLE);
	if (disable & PM_ACCUM_GLOBAL_CLEAR) {
		counters_reset(omci, inst, entry);
		omci_set_u16(block + PM_CONTROL_ACCUM_DISABLE,
			     disable & ~PM_ACCUM_GLOBAL_CLEAR);
	}
	tca_disabled_clear(omci, inst, entry);
}

/**
 * interval_end - switch the current and history bins at a 15 min boundary
 * @omci: the core
 *
 * The current bin of every interval mode instance becomes its history and
 * starts again from 0 at the totals of the last read (ITU-T G.988
 * clause I.4). Outstanding TCAs are cleared.
 */
static void interval_end(struct omci *omci)
{
	struct pm_entry *entry;

	omci->pm.interval_end_time++;
	list_for_each_entry(entry, &omci->pm.entries, list) {
		struct mib_inst *inst = mib_inst_find(&omci->mib,
						      entry->class_id,
						      entry->instance);

		if (!inst)
			continue;
		sample(omci, inst, entry);
		if (is_continuous(inst))
			continue;
		memcpy(entry->history, entry->current, sizeof(entry->history));
		entry->history_absent = entry->absent;
		entry->have_history = true;
		memset(entry->current, 0, sizeof(entry->current));
		tca_clear(omci, inst, entry);
	}
}

/**
 * entries_sync - match the PM entries to the PM instances of the MIB
 * @omci: the core
 *
 * The entry of an instance that no longer exists is freed; every PM
 * instance without an entry gets one.
 */
static void entries_sync(struct omci *omci)
{
	struct pm_entry *entry, *tmp;
	struct mib_inst *inst;

	list_for_each_entry_safe(entry, tmp, &omci->pm.entries, list) {
		if (!mib_inst_find(&omci->mib, entry->class_id,
				   entry->instance))
			entry_free(entry);
	}
	mib_for_each_inst(&omci->mib, inst) {
		if (inst->cls->pm != ME_PM_NONE)
			entry_get(omci, inst);
	}
}

/**
 * pm_init - start the 15-minute interval at boot
 * @omci: the core
 */
void pm_init(struct omci *omci)
{
	INIT_LIST_HEAD(&omci->pm.entries);
	omci->pm.interval_start = omci_now(omci);
	omci->pm.last_sample = 0;
	omci->pm.interval_end_time = 0;
}

/**
 * pm_free - drop every PM entry
 * @omci: the core
 */
void pm_free(struct omci *omci)
{
	struct pm_entry *entry, *tmp;

	list_for_each_entry_safe(entry, tmp, &omci->pm.entries, list)
		entry_free(entry);
}

/**
 * pm_sync_time - re-phase the interval from a synchronize time command
 * @omci: the core
 * @time: the contents, year (2), month, day, hour, minute, second
 * @len: the contents length
 *
 * Every counter of an interval mode instance is cleared and the interval
 * end time returns to 0 (ITU-T G.988 clause 9.1.1). An instance in
 * continuous accumulation mode keeps its counters (clause I.4.2). With a
 * time the interval counter is set to the offset from the last quarter
 * hour; without one it is set to 0 (clause A.3.33). The ONU sets no
 * date, so the success result info is always 0.
 *
 * Return: the success result info byte.
 */
int pm_sync_time(struct omci *omci, const uint8_t *time, size_t len)
{
	static const uint8_t zero[PM_SYNC_TIME_LEN];
	uint64_t now = omci_now(omci);
	struct pm_entry *entry;

	if (len >= PM_SYNC_TIME_LEN && memcmp(time, zero, PM_SYNC_TIME_LEN)) {
		unsigned int offset = (time[5] % 15) * 60 + time[6];

		if (offset >= 900)
			offset = 0;
		omci->pm.interval_start = now - (uint64_t)offset * 1000;
	} else {
		omci->pm.interval_start = now;
	}
	omci->pm.interval_end_time = 0;

	list_for_each_entry(entry, &omci->pm.entries, list) {
		struct mib_inst *inst = mib_inst_find(&omci->mib,
						      entry->class_id,
						      entry->instance);

		if (!inst || is_continuous(inst))
			continue;
		counters_reset(omci, inst, entry);
		entry->have_history = false;
	}
	return 0;
}

/**
 * sample_announce - call the pm_sample callback when the daemon has one
 * @omci: the core
 * @begin: true before the instances are sampled, false after them
 */
static void sample_announce(struct omci *omci, bool begin)
{
	if (omci->ops->pm_sample)
		omci->ops->pm_sample(omci, begin);
}

/**
 * pm_poll - sample the counters and advance the interval
 * @omci: the core
 * @now: the current time in milliseconds
 *
 * Every PM_SAMPLE_MS the instances are sampled. The pm_sample callback
 * runs before the first of them and after the last, also when no instance
 * exists.
 */
void pm_poll(struct omci *omci, uint64_t now)
{
	struct pm_entry *entry;

	entries_sync(omci);
	while (now - omci->pm.interval_start >= PM_INTERVAL_MS) {
		omci->pm.interval_start += PM_INTERVAL_MS;
		interval_end(omci);
	}
	if (now - omci->pm.last_sample < PM_SAMPLE_MS)
		return;
	omci->pm.last_sample = now;
	sample_announce(omci, true);
	list_for_each_entry(entry, &omci->pm.entries, list) {
		struct mib_inst *inst = mib_inst_find(&omci->mib,
						      entry->class_id,
						      entry->instance);

		if (inst)
			sample(omci, inst, entry);
	}
	sample_announce(omci, false);
}

/**
 * counters_write - store counter values into the attributes of an instance
 * @inst: the PM instance
 * @values: the values, indexed by attribute number
 * @mask: the counters to write, as ME_ATTR_MASK() bits
 */
static void counters_write(struct mib_inst *inst, const uint64_t *values,
			   uint16_t mask)
{
	const struct me_class *cls = inst->cls;
	unsigned int n;

	for (n = PM_COUNTER_FIRST; n <= cls->n_attrs; n++) {
		if (mask & ME_ATTR_MASK(n))
			mib_attr_uint_set(inst, n, values[n]);
	}
}

/**
 * pm_fill - write the history bin into the instance before a get or upload
 * @omci: the core
 * @inst: the PM instance
 * @mask: the attributes about to be read
 *
 * A continuous-mode instance reports the current bin with interval end
 * time 0 (ITU-T G.988 clause 9.3.32). An interval mode instance reports the
 * ONU-wide interval end time, the number of the most recently finished
 * interval, also before it has a history bin of its own: one ONU-wide
 * interval counter serves every instance (clause I.4); get current data
 * reports the same number. An instance that was never sampled is sampled
 * first, so that the counters without a source are known.
 *
 * Return: the attributes of @mask that are counters without a source. The
 * instance holds no value for them.
 */
uint16_t pm_fill(struct omci *omci, struct mib_inst *inst, uint16_t mask)
{
	struct pm_entry *entry = entry_get(omci, inst);

	if (!entry)
		return 0;
	if (is_continuous(inst)) {
		sample(omci, inst, entry);
		mib_attr_uint_set(inst, 1, 0);
		counters_write(inst, entry->current, mask);
		return entry->absent & mask;
	}
	if (!entry->sampled)
		sample(omci, inst, entry);
	mib_attr_uint_set(inst, 1, omci->pm.interval_end_time);
	counters_write(inst, entry->history, mask);
	return (entry->have_history ? entry->history_absent : entry->absent) &
	       mask;
}

/**
 * pm_absent_mark - refuse a counter without a source in a response
 * @attr: the counter
 * @opt_mask: the optional-attribute mask of the response
 * @exec_mask: the attribute execution mask of the response
 *
 * The pm_read callback returns the counters that its source does not keep
 * as a mask of ME_ATTR_MASK() bits. Such a counter has no value; 0 is not
 * its value. With the result "attributes failed or unknown", an optional
 * counter is an attribute that the ONU does not support; a mandatory
 * counter is an attribute that the ONU did not execute (ITU-T G.988
 * clause A.1.1, result 1001).
 */
void pm_absent_mark(const struct me_attr *attr, uint16_t *opt_mask,
		    uint16_t *exec_mask)
{
	uint16_t bit = ME_ATTR_MASK(attr->n);

	if (attr->flags & ME_ATTR_MANDATORY)
		*exec_mask |= bit;
	else
		*opt_mask |= bit;
}

/**
 * pm_get_current - answer a get current data command
 * @omci: the core
 * @inst: the PM instance
 * @mask: the requested attributes
 * @reply: the response, positioned at the start of the contents
 * @extended: the extended message set is in use
 *
 * The layout is that of the get current data response (ITU-T G.988
 * clauses A.3.41 and A.2.41): result, mask, then the values of the current
 * bin and the two masks in the baseline set, or the two masks and then the
 * values in the extended set.
 *
 * Return: the result code written.
 */
int pm_get_current(struct omci *omci, struct mib_inst *inst, uint16_t mask,
		   struct omci_msg *reply, bool extended)
{
	const struct me_class *cls = inst->cls;
	struct pm_entry *entry = entry_get(omci, inst);
	uint16_t out_mask = 0, opt_mask = 0, exec_mask = 0;
	size_t limit, used = 0;
	unsigned int n;
	int result;

	if (!entry) {
		omci_msg_put_u8(reply, OMCI_RESULT_PROCESSING_ERROR);
		return OMCI_RESULT_PROCESSING_ERROR;
	}
	sample(omci, inst, entry);

	omci_msg_put_u8(reply, 0);
	omci_msg_put_u16(reply, 0);
	if (extended) {
		omci_msg_put_u16(reply, 0);
		omci_msg_put_u16(reply, 0);
		limit = omci_msg_room(reply);
	} else {
		limit = OMCI_GET_VALUES_BASELINE;
	}

	for (n = 1; n <= ME_ATTR_MAX; n++) {
		uint16_t bit = ME_ATTR_MASK(n);
		const struct me_attr *attr;
		uint8_t value[8];

		if (!(mask & bit))
			continue;
		attr = me_class_attr(cls, n);
		if (!attr || !(attr->flags & ME_ATTR_SUPPORTED) ||
		    (attr->flags & ME_ATTR_TABLE)) {
			opt_mask |= bit;
			continue;
		}
		if (entry->absent & bit) {
			pm_absent_mark(attr, &opt_mask, &exec_mask);
			continue;
		}
		if (used + attr->size > limit)
			continue;
		if (n == 1) {
			value[0] = is_continuous(inst) ?
				   0 : omci->pm.interval_end_time;
			omci_msg_put(reply, value, 1);
		} else if (n < PM_COUNTER_FIRST) {
			omci_msg_put(reply, inst->blob + attr->offset,
				     attr->size);
		} else {
			switch (attr->size) {
			case 2:
				omci_set_u16(value, entry->current[n]);
				break;
			case 4:
				omci_set_u32(value, entry->current[n]);
				break;
			default:
				omci_set_u64(value, entry->current[n]);
				break;
			}
			omci_msg_put(reply, value, attr->size);
		}
		used += attr->size;
		out_mask |= bit;
	}

	if (extended) {
		omci_msg_set_u16(reply, 3, opt_mask);
		omci_msg_set_u16(reply, 5, exec_mask);
	} else {
		omci_msg_put_zero(reply, OMCI_GET_VALUES_BASELINE - used);
		omci_msg_put_u16(reply, opt_mask);
		omci_msg_put_u16(reply, exec_mask);
	}
	result = (opt_mask || exec_mask) ? OMCI_RESULT_ATTRIBUTES_FAILED :
					   OMCI_RESULT_OK;
	omci_msg_set_u8(reply, 0, result);
	omci_msg_set_u16(reply, 1, out_mask);
	return result;
}

/**
 * thresholds_default - set every threshold of a threshold data 64 bit
 * @inst: the new instance
 *
 * The default values are all 1s (ITU-T G.988 clause 9.12.17).
 */
static void thresholds_default(struct mib_inst *inst)
{
	unsigned int n;

	for (n = 1; n <= inst->cls->n_attrs; n++)
		mib_attr_uint_set(inst, n, UINT64_MAX);
}

static const uint16_t control_parents[] = {
	ME_CLASS_BRIDGE_CONFIG,
	ME_CLASS_BRIDGE_PORT,
	ME_CLASS_PPTP_ETH_UNI,
	ME_CLASS_PPTP_XDSL_UNI,
	ME_CLASS_GEM_IWTP,
	ME_CLASS_MCAST_GEM_IWTP,
	ME_CLASS_VEIP,
	ME_CLASS_PPTP_MOCA_UNI,
};

/**
 * pm_attr_refused - whether the ONU refuses a value of a PM attribute
 * @inst: the PM instance
 * @attr_num: the attribute number
 * @value: the value the OLT sent
 *
 * Bits 15 and 16 of the control fields of ME 334 and ME 425 ask for the
 * counts of the frames whose outer tag matches the TCI field (ITU-T G.988
 * clauses 9.3.32 and 9.3.34). No source counts per tag, so such a control
 * block is refused rather than answered with the totals of every frame.
 *
 * Return: true when the value is refused.
 */
bool pm_attr_refused(struct mib_inst *inst, unsigned int attr_num,
		     const uint8_t *value)
{
	uint16_t fields;
	unsigned int i;

	if (attr_num != 2)
		return false;
	if (inst->class_id != ME_CLASS_ETH_FRAME_EXT_PM &&
	    inst->class_id != ME_CLASS_ETH_FRAME_EXT_PM_64)
		return false;
	fields = omci_get_u16(value + PM_CONTROL_FIELDS);
	if (fields & (PM_CONTROL_PBIT_FILTER | PM_CONTROL_VID_FILTER))
		return true;
	for (i = 0; i < ARRAY_SIZE(control_parents); i++) {
		if (omci_get_u16(value + PM_CONTROL_PARENT_CLASS) ==
		    control_parents[i])
			return false;
	}
	return true;
}

/**
 * pm_create_check - check the set-by-create attributes of a new instance
 * @inst: the instance, with the values of the create
 * @exec_mask: the attribute execution mask of the response, updated
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR with the refused
 * attribute in @exec_mask.
 */
int pm_create_check(struct mib_inst *inst, uint16_t *exec_mask)
{
	if (!pm_attr_refused(inst, 2, mib_attr_ptr(inst, 2)))
		return OMCI_RESULT_OK;
	*exec_mask |= ME_ATTR_MASK(2);
	return OMCI_RESULT_PARAMETER_ERROR;
}

/**
 * pm_inst_created - prepare a new PM or threshold data instance
 * @omci: the core
 * @inst: the instance the OLT created
 *
 * A threshold data 64 bit instance takes its default thresholds. The
 * source of a PM instance is read at once, so that the events after the
 * create count in the first interval (ITU-T G.988 clause I.4). The control
 * block of an extended PM instance takes effect as though it were set.
 */
void pm_inst_created(struct omci *omci, struct mib_inst *inst)
{
	struct pm_entry *entry;

	if (inst->class_id == ME_CLASS_THRESHOLD_64)
		thresholds_default(inst);
	if (inst->cls->pm == ME_PM_NONE)
		return;
	entry = entry_get(omci, inst);
	if (!entry)
		return;
	accumulate(omci, inst, entry);
	control_apply(omci, inst, entry);
}

/**
 * pm_inst_set - act on the attributes a set wrote into a PM instance
 * @omci: the core
 * @inst: the PM instance
 * @applied: the attributes written, as ME_ATTR_MASK() bits
 *
 * The source is read at once, so that a control block that names another
 * parent or direction takes its baseline at the Set.
 */
void pm_inst_set(struct omci *omci, struct mib_inst *inst, uint16_t applied)
{
	struct pm_entry *entry;

	if (!(applied & ME_ATTR_MASK(2)))
		return;
	entry = entry_get(omci, inst);
	if (!entry)
		return;
	accumulate(omci, inst, entry);
	control_apply(omci, inst, entry);
}

/**
 * pm_inst_deleted - forget the bins of a PM instance going away
 * @omci: the core
 * @inst: the instance
 */
void pm_inst_deleted(struct omci *omci, struct mib_inst *inst)
{
	struct pm_entry *entry = entry_find(omci, inst->class_id,
					    inst->instance);

	if (entry)
		entry_free(entry);
}
