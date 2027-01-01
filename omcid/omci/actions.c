// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: OMCI message handlers
 *
 * One handler per message type of ITU-T G.988 Annex A, with the protocol
 * entities of clause B.2.2.
 */
#include <string.h>

#include "log.h"
#include "omci.h"
#include "tables.h"

#define OMCI_ALARM_MODE_SKIP_ARC	0x01

#define REBOOT_FLAGS_MASK		0x03
#define REBOOT_FLAGS_RESERVED		0x03

#define SYNC_TIME_MONTH			2
#define SYNC_TIME_DAY			3
#define SYNC_TIME_HOUR			4
#define SYNC_TIME_MINUTE		5
#define SYNC_TIME_SECOND		6
#define SYNC_TIME_MONTH_MAX		12
#define SYNC_TIME_DAY_MAX		31
#define SYNC_TIME_HOUR_MAX		23
#define SYNC_TIME_MINUTE_MAX		59
#define SYNC_TIME_SECOND_MAX		59

/**
 * struct action - one request under execution
 * @omci: the core
 * @req: the request
 * @reply: the response, positioned at the start of the contents
 * @cls: the class the request names, once looked up
 * @inst: the instance the request names, once looked up
 * @failed: the attributes the response names as failed or unsupported
 * @mds: the request changed the MIB; the MIB data sync counter moves
 * @reboot: the request is an accepted reboot; the reboot runs once the
 *          response is queued
 */
struct action {
	struct omci *omci;
	const struct omci_frame *req;
	struct omci_msg *reply;
	const struct me_class *cls;
	struct mib_inst *inst;
	uint16_t failed;
	bool mds;
	bool reboot;
};

/**
 * enum mt_lookup - what execute() looks up before the handler runs
 * @MT_LOOKUP_INSTANCE: the class and the instance
 * @MT_LOOKUP_CLASS: the class only; the handler creates the instance
 * @MT_LOOKUP_OWN: nothing; the handler checks the request first and looks
 *                 up itself
 */
enum mt_lookup {
	MT_LOOKUP_INSTANCE,
	MT_LOOKUP_CLASS,
	MT_LOOKUP_OWN,
};

/**
 * enum mt_refusal - the response to a request whose lookup failed
 * @MT_REFUSE_RESULT: one result byte
 * @MT_REFUSE_COUNT: a count of 0; the response has no result field (ITU-T
 *                   G.988 clauses A.2.10, A.2.14, A.3.10 and A.3.14)
 * @MT_REFUSE_NONE: no contents; the response has no result field
 */
enum mt_refusal {
	MT_REFUSE_RESULT,
	MT_REFUSE_COUNT,
	MT_REFUSE_NONE,
};

/**
 * struct mt_handler - how the ONU serves one message type
 * @run: the handler; it writes the response contents
 * @bit: the enum me_action bit a class needs for the message type
 * @lookup: enum mt_lookup
 * @refusal: enum mt_refusal
 * @mds: a success moves the MIB data sync counter whatever the handler
 *       says; for the software image actions of ITU-T G.988 Table
 *       11.2.2-1
 */
struct mt_handler {
	int (*run)(struct action *action);
	uint32_t bit;
	uint8_t lookup;
	uint8_t refusal;
	bool mds;
};

/**
 * omci_result_name - the name of a result code
 * @result: enum omci_result
 *
 * Return: the name.
 */
const char *omci_result_name(int result)
{
	switch (result) {
	case OMCI_RESULT_PROCESSING_ERROR:
		return "processing error";
	case OMCI_RESULT_NOT_SUPPORTED:
		return "not supported";
	case OMCI_RESULT_PARAMETER_ERROR:
		return "parameter error";
	case OMCI_RESULT_UNKNOWN_ME:
		return "unknown managed entity";
	case OMCI_RESULT_UNKNOWN_INSTANCE:
		return "unknown instance";
	case OMCI_RESULT_DEVICE_BUSY:
		return "device busy";
	case OMCI_RESULT_INSTANCE_EXISTS:
		return "instance exists";
	case OMCI_RESULT_ATTRIBUTES_FAILED:
		return "attributes failed or unknown";
	default:
		return "unknown result";
	}
}

/**
 * reject_find - the entry of a kind of refused request
 * @omci: the core
 * @req: the request
 *
 * Return: the entry with the class and the message type of @req, or NULL.
 */
static struct omci_reject *reject_find(struct omci *omci,
				       const struct omci_frame *req)
{
	unsigned int i;

	for (i = 0; i < omci->n_rejects; i++) {
		if (omci->rejects[i].class_id == req->class_id &&
		    omci->rejects[i].mt == req->mt)
			return &omci->rejects[i];
	}
	return NULL;
}

static void reject_last_set(struct omci_reject *kind,
			    const struct action *action, int result)
{
	kind->instance = action->req->instance;
	kind->failed = action->failed;
	kind->result = result;
}

/**
 * reject_report - log and count a refused request
 * @action: the action of the request
 * @result: its result
 *
 * An OLT asks again at every provisioning run for what the ONU refused,
 * often without a MIB reset between the runs. Each kind of refusal, a
 * class and a message type, is logged as a warning once after the start
 * or the last MIB reset; a repeat is counted and logged at debug level.
 * Once OMCI_REJECT_KINDS_MAX kinds are known, one warning says that new
 * kinds are not logged; the counters of struct omci_stats carry the rest.
 * The class in the report traces a refusal to an OLT quirk.
 */
static void reject_report(const struct action *action, int result)
{
	const struct omci_frame *req = action->req;
	struct omci *omci = action->omci;
	const struct me_class *cls = me_class_find(req->class_id);
	const char *name = cls ? cls->name : "unknown class";
	struct omci_reject *kind = reject_find(omci, req);

	if (kind) {
		kind->count++;
		reject_last_set(kind, action, result);
		LOG_D(
		      "OMCI request refused again, %s: %s %s (%u), instance 0x%04x, %u times",
		      omci_result_name(result), omci_mt_name(req->mt), name,
		      req->class_id, req->instance, kind->count);
		return;
	}
	if (omci->n_rejects == OMCI_REJECT_KINDS_MAX) {
		if (!omci->rejects_full)
			LOG_W(
			      "further kinds of OMCI rejections are not reported; read the counters");
		omci->rejects_full = true;
		return;
	}

	kind = &omci->rejects[omci->n_rejects++];
	kind->class_id = req->class_id;
	kind->mt = req->mt;
	kind->count = 1;
	reject_last_set(kind, action, result);
	LOG_W("OMCI request refused, %s: %s %s (%u), instance 0x%04x",
	      omci_result_name(result), omci_mt_name(req->mt), name,
	      req->class_id, req->instance);
}

/**
 * entity_for - the protocol entity that answers a request
 * @omci: the core
 * @req: the request
 *
 * ITU-T G.988 clause B.2.2: a baseline request goes to the low or the
 * high priority entity by its priority bit; the extended message set has
 * an entity of its own.
 *
 * Return: the entity.
 */
static struct omci_entity *entity_for(struct omci *omci,
				      const struct omci_frame *req)
{
	if (req->extended)
		return &omci->entity[OMCI_ENTITY_EXTENDED];
	if (req->priority)
		return &omci->entity[OMCI_ENTITY_HIGH];
	return &omci->entity[OMCI_ENTITY_LOW];
}

/**
 * replay_exempt - whether a repeated request runs again
 * @ent: the protocol entity, with the last response it sent
 *
 * A download section that failed and an end software download that
 * answered processing error or device busy are executed again when the
 * OLT repeats them: the OLT sends the window again, or polls the end of
 * the download until the image check is done.
 *
 * Return: true when a repeated request is executed instead of answered
 * with the cached response.
 */
static bool replay_exempt(const struct omci_entity *ent)
{
	if (ent->mt == OMCI_MT_DOWNLOAD_SECTION &&
	    ent->result != OMCI_RESULT_OK)
		return true;
	if (ent->mt == OMCI_MT_END_SW_DOWNLOAD &&
	    (ent->result == OMCI_RESULT_PROCESSING_ERROR ||
	     ent->result == OMCI_RESULT_DEVICE_BUSY))
		return true;
	return false;
}

/**
 * replay_match - whether a request repeats the one a protocol entity answered
 * @ent: the protocol entity, with the last response it sent
 * @req: the request
 *
 * ITU-T G.988 clause B.2.1 has the OLT send the original request again,
 * so a repeat carries the TCI, the message type, the class and the
 * instance of the request answered. A request that shares only the TCI,
 * as after a restart of the OLT's counter, is a new request. The response
 * copied the class and the instance of its request.
 *
 * Return: true when @req is a repeat of the cached request.
 */
static bool replay_match(const struct omci_entity *ent,
			 const struct omci_frame *req)
{
	return ent->valid && ent->tci == req->tci && ent->mt == req->mt &&
	       omci_get_u16(ent->pdu + 4) == req->class_id &&
	       omci_get_u16(ent->pdu + 6) == req->instance;
}

/**
 * result_reply - write the result byte of a response
 * @action: the action
 * @result: enum omci_result
 *
 * Return: @result.
 */
static int result_reply(struct action *action, int result)
{
	omci_msg_put_u8(action->reply, result);
	return result;
}

/**
 * lookup - find the class and the instance a request names
 * @action: the action; @action->cls and @action->inst are set
 * @bit: the enum me_action bit of the message type
 * @need_inst: the instance must exist
 *
 * The class must be served (omci_class_served()) and accept the message
 * type.
 *
 * Return: OMCI_RESULT_OK, OMCI_RESULT_UNKNOWN_ME,
 * OMCI_RESULT_NOT_SUPPORTED or OMCI_RESULT_UNKNOWN_INSTANCE.
 */
static int lookup(struct action *action, uint32_t bit, bool need_inst)
{
	const struct omci_frame *req = action->req;

	action->cls = me_class_find(req->class_id);
	if (!omci_class_served(action->omci, action->cls)) {
		action->omci->stats.unknown_class++;
		return OMCI_RESULT_UNKNOWN_ME;
	}
	if (!((action->cls->actions | action->cls->optional_actions) & bit)) {
		action->omci->stats.unsupported++;
		return OMCI_RESULT_NOT_SUPPORTED;
	}
	if (!need_inst)
		return OMCI_RESULT_OK;
	action->inst = mib_inst_find(&action->omci->mib, req->class_id,
				     req->instance);
	if (!action->inst) {
		action->omci->stats.unknown_instance++;
		return OMCI_RESULT_UNKNOWN_INSTANCE;
	}
	return OMCI_RESULT_OK;
}

/**
 * table_row_set - apply one row of a Set or set table to a table attribute
 * @action: the action
 * @attr: the table attribute
 * @row: the row, attr->size bytes
 * @later: the rows of the same command that follow, or NULL
 * @later_len: their length
 *
 * The pre_set hook of the class may refuse the row first. The
 * row_classify hook of the class decides what the row does; without one,
 * the convention of omci_table_row_set() applies; without a convention,
 * the row is written keyed on its whole length.
 *
 * Return: 0 when applied, -1 when refused or memory is short.
 */
static int table_row_set(struct action *action, const struct me_attr *attr,
			 const uint8_t *row, const uint8_t *later,
			 size_t later_len)
{
	const struct me_ops *hooks = omci_hooks_find(action->omci,
						     action->cls->id);
	size_t key_len = attr->size;
	enum row_op op = ROW_WRITE;
	struct mib_row *existing;
	int ret;

	if (hooks && hooks->pre_set &&
	    hooks->pre_set(action->omci, action->inst, attr->n, row))
		return -1;

	if (hooks && hooks->row_classify) {
		op = hooks->row_classify(action->omci, action->inst, attr->n,
					 row, &key_len);
	} else {
		ret = omci_table_row_set(action->inst, attr, row, later,
					 later_len);
		if (ret <= 0)
			return ret;
	}

	switch (op) {
	case ROW_WRITE:
		existing = mib_row_find(action->inst, attr->n, row, key_len);
		if (existing) {
			memcpy(existing->data, row, attr->size);
			return 0;
		}
		return mib_row_add(action->inst, attr->n, row, attr->size) ?
		       0 : -1;
	case ROW_DELETE:
		existing = mib_row_find(action->inst, attr->n, row, key_len);
		if (existing)
			mib_row_del(existing);
		return 0;
	case ROW_CLEAR:
		mib_rows_clear(action->inst, attr->n);
		return 0;
	default:
		return -1;
	}
}

static bool span_holds(const struct me_span *spans, unsigned int count,
		       uint32_t value)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (value >= spans[i].min && value <= spans[i].max)
			return true;
	}
	return false;
}

static uint32_t value_uint(const struct me_attr *attr, const uint8_t *value)
{
	switch (attr->size) {
	case 1:
		return value[0];
	case 2:
		return omci_get_u16(value);
	default:
		return omci_get_u32(value);
	}
}

static bool pointer_legal(struct action *action, const struct me_attr *attr,
			  uint16_t instance)
{
	const struct me_class *target = me_class_find(attr->pointer);

	if (!instance && (attr->flags & ME_ATTR_NULL_ZERO))
		return true;
	if (instance == 0xffff && (attr->flags & ME_ATTR_NULL_ONES))
		return true;
	if (mib_inst_find(&action->omci->mib, attr->pointer, instance))
		return true;
	if (!omci_class_served(action->omci, target) ||
	    !((target->actions | target->optional_actions) & ME_ACT_CREATE))
		return false;
	LOG_N("%s 0x%04x: %s names %s 0x%04x, which does not exist",
	      action->cls->name, action->req->instance, attr->name,
	      target->name, instance);
	return true;
}

static bool value_legal(struct action *action, const struct me_attr *attr,
			const uint8_t *value)
{
	uint32_t number;

	if (!attr->n_legal && !attr->pointer)
		return true;
	number = value_uint(attr, value);
	if (attr->n_legal && !span_holds(attr->legal, attr->n_legal, number))
		return false;
	if (!attr->pointer)
		return true;
	return pointer_legal(action, attr, number);
}

static int create_refuse(struct action *action, uint16_t exec_mask)
{
	result_reply(action, OMCI_RESULT_PARAMETER_ERROR);
	omci_msg_put_u16(action->reply, exec_mask);
	action->failed = exec_mask;
	return OMCI_RESULT_PARAMETER_ERROR;
}

/**
 * act_create - execute a create
 * @action: the request and its response
 *
 * Return: the result code written.
 */
static int act_create(struct action *action)
{
	const struct omci_frame *req = action->req;
	const struct me_class *cls = action->cls;
	const struct me_ops *hooks;
	struct mib_inst *inst;
	uint16_t exec_mask = 0;
	unsigned int i;
	size_t pos = 0;
	int result;

	if (mib_inst_find(&action->omci->mib, req->class_id, req->instance))
		return result_reply(action, OMCI_RESULT_INSTANCE_EXISTS);
	if (cls->n_ids && !span_holds(cls->ids, cls->n_ids, req->instance))
		return create_refuse(action, 0);

	inst = mib_inst_create(&action->omci->mib, action->cls, req->instance,
			       ME_CREATED_BY_OLT);
	if (!inst)
		return result_reply(action, OMCI_RESULT_PROCESSING_ERROR);

	for (i = 0; i < action->cls->n_attrs; i++) {
		const struct me_attr *attr = &action->cls->attrs[i];

		if (!(attr->access & ME_ACCESS_SBC) ||
		    (attr->flags & ME_ATTR_TABLE))
			continue;
		if (pos + attr->size > req->len) {
			mib_inst_delete(&action->omci->mib, inst);
			return create_refuse(action, 0);
		}
		if (attr->flags & ME_ATTR_SUPPORTED) {
			memcpy(inst->blob + attr->offset, req->data + pos,
			       attr->size);
			if (!value_legal(action, attr, req->data + pos))
				exec_mask |= ME_ATTR_MASK(attr->n);
		}
		pos += attr->size;
	}
	if (exec_mask) {
		mib_inst_delete(&action->omci->mib, inst);
		return create_refuse(action, exec_mask);
	}
	omci_table_defaults(inst);

	result = pm_create_check(inst, &exec_mask);
	hooks = omci_hooks_find(action->omci, action->cls->id);
	if (!result && hooks && hooks->create)
		result = hooks->create(action->omci, inst, &exec_mask);
	if (result) {
		mib_inst_delete(&action->omci->mib, inst);
		if (result == OMCI_RESULT_PARAMETER_ERROR)
			return create_refuse(action, exec_mask);
		return result_reply(action, result);
	}
	pm_inst_created(action->omci, inst);
	action->inst = inst;
	action->mds = true;
	return result_reply(action, OMCI_RESULT_OK);
}

/**
 * act_delete - execute a delete
 * @action: the action
 *
 * Only an instance the OLT created can be deleted; the destroy hook of the
 * class may refuse. The latches, queued notifications and PM bins of the
 * instance go with it.
 *
 * Return: the result code written.
 */
static int act_delete(struct action *action)
{
	const struct me_ops *hooks;
	int result;

	if (action->inst->creator != ME_CREATED_BY_OLT)
		return result_reply(action, OMCI_RESULT_NOT_SUPPORTED);

	hooks = omci_hooks_find(action->omci, action->cls->id);
	if (hooks && hooks->destroy) {
		result = hooks->destroy(action->omci, action->inst);
		if (result)
			return result_reply(action, result);
	}
	latch_drop(action->omci, action->inst->class_id,
		   action->inst->instance);
	notify_inst_deleted(action->omci, action->inst);
	pm_inst_deleted(action->omci, action->inst);
	mib_inst_delete(&action->omci->mib, action->inst);
	action->inst = NULL;
	action->mds = true;
	return result_reply(action, OMCI_RESULT_OK);
}

/**
 * set_mask_check - check that a Set can be interpreted before it writes
 * @cls: the class of the target instance
 * @req: the Set request
 * @mask: its attribute mask
 *
 * Every bit of @mask must name an attribute of @cls and every value must
 * lie within the contents of @req. ITU-T G.988 clause A.1.1 transfers a
 * command to execution only when it was interpreted without errors.
 *
 * Return: true when the Set can be executed.
 */
static bool set_mask_check(const struct me_class *cls,
			   const struct omci_frame *req, uint16_t mask)
{
	size_t pos = 2;
	unsigned int n;

	for (n = 1; n <= ME_ATTR_MAX; n++) {
		const struct me_attr *attr;

		if (!(mask & ME_ATTR_MASK(n)))
			continue;
		attr = me_class_attr(cls, n);
		if (!attr || pos + attr->size > req->len)
			return false;
		pos += attr->size;
	}
	return true;
}

/**
 * set_values_find - point at the value of each attribute of a Set
 * @cls: the class of the target instance
 * @req: the Set request
 * @mask: its attribute mask, checked by set_mask_check()
 * @values: filled per mask number: the value of an attribute that is
 *          supported, writable and not a table, else NULL; index 0 unused
 */
static void set_values_find(const struct me_class *cls,
			    const struct omci_frame *req, uint16_t mask,
			    const uint8_t *values[ME_ATTR_MAX + 1])
{
	size_t pos = 2;
	unsigned int n;

	for (n = 0; n <= ME_ATTR_MAX; n++)
		values[n] = NULL;
	for (n = 1; n <= ME_ATTR_MAX; n++) {
		const struct me_attr *attr;

		if (!(mask & ME_ATTR_MASK(n)))
			continue;
		attr = me_class_attr(cls, n);
		if ((attr->flags & ME_ATTR_SUPPORTED) &&
		    (attr->access & ME_ACCESS_W) &&
		    !(attr->flags & ME_ATTR_TABLE))
			values[n] = req->data + pos;
		pos += attr->size;
	}
}

/**
 * set_hooks_check - let the class refuse a Set before it writes anything
 * @action: the action
 * @hooks: the hooks of the class, or NULL
 * @values: the values of the Set, from set_values_find()
 *
 * Only a supported, writable attribute that is not a table goes to the
 * class's set_check hook.
 *
 * Return: 0, or the result that refuses the whole Set.
 */
static int set_hooks_check(struct action *action, const struct me_ops *hooks,
			   const uint8_t *const values[ME_ATTR_MAX + 1])
{
	unsigned int n;
	int result;

	if (!hooks || !hooks->set_check)
		return 0;
	for (n = 1; n <= ME_ATTR_MAX; n++) {
		if (!values[n])
			continue;
		result = hooks->set_check(action->omci, action->inst, n,
					  values[n]);
		if (result)
			return result;
	}
	return 0;
}

/**
 * act_set - execute a Set
 * @action: the action
 *
 * A Set whose mask or contents cannot be interpreted answers parameter
 * error and changes nothing, as does a Set the class refuses whole
 * (set_hooks_check()), such as a change of a QoS attribute that the QoS
 * configuration flexibility of ONU2-G fixes (ITU-T G.988 clause 9.2.10).
 * Otherwise every attribute that can be written is written; the others
 * are named in the optional-attribute and attribute execution masks of
 * result 9. A value that the dictionary does not list as legal is not
 * written, nor is a pointer to an instance that only the ONU creates and
 * that does not exist (ITU-T G.988 clause A.1.1). The class's
 * set_values_check hook sees all values of the Set at once and names those
 * that break a rule between attributes, such as the order of the ANI-G
 * thresholds; they are not written. The MIB data
 * sync counter moves when at least one attribute was written (ITU-T
 * G.988 Table 11.2.2-1 NOTE 1, clause I.1.2.2). A write of the ARC
 * attribute, or of the administrative state of a locked instance, reports
 * the alarms that the suppression held (notify_resume()).
 *
 * Return: the result code written.
 */
static int act_set(struct action *action)
{
	const struct omci_frame *req = action->req;
	const uint8_t *values[ME_ATTR_MAX + 1];
	const struct me_ops *hooks;
	uint16_t mask, opt_mask = 0, exec_mask = 0, applied = 0, refused = 0;
	uint16_t crossed = 0;
	size_t pos = 2;
	unsigned int n;
	bool was_locked;
	int result;

	result = lookup(action, ME_ACT_SET, true);
	if (result)
		return result_reply(action, result);
	if (req->len < 2)
		return result_reply(action, OMCI_RESULT_PARAMETER_ERROR);

	hooks = omci_hooks_find(action->omci, action->cls->id);
	mask = omci_get_u16(req->data);
	if (!set_mask_check(action->cls, req, mask))
		return result_reply(action, OMCI_RESULT_PARAMETER_ERROR);
	set_values_find(action->cls, req, mask, values);
	result = set_hooks_check(action, hooks, values);
	if (result)
		return result_reply(action, result);
	if (hooks && hooks->set_values_check)
		crossed = hooks->set_values_check(action->omci, action->inst,
						  values);
	was_locked = action->cls->admin_attr &&
		     mib_attr_uint(action->inst, action->cls->admin_attr) == 1;
	for (n = 1; n <= ME_ATTR_MAX; n++) {
		uint16_t bit = ME_ATTR_MASK(n);
		const struct me_attr *attr;
		const uint8_t *value;

		if (!(mask & bit))
			continue;
		attr = me_class_attr(action->cls, n);
		value = req->data + pos;
		pos += attr->size;

		if (!(attr->flags & ME_ATTR_SUPPORTED)) {
			opt_mask |= bit;
			continue;
		}
		if (!(attr->access & ME_ACCESS_W)) {
			exec_mask |= bit;
			continue;
		}
		if (attr->flags & ME_ATTR_TABLE) {
			if (table_row_set(action, attr, value, NULL, 0) < 0)
				exec_mask |= bit;
			else
				applied |= bit;
			continue;
		}
		if (!value_legal(action, attr, value)) {
			exec_mask |= bit;
			continue;
		}
		if (pm_attr_refused(action->inst, n, value)) {
			refused |= bit;
			continue;
		}
		if (crossed & bit) {
			exec_mask |= bit;
			continue;
		}
		if (hooks && hooks->pre_set &&
		    hooks->pre_set(action->omci, action->inst, n, value)) {
			exec_mask |= bit;
			continue;
		}
		memcpy(action->inst->blob + attr->offset, value, attr->size);
		applied |= bit;
	}

	if (applied) {
		action->mds = true;
		if (action->cls->pm != ME_PM_NONE)
			pm_inst_set(action->omci, action->inst, applied);
		if (hooks && hooks->post_set)
			hooks->post_set(action->omci, action->inst, applied);
		if (action->cls->arc_attr &&
		    (applied & (ME_ATTR_MASK(action->cls->arc_attr) |
				ME_ATTR_MASK(action->cls->arc_attr + 1))))
			notify_arc_update(action->omci, action->inst);
		if ((action->cls->arc_attr &&
		     (applied & ME_ATTR_MASK(action->cls->arc_attr))) ||
		    (was_locked &&
		     (applied & ME_ATTR_MASK(action->cls->admin_attr))))
			notify_resume(action->omci, action->inst);
	}
	exec_mask |= refused;
	action->failed = opt_mask | exec_mask;
	if (action->failed) {
		result_reply(action, OMCI_RESULT_ATTRIBUTES_FAILED);
		omci_msg_put_u16(action->reply, opt_mask);
		omci_msg_put_u16(action->reply, exec_mask);
		return OMCI_RESULT_ATTRIBUTES_FAILED;
	}
	return result_reply(action, OMCI_RESULT_OK);
}

/**
 * act_get - answer a Get
 * @action: the action
 *
 * An attribute that a live hook could not read is answered as not
 * executed (ITU-T G.988 clause A.1.1, result 1001).
 *
 * Return: the result of the response.
 */
static int act_get(struct action *action)
{
	const struct omci_frame *req = action->req;
	struct omci_msg *msg = action->reply;
	const struct me_ops *hooks;
	uint16_t mask, absent = 0, out_mask = 0, opt_mask = 0, exec_mask = 0;
	uint16_t failed = 0;
	size_t limit, used = 0;
	unsigned int n;

	if (req->len < 2)
		return result_reply(action, OMCI_RESULT_PARAMETER_ERROR);

	mask = omci_get_u16(req->data);
	hooks = omci_hooks_find(action->omci, action->cls->id);
	if (action->cls->pm != ME_PM_NONE)
		absent = pm_fill(action->omci, action->inst, mask);
	if (hooks && hooks->get_live)
		failed = hooks->get_live(action->omci, action->inst, mask);

	limit = omci_get_reply_begin(msg);
	for (n = 1; n <= ME_ATTR_MAX; n++) {
		uint16_t bit = ME_ATTR_MASK(n);
		const struct me_attr *attr;

		if (!(mask & bit))
			continue;
		attr = me_class_attr(action->cls, n);
		if (!attr || !(attr->flags & ME_ATTR_SUPPORTED)) {
			opt_mask |= bit;
			continue;
		}
		if (absent & bit) {
			pm_absent_mark(attr, &opt_mask, &exec_mask);
			continue;
		}
		if (failed & bit) {
			exec_mask |= bit;
			continue;
		}
		if (!(attr->access & ME_ACCESS_R)) {
			exec_mask |= bit;
			continue;
		}
		if (attr->flags & ME_ATTR_TABLE) {
			if (used + 4 > limit)
				continue;
			if (latch_set(action->omci, action->inst, n) < 0) {
				exec_mask |= bit;
				continue;
			}
			omci_msg_put_u32(msg, mib_rows_size(action->inst, n));
			used += 4;
			out_mask |= bit;
			continue;
		}
		if (used + attr->size > limit)
			continue;
		omci_msg_put(msg, action->inst->blob + attr->offset,
			     attr->size);
		used += attr->size;
		out_mask |= bit;
	}
	action->failed = opt_mask | exec_mask;
	return omci_get_reply_end(msg, used, out_mask, opt_mask, exec_mask);
}

/**
 * mask_table_attr - the table attribute that an attribute mask names
 * @cls: the class
 * @mask: the mask of a get next or set table command
 *
 * Return: the attribute, or NULL when @mask does not have exactly one bit
 * set or that bit names no table attribute of @cls.
 */
static const struct me_attr *mask_table_attr(const struct me_class *cls,
					     uint16_t mask)
{
	const struct me_attr *attr = NULL;
	unsigned int n;

	for (n = 1; n <= ME_ATTR_MAX; n++) {
		if (mask == ME_ATTR_MASK(n)) {
			attr = me_class_attr(cls, n);
			break;
		}
	}
	if (!attr || !(attr->flags & ME_ATTR_TABLE))
		return NULL;
	return attr;
}

/**
 * act_get_next - answer one get next command from a latched table
 * @action: the action
 *
 * A baseline response carries 29 bytes of the table. An extended response
 * carries up to 1963 bytes: the result and the attribute mask come first
 * in the 1966 bytes of contents (ITU-T G.988 clause A.2.38).
 *
 * Return: the result code written.
 */
static int act_get_next(struct action *action)
{
	const struct omci_frame *req = action->req;
	struct omci_msg *msg = action->reply;
	const struct me_attr *attr;
	struct omci_latch *latch;
	uint16_t mask, seq;
	size_t stride, offset, len;

	if (req->len < 4)
		return result_reply(action, OMCI_RESULT_PARAMETER_ERROR);

	mask = omci_get_u16(req->data);
	seq = omci_get_u16(req->data + 2);
	attr = mask_table_attr(action->cls, mask);
	if (!attr)
		return result_reply(action, OMCI_RESULT_PARAMETER_ERROR);
	latch = latch_find(action->omci, action->inst->class_id,
			   action->inst->instance, attr->n);
	if (!latch)
		return result_reply(action, OMCI_RESULT_PROCESSING_ERROR);

	stride = req->extended ? OMCI_EXTENDED_CONTENTS_MAX - 3 :
				 OMCI_GET_NEXT_BASELINE;
	offset = (size_t)seq * stride;
	if (offset && offset >= latch->len)
		return result_reply(action, OMCI_RESULT_PARAMETER_ERROR);
	len = latch->len - offset;
	if (len > stride)
		len = stride;
	latch->expiry = omci_now(action->omci) + OMCI_LATCH_TIMEOUT_MS;

	omci_msg_put_u8(msg, OMCI_RESULT_OK);
	omci_msg_put_u16(msg, mask);
	omci_msg_put(msg, latch->data + offset, len);
	return OMCI_RESULT_OK;
}

/**
 * count_refuse - answer a refused command whose response holds a count
 * @action: the action
 * @result: the reason, counted but not sent
 *
 * The responses to get all alarms and MIB upload carry the number of
 * subsequent commands and no result field (ITU-T G.988 clauses A.2.10,
 * A.2.14, A.3.10 and A.3.14). A refusal answers a count of 0.
 *
 * Return: @result.
 */
static int count_refuse(struct action *action, int result)
{
	omci_msg_put_u16(action->reply, 0);
	return result;
}

/**
 * act_get_all_alarms - latch the alarm state for get all alarms next
 * @action: the action
 *
 * Bit 1 of the alarm retrieval mode leaves out the instances under ARC;
 * the other bits are reserved (ITU-T G.988 clause A.2.9).
 *
 * Return: the result code; the response carries only the count.
 */
static int act_get_all_alarms(struct action *action)
{
	const struct omci_frame *req = action->req;
	int count;

	count = alarms_build(action->omci,
			     req->len < 1 ||
			     !(req->data[0] & OMCI_ALARM_MODE_SKIP_ARC));
	if (count < 0)
		return count_refuse(action, OMCI_RESULT_PROCESSING_ERROR);
	action->omci->alarm_seq = 0;
	omci_msg_put_u16(action->reply, count);
	return OMCI_RESULT_OK;
}

/**
 * act_get_all_alarms_next - answer one get all alarms next command
 * @action: the action
 *
 * A command without a snapshot entry answers no contents: the zeroed
 * contents in the baseline set (omci_msg_finish() pads a response with
 * zeros), nothing in the extended set.
 *
 * Return: OMCI_RESULT_OK; the response has no result field.
 */
static int act_get_all_alarms_next(struct action *action)
{
	const struct omci_frame *req = action->req;

	if (req->len >= 2)
		alarms_next(action->omci, omci_get_u16(req->data),
			    action->reply);
	return OMCI_RESULT_OK;
}

/**
 * act_mib_upload - latch a copy of the MIB for MIB upload next
 * @action: the action
 *
 * Return: the result code; the response carries only the count.
 */
static int act_mib_upload(struct action *action)
{
	int count;

	count = upload_build(action->omci, action->req->extended);
	if (count < 0)
		return count_refuse(action, OMCI_RESULT_PROCESSING_ERROR);
	action->omci->stats.mib_uploads++;
	omci_msg_put_u16(action->reply, count);
	return OMCI_RESULT_OK;
}

/**
 * act_mib_upload_next - answer one MIB upload next command
 * @action: the action
 *
 * A command without a snapshot entry answers no contents: the zeroed
 * contents in the baseline set (omci_msg_finish() pads a response with
 * zeros), nothing in the extended set.
 *
 * Return: OMCI_RESULT_OK; the response has no result field.
 */
static int act_mib_upload_next(struct action *action)
{
	const struct omci_frame *req = action->req;

	if (req->len >= 2)
		upload_next(action->omci, omci_get_u16(req->data),
			    req->extended, action->reply);
	return OMCI_RESULT_OK;
}

/**
 * omci_mib_reset - reset the MIB to its default
 * @omci: the core
 *
 * The MIB reset of ITU-T G.988 clause 9.1.3: the MIB data sync goes to 0
 * and the MIB to the seed. The queued notifications, the uploads, the
 * alarms, the latches and the PM history go with it.
 */
void omci_mib_reset(struct omci *omci)
{
	notify_queue_clear(omci);
	upload_free(omci);
	alarms_free(omci);
	latches_free(omci);
	pm_free(omci);
	mib_clear(&omci->mib);
	omci->ops->seed(omci);
	swdl_mib_seeded(omci);
	omci_security_mib_reset(omci);
	omci->stats.mib_resets++;
	omci->n_rejects = 0;
	omci->rejects_full = false;
	if (omci->ops->mib_reset)
		omci->ops->mib_reset(omci);
}

/**
 * act_mib_reset - the MIB reset message
 * @action: the action
 *
 * Return: the result code of the response.
 */
static int act_mib_reset(struct action *action)
{
	omci_mib_reset(action->omci);
	action->inst = NULL;
	return result_reply(action, OMCI_RESULT_OK);
}

/**
 * act_test - run the test of a test command
 * @action: the action
 *
 * The test hook of the class runs the test; a class without one does not
 * support the command.
 *
 * Return: the result code written.
 */
static int act_test(struct action *action)
{
	const struct me_ops *hooks;

	hooks = omci_hooks_find(action->omci, action->cls->id);
	if (!hooks || !hooks->test)
		return result_reply(action, OMCI_RESULT_NOT_SUPPORTED);
	return result_reply(action, hooks->test(action->omci, action->inst,
						 action->req));
}

/**
 * act_reboot - accept a Reboot
 * @action: the action
 *
 * The reboot itself is left to omci_dispatch(), which starts it once the
 * response is queued.
 *
 * Return: the result code written.
 */
static int act_reboot(struct action *action)
{
	const struct omci_frame *req = action->req;

	if (!action->omci->ops->reboot)
		return result_reply(action, OMCI_RESULT_NOT_SUPPORTED);
	if (req->len &&
	    (req->data[0] & REBOOT_FLAGS_MASK) == REBOOT_FLAGS_RESERVED)
		return result_reply(action, OMCI_RESULT_PARAMETER_ERROR);
	action->reboot = true;
	return result_reply(action, OMCI_RESULT_OK);
}

static bool sync_time_valid(const uint8_t *time, size_t len)
{
	static const uint8_t zero[PM_SYNC_TIME_LEN];

	if (len < PM_SYNC_TIME_LEN || !memcmp(time, zero, PM_SYNC_TIME_LEN))
		return true;
	return time[SYNC_TIME_MONTH] <= SYNC_TIME_MONTH_MAX &&
	       time[SYNC_TIME_DAY] <= SYNC_TIME_DAY_MAX &&
	       time[SYNC_TIME_HOUR] <= SYNC_TIME_HOUR_MAX &&
	       time[SYNC_TIME_MINUTE] <= SYNC_TIME_MINUTE_MAX &&
	       time[SYNC_TIME_SECOND] <= SYNC_TIME_SECOND_MAX;
}

/**
 * act_sync_time - execute a synchronize time command
 * @action: the action
 *
 * The response carries the success result and the result info byte of
 * pm_sync_time().
 *
 * Return: the result code written.
 */
static int act_sync_time(struct action *action)
{
	int info;

	if (!sync_time_valid(action->req->data, action->req->len))
		return result_reply(action, OMCI_RESULT_PARAMETER_ERROR);
	info = pm_sync_time(action->omci, action->req->data,
			    action->req->len);
	result_reply(action, OMCI_RESULT_OK);
	omci_msg_put_u8(action->reply, info);
	return OMCI_RESULT_OK;
}

/**
 * act_get_current_data - answer a get current data command
 * @action: the action
 *
 * Only a PM class supports the command; pm_get_current() writes the
 * response.
 *
 * Return: the result code written.
 */
static int act_get_current_data(struct action *action)
{
	const struct omci_frame *req = action->req;

	if (req->len < 2)
		return result_reply(action, OMCI_RESULT_PARAMETER_ERROR);
	if (action->cls->pm == ME_PM_NONE)
		return result_reply(action, OMCI_RESULT_NOT_SUPPORTED);
	return pm_get_current(action->omci, action->inst,
			      omci_get_u16(req->data), action->reply,
			      req->extended);
}

/**
 * act_class - execute a software download message
 * @action: the action
 *
 * swdl_action() serves the software image class; no other class serves
 * these messages.
 *
 * Return: the result code written.
 */
static int act_class(struct action *action)
{
	if (action->cls->id != ME_CLASS_SOFTWARE_IMAGE)
		return result_reply(action, OMCI_RESULT_NOT_SUPPORTED);
	return swdl_action(action->omci, action->inst, action->req,
			   action->reply);
}

/**
 * act_set_table - write rows of one table attribute (extended set only)
 * @action: the action
 *
 * An optional table attribute the ONU does not support answers result 9,
 * as the Set of it does (ITU-T G.988 Table A.1.1-1, clause A.2.43); the
 * response has no attribute masks to name it.
 *
 * Return: the result code written.
 */
static int act_set_table(struct action *action)
{
	const struct omci_frame *req = action->req;
	const struct me_attr *attr;
	size_t pos = 2;
	bool failed = false;
	int result;

	if (!req->extended)
		return result_reply(action, OMCI_RESULT_NOT_SUPPORTED);
	result = lookup(action, ME_ACT_SET_TABLE, true);
	if (result)
		return result_reply(action, result);
	if (req->len < 2)
		return result_reply(action, OMCI_RESULT_PARAMETER_ERROR);

	attr = mask_table_attr(action->cls, omci_get_u16(req->data));
	if (!attr || !(attr->access & ME_ACCESS_W))
		return result_reply(action, OMCI_RESULT_PARAMETER_ERROR);
	if (!(attr->flags & ME_ATTR_SUPPORTED))
		return result_reply(action, OMCI_RESULT_ATTRIBUTES_FAILED);
	if (!attr->size || (req->len - pos) % attr->size)
		return result_reply(action, OMCI_RESULT_PARAMETER_ERROR);

	while (pos + attr->size <= req->len) {
		const uint8_t *row = req->data + pos;

		pos += attr->size;
		if (table_row_set(action, attr, row, req->data + pos,
				  req->len - pos) < 0)
			failed = true;
		else
			action->mds = true;
	}
	return result_reply(action, failed ? OMCI_RESULT_ATTRIBUTES_FAILED :
					     OMCI_RESULT_OK);
}

static const struct mt_handler mt_handlers[OMCI_MT_MASK + 1] = {
	[OMCI_MT_CREATE] = { act_create, ME_ACT_CREATE, MT_LOOKUP_CLASS,
			     MT_REFUSE_RESULT, false },
	[OMCI_MT_DELETE] = { act_delete, ME_ACT_DELETE, MT_LOOKUP_INSTANCE,
			     MT_REFUSE_RESULT, false },
	[OMCI_MT_SET] = { act_set, ME_ACT_SET, MT_LOOKUP_OWN,
			  MT_REFUSE_RESULT, false },
	[OMCI_MT_GET] = { act_get, ME_ACT_GET, MT_LOOKUP_INSTANCE,
			  MT_REFUSE_RESULT, false },
	[OMCI_MT_GET_ALL_ALARMS] = { act_get_all_alarms, ME_ACT_GET_ALL_ALARMS,
				     MT_LOOKUP_INSTANCE, MT_REFUSE_COUNT,
				     false },
	[OMCI_MT_GET_ALL_ALARMS_NEXT] = { act_get_all_alarms_next,
					  ME_ACT_GET_ALL_ALARMS,
					  MT_LOOKUP_INSTANCE, MT_REFUSE_NONE,
					  false },
	[OMCI_MT_MIB_UPLOAD] = { act_mib_upload, ME_ACT_MIB_UPLOAD,
				 MT_LOOKUP_INSTANCE, MT_REFUSE_COUNT, false },
	[OMCI_MT_MIB_UPLOAD_NEXT] = { act_mib_upload_next, ME_ACT_MIB_UPLOAD,
				      MT_LOOKUP_INSTANCE, MT_REFUSE_NONE,
				      false },
	[OMCI_MT_MIB_RESET] = { act_mib_reset, ME_ACT_MIB_RESET,
				MT_LOOKUP_INSTANCE, MT_REFUSE_RESULT, false },
	[OMCI_MT_TEST] = { act_test, ME_ACT_TEST, MT_LOOKUP_INSTANCE,
			   MT_REFUSE_RESULT, false },
	[OMCI_MT_START_SW_DOWNLOAD] = { act_class, ME_ACT_START_SW_DOWNLOAD,
					MT_LOOKUP_INSTANCE, MT_REFUSE_RESULT,
					true },
	[OMCI_MT_DOWNLOAD_SECTION] = { act_class, ME_ACT_DOWNLOAD_SECTION,
				       MT_LOOKUP_INSTANCE, MT_REFUSE_RESULT,
				       false },
	[OMCI_MT_END_SW_DOWNLOAD] = { act_class, ME_ACT_END_SW_DOWNLOAD,
				      MT_LOOKUP_INSTANCE, MT_REFUSE_RESULT,
				      true },
	[OMCI_MT_ACTIVATE_IMAGE] = { act_class, ME_ACT_ACTIVATE_IMAGE,
				     MT_LOOKUP_INSTANCE, MT_REFUSE_RESULT,
				     true },
	[OMCI_MT_COMMIT_IMAGE] = { act_class, ME_ACT_COMMIT_IMAGE,
				   MT_LOOKUP_INSTANCE, MT_REFUSE_RESULT, true },
	[OMCI_MT_SYNC_TIME] = { act_sync_time, ME_ACT_SYNC_TIME,
				MT_LOOKUP_INSTANCE, MT_REFUSE_RESULT, false },
	[OMCI_MT_REBOOT] = { act_reboot, ME_ACT_REBOOT, MT_LOOKUP_INSTANCE,
			     MT_REFUSE_RESULT, false },
	[OMCI_MT_GET_NEXT] = { act_get_next, ME_ACT_GET_NEXT,
			       MT_LOOKUP_INSTANCE, MT_REFUSE_RESULT, false },
	[OMCI_MT_GET_CURRENT_DATA] = { act_get_current_data,
				       ME_ACT_GET_CURRENT_DATA,
				       MT_LOOKUP_INSTANCE, MT_REFUSE_RESULT,
				       false },
	[OMCI_MT_SET_TABLE] = { act_set_table, ME_ACT_SET_TABLE, MT_LOOKUP_OWN,
				MT_REFUSE_RESULT, false },
};

/**
 * omci_mt_action - the action bit of a message type the ONU serves
 * @mt: the message type, enum omci_mt
 *
 * Return: the enum me_action bit a class must have for @mt, or 0 when no
 * handler serves @mt.
 */
uint32_t omci_mt_action(uint8_t mt)
{
	if (mt > OMCI_MT_MASK || !mt_handlers[mt].run)
		return 0;
	return mt_handlers[mt].bit;
}

/**
 * lookup_refuse - answer a request whose lookup failed
 * @action: the action
 * @handler: the handler of its message type
 * @result: the result of the lookup
 *
 * Return: @result.
 */
static int lookup_refuse(struct action *action,
			 const struct mt_handler *handler, int result)
{
	switch (handler->refusal) {
	case MT_REFUSE_RESULT:
		return result_reply(action, result);
	case MT_REFUSE_COUNT:
		return count_refuse(action, result);
	default:
		return result;
	}
}

/**
 * execute - run the handler of the message type of a request
 * @action: the action
 *
 * mt_handlers[] holds, per message type, the handler, the action bit the
 * class must have, what is looked up first and how a failed lookup is
 * answered. A type without a handler (reserved, or an alarm, attribute
 * value change or test result from the OLT) answers not supported. The
 * Set and the set table look up themselves: the Set honors a vendor
 * escape first (set2default_run()), the set table refuses the baseline
 * set first. A successful software image action moves the MIB data sync
 * counter; the other handlers decide for themselves.
 *
 * Return: the result code of the response.
 */
static int execute(struct action *action)
{
	const struct mt_handler *handler = &mt_handlers[action->req->mt &
							 OMCI_MT_MASK];
	int result;

	if (!handler->run) {
		action->omci->stats.unsupported++;
		return result_reply(action, OMCI_RESULT_NOT_SUPPORTED);
	}
	if (handler->lookup != MT_LOOKUP_OWN) {
		result = lookup(action, handler->bit,
				handler->lookup == MT_LOOKUP_INSTANCE);
		if (result)
			return lookup_refuse(action, handler, result);
	}
	result = handler->run(action);
	if (result == OMCI_RESULT_OK && handler->mds)
		action->mds = true;
	return result;
}

/**
 * omci_dispatch - execute one request and answer it
 * @omci: the core
 * @req: the decoded request
 *
 * A repeated acknowledged request re-sends the cached response of its
 * protocol entity (ITU-T G.988 clause B.2.2); a repeat matches the TCI,
 * the message type, the class and the instance (replay_match()). A
 * request without AR is executed and not answered. An accepted Reboot
 * runs the reboot callback after its response is queued.
 *
 * Return: 0.
 */
int omci_dispatch(struct omci *omci, const struct omci_frame *req)
{
	struct omci_entity *ent = entity_for(omci, req);
	struct omci_msg reply;
	struct action action = {
		.omci = omci,
		.req = req,
		.reply = &reply,
	};
	int result;
	size_t len;

	if (req->ar && replay_match(ent, req) && !replay_exempt(ent)) {
		omci->stats.duplicates++;
		if (omci->ops->tx(omci, ent->pdu, ent->len, req->priority) >= 0)
			omci->stats.tx++;
		return 0;
	}

	omci_msg_reply_init(&reply, req);
	result = execute(&action);
	if (result != OMCI_RESULT_OK) {
		omci->stats.failures++;
		reject_report(&action, result);
	}

	if (req->ar) {
		len = omci_msg_finish(&reply);
		memcpy(ent->pdu, reply.buf, len);
		ent->len = len;
		ent->tci = req->tci;
		ent->mt = req->mt;
		ent->result = result;
		ent->valid = true;
		if (omci->ops->tx(omci, ent->pdu, ent->len, req->priority) >= 0)
			omci->stats.tx++;
	} else {
		ent->valid = false;
		omci->stats.rx_unacknowledged++;
	}

	if (action.mds) {
		mib_mds_bump(&omci->mib);
		if (omci->ops->mib_changed)
			omci->ops->mib_changed(omci);
	}
	if (action.reboot)
		omci->ops->reboot(omci);
	return 0;
}
