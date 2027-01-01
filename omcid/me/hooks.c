// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <math.h>
#include <string.h>

#include <libubox/utils.h>

#include "ethernet.h"
#include "log.h"
#include "me/bridge_live.h"
#include "model/model.h"
#include "omcid.h"
#include "optics.h"
#include "seed.h"

#define ONU2_G_SECURITY_MODE	5
#define ONU2_G_GEM_PORTS	9
#define ONU2_G_SYSUPTIME	10
#define ONU2_G_CONNECTIVITY	12
#define ONU2_G_QOS_FLEXIBILITY	13

#define QOS_FLEX_QUEUE_PORT		0x0001
#define QOS_FLEX_QUEUE_SCHEDULER	0x0002
#define QOS_FLEX_SCHEDULER_TCONT	0x0004
#define QOS_FLEX_SCHEDULER_POLICY	0x0008
#define QOS_FLEX_TCONT_POLICY		0x0010
#define QOS_FLEX_QUEUE_PRIORITY		0x0020

#define SCHEDULER_TCONT			1
#define QUEUE_RELATED_PORT		6
#define QUEUE_SCHEDULER			7
#define QUEUE_PORT_SLOT			0
#define QUEUE_PORT_NUMBER		1
#define QUEUE_PORT_PRIORITY		2
#define QUEUE_PRIORITY_LEN		2

#define ONU_G_TRAFFIC_OPTION	4
#define TRAFFIC_OPTION_RATE	1

#define GEM_CTP_TCONT			2
#define GEM_CTP_DIRECTION		3
#define GEM_CTP_QUEUE_US		4
#define GEM_CTP_ENCRYPTION_STATE	8
#define GEM_CTP_KEY_RING		10
#define GEM_CTP_UNENCRYPTED		0

#define TCONT_ALLOC_ID			1
#define GPON_ALLOC_ID_DEFAULT_MAX	253
#define GPON_ALLOC_ID_BROADCAST		254
#define GPON_ALLOC_ID_MAX		4095
#define XGPON_ALLOC_ID_DEFAULT_MAX	1020
#define XGPON_ALLOC_ID_GRANT_MIN	1021
#define XGPON_ALLOC_ID_GRANT_MAX	1023
#define XGPON_ALLOC_ID_MAX		16383
#define GPON_PORT_ID_MIN		0
#define GPON_PORT_ID_MAX		4095
#define XGPON_PORT_ID_MIN		1021
#define XG_PON_PORT_ID_MIN		1023
#define XGPON_PORT_ID_MAX		65534
#define PORT_ID_COUNT			65536

#define ANI_G_OPTICAL_LEVEL	10
#define ANI_G_RESPONSE_TIME	13
#define ANI_G_TRANSMIT_LEVEL	14
#define ANI_G_LEVELS		(ME_ATTR_MASK(ANI_G_OPTICAL_LEVEL) | \
				 ME_ATTR_MASK(ANI_G_TRANSMIT_LEVEL))
#define DBUW_STEPS_AT_0_DBM	15000
#define ANI_G_RESPONSE_MIN	34000
#define ANI_G_RESPONSE_MAX	36000

#define TEST_TYPE_UNSUPPORTED	0
#define TEST_SELECT_MASK	0x0f
#define TEST_SELECT_SELF	0x07
#define SELF_TEST_FAILED	0
#define SELF_TEST_PASSED	1

#define ADMIN_STATE_LOCKED		1

#define UNI_G_CAPABILITY		3
#define UNI_G_NON_OMCI_ID		4
#define UNI_G_OMCI_ONLY			0

#define CARDHOLDER_EXPECTED_TYPE	2
#define CARDHOLDER_EXPECTED_EQUIPMENT	4

#define BRIDGE_CONFIG_PORT_COUNT	5

#define UNI_SENSED_TYPE			2
#define UNI_LOOPBACK			4
#define UNI_LOOPBACK_NONE		0
#define UNI_CONFIG_IND			7
#define UNI_FRAME_SIZE_MIN		64
#define UNI_FRAME_SIZE_MAX		2000
#define UNI_SENSED_TYPE_ETHERNET	CIRCUIT_PACK_TYPE_10_100_1000
#define UNI_ALARM_LAN_LOS		0

#define ANI_TEST_VOLTAGE	1
#define ANI_TEST_RX_POWER	3
#define ANI_TEST_TX_POWER	5
#define ANI_TEST_BIAS		9
#define ANI_TEST_TEMPERATURE	12

static const uint8_t mcast_ops_checked[] = {
	MCAST_OPS_VERSION, MCAST_OPS_FUNCTION, MCAST_OPS_US_TAG_CONTROL,
	MCAST_OPS_DS_TCI,
};

/**
 * onu_g_pre_set - check a Set of the ONU-G
 * @omci: the core
 * @inst: the ONU-G
 * @attr_num: the attribute
 * @value: the new value
 *
 * The administrative state takes 0 (unlocked) or 1 (locked), ITU-T G.988
 * clause 9.1.1.
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for another
 * administrative state.
 */
static int onu_g_pre_set(struct omci *omci, struct mib_inst *inst,
			 unsigned int attr_num, const uint8_t *value)
{
	switch (attr_num) {
	case ONU_G_ADMIN_STATE:
		return value[0] > 1 ? OMCI_RESULT_PARAMETER_ERROR :
				      OMCI_RESULT_OK;
	default:
		return OMCI_RESULT_OK;
	}
}

/**
 * onu_g_post_set - log a change of the administrative state of the ONU-G
 * @omci: the core
 * @inst: the ONU-G
 * @mask: the attributes the Set wrote
 */
static void onu_g_post_set(struct omci *omci, struct mib_inst *inst,
			   uint16_t mask)
{
	if (mask & ME_ATTR_MASK(ONU_G_ADMIN_STATE))
		LOG_N("ONU-G administrative state %s",
		      mib_attr_uint(inst, ONU_G_ADMIN_STATE) ? "locked" :
							       "unlocked");
}

/**
 * test_result_queue - queue the result of a test the ONU ran
 * @omci: the core
 * @inst: the tested instance
 * @req: the test request
 * @contents: the test result contents
 * @len: their length
 *
 * A successful test response promises a test result message (ITU-T G.988
 * clause A.1.5). A result that cannot be queued makes the response device
 * busy instead (clause A.1.1).
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_DEVICE_BUSY when the result
 * cannot be queued.
 */
static int test_result_queue(struct omci *omci, struct mib_inst *inst,
			     const struct omci_frame *req,
			     const uint8_t *contents, size_t len)
{
	if (omci_test_result(omci, inst->class_id, inst->instance, req->tci,
			     req->extended, contents, len))
		return OMCI_RESULT_DEVICE_BUSY;
	return OMCI_RESULT_OK;
}

/**
 * onu_g_test - run the self test of the ONU-G
 * @omci: the core
 * @inst: the ONU-G
 * @req: the test request
 *
 * The self test passes when the PON device answers, is present and the
 * OMCC is open. Its result follows the response as a test result message.
 *
 * Return: OMCI_RESULT_OK, OMCI_RESULT_NOT_SUPPORTED for any other select
 * test or OMCI_RESULT_DEVICE_BUSY when the result cannot be queued.
 */
static int onu_g_test(struct omci *omci, struct mib_inst *inst,
		      const struct omci_frame *req)
{
	struct omcid *onu = omci->priv;
	uint8_t result[4] = { 0 };
	bool passed;

	if (!req->len || (req->data[0] & TEST_SELECT_MASK) != TEST_SELECT_SELF)
		return OMCI_RESULT_NOT_SUPPORTED;
	passed = !omcid_pon_dev_refresh(&onu->pon) && onu->pon.caps.present &&
		 onu->omcc_open;
	result[1] = passed ? SELF_TEST_PASSED : SELF_TEST_FAILED;
	LOG_N("ONU-G self-test %s", passed ? "passed" : "failed");
	return test_result_queue(omci, inst, req, result, sizeof(result));
}

static const struct me_ops onu_g_ops = {
	.class_id = ME_CLASS_ONU_G,
	.pre_set = onu_g_pre_set,
	.post_set = onu_g_post_set,
	.test = onu_g_test,
};

/**
 * side_create - create an entity the ONU keeps beside an OLT-created one
 * @omci: the core
 * @class_id: the class
 * @instance: the instance
 *
 * An instance that exists already is kept.
 *
 * Return: the instance, or NULL when the class is unknown or the create
 * failed.
 */
static struct mib_inst *side_create(struct omci *omci, uint16_t class_id,
				    uint16_t instance)
{
	const struct me_class *cls = me_class_find(class_id);
	struct mib_inst *inst;

	if (!cls)
		return NULL;
	inst = mib_inst_find(&omci->mib, class_id, instance);
	if (inst)
		return inst;
	return mib_inst_create(&omci->mib, cls, instance, ME_CREATED_BY_ONU);
}

/**
 * side_delete - delete an entity the ONU kept beside an OLT-created one
 * @omci: the core
 * @class_id: the class
 * @instance: the instance
 *
 * The latched tables, the queued notifications and the PM history of the
 * instance go with it.
 */
static void side_delete(struct omci *omci, uint16_t class_id,
			uint16_t instance)
{
	struct mib_inst *inst = mib_inst_find(&omci->mib, class_id, instance);

	if (!inst)
		return;
	latch_drop(omci, class_id, instance);
	notify_inst_deleted(omci, inst);
	pm_inst_deleted(omci, inst);
	mib_inst_delete(&omci->mib, inst);
}

/**
 * onu2_g_get_live - fill the live attributes of the ONU2-G
 * @omci: the core
 * @inst: the ONU2-G
 * @mask: the attributes about to be read
 *
 * The SysUpTime counts 10 ms intervals since the ONU booted (ITU-T G.988
 * clause 9.1.2): omcid_now() reads the monotonic clock, which counts from
 * the boot of the system.
 *
 * Return: 0, every attribute is filled.
 */
static uint16_t onu2_g_get_live(struct omci *omci, struct mib_inst *inst,
				uint16_t mask)
{
	if (mask & ME_ATTR_MASK(ONU2_G_SYSUPTIME))
		mib_attr_uint_set(inst, ONU2_G_SYSUPTIME,
				  (uint32_t)(omcid_now() / 10));
	return 0;
}

/**
 * onu2_g_pre_set - check a Set of the ONU2-G
 * @omci: the core
 * @inst: the ONU2-G
 * @attr_num: the attribute
 * @value: the new value
 *
 * The security mode takes only 1, AES-128, the one the ONU supports. The
 * current connectivity mode takes 0 to 7 (ITU-T G.988 clause 9.1.2).
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for another value.
 */
static int onu2_g_pre_set(struct omci *omci, struct mib_inst *inst,
			  unsigned int attr_num, const uint8_t *value)
{
	switch (attr_num) {
	case ONU2_G_SECURITY_MODE:
		return value[0] == 1 ? OMCI_RESULT_OK :
				       OMCI_RESULT_PARAMETER_ERROR;
	case ONU2_G_CONNECTIVITY:
		return value[0] <= 7 ? OMCI_RESULT_OK :
				       OMCI_RESULT_PARAMETER_ERROR;
	default:
		return OMCI_RESULT_OK;
	}
}

static const struct me_ops onu2_g_ops = {
	.class_id = ME_CLASS_ONU2_G,
	.get_live = onu2_g_get_live,
	.pre_set = onu2_g_pre_set,
};

static bool gem_ctp_encrypted(struct omci *omci, struct mib_inst *inst)
{
	struct omcid *onu = omci->priv;
	int encrypted = omcid_pon_gem_encrypted(&onu->pon,
						mib_attr_uint(inst,
							      GEM_CTP_PORT_ID));

	if (encrypted >= 0)
		return encrypted;
	switch (mib_attr_uint(inst, GEM_CTP_KEY_RING)) {
	case PON_GEM_KEY_RING_UNICAST:
	case PON_GEM_KEY_RING_BROADCAST:
	case PON_GEM_KEY_RING_UNICAST_DOWNSTREAM:
		return true;
	default:
		return false;
	}
}

/**
 * gem_ctp_get_live - fill the encryption state of a GEM port network CTP
 * @omci: the core
 * @inst: the GEM port network CTP
 * @mask: the attributes about to be read
 *
 * An encrypted port reads the security mode of the ONU2-G. The kernel knows
 * whether a port is encrypted. Without its answer the key ring decides.
 *
 * Return: 0, every attribute is filled.
 */
static uint16_t gem_ctp_get_live(struct omci *omci, struct mib_inst *inst,
				 uint16_t mask)
{
	struct mib_inst *onu2 = mib_inst_find(&omci->mib, ME_CLASS_ONU2_G, 0);
	uint8_t state = GEM_CTP_UNENCRYPTED;

	if (!(mask & ME_ATTR_MASK(GEM_CTP_ENCRYPTION_STATE)))
		return 0;
	if (onu2 && gem_ctp_encrypted(omci, inst))
		state = mib_attr_uint(onu2, ONU2_G_SECURITY_MODE);
	mib_attr_uint_set(inst, GEM_CTP_ENCRYPTION_STATE, state);
	return 0;
}

/**
 * gem_port_id_check - check a Port-ID against the TC layer of the PON
 * @omci: the core
 * @port_id: the Port-ID
 *
 * The GEM port of the OMCC carries the OMCI alone (ITU-T G.984.3 clause
 * 9.2.3.14).
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for a Port-ID that no
 * GEM port of the TC layer can have or that belongs to the OMCC.
 */
static int gem_port_id_check(const struct omci *omci, uint16_t port_id)
{
	const struct omcid *onu = omci->priv;
	const struct pon_caps *caps = &onu->pon.caps;
	uint16_t min = XGPON_PORT_ID_MIN;
	uint16_t max = XGPON_PORT_ID_MAX;

	if (omci->tc_layer == OMCI_TC_LAYER_G984) {
		min = GPON_PORT_ID_MIN;
		max = GPON_PORT_ID_MAX;
	}
	if (omci->tc_layer == OMCI_TC_LAYER_XG_PON)
		min = XG_PON_PORT_ID_MIN;
	if (port_id < min || port_id > max)
		return OMCI_RESULT_PARAMETER_ERROR;
	if (caps->omcc_port_id_set && port_id == caps->omcc_port_id)
		return OMCI_RESULT_PARAMETER_ERROR;
	return OMCI_RESULT_OK;
}

static bool gem_port_room(struct omci *omci, struct mib_inst *inst,
			  uint16_t port_id)
{
	struct mib_inst *onu2 = mib_inst_find(&omci->mib, ME_CLASS_ONU2_G, 0);
	uint8_t seen[PORT_ID_COUNT / 8] = { 0 };
	struct mib_inst *other;
	unsigned int ports = 0;

	mib_for_each_inst(&omci->mib, other) {
		uint16_t id;

		if (other == inst || other->class_id != ME_CLASS_GEM_CTP)
			continue;
		id = mib_attr_uint(other, GEM_CTP_PORT_ID);
		if (id == port_id)
			return true;
		if (seen[id / 8] & (1 << (id % 8)))
			continue;
		seen[id / 8] |= 1 << (id % 8);
		ports++;
	}
	return !onu2 || ports < mib_attr_uint(onu2, ONU2_G_GEM_PORTS);
}

static bool gem_queue_served(struct omci *omci, uint16_t instance,
			     uint8_t direction, uint16_t queue)
{
	struct mib_inst *onu_g = mib_inst_find(&omci->mib, ME_CLASS_ONU_G, 0);
	bool found;

	if (direction == GEM_DIR_DOWNSTREAM)
		return true;
	if (onu_g &&
	    mib_attr_uint(onu_g, ONU_G_TRAFFIC_OPTION) == TRAFFIC_OPTION_RATE)
		return true;
	found = mib_inst_find(&omci->mib, ME_CLASS_PRIORITY_QUEUE, queue);
	if (found && (queue & QUEUE_UPSTREAM))
		return true;
	if (found && queue)
		return false;
	LOG_N("GEM port network CTP 0x%04x: the upstream pointer 0x%04x names no priority queue",
	      instance, queue);
	return true;
}

static bool gem_tcont_served(struct omci *omci, uint8_t direction,
			     uint16_t tcont)
{
	return direction == GEM_DIR_DOWNSTREAM ||
	       mib_inst_find(&omci->mib, ME_CLASS_TCONT, tcont);
}

/**
 * gem_ctp_create - check a new GEM port network CTP
 * @omci: the core
 * @inst: the GEM port network CTP
 * @exec_mask: gets the Port-ID, the T-CONT pointer and the traffic
 *	       management pointer for upstream when they are refused
 *
 * Return: OMCI_RESULT_OK, OMCI_RESULT_PARAMETER_ERROR for a Port-ID that
 * gem_port_id_check() refuses, a pointer to a T-CONT that does not exist or a
 * pointer to a downstream priority queue, or OMCI_RESULT_PROCESSING_ERROR for
 * a Port-ID beyond the number that the ONU2-G reports.
 */
static int gem_ctp_create(struct omci *omci, struct mib_inst *inst,
			  uint16_t *exec_mask)
{
	uint8_t direction = mib_attr_uint(inst, GEM_CTP_DIRECTION);

	if (gem_port_id_check(omci, mib_attr_uint(inst, GEM_CTP_PORT_ID)))
		*exec_mask |= ME_ATTR_MASK(GEM_CTP_PORT_ID);
	if (!gem_tcont_served(omci, direction,
			      mib_attr_uint(inst, GEM_CTP_TCONT)))
		*exec_mask |= ME_ATTR_MASK(GEM_CTP_TCONT);
	if (!gem_queue_served(omci, inst->instance, direction,
			      mib_attr_uint(inst, GEM_CTP_QUEUE_US)))
		*exec_mask |= ME_ATTR_MASK(GEM_CTP_QUEUE_US);
	if (*exec_mask)
		return OMCI_RESULT_PARAMETER_ERROR;
	if (!gem_port_room(omci, inst, mib_attr_uint(inst, GEM_CTP_PORT_ID)))
		return OMCI_RESULT_PROCESSING_ERROR;
	return OMCI_RESULT_OK;
}

static uint16_t gem_ctp_values_check(struct omci *omci, struct mib_inst *inst,
				     const uint8_t *const *values)
{
	const uint8_t *direction_new = values[GEM_CTP_DIRECTION];
	const uint8_t *tcont_new = values[GEM_CTP_TCONT];
	const uint8_t *queue_new = values[GEM_CTP_QUEUE_US];
	uint8_t direction = mib_attr_uint(inst, GEM_CTP_DIRECTION);
	uint16_t tcont = mib_attr_uint(inst, GEM_CTP_TCONT);
	uint16_t queue = mib_attr_uint(inst, GEM_CTP_QUEUE_US);
	uint16_t direction_bit = 0, tcont_bit = 0, queue_bit = 0, refused = 0;

	if (direction_new) {
		direction_bit = ME_ATTR_MASK(GEM_CTP_DIRECTION);
		direction = direction_new[0];
	}
	if (tcont_new) {
		tcont_bit = ME_ATTR_MASK(GEM_CTP_TCONT);
		tcont = omci_get_u16(tcont_new);
	}
	if (queue_new) {
		queue_bit = ME_ATTR_MASK(GEM_CTP_QUEUE_US);
		queue = omci_get_u16(queue_new);
	}
	if ((direction_bit | tcont_bit) &&
	    !gem_tcont_served(omci, direction, tcont))
		refused |= direction_bit | tcont_bit;
	if ((direction_bit | queue_bit) &&
	    !gem_queue_served(omci, inst->instance, direction, queue))
		refused |= direction_bit | queue_bit;
	return refused;
}

/**
 * gem_ctp_pre_set - check an attribute in a Set of a GEM port network CTP
 * @omci: the core
 * @inst: the GEM port network CTP
 * @attr_num: the attribute
 * @value: the new value
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for a Port-ID that
 * gem_port_id_check() refuses or that is beyond the number that the ONU2-G
 * reports.
 */
static int gem_ctp_pre_set(struct omci *omci, struct mib_inst *inst,
			   unsigned int attr_num, const uint8_t *value)
{
	uint16_t port_id;

	if (attr_num != GEM_CTP_PORT_ID)
		return OMCI_RESULT_OK;
	port_id = omci_get_u16(value);
	if (!gem_port_room(omci, inst, port_id))
		return OMCI_RESULT_PARAMETER_ERROR;
	return gem_port_id_check(omci, port_id);
}

static const struct me_ops gem_ctp_ops = {
	.class_id = ME_CLASS_GEM_CTP,
	.create = gem_ctp_create,
	.pre_set = gem_ctp_pre_set,
	.set_values_check = gem_ctp_values_check,
	.get_live = gem_ctp_get_live,
};

/**
 * ani_g_thresholds_check - check the thresholds of a Set of the ANI-G
 * @omci: the core
 * @inst: the ANI-G
 * @values: the new values by mask number, NULL for one the Set leaves
 *
 * ITU-T G.988 clause 9.2.1 allows an SF threshold of 3 to 8 and an SD
 * threshold of 4 to 10; the SD threshold must be lower than the SF
 * threshold (x > y), so its exponent is the larger. A value out of its
 * range is refused. The order is checked on the pair the ANI-G would
 * hold after the Set: a threshold the Set carries and takes, else the
 * stored one. A pair out of order refuses every threshold the Set
 * carries.
 *
 * Return: the ME_ATTR_MASK() bits of the thresholds to refuse.
 */
static uint16_t ani_g_thresholds_check(struct omci *omci, struct mib_inst *inst,
				       const uint8_t *const *values)
{
	const uint8_t *sf_new = values[ANI_G_SF_THRESHOLD];
	const uint8_t *sd_new = values[ANI_G_SD_THRESHOLD];
	uint16_t sf_bit = ME_ATTR_MASK(ANI_G_SF_THRESHOLD);
	uint16_t sd_bit = ME_ATTR_MASK(ANI_G_SD_THRESHOLD);
	uint64_t sf = mib_attr_uint(inst, ANI_G_SF_THRESHOLD);
	uint64_t sd = mib_attr_uint(inst, ANI_G_SD_THRESHOLD);
	uint16_t carried = 0, refused = 0;

	if (sf_new) {
		carried |= sf_bit;
		if (sf_new[0] < ANI_G_SF_MIN || sf_new[0] > ANI_G_SF_MAX)
			refused |= sf_bit;
		else
			sf = sf_new[0];
	}
	if (sd_new) {
		carried |= sd_bit;
		if (sd_new[0] < ANI_G_SD_MIN || sd_new[0] > ANI_G_SD_MAX)
			refused |= sd_bit;
		else
			sd = sd_new[0];
	}
	if (sf >= sd)
		refused |= carried;
	return refused;
}

/**
 * clamp16 - round a value into a signed 16 bit field
 * @value: the value
 *
 * Return: @value rounded to the nearest integer, limited to -32768 to
 * 32767.
 */
static int16_t clamp16(double value)
{
	if (value > 32767.0)
		return 32767;
	if (value < -32768.0)
		return -32768;
	return (int16_t)lround(value);
}

/**
 * clamp_u16 - round a value into an unsigned 16 bit field
 * @value: the value
 *
 * Return: @value rounded to the nearest integer, limited to 0 to 65535.
 */
static uint16_t clamp_u16(double value)
{
	if (value > 65535.0)
		return 65535;
	if (value < 0.0)
		return 0;
	return (uint16_t)lround(value);
}

/**
 * power_dbuw - a power in steps of 0.002 dB referred to 1 uW
 * @uw: the power in microwatts
 * @out: the level, written when there is one
 *
 * Decibel-microwatts at 0.002 dB per step is 10*log10(uW) / 0.002, which
 * is 5000*log10(uW). No light is not 0 dBuW, so it reports as unsupported
 * rather than as a measurement of one microwatt.
 *
 * Return: false for a power of zero.
 */
static bool power_dbuw(uint32_t uw, int16_t *out)
{
	if (!uw)
		return false;

	*out = clamp16(5000.0 * log10((double)uw));

	return true;
}

/**
 * test_put - append one test of the optical line supervision result
 * @pos: where the test goes
 * @type: the test type of ITU-T G.988 clause A.3.39.5
 * @value: the two bytes of the value, a signed value in 2s complement
 *
 * Return: the position after the test.
 */
static uint8_t *test_put(uint8_t *pos, uint8_t type, uint16_t value)
{
	*pos++ = type;
	*pos++ = (uint8_t)(value >> 8);
	*pos++ = (uint8_t)value;

	return pos;
}

/**
 * test_put_unsupported - append a test the ONU could not take
 * @pos: where the test goes
 *
 * An unsupported test carries type 0 and two zero bytes.
 *
 * Return: the position after the test.
 */
static uint8_t *test_put_unsupported(uint8_t *pos)
{
	return test_put(pos, TEST_TYPE_UNSUPPORTED, 0);
}

/**
 * ani_g_test - run the optical line supervision test of the ANI-G
 * @omci: the core
 * @inst: the ANI-G
 * @req: the test request
 *
 * Only select test 7, the self test, runs (ITU-T G.988 clause A.3.21.1).
 * Its result follows the response as a test result message: the optical
 * line supervision result of clause A.3.39.5, five tests of three bytes,
 * then the general purpose buffer pointer, which is zero because this
 * test needs no buffer. The resolutions are the Recommendation's: 20 mV,
 * 0.002 dB on a decibel-microwatt, 2 uA and 1/256 of a degree Celsius. A
 * reading the ONU could not take reports as an unsupported test.
 *
 * Return: OMCI_RESULT_OK, OMCI_RESULT_NOT_SUPPORTED for any other select
 * test or OMCI_RESULT_DEVICE_BUSY when the result cannot be queued.
 */
static int ani_g_test(struct omci *omci, struct mib_inst *inst,
		      const struct omci_frame *req)
{
	struct omcid *onu = omci->priv;
	uint8_t result[5 * 3 + 2];
	uint8_t *pos = result;
	struct optics optics;
	int16_t power;

	if (!req->len || (req->data[0] & TEST_SELECT_MASK) != TEST_SELECT_SELF)
		return OMCI_RESULT_NOT_SUPPORTED;

	memset(result, 0, sizeof(result));

	if (optics_read(onu->cfg.optics_hwmon, &optics)) {
		unsigned int i;

		for (i = 0; i < 5; i++)
			pos = test_put_unsupported(pos);
		return test_result_queue(omci, inst, req, result,
					 sizeof(result));
	}

	if (optics.voltage_known)
		pos = test_put(pos, ANI_TEST_VOLTAGE,
			       clamp16(optics.voltage_mv / 20.0));
	else
		pos = test_put_unsupported(pos);

	if (optics.rx_known && power_dbuw(optics.rx_uw, &power))
		pos = test_put(pos, ANI_TEST_RX_POWER, power);
	else
		pos = test_put_unsupported(pos);

	if (optics.tx_known && power_dbuw(optics.tx_uw, &power))
		pos = test_put(pos, ANI_TEST_TX_POWER, power);
	else
		pos = test_put_unsupported(pos);

	if (optics.bias_known)
		pos = test_put(pos, ANI_TEST_BIAS,
			       clamp_u16(optics.bias_ma * 500.0));
	else
		pos = test_put_unsupported(pos);

	if (optics.temperature_known)
		pos = test_put(pos, ANI_TEST_TEMPERATURE,
			       clamp16(optics.temperature_mc * 256.0 / 1000.0));
	else
		pos = test_put_unsupported(pos);

	return test_result_queue(omci, inst, req, result, sizeof(result));
}

/**
 * ani_g_levels_fill - fill the optical levels of the ANI-G
 * @onu: the daemon
 * @inst: the ANI-G
 * @mask: the levels about to be read
 *
 * The levels are referred to 1 mW at 0.002 dB per step (ITU-T G.988 clause
 * 9.2.1): the decibel-microwatts of the optical module less 30 dB. No light
 * is no measurement.
 *
 * Return: the bits of @mask whose level could not be read.
 */
static uint16_t ani_g_levels_fill(struct omcid *onu, struct mib_inst *inst,
				  uint16_t mask)
{
	uint16_t failed = 0;
	struct optics optics;
	int16_t level;

	if (optics_read(onu->cfg.optics_hwmon, &optics))
		return mask;
	if (optics.rx_known && power_dbuw(optics.rx_uw, &level))
		mib_attr_uint_set(inst, ANI_G_OPTICAL_LEVEL,
				  (uint16_t)(level - DBUW_STEPS_AT_0_DBM));
	else
		failed |= ME_ATTR_MASK(ANI_G_OPTICAL_LEVEL);
	if (optics.tx_known && power_dbuw(optics.tx_uw, &level))
		mib_attr_uint_set(inst, ANI_G_TRANSMIT_LEVEL,
				  (uint16_t)(level - DBUW_STEPS_AT_0_DBM));
	else
		failed |= ME_ATTR_MASK(ANI_G_TRANSMIT_LEVEL);
	return failed & mask;
}

/**
 * ani_g_get_live - fill the live attributes of the ANI-G
 * @omci: the core
 * @inst: the ANI-G
 * @mask: the attributes about to be read
 *
 * Return: the bits of @mask whose value could not be read.
 */
static uint16_t ani_g_get_live(struct omci *omci, struct mib_inst *inst,
			       uint16_t mask)
{
	struct omcid *onu = omci->priv;
	uint16_t failed = 0;
	uint32_t rt;

	if (mask & ANI_G_LEVELS)
		failed = ani_g_levels_fill(onu, inst, mask & ANI_G_LEVELS);
	if (!(mask & ME_ATTR_MASK(ANI_G_RESPONSE_TIME)))
		return failed;
	if (!onu->pon.caps.response_time_set) {
		mib_attr_uint_set(inst, ANI_G_RESPONSE_TIME, 0);
		return failed;
	}
	rt = onu->pon.caps.response_time;
	if (rt < ANI_G_RESPONSE_MIN)
		rt = ANI_G_RESPONSE_MIN;
	if (rt > ANI_G_RESPONSE_MAX)
		rt = ANI_G_RESPONSE_MAX;
	mib_attr_uint_set(inst, ANI_G_RESPONSE_TIME, rt);
	return failed;
}

static const struct me_ops ani_g_ops = {
	.class_id = ME_CLASS_ANI_G,
	.get_live = ani_g_get_live,
	.set_values_check = ani_g_thresholds_check,
	.test = ani_g_test,
};

/**
 * qos_flexible - whether ONU2-G lets the OLT change a QoS attribute
 * @omci: the core
 * @bit: the QOS_FLEX_ bit of the QoS configuration flexibility
 *
 * Return: true when ONU2-G attribute 13 has @bit set (ITU-T G.988 clause
 * 9.1.2).
 */
static bool qos_flexible(struct omci *omci, uint16_t bit)
{
	struct mib_inst *onu2 = mib_inst_find(&omci->mib, ME_CLASS_ONU2_G, 0);

	return onu2 && (mib_attr_uint(onu2, ONU2_G_QOS_FLEXIBILITY) & bit);
}

static bool attr_changes(struct mib_inst *inst, unsigned int attr_num,
			 const uint8_t *value)
{
	const struct me_attr *attr = me_class_attr(inst->cls, attr_num);
	const uint8_t *old = mib_attr_ptr(inst, attr_num);

	return attr && old && memcmp(old, value, attr->size);
}

/**
 * qos_fixed_check - refuse a change of a QoS attribute the ONU fixes
 * @omci: the core
 * @inst: the instance
 * @attr_num: the attribute
 * @value: the new value
 * @bit: the QOS_FLEX_ bit that makes the attribute writable
 *
 * A Set of the value the attribute holds changes nothing and is accepted.
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for a change that
 * the QoS configuration flexibility does not allow.
 */
static int qos_fixed_check(struct omci *omci, struct mib_inst *inst,
			   unsigned int attr_num, const uint8_t *value,
			   uint16_t bit)
{
	if (!attr_changes(inst, attr_num, value) || qos_flexible(omci, bit))
		return OMCI_RESULT_OK;
	return OMCI_RESULT_PARAMETER_ERROR;
}

static int cardholder_pre_set(struct omci *omci, struct mib_inst *inst,
			      unsigned int attr_num, const uint8_t *value)
{
	if (attr_num < CARDHOLDER_EXPECTED_TYPE ||
	    attr_num > CARDHOLDER_EXPECTED_EQUIPMENT)
		return OMCI_RESULT_OK;
	if (attr_changes(inst, attr_num, value))
		return OMCI_RESULT_PARAMETER_ERROR;
	return OMCI_RESULT_OK;
}

static const struct me_ops cardholder_ops = {
	.class_id = ME_CLASS_CARDHOLDER,
	.pre_set = cardholder_pre_set,
};

static bool alloc_id_foreign(const struct omci *omci, uint16_t alloc_id)
{
	const struct omcid *onu = omci->priv;
	const struct pon_caps *caps = &onu->pon.caps;
	uint16_t max = omci->tc_layer == OMCI_TC_LAYER_G984 ?
		       GPON_ALLOC_ID_DEFAULT_MAX : XGPON_ALLOC_ID_DEFAULT_MAX;

	return caps->default_alloc_id_set && alloc_id <= max &&
	       alloc_id != caps->default_alloc_id;
}

/**
 * alloc_id_check - check an alloc-id against the TC layer of the PON
 * @omci: the core
 * @alloc_id: the alloc-id
 *
 * The alloc-id of a G-PON has 12 bits, and 254 belongs to the serial number
 * request (ITU-T G.984.3 Table 5-2). The alloc-id of the other TC layers has
 * 14 bits, and 1021 to 1023 belong to the serial number grants (ITU-T
 * G.9807.1 Table C.6.5). 0xffff takes the alloc-id away from the T-CONT, as
 * 0x00ff does on a G-PON (ITU-T G.988 clause 9.2.2). A default alloc-id
 * belongs to the ONU whose ONU-ID it equals (ITU-T G.984.3 clause 5.5.3,
 * G.9807.1 clause C.6.1.5.7).
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for an alloc-id that
 * no T-CONT of this ONU can have.
 */
static int alloc_id_check(const struct omci *omci, uint16_t alloc_id)
{
	if (alloc_id == TCONT_ALLOC_UNASSIGNED)
		return OMCI_RESULT_OK;
	if (alloc_id_foreign(omci, alloc_id))
		return OMCI_RESULT_PARAMETER_ERROR;
	if (omci->tc_layer == OMCI_TC_LAYER_G984 &&
	    (alloc_id == GPON_ALLOC_ID_BROADCAST ||
	     alloc_id > GPON_ALLOC_ID_MAX))
		return OMCI_RESULT_PARAMETER_ERROR;
	if (omci->tc_layer != OMCI_TC_LAYER_G984 &&
	    (alloc_id > XGPON_ALLOC_ID_MAX ||
	     (alloc_id >= XGPON_ALLOC_ID_GRANT_MIN &&
	      alloc_id <= XGPON_ALLOC_ID_GRANT_MAX)))
		return OMCI_RESULT_PARAMETER_ERROR;
	return OMCI_RESULT_OK;
}

/**
 * tcont_set_check - check a Set of a T-CONT
 * @omci: the core
 * @inst: the T-CONT
 * @attr_num: the attribute
 * @value: the new value
 *
 * The policy is read-only unless the QoS configuration flexibility allows
 * it (ITU-T G.988 clause 9.2.2).
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for a policy the
 * ONU fixes.
 */
static int tcont_set_check(struct omci *omci, struct mib_inst *inst,
			   unsigned int attr_num, const uint8_t *value)
{
	if (attr_num != TCONT_POLICY)
		return OMCI_RESULT_OK;
	return qos_fixed_check(omci, inst, attr_num, value,
			       QOS_FLEX_TCONT_POLICY);
}

static bool alloc_id_taken(struct omci *omci, struct mib_inst *inst,
			   uint16_t alloc_id)
{
	struct mib_inst *other;

	if (omci->tc_layer != OMCI_TC_LAYER_G984 ||
	    alloc_id == TCONT_ALLOC_UNASSIGNED ||
	    alloc_id == TCONT_ALLOC_UNASSIGNED_GPON)
		return false;
	mib_for_each_inst(&omci->mib, other) {
		if (other != inst && other->class_id == ME_CLASS_TCONT &&
		    mib_attr_uint(other, TCONT_ALLOC_ID) == alloc_id)
			return true;
	}
	return false;
}

/**
 * tcont_pre_set - check an attribute in a Set of a T-CONT
 * @omci: the core
 * @inst: the T-CONT
 * @attr_num: the attribute
 * @value: the new value
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for an alloc-id that
 * alloc_id_check() refuses or that another T-CONT of a G-PON holds.
 */
static int tcont_pre_set(struct omci *omci, struct mib_inst *inst,
			 unsigned int attr_num, const uint8_t *value)
{
	uint16_t alloc_id;

	if (attr_num != TCONT_ALLOC_ID)
		return OMCI_RESULT_OK;
	alloc_id = omci_get_u16(value);
	if (alloc_id_taken(omci, inst, alloc_id))
		return OMCI_RESULT_PARAMETER_ERROR;
	return alloc_id_check(omci, alloc_id);
}

static const struct me_ops tcont_ops = {
	.class_id = ME_CLASS_TCONT,
	.set_check = tcont_set_check,
	.pre_set = tcont_pre_set,
};

/**
 * scheduler_set_check - check a Set of a traffic scheduler
 * @omci: the core
 * @inst: the traffic scheduler
 * @attr_num: the attribute
 * @value: the new value
 *
 * The T-CONT pointer and the policy are read-only unless the QoS
 * configuration flexibility allows them (ITU-T G.988 clause 9.2.11).
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for an attribute
 * the ONU fixes.
 */
static int scheduler_set_check(struct omci *omci, struct mib_inst *inst,
			       unsigned int attr_num, const uint8_t *value)
{
	switch (attr_num) {
	case SCHEDULER_TCONT:
		return qos_fixed_check(omci, inst, attr_num, value,
				       QOS_FLEX_SCHEDULER_TCONT);
	case SCHED_POLICY:
		return qos_fixed_check(omci, inst, attr_num, value,
				       QOS_FLEX_SCHEDULER_POLICY);
	default:
		return OMCI_RESULT_OK;
	}
}

static const struct me_ops scheduler_ops = {
	.class_id = ME_CLASS_TRAFFIC_SCHEDULER,
	.set_check = scheduler_set_check,
};

/**
 * queue_port_check - check a Set of the related port of a priority queue
 * @omci: the core
 * @inst: the priority queue
 * @value: the new related port
 *
 * The slot never changes. The port or T-CONT number and the priority
 * change only where the QoS configuration flexibility allows it, see
 * ITU-T G.988 clause 9.2.10.
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for a change of a
 * field the ONU fixes.
 */
static int queue_port_check(struct omci *omci, struct mib_inst *inst,
			    const uint8_t *value)
{
	const uint8_t *old = mib_attr_ptr(inst, QUEUE_RELATED_PORT);

	if (!old)
		return OMCI_RESULT_OK;
	if (old[QUEUE_PORT_SLOT] != value[QUEUE_PORT_SLOT])
		return OMCI_RESULT_PARAMETER_ERROR;
	if (old[QUEUE_PORT_NUMBER] != value[QUEUE_PORT_NUMBER] &&
	    !qos_flexible(omci, QOS_FLEX_QUEUE_PORT))
		return OMCI_RESULT_PARAMETER_ERROR;
	if (memcmp(old + QUEUE_PORT_PRIORITY, value + QUEUE_PORT_PRIORITY,
		   QUEUE_PRIORITY_LEN) &&
	    !qos_flexible(omci, QOS_FLEX_QUEUE_PRIORITY))
		return OMCI_RESULT_PARAMETER_ERROR;
	return OMCI_RESULT_OK;
}

/**
 * queue_scheduler_check - check a Set of the scheduler of a priority queue
 * @omci: the core
 * @inst: the priority queue
 * @value: the new traffic scheduler pointer
 *
 * Without scheduler flexibility the pointer may only name a traffic
 * scheduler of the T-CONT the queue belongs to, or be null (ITU-T G.988
 * clause 9.2.10).
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for a scheduler
 * of another T-CONT or one that does not exist.
 */
static int queue_scheduler_check(struct omci *omci, struct mib_inst *inst,
				 const uint8_t *value)
{
	uint16_t pointer = omci_get_u16(value);
	const uint8_t *port = mib_attr_ptr(inst, QUEUE_RELATED_PORT);
	struct mib_inst *scheduler;

	if (!pointer || pointer == mib_attr_uint(inst, QUEUE_SCHEDULER))
		return OMCI_RESULT_OK;
	if (qos_flexible(omci, QOS_FLEX_QUEUE_SCHEDULER))
		return OMCI_RESULT_OK;
	scheduler = mib_inst_find(&omci->mib, ME_CLASS_TRAFFIC_SCHEDULER,
				  pointer);
	if (!scheduler || !port)
		return OMCI_RESULT_PARAMETER_ERROR;
	if (mib_attr_uint(scheduler, SCHEDULER_TCONT) != omci_get_u16(port))
		return OMCI_RESULT_PARAMETER_ERROR;
	return OMCI_RESULT_OK;
}

/**
 * queue_set_check - check a Set of a priority queue
 * @omci: the core
 * @inst: the priority queue
 * @attr_num: the attribute
 * @value: the new value
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for a related port
 * or a traffic scheduler pointer that the QoS configuration flexibility
 * does not allow.
 */
static int queue_set_check(struct omci *omci, struct mib_inst *inst,
			   unsigned int attr_num, const uint8_t *value)
{
	switch (attr_num) {
	case QUEUE_RELATED_PORT:
		return queue_port_check(omci, inst, value);
	case QUEUE_SCHEDULER:
		return queue_scheduler_check(omci, inst, value);
	default:
		return OMCI_RESULT_OK;
	}
}

static const struct me_ops queue_ops = {
	.class_id = ME_CLASS_PRIORITY_QUEUE,
	.set_check = queue_set_check,
};

/**
 * bridge_config_refresh - update the MAC bridge configuration data
 * @omci: the core
 * @bridge_id: the MAC bridge service profile instance
 * @leaving: a bridge port that leaves the bridge and is not counted, or
 *	     NULL
 *
 * The Linux bridge takes the bridge MAC address that bridge_live_mac_read()
 * chooses.
 *
 * The configuration data counts the ports of the bridge and takes the
 * bridge priority of the service profile (ITU-T G.988 clause 9.3.2).
 */
static void bridge_config_refresh(struct omci *omci, uint16_t bridge_id,
				  const struct mib_inst *leaving)
{
	struct mib_inst *cfg = mib_inst_find(&omci->mib, ME_CLASS_BRIDGE_CONFIG,
					     bridge_id);
	struct mib_inst *profile = mib_inst_find(&omci->mib, ME_CLASS_BRIDGE,
						 bridge_id);
	struct mib_inst *inst;
	unsigned int ports = 0;
	uint8_t mac[6];

	if (!cfg || !profile)
		return;
	mib_for_each_inst(&omci->mib, inst) {
		if (inst->class_id == ME_CLASS_BRIDGE_PORT && inst != leaving &&
		    mib_attr_uint(inst, BRIDGE_PORT_BRIDGE_ID) == bridge_id)
			ports++;
	}
	bridge_live_mac_read(omci->priv, bridge_id, leaving, mac);
	mib_attr_set(cfg, BRIDGE_CONFIG_MAC, mac);
	mib_attr_uint_set(cfg, BRIDGE_CONFIG_PORT_COUNT, ports);
	mib_attr_uint_set(cfg, BRIDGE_CONFIG_PRIORITY,
			  mib_attr_uint(profile, BRIDGE_PRIORITY));
}

/**
 * bridge_create - create the configuration data beside a new MAC bridge
 * @omci: the core
 * @inst: the MAC bridge service profile
 * @exec_mask: the attribute execution mask, unused
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PROCESSING_ERROR when the
 * configuration data could not be created.
 */
static int bridge_create(struct omci *omci, struct mib_inst *inst,
			 uint16_t *exec_mask)
{
	if (!side_create(omci, ME_CLASS_BRIDGE_CONFIG, inst->instance))
		return OMCI_RESULT_PROCESSING_ERROR;
	bridge_config_refresh(omci, inst->instance, NULL);
	return OMCI_RESULT_OK;
}

/**
 * bridge_post_set - carry a new bridge priority into the configuration data
 * @omci: the core
 * @inst: the MAC bridge service profile
 * @mask: the attributes the Set wrote
 */
static void bridge_post_set(struct omci *omci, struct mib_inst *inst,
			    uint16_t mask)
{
	if (mask & ME_ATTR_MASK(BRIDGE_PRIORITY))
		bridge_config_refresh(omci, inst->instance, NULL);
}

/**
 * bridge_destroy - delete the configuration data beside a MAC bridge
 * @omci: the core
 * @inst: the MAC bridge service profile
 *
 * Return: OMCI_RESULT_OK.
 */
static int bridge_destroy(struct omci *omci, struct mib_inst *inst)
{
	side_delete(omci, ME_CLASS_BRIDGE_CONFIG, inst->instance);
	return OMCI_RESULT_OK;
}

static const struct me_ops bridge_config_ops = {
	.class_id = ME_CLASS_BRIDGE_CONFIG,
	.get_live = bridge_live_config_get,
};

static const struct me_ops bridge_ops = {
	.class_id = ME_CLASS_BRIDGE,
	.create = bridge_create,
	.post_set = bridge_post_set,
	.destroy = bridge_destroy,
};

/**
 * bridge_port_sides_delete - delete the entities beside a bridge port
 * @omci: the core
 * @instance: the instance of the MAC bridge port configuration data
 */
static void bridge_port_sides_delete(struct omci *omci, uint16_t instance)
{
	side_delete(omci, ME_CLASS_PORT_DESIGNATION, instance);
	side_delete(omci, ME_CLASS_PORT_FILTER_TABLE, instance);
	side_delete(omci, ME_CLASS_PORT_BRIDGE_TABLE, instance);
	side_delete(omci, ME_CLASS_PORT_FILTER_PREASSIGN, instance);
}

static bool bridge_port_num_taken(struct omci *omci, struct mib_inst *inst,
				  uint16_t bridge, uint8_t num)
{
	struct mib_inst *other;

	mib_for_each_inst(&omci->mib, other) {
		if (other != inst && other->class_id == ME_CLASS_BRIDGE_PORT &&
		    mib_attr_uint(other, BRIDGE_PORT_BRIDGE_ID) == bridge &&
		    mib_attr_uint(other, BRIDGE_PORT_NUM) == num)
			return true;
	}
	return false;
}

/**
 * bridge_port_create - create the entities beside a new bridge port
 * @omci: the core
 * @inst: the MAC bridge port configuration data
 * @exec_mask: gets the port number when another port of the bridge has it
 *
 * The port number is unique among the ports of a bridge (ITU-T G.988
 * clause 9.3.4). A failed create deletes the entities it created before.
 *
 * Return: OMCI_RESULT_OK, OMCI_RESULT_PARAMETER_ERROR for a port number
 * that the bridge has, or OMCI_RESULT_PROCESSING_ERROR when an entity
 * could not be created.
 */
static int bridge_port_create(struct omci *omci, struct mib_inst *inst,
			      uint16_t *exec_mask)
{
	uint16_t port = inst->instance;

	if (bridge_port_num_taken(omci, inst,
				  mib_attr_uint(inst, BRIDGE_PORT_BRIDGE_ID),
				  mib_attr_uint(inst, BRIDGE_PORT_NUM))) {
		*exec_mask |= ME_ATTR_MASK(BRIDGE_PORT_NUM);
		return OMCI_RESULT_PARAMETER_ERROR;
	}
	if (!side_create(omci, ME_CLASS_PORT_DESIGNATION, port) ||
	    !side_create(omci, ME_CLASS_PORT_FILTER_TABLE, port) ||
	    !side_create(omci, ME_CLASS_PORT_BRIDGE_TABLE, port) ||
	    !side_create(omci, ME_CLASS_PORT_FILTER_PREASSIGN, port)) {
		bridge_port_sides_delete(omci, port);
		return OMCI_RESULT_PROCESSING_ERROR;
	}
	bridge_config_refresh(omci, mib_attr_uint(inst, BRIDGE_PORT_BRIDGE_ID),
			      NULL);
	return OMCI_RESULT_OK;
}

static uint16_t bridge_port_values_check(struct omci *omci,
					 struct mib_inst *inst,
					 const uint8_t *const *values)
{
	const uint8_t *bridge_new = values[BRIDGE_PORT_BRIDGE_ID];
	const uint8_t *num_new = values[BRIDGE_PORT_NUM];
	uint16_t bridge = mib_attr_uint(inst, BRIDGE_PORT_BRIDGE_ID);
	uint8_t num = mib_attr_uint(inst, BRIDGE_PORT_NUM);
	uint16_t carried = 0;

	if (bridge_new) {
		carried |= ME_ATTR_MASK(BRIDGE_PORT_BRIDGE_ID);
		bridge = omci_get_u16(bridge_new);
	}
	if (num_new) {
		carried |= ME_ATTR_MASK(BRIDGE_PORT_NUM);
		num = num_new[0];
	}
	if (!carried || !bridge_port_num_taken(omci, inst, bridge, num))
		return 0;
	return carried;
}

/**
 * bridge_port_pre_set - count a bridge port out of the bridge it leaves
 * @omci: the core
 * @inst: the MAC bridge port configuration data
 * @attr_num: the attribute
 * @value: the new value
 *
 * A new bridge id is stored right after this hook, so the bridge the port
 * leaves counts its ports without it; bridge_port_post_set() counts the
 * bridge it joins.
 *
 * Return: OMCI_RESULT_OK.
 */
static int bridge_port_pre_set(struct omci *omci, struct mib_inst *inst,
			       unsigned int attr_num, const uint8_t *value)
{
	uint16_t old = mib_attr_uint(inst, BRIDGE_PORT_BRIDGE_ID);

	if (attr_num == BRIDGE_PORT_BRIDGE_ID && omci_get_u16(value) != old)
		bridge_config_refresh(omci, old, inst);
	return OMCI_RESULT_OK;
}

/**
 * bridge_port_post_set - count a bridge port into the bridge it joins
 * @omci: the core
 * @inst: the MAC bridge port configuration data
 * @mask: the attributes the Set wrote
 */
static void bridge_port_post_set(struct omci *omci, struct mib_inst *inst,
				 uint16_t mask)
{
	if (mask & (ME_ATTR_MASK(BRIDGE_PORT_BRIDGE_ID) |
		    ME_ATTR_MASK(BRIDGE_PORT_TP_TYPE) |
		    ME_ATTR_MASK(BRIDGE_PORT_TP_POINTER)))
		bridge_config_refresh(omci,
				      mib_attr_uint(inst,
						    BRIDGE_PORT_BRIDGE_ID),
				      NULL);
}

/**
 * bridge_port_destroy - delete the entities beside a bridge port
 * @omci: the core
 * @inst: the MAC bridge port configuration data
 *
 * Return: OMCI_RESULT_OK.
 */
static int bridge_port_destroy(struct omci *omci, struct mib_inst *inst)
{
	bridge_port_sides_delete(omci, inst->instance);
	bridge_config_refresh(omci, mib_attr_uint(inst, BRIDGE_PORT_BRIDGE_ID),
			      inst);
	return OMCI_RESULT_OK;
}

static const struct me_ops bridge_port_ops = {
	.class_id = ME_CLASS_BRIDGE_PORT,
	.create = bridge_port_create,
	.set_values_check = bridge_port_values_check,
	.pre_set = bridge_port_pre_set,
	.post_set = bridge_port_post_set,
	.get_live = bridge_live_port_get,
	.destroy = bridge_port_destroy,
};

/**
 * port_filter_pre_set - check a row of the MAC filter table of a port
 * @omci: the core
 * @inst: the MAC bridge port filter table data
 * @attr_num: the attribute
 * @value: the row as received
 *
 * A table holds forward rows or filter rows, not both: ITU-T G.988 clause
 * 9.3.6 does not say what a table of both does. A row that adds the other
 * kind to the rows of the other keys is refused; a row that replaces the
 * only row of the table, a delete and a clear are not.
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for a row that
 * would mix the two kinds.
 */
static int port_filter_pre_set(struct omci *omci, struct mib_inst *inst,
			       unsigned int attr_num, const uint8_t *value)
{
	uint8_t filter = value[FILTER_ROW_OP] & PORT_FILTER_ROW_FILTER;
	struct mib_row *row;

	if (attr_num != 1 ||
	    (value[FILTER_ROW_OP] & FILTER_OP_MASK) != FILTER_OP_WRITE)
		return OMCI_RESULT_OK;
	list_for_each_entry(row, &inst->rows[attr_num - 1], list) {
		if (row->len <= FILTER_ROW_OP ||
		    row->data[FILTER_ROW_KEY] == value[FILTER_ROW_KEY])
			continue;
		if ((row->data[FILTER_ROW_OP] & PORT_FILTER_ROW_FILTER) !=
		    filter)
			return OMCI_RESULT_PARAMETER_ERROR;
	}
	return OMCI_RESULT_OK;
}

static const struct me_ops port_designation_ops = {
	.class_id = ME_CLASS_PORT_DESIGNATION,
	.get_live = bridge_live_designation_get,
};

static const struct me_ops port_table_ops = {
	.class_id = ME_CLASS_PORT_BRIDGE_TABLE,
	.get_live = bridge_live_table_get,
};

static const struct me_ops port_filter_ops = {
	.class_id = ME_CLASS_PORT_FILTER_TABLE,
	.pre_set = port_filter_pre_set,
};

/**
 * uni_pre_set - check a Set of a PPTP Ethernet UNI
 * @omci: the core
 * @inst: the PPTP Ethernet UNI
 * @attr_num: the attribute
 * @value: the new value
 *
 * The auto detection configuration takes a code of ITU-T G.988 clause
 * 9.5.1; the Ethernet loopback configuration takes only 0, no loopback;
 * the administrative state takes 0 or 1; the max frame size takes
 * UNI_FRAME_SIZE_MIN to UNI_FRAME_SIZE_MAX.
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for another value.
 */
static int uni_pre_set(struct omci *omci, struct mib_inst *inst,
		       unsigned int attr_num, const uint8_t *value)
{
	struct oa_link_want want;
	uint16_t size;

	switch (attr_num) {
	case UNI_LOOPBACK:
		return value[0] != UNI_LOOPBACK_NONE ?
		       OMCI_RESULT_PARAMETER_ERROR : OMCI_RESULT_OK;
	case UNI_AUTODETECT:
		if (eth_autodetect_decode(value[0], &want))
			return OMCI_RESULT_PARAMETER_ERROR;
		return OMCI_RESULT_OK;
	case UNI_ADMIN_STATE:
		return value[0] > 1 ? OMCI_RESULT_PARAMETER_ERROR :
				      OMCI_RESULT_OK;
	case UNI_MAX_FRAME_SIZE:
		size = omci_get_u16(value);
		if (size < UNI_FRAME_SIZE_MIN || size > UNI_FRAME_SIZE_MAX)
			return OMCI_RESULT_PARAMETER_ERROR;
		return OMCI_RESULT_OK;
	default:
		return OMCI_RESULT_OK;
	}
}

/**
 * uni_post_set - log a change of the administrative state of a UNI
 * @omci: the core
 * @inst: the PPTP Ethernet UNI
 * @mask: the attributes the Set wrote
 */
static void uni_post_set(struct omci *omci, struct mib_inst *inst,
			 uint16_t mask)
{
	if (mask & ME_ATTR_MASK(UNI_ADMIN_STATE))
		LOG_N("UNI 0x%04x administrative state %s", inst->instance,
		      mib_attr_uint(inst, UNI_ADMIN_STATE) ? "locked" :
							     "unlocked");
}

static const struct me_ops uni_ops = {
	.class_id = ME_CLASS_PPTP_ETH_UNI,
	.pre_set = uni_pre_set,
	.post_set = uni_post_set,
};

/**
 * uni_g_pre_set - check a Set of a UNI-G
 * @omci: the core
 * @inst: the UNI-G
 * @attr_num: the attribute
 * @value: the new value
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for another
 * administrative state or for a non-OMCI management of a UNI that has
 * none.
 */
static int uni_g_pre_set(struct omci *omci, struct mib_inst *inst,
			 unsigned int attr_num, const uint8_t *value)
{
	if (attr_num == UNI_G_ADMIN_STATE && value[0] > 1)
		return OMCI_RESULT_PARAMETER_ERROR;
	if (attr_num == UNI_G_NON_OMCI_ID && omci_get_u16(value) &&
	    mib_attr_uint(inst, UNI_G_CAPABILITY) == UNI_G_OMCI_ONLY)
		return OMCI_RESULT_PARAMETER_ERROR;
	return OMCI_RESULT_OK;
}

static const struct me_ops uni_g_ops = {
	.class_id = ME_CLASS_UNI_G,
	.pre_set = uni_g_pre_set,
};

/**
 * circuit_pack_pre_set - check a Set of a circuit pack
 * @omci: the core
 * @inst: the circuit pack
 * @attr_num: the attribute
 * @value: the new value
 *
 * The administrative state locks (1) and unlocks (0) the circuit pack
 * (ITU-T G.988 clause 9.1.6).
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for another
 * administrative state.
 */
static int circuit_pack_pre_set(struct omci *omci, struct mib_inst *inst,
				unsigned int attr_num, const uint8_t *value)
{
	if (attr_num == CIRCUIT_PACK_ADMIN_STATE &&
	    value[0] > ADMIN_STATE_LOCKED)
		return OMCI_RESULT_PARAMETER_ERROR;
	return OMCI_RESULT_OK;
}

/**
 * circuit_pack_create - refuse a circuit pack the OLT creates
 * @omci: the core
 * @inst: the new circuit pack
 * @exec_mask: the attribute execution mask, unused
 *
 * ITU-T G.988 clause 9.1.6 allows the create only when plug-and-play is
 * supported; an ONU with integrated interfaces, as this one, has its
 * circuit packs from the start.
 *
 * Return: OMCI_RESULT_NOT_SUPPORTED.
 */
static int circuit_pack_create(struct omci *omci, struct mib_inst *inst,
			       uint16_t *exec_mask)
{
	return OMCI_RESULT_NOT_SUPPORTED;
}

static const struct me_ops circuit_pack_ops = {
	.class_id = ME_CLASS_CIRCUIT_PACK,
	.create = circuit_pack_create,
	.pre_set = circuit_pack_pre_set,
};

/**
 * veip_pre_set - check a Set of the virtual Ethernet interface point
 * @omci: the core
 * @inst: the VEIP
 * @attr_num: the attribute
 * @value: the new value
 *
 * The administrative state locks (1) and unlocks (0) the VEIP, see
 * ITU-T G.988 clause 9.5.5.
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for another
 * administrative state.
 */
static int veip_pre_set(struct omci *omci, struct mib_inst *inst,
			unsigned int attr_num, const uint8_t *value)
{
	if (attr_num == VEIP_ADMIN_STATE && value[0] > ADMIN_STATE_LOCKED)
		return OMCI_RESULT_PARAMETER_ERROR;
	return OMCI_RESULT_OK;
}

static const struct me_ops veip_ops = {
	.class_id = ME_CLASS_VEIP,
	.pre_set = veip_pre_set,
};

/**
 * mcast_ops_check - check an attribute of a multicast operations profile
 * @attr_num: the attribute
 * @value: its value
 *
 * The IGMP version and the two tag controls take the values ITU-T G.988
 * clause 9.3.27 defines. The ONU has one IGMP function, transparent
 * snooping.
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for another value.
 */
static int mcast_ops_check(unsigned int attr_num, const uint8_t *value)
{
	switch (attr_num) {
	case MCAST_OPS_VERSION:
		switch (value[0]) {
		case MCAST_IGMP_V2:
		case MCAST_IGMP_V3:
		case MCAST_MLD_V1:
		case MCAST_MLD_V2:
			return OMCI_RESULT_OK;
		default:
			return OMCI_RESULT_PARAMETER_ERROR;
		}
	case MCAST_OPS_FUNCTION:
		return value[0] != MCAST_FUNCTION_SNOOPING ?
		       OMCI_RESULT_PARAMETER_ERROR : OMCI_RESULT_OK;
	case MCAST_OPS_US_TAG_CONTROL:
		return value[0] > MCAST_US_REPLACE_VID ?
		       OMCI_RESULT_PARAMETER_ERROR : OMCI_RESULT_OK;
	case MCAST_OPS_DS_TCI:
		return value[0] > MCAST_DS_REPLACE_VID_UNI ?
		       OMCI_RESULT_PARAMETER_ERROR : OMCI_RESULT_OK;
	default:
		return OMCI_RESULT_OK;
	}
}

/**
 * mcast_ops_create - check a new multicast operations profile
 * @omci: the core
 * @inst: the multicast operations profile
 * @exec_mask: the attribute execution mask, each failed attribute set
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR when an attribute
 * failed mcast_ops_check().
 */
static int mcast_ops_create(struct omci *omci, struct mib_inst *inst,
			    uint16_t *exec_mask)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(mcast_ops_checked); i++) {
		const uint8_t *value = mib_attr_ptr(inst, mcast_ops_checked[i]);

		if (value && mcast_ops_check(mcast_ops_checked[i], value))
			*exec_mask |= ME_ATTR_MASK(mcast_ops_checked[i]);
	}
	return *exec_mask ? OMCI_RESULT_PARAMETER_ERROR : OMCI_RESULT_OK;
}

/**
 * mcast_ops_pre_set - check a Set of a multicast operations profile
 * @omci: the core
 * @inst: the multicast operations profile
 * @attr_num: the attribute
 * @value: the new value
 *
 * Return: the result of mcast_ops_check().
 */
static int mcast_ops_pre_set(struct omci *omci, struct mib_inst *inst,
			     unsigned int attr_num, const uint8_t *value)
{
	return mcast_ops_check(attr_num, value);
}

static const struct me_ops mcast_ops_ops = {
	.class_id = ME_CLASS_MCAST_OPS,
	.create = mcast_ops_create,
	.pre_set = mcast_ops_pre_set,
};

static int mcast_iwtp_pre_set(struct omci *omci, struct mib_inst *inst,
			      unsigned int attr_num, const uint8_t *value)
{
	struct mib_inst *ctp;

	if (attr_num != MCAST_IWTP_ATTR_IPV4 &&
	    attr_num != MCAST_IWTP_ATTR_IPV6)
		return OMCI_RESULT_OK;
	if (omci_table_row_deletes(inst->class_id,
				   me_class_attr(inst->cls, attr_num), value))
		return OMCI_RESULT_OK;
	if (omci_get_u32(value + MCAST_IWTP_ROW_FIRST) >
	    omci_get_u32(value + MCAST_IWTP_ROW_LAST))
		return OMCI_RESULT_PARAMETER_ERROR;
	ctp = mib_inst_find(&omci->mib, ME_CLASS_GEM_CTP,
			    mib_attr_uint(inst, MCAST_IWTP_CTP));
	if (ctp && omci_get_u16(value) != mib_attr_uint(ctp, GEM_CTP_PORT_ID))
		return OMCI_RESULT_PARAMETER_ERROR;
	return OMCI_RESULT_OK;
}

static const struct me_ops mcast_iwtp_ops = {
	.class_id = ME_CLASS_MCAST_GEM_IWTP,
	.pre_set = mcast_iwtp_pre_set,
};

/**
 * mcast_subscr_create - check a new multicast subscriber config info
 * @omci: the core
 * @inst: the multicast subscriber config info
 * @exec_mask: the attribute execution mask, the ME type set when it fails
 *
 * Only a subscriber config info of a MAC bridge port is supported (ME type
 * 0 of ITU-T G.988 clause 9.3.28).
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for another ME
 * type.
 */
static int mcast_subscr_create(struct omci *omci, struct mib_inst *inst,
			       uint16_t *exec_mask)
{
	if (mib_attr_uint(inst, MCAST_SUBSCR_ME_TYPE) ==
	    MCAST_SUBSCR_TYPE_BRIDGE_PORT)
		return OMCI_RESULT_OK;
	*exec_mask |= ME_ATTR_MASK(MCAST_SUBSCR_ME_TYPE);
	return OMCI_RESULT_PARAMETER_ERROR;
}

/**
 * mcast_subscr_pre_set - check a Set of a multicast subscriber config info
 * @omci: the core
 * @inst: the multicast subscriber config info
 * @attr_num: the attribute
 * @value: the new value
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for an ME type
 * other than the MAC bridge port.
 */
static int mcast_subscr_pre_set(struct omci *omci, struct mib_inst *inst,
				unsigned int attr_num, const uint8_t *value)
{
	if (attr_num == MCAST_SUBSCR_ME_TYPE &&
	    value[0] != MCAST_SUBSCR_TYPE_BRIDGE_PORT)
		return OMCI_RESULT_PARAMETER_ERROR;
	return OMCI_RESULT_OK;
}

static const struct me_ops mcast_subscr_ops = {
	.class_id = ME_CLASS_MCAST_SUBSCR_CFG,
	.create = mcast_subscr_create,
	.pre_set = mcast_subscr_pre_set,
};

/**
 * mapper_create - check a new 802.1p mapper service profile
 * @omci: the core
 * @inst: the mapper
 * @exec_mask: the attribute execution mask, the TP type set when it fails
 *
 * ITU-T G.988 clause 9.3.10: the model serves the TP types 0 (bridging
 * mapping) and 1 (a PPTP Ethernet UNI).
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for a TP type
 * above 1.
 */
static int mapper_create(struct omci *omci, struct mib_inst *inst,
			 uint16_t *exec_mask)
{
	if (mib_attr_uint(inst, MAPPER_TP_TYPE) <= MAPPER_TP_PPTP_ETH_UNI)
		return OMCI_RESULT_OK;
	*exec_mask |= ME_ATTR_MASK(MAPPER_TP_TYPE);
	return OMCI_RESULT_PARAMETER_ERROR;
}

/**
 * mapper_pre_set - check a Set of an 802.1p mapper service profile
 * @omci: the core
 * @inst: the mapper
 * @attr_num: the attribute
 * @value: the new value
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PARAMETER_ERROR for a TP type
 * above 1 (see mapper_create()).
 */
static int mapper_pre_set(struct omci *omci, struct mib_inst *inst,
			  unsigned int attr_num, const uint8_t *value)
{
	if (attr_num == MAPPER_TP_TYPE && value[0] > MAPPER_TP_PPTP_ETH_UNI)
		return OMCI_RESULT_PARAMETER_ERROR;
	return OMCI_RESULT_OK;
}

static const struct me_ops mapper_ops = {
	.class_id = ME_CLASS_MAPPER,
	.create = mapper_create,
	.pre_set = mapper_pre_set,
};

/**
 * omcid_uni_link_set - report the link state of an Ethernet UNI
 * @onu: the daemon
 * @instance: the PPTP Ethernet UNI instance
 * @up: whether the port has carrier
 * @config_ind: the negotiated speed and duplex as attribute 7 codes them
 *
 * Operational state, configuration indication and the LAN-LOS alarm follow
 * the link (ITU-T G.988 clause 9.5.1). The sensed type is the type of the
 * integrated circuit pack, which is present with or without carrier: the
 * ONU sets it to 0 at instantiation and to the pack type at the first
 * update. A change of the operational state or of the sensed type raises
 * its attribute value change notification.
 */
void omcid_uni_link_set(struct omcid *onu, uint16_t instance, bool up,
			uint8_t config_ind)
{
	struct mib_inst *uni = mib_inst_find(&onu->omci.mib,
					     ME_CLASS_PPTP_ETH_UNI, instance);
	uint8_t op_state = up ? 0 : 1;

	if (!uni)
		return;
	if (mib_attr_uint(uni, UNI_OP_STATE) != op_state) {
		mib_attr_uint_set(uni, UNI_OP_STATE, op_state);
		omci_avc(&onu->omci, uni, UNI_OP_STATE);
	}
	if (mib_attr_uint(uni, UNI_SENSED_TYPE) != UNI_SENSED_TYPE_ETHERNET) {
		mib_attr_uint_set(uni, UNI_SENSED_TYPE,
				  UNI_SENSED_TYPE_ETHERNET);
		omci_avc(&onu->omci, uni, UNI_SENSED_TYPE);
	}
	mib_attr_uint_set(uni, UNI_CONFIG_IND, config_ind);
	omci_alarm_set(&onu->omci, uni, UNI_ALARM_LAN_LOS, !up);
}

/**
 * omcid_hooks_register - install the class behavior the daemon provides
 * @onu: the daemon
 *
 * The hooks fill the live attributes of ONU2-G, ANI-G and the GEM port
 * network CTP. They check the Sets of the classes whose values the ONU
 * limits. They create the entities the ONU keeps beside a MAC bridge and
 * its ports. They run the self tests of ONU-G and ANI-G.
 * omcid_uni_link_set() carries the state of the Ethernet UNIs.
 */
void omcid_hooks_register(struct omcid *onu)
{
	omci_hooks_register(&onu->omci, &onu_g_ops);
	omci_hooks_register(&onu->omci, &onu2_g_ops);
	omci_hooks_register(&onu->omci, &ani_g_ops);
	omci_hooks_register(&onu->omci, &gem_ctp_ops);
	omci_hooks_register(&onu->omci, &bridge_ops);
	omci_hooks_register(&onu->omci, &bridge_config_ops);
	omci_hooks_register(&onu->omci, &bridge_port_ops);
	omci_hooks_register(&onu->omci, &port_designation_ops);
	omci_hooks_register(&onu->omci, &port_table_ops);
	omci_hooks_register(&onu->omci, &port_filter_ops);
	omci_hooks_register(&onu->omci, &uni_ops);
	omci_hooks_register(&onu->omci, &mcast_iwtp_ops);
	omci_hooks_register(&onu->omci, &mcast_ops_ops);
	omci_hooks_register(&onu->omci, &mcast_subscr_ops);
	omci_hooks_register(&onu->omci, &mapper_ops);
	omci_hooks_register(&onu->omci, &uni_g_ops);
	omci_hooks_register(&onu->omci, &tcont_ops);
	omci_hooks_register(&onu->omci, &scheduler_ops);
	omci_hooks_register(&onu->omci, &queue_ops);
	omci_hooks_register(&onu->omci, &circuit_pack_ops);
	omci_hooks_register(&onu->omci, &veip_ops);
	omci_hooks_register(&onu->omci, &cardholder_ops);
	omci_hooks_register(&onu->omci, &omci_security_ops);
}

/**
 * omcid_alarms_apply - log each change of the kernel's alarm bitmap
 * @onu: the daemon
 * @alarms: the level bitmap from alarm-ntf or alarm-get
 *
 * Context: the bitmap of the call before is kept in a static variable, so
 * one daemon runs per process.
 */
void omcid_alarms_apply(struct omcid *onu, uint32_t alarms)
{
	static uint32_t last;
	uint32_t changed = alarms ^ last;
	unsigned int i;

	for (i = 0; i < 32 && changed; i++) {
		if (!(changed & (1u << i)))
			continue;
		LOG_N("pon alarm %s %s", pon_alarm_name(i),
		      alarms & (1u << i) ? "raised" : "cleared");
	}
	last = alarms;
}
