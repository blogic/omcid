// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <string.h>

#include <libubox/ulog.h>
#include <libubox/utils.h>

#include "olt.h"

#define OLT_SEQ_FIRST		1
#define OLT_BURST_REPEAT	4

static const uint8_t olt_burst_delimiter[PLOAM_BURST_PATTERN_LEN] = {
	0xa5, 0x5a, 0xa5, 0x5a, 0xa5, 0x5a, 0xa5, 0x5a,
};

static const uint8_t olt_burst_preamble[PLOAM_BURST_PATTERN_LEN] = {
	0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
};

static const uint8_t olt_pon_tag[PLOAM_PON_TAG_LEN] = "PONHWSIM";

static const char *const olt_step_names[] = {
	[OLT_ONU_NONE] = "none",
	[OLT_ONU_RANGING] = "ranging",
	[OLT_ONU_REGISTRATION] = "registration",
	[OLT_ONU_OPERATING] = "operating",
	[OLT_ONU_KEYED] = "keyed",
};

static uint8_t seq_next(uint8_t *seq)
{
	uint8_t value = *seq;

	*seq = value == 0xff ? OLT_SEQ_FIRST : value + 1;

	return value;
}

static void step_set(struct olt_onu *onu, enum olt_onu_step step)
{
	char sn[32];

	onu->step = step;
	olt_serial_format(onu->sn, sn, sizeof(sn));
	OLT_INFO("ONU %s id %u: %s", sn, onu->onu_id,
		  olt_onu_step_name(step));
	olt_control_event("onu %s %s %u", sn, olt_onu_step_name(step),
			  onu->onu_id);
}

static int send_unicast(struct olt_onu *onu, struct ploam_down *down)
{
	uint8_t body[PLOAM_BODY_LEN];
	int len;

	if (!onu->wire)
		return -ENOLINK;
	down->onu_id = onu->onu_id;
	down->seq_no = seq_next(&onu->seq);
	len = ploam_down_build(body, sizeof(body), down);
	if (len < 0)
		return len;
	OLT_INFO("ONU id %u: %s seq %u", onu->onu_id,
		  ploam_down_name(down->msg_id), down->seq_no);

	return olt_wire_send(onu->wire, onu->addr, OLT_KIND_PLOAM, 0, body,
			     len);
}

static int send_broadcast(struct ploam_down *down)
{
	uint8_t body[PLOAM_BODY_LEN];
	int len;

	down->onu_id = PLOAM_ONU_ID_BROADCAST;
	down->seq_no = seq_next(&olt.bcast_seq);
	len = ploam_down_build(body, sizeof(body), down);
	if (len < 0)
		return len;
	olt_wire_broadcast(OLT_KIND_PLOAM, body, len);

	return 0;
}

static void burst_profile_send(void)
{
	struct ploam_down down = {
		.msg_id = PLOAM_DOWN_BURST_PROFILE,
		.burst_profile = {
			.line_rate = PLOAM_LINE_RATE_XGSPON,
			.delimiter_len = PLOAM_BURST_PATTERN_LEN,
			.preamble_len = PLOAM_BURST_PATTERN_LEN,
			.preamble_repeat = OLT_BURST_REPEAT,
		},
	};

	memcpy(down.burst_profile.delimiter, olt_burst_delimiter,
	       PLOAM_BURST_PATTERN_LEN);
	memcpy(down.burst_profile.preamble, olt_burst_preamble,
	       PLOAM_BURST_PATTERN_LEN);
	memcpy(down.burst_profile.pon_tag, olt_pon_tag, PLOAM_PON_TAG_LEN);
	send_broadcast(&down);
}

static void period_cb(struct uloop_timeout *timeout)
{
	if (olt.grant) {
		burst_profile_send();
		olt_wire_broadcast(OLT_KIND_SN_GRANT, NULL, 0);
	}
	uloop_timeout_set(timeout, olt.period_ms);
}

static struct olt_onu *onu_new(const uint8_t *sn)
{
	struct olt_onu *onu;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(olt.onus); i++) {
		onu = &olt.onus[i];
		if (onu->step != OLT_ONU_NONE)
			continue;
		memset(onu, 0, sizeof(*onu));
		memcpy(onu->sn, sn, PLOAM_SN_LEN);
		onu->onu_id = i;
		return onu;
	}

	return NULL;
}

static void allocs_send(struct olt_onu *onu)
{
	struct ploam_down down = {
		.msg_id = PLOAM_DOWN_ASSIGN_ALLOC_ID,
		.assign_alloc_id.type = PLOAM_ALLOC_ASSIGN,
	};
	unsigned int i;

	for (i = 0; i < olt.allocs; i++) {
		down.assign_alloc_id.alloc_id =
			olt.alloc_base + onu->onu_id * olt.allocs + i;
		send_unicast(onu, &down);
	}
}

static int key_control_send(struct olt_onu *onu, uint8_t control)
{
	struct ploam_down down = {
		.msg_id = PLOAM_DOWN_KEY_CONTROL,
		.key_control = {
			.key_index = onu->key_index,
			.control = control,
			.key_length = PLOAM_KEY_LEN_AES128,
		},
	};

	return send_unicast(onu, &down);
}

static void recv_sn(struct olt_wire *wire, const uint8_t *src,
		    const struct ploam_up *up)
{
	struct ploam_down down = {
		.msg_id = PLOAM_DOWN_ASSIGN_ONU_ID,
		.assign_onu_id.line_rate = PLOAM_LINE_RATE_XGSPON,
	};
	struct olt_onu *onu;

	onu = olt_onu_by_sn(up->sn.sn);
	if (!onu)
		onu = onu_new(up->sn.sn);
	if (!onu) {
		OLT_WARN("no slot for a serial number on %s", wire->name);
		return;
	}
	if (onu->step != OLT_ONU_NONE)
		olt_relay_forget(onu);

	memcpy(onu->addr, src, OLT_ETH_ALEN);
	onu->wire = wire;
	onu->seq = OLT_SEQ_FIRST;
	onu->key_step = OLT_KEY_IDLE;
	onu->gem_count = 0;
	onu->activations++;
	step_set(onu, OLT_ONU_RANGING);

	down.assign_onu_id.onu_id = onu->onu_id;
	memcpy(down.assign_onu_id.sn, onu->sn, PLOAM_SN_LEN);
	send_broadcast(&down);

	memset(&down, 0, sizeof(down));
	down.msg_id = PLOAM_DOWN_RANGING_TIME;
	down.ranging_time.absolute = true;
	down.ranging_time.positive = true;
	down.ranging_time.eqd = OLT_EQD;
	send_unicast(onu, &down);
}

static void recv_ack(struct olt_onu *onu, const struct ploam_up *up)
{
	struct ploam_down down = {
		.msg_id = PLOAM_DOWN_REQUEST_REG,
	};

	onu->acks++;
	if (up->ack.code != PLOAM_ACK_OK) {
		onu->ack_errors++;
		OLT_WARN("ONU id %u: acknowledgement code %u for seq %u",
			  onu->onu_id, up->ack.code, up->seq_no);
	}
	if (onu->step != OLT_ONU_RANGING)
		return;

	step_set(onu, OLT_ONU_REGISTRATION);
	send_unicast(onu, &down);
}

static void recv_registration(struct olt_onu *onu, const struct ploam_up *up)
{
	if (onu->step != OLT_ONU_REGISTRATION)
		return;

	memcpy(onu->reg_id, up->registration.reg_id, PLOAM_REG_ID_LEN);
	step_set(onu, OLT_ONU_OPERATING);
	allocs_send(onu);
	if (olt.keys)
		olt_onu_key(onu);
}

static void recv_key_report(struct olt_onu *onu, const struct ploam_up *up)
{
	const struct ploam_key_report *report = &up->key_report;

	if (onu->step < OLT_ONU_OPERATING)
		return;
	if (report->index != onu->key_index) {
		OLT_WARN("ONU id %u: Key_Report for key index %u, asked %u",
			  onu->onu_id, report->index, onu->key_index);
		return;
	}

	switch (onu->key_step) {
	case OLT_KEY_GENERATE:
		if (report->type != PLOAM_KEY_REPORT_TYPE_NEW)
			return;
		memcpy(onu->key, report->key, PLOAM_KEY_FRAGMENT_LEN);
		onu->key_step = OLT_KEY_CONFIRM;
		key_control_send(onu, PLOAM_KEY_CONTROL_CONFIRM);
		return;
	case OLT_KEY_CONFIRM:
		if (report->type != PLOAM_KEY_REPORT_TYPE_EXISTING)
			return;
		onu->key_step = OLT_KEY_IDLE;
		if (memcmp(onu->key, report->key, PLOAM_KEY_FRAGMENT_LEN)) {
			OLT_WARN("ONU id %u: the confirmed key differs",
				  onu->onu_id);
			return;
		}
		step_set(onu, OLT_ONU_KEYED);
		return;
	default:
		return;
	}
}

/**
 * olt_onu_init - arm the periodic broadcasts
 *
 * Every period the OLT broadcasts a Burst_Profile and a serial number
 * grant on every wire while grants are on.
 */
void olt_onu_init(void)
{
	olt.period.cb = period_cb;
	uloop_timeout_set(&olt.period, olt.period_ms);
}

/**
 * olt_onu_rx_ploam - handle one upstream PLOAM message
 * @wire: the wire it arrived on
 * @src: the address of the ONU on the wire
 * @body: the standard message body
 * @len: its length
 *
 * A Serial_Number_ONU starts or restarts the activation of its ONU. The
 * other messages are matched to the ONU by the ONU-ID they carry.
 */
void olt_onu_rx_ploam(struct olt_wire *wire, const uint8_t *src,
		      const uint8_t *body, size_t len)
{
	struct olt_onu *onu;
	struct ploam_up up;
	int err;

	err = ploam_up_parse(body, len, &up);
	if (err == -ENOSPC) {
		olt.dropped++;
		return;
	}
	if (err) {
		OLT_INFO("%s: %s from ONU id %u ignored", wire->name,
			  ploam_up_name(up.msg_id), up.onu_id);
		return;
	}

	if (up.msg_id == PLOAM_UP_SERIAL_NUMBER) {
		recv_sn(wire, src, &up);
		return;
	}

	if (up.onu_id >= ARRAY_SIZE(olt.onus))
		return;
	onu = &olt.onus[up.onu_id];
	if (onu->step == OLT_ONU_NONE || memcmp(onu->addr, src, OLT_ETH_ALEN))
		return;

	switch (up.msg_id) {
	case PLOAM_UP_ACKNOWLEDGE:
		recv_ack(onu, &up);
		return;
	case PLOAM_UP_REGISTRATION:
		recv_registration(onu, &up);
		return;
	case PLOAM_UP_KEY_REPORT:
		recv_key_report(onu, &up);
		return;
	default:
		return;
	}
}

/**
 * olt_onu_by_sn - find the ONU with a serial number
 * @sn: the serial number
 *
 * Return: the ONU, or NULL when the OLT has not heard it.
 */
struct olt_onu *olt_onu_by_sn(const uint8_t *sn)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(olt.onus); i++)
		if (olt.onus[i].step != OLT_ONU_NONE &&
		    !memcmp(olt.onus[i].sn, sn, PLOAM_SN_LEN))
			return &olt.onus[i];

	return NULL;
}

/**
 * olt_onu_by_addr - find the ONU with an address on the wire
 * @addr: the address
 *
 * Return: the ONU, or NULL when the OLT has not heard it.
 */
struct olt_onu *olt_onu_by_addr(const uint8_t *addr)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(olt.onus); i++)
		if (olt.onus[i].step != OLT_ONU_NONE &&
		    !memcmp(olt.onus[i].addr, addr, OLT_ETH_ALEN))
			return &olt.onus[i];

	return NULL;
}

/**
 * olt_onu_step_name - the name of an activation step
 * @step: the step
 *
 * Return: the name the control socket reports.
 */
const char *olt_onu_step_name(enum olt_onu_step step)
{
	if (step >= ARRAY_SIZE(olt_step_names))
		return "unknown";

	return olt_step_names[step];
}

/**
 * olt_onu_grant_set - start or stop the serial number grants
 * @on: whether the periodic Burst_Profile and grant go out
 */
void olt_onu_grant_set(bool on)
{
	olt.grant = on;
}

/**
 * olt_onu_deactivate - send a Deactivate_ONU-ID to an ONU
 * @onu: the ONU
 *
 * The ONU returns to O1 and, while it is enabled and lit, answers the
 * next grant with its serial number, which activates it again.
 *
 * Return: 0, or a negative errno.
 */
int olt_onu_deactivate(struct olt_onu *onu)
{
	struct ploam_down down = {
		.msg_id = PLOAM_DOWN_DEACTIVATE,
	};

	return send_unicast(onu, &down);
}

/**
 * olt_onu_disable - send a Disable_Serial_Number naming an ONU
 * @onu: the ONU
 * @deny: deny the ONU upstream access, which takes it to O7; false allows
 *	  it again, which takes it from O7 to O1
 *
 * The message is broadcast, as ITU-T G.9807.1 Table C.11.9 has it.
 *
 * Return: 0, or a negative errno.
 */
int olt_onu_disable(struct olt_onu *onu, bool deny)
{
	struct ploam_down down = {
		.msg_id = PLOAM_DOWN_DISABLE_SN,
		.disable_sn.mode = deny ? PLOAM_DISABLE_DENY_ONE :
					  PLOAM_DISABLE_ALLOW_ONE,
	};

	memcpy(down.disable_sn.sn, onu->sn, PLOAM_SN_LEN);

	return send_broadcast(&down);
}

/**
 * olt_onu_reboot - send a Reboot_ONU to an ONU
 * @onu: the ONU
 * @depth: the reboot depth, 0 for an OMCI MIB reset
 * @image: the image to load
 *
 * Return: 0, or a negative errno.
 */
int olt_onu_reboot(struct olt_onu *onu, uint8_t depth, uint8_t image)
{
	struct ploam_down down = {
		.msg_id = PLOAM_DOWN_REBOOT_ONU,
		.reboot = {
			.depth = depth,
			.image = image,
			.state = PLOAM_REBOOT_STATE_ANY,
		},
	};

	if (depth > PLOAM_REBOOT_DEPTH_MAX || image > PLOAM_REBOOT_IMAGE_MAX)
		return -EINVAL;
	memcpy(down.reboot.sn, onu->sn, PLOAM_SN_LEN);

	return send_unicast(onu, &down);
}

/**
 * olt_onu_key - run one key exchange with an ONU
 * @onu: the ONU, in O5
 *
 * A Key_Control that generates a key on the first index, then one that
 * confirms it; the ONU reports the key both times. The step becomes
 * keyed when the two reports agree.
 *
 * Return: 0, -EBUSY while an exchange runs, or a negative errno.
 */
int olt_onu_key(struct olt_onu *onu)
{
	if (onu->step < OLT_ONU_OPERATING)
		return -ENOLINK;
	if (onu->key_step != OLT_KEY_IDLE)
		return -EBUSY;

	onu->key_index = PLOAM_KEY_INDEX_FIRST;
	onu->key_step = OLT_KEY_GENERATE;

	return key_control_send(onu, PLOAM_KEY_CONTROL_GENERATE);
}

/**
 * olt_onu_alloc - assign or deallocate one alloc-id
 * @onu: the ONU, in O5
 * @alloc_id: the alloc-id
 * @assign: assign it; false deallocates it
 *
 * Return: 0, or a negative errno.
 */
int olt_onu_alloc(struct olt_onu *onu, uint16_t alloc_id, bool assign)
{
	struct ploam_down down = {
		.msg_id = PLOAM_DOWN_ASSIGN_ALLOC_ID,
		.assign_alloc_id = {
			.alloc_id = alloc_id,
			.type = assign ? PLOAM_ALLOC_ASSIGN :
					 PLOAM_ALLOC_DEALLOCATE,
		},
	};

	if (onu->step < OLT_ONU_OPERATING)
		return -ENOLINK;

	return send_unicast(onu, &down);
}

/**
 * olt_onu_omci - send one OMCI PDU down to an ONU
 * @onu: the ONU, in O5
 * @pdu: the PDU without its integrity field
 * @len: its length
 *
 * The PDU rides the GEM port of the OMCC, which is the ONU-ID.
 *
 * Return: 0, or a negative errno.
 */
int olt_onu_omci(struct olt_onu *onu, const uint8_t *pdu, size_t len)
{
	if (onu->step < OLT_ONU_OPERATING)
		return -ENOLINK;
	olt.omci_down++;

	return olt_wire_send(onu->wire, onu->addr, OLT_KIND_OMCI, onu->onu_id,
			     pdu, len);
}
