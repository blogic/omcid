// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <string.h>

#include "ploam.h"

static void put_be16(uint8_t *p, uint16_t v)
{
	p[0] = v >> 8;
	p[1] = v;
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

static uint16_t get_be16(const uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | p[1];
}

static uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static int down_check(const struct ploam_down *msg)
{
	if (msg->onu_id > PLOAM_ONU_ID_MASK)
		return -EINVAL;

	switch (msg->msg_id) {
	case PLOAM_DOWN_BURST_PROFILE:
		if (msg->burst_profile.delimiter_len >
		    PLOAM_BURST_DELIMITER_LEN_MAX)
			return -EINVAL;
		if (msg->burst_profile.preamble_len <
		    PLOAM_BURST_PREAMBLE_LEN_MIN ||
		    msg->burst_profile.preamble_len >
		    PLOAM_BURST_PREAMBLE_LEN_MAX)
			return -EINVAL;
		return 0;
	case PLOAM_DOWN_ASSIGN_ONU_ID:
		return msg->assign_onu_id.onu_id > PLOAM_ONU_ID_MASK ?
		       -EINVAL : 0;
	case PLOAM_DOWN_ASSIGN_ALLOC_ID:
		return msg->assign_alloc_id.alloc_id > PLOAM_ALLOC_ID_MASK ?
		       -EINVAL : 0;
	case PLOAM_DOWN_RANGING_TIME:
	case PLOAM_DOWN_DEACTIVATE:
	case PLOAM_DOWN_DISABLE_SN:
	case PLOAM_DOWN_REQUEST_REG:
	case PLOAM_DOWN_KEY_CONTROL:
	case PLOAM_DOWN_REBOOT_ONU:
		return 0;
	default:
		return -EINVAL;
	}
}

static void burst_profile_put(uint8_t *c, const struct ploam_burst_profile *p)
{
	uint8_t repeat_mask = p->line_rate == PLOAM_LINE_RATE_XGSPON ?
			      PLOAM_PREAMBLE_MASK_XGSPON :
			      PLOAM_PREAMBLE_MASK_XGPON;

	c[0] = (p->index & 0x3) | ((p->line_rate & 0x1) << 2) |
	       ((p->version & 0xf) << 4);
	c[1] = p->fec & 0x1;
	c[2] = p->delimiter_len & 0xf;
	memcpy(c + 3, p->delimiter, PLOAM_BURST_PATTERN_LEN);
	c[11] = p->preamble_len & 0xf;
	c[12] = p->preamble_repeat & repeat_mask;
	memcpy(c + 13, p->preamble, PLOAM_BURST_PATTERN_LEN);
	memcpy(c + 21, p->pon_tag, PLOAM_PON_TAG_LEN);
}

/**
 * ploam_down_build - lay out one downstream PLOAM message
 * @buf: where the standard body goes, at least PLOAM_BODY_LEN bytes
 * @len: the space available
 * @msg: what to send
 *
 * The 36 byte content is cleared before the fields are written. The
 * narrow fields are masked to their widths. The layouts are those of
 * ITU-T G.9807.1 Tables C.11.4 to C.11.23A.
 *
 * Return: PLOAM_BODY_LEN, -EINVAL for a message the codec does not build,
 * an ONU-ID or an Alloc-ID beyond its field or a Burst_Profile length
 * outside Table C.11.4, or -ENOSPC for a short buffer.
 */
int ploam_down_build(uint8_t *buf, size_t len, const struct ploam_down *msg)
{
	uint8_t *c = buf + PLOAM_HDR_LEN;
	int err;

	if (len < PLOAM_BODY_LEN)
		return -ENOSPC;
	err = down_check(msg);
	if (err)
		return err;

	put_be16(buf, msg->onu_id);
	buf[2] = msg->msg_id;
	buf[3] = msg->seq_no;
	memset(c, 0, PLOAM_CONTENT_LEN);

	switch (msg->msg_id) {
	case PLOAM_DOWN_BURST_PROFILE:
		burst_profile_put(c, &msg->burst_profile);
		break;
	case PLOAM_DOWN_ASSIGN_ONU_ID:
		put_be16(c, msg->assign_onu_id.onu_id);
		memcpy(c + 2, msg->assign_onu_id.sn, PLOAM_SN_LEN);
		c[10] = msg->assign_onu_id.line_rate & 0x1;
		break;
	case PLOAM_DOWN_RANGING_TIME:
		c[0] = (msg->ranging_time.absolute ? 0x1 : 0) |
		       (msg->ranging_time.positive ? 0 : 0x2);
		put_be32(c + 1, msg->ranging_time.eqd);
		break;
	case PLOAM_DOWN_DISABLE_SN:
		c[0] = msg->disable_sn.mode;
		memcpy(c + 1, msg->disable_sn.sn, PLOAM_SN_LEN);
		break;
	case PLOAM_DOWN_ASSIGN_ALLOC_ID:
		put_be16(c, msg->assign_alloc_id.alloc_id);
		c[2] = msg->assign_alloc_id.type;
		break;
	case PLOAM_DOWN_KEY_CONTROL:
		c[1] = msg->key_control.control & 0x1;
		c[2] = msg->key_control.key_index & 0x3;
		c[3] = msg->key_control.key_length;
		break;
	case PLOAM_DOWN_REBOOT_ONU:
		memcpy(c, msg->reboot.sn, PLOAM_SN_LEN);
		c[8] = msg->reboot.depth;
		c[9] = msg->reboot.image;
		c[10] = msg->reboot.state;
		c[11] = msg->reboot.flags;
		break;
	default:
		break;
	}

	return PLOAM_BODY_LEN;
}

/**
 * ploam_up_parse - read one upstream PLOAM message
 * @buf: the standard body, at least PLOAM_BODY_LEN bytes
 * @len: how much is there
 * @msg: filled in on success
 *
 * The header is read for every message, the content for the ones the
 * codec knows. A Key_Report carries the whole 32 byte fragment field.
 * The layouts are those of ITU-T G.9807.1 Tables C.11.24 to C.11.27.
 *
 * Return: 0, -ENOSPC for a short buffer, or -EOPNOTSUPP for a message the
 * codec does not decode, after which the header fields of @msg are valid.
 */
int ploam_up_parse(const uint8_t *buf, size_t len, struct ploam_up *msg)
{
	const uint8_t *c = buf + PLOAM_HDR_LEN;

	if (len < PLOAM_BODY_LEN)
		return -ENOSPC;

	memset(msg, 0, sizeof(*msg));
	msg->onu_id = get_be16(buf) & PLOAM_ONU_ID_MASK;
	msg->msg_id = buf[2];
	msg->seq_no = buf[3];

	switch (msg->msg_id) {
	case PLOAM_UP_SERIAL_NUMBER:
		memcpy(msg->sn.sn, c, PLOAM_SN_LEN);
		msg->sn.random_delay = get_be32(c + 8);
		msg->sn.line_rate_capability = c[32];
		return 0;
	case PLOAM_UP_REGISTRATION:
		memcpy(msg->registration.reg_id, c, PLOAM_REG_ID_LEN);
		return 0;
	case PLOAM_UP_KEY_REPORT:
		msg->key_report.type = c[0] & 0x1;
		msg->key_report.index = c[1] & 0x3;
		msg->key_report.num = c[2] & 0x7;
		memcpy(msg->key_report.key, c + 4, PLOAM_KEY_FRAGMENT_LEN);
		return 0;
	case PLOAM_UP_ACKNOWLEDGE:
		msg->ack.code = c[0];
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

/**
 * ploam_down_name - the name of a downstream message type
 * @msg_id: the message identifier
 *
 * Return: the name of ITU-T G.9807.1 Table C.11.2, or "unknown".
 */
const char *ploam_down_name(uint8_t msg_id)
{
	switch (msg_id) {
	case PLOAM_DOWN_BURST_PROFILE:
		return "Burst_Profile";
	case PLOAM_DOWN_ASSIGN_ONU_ID:
		return "Assign_ONU-ID";
	case PLOAM_DOWN_RANGING_TIME:
		return "Ranging_Time";
	case PLOAM_DOWN_DEACTIVATE:
		return "Deactivate_ONU-ID";
	case PLOAM_DOWN_DISABLE_SN:
		return "Disable_Serial_Number";
	case PLOAM_DOWN_REQUEST_REG:
		return "Request_Registration";
	case PLOAM_DOWN_ASSIGN_ALLOC_ID:
		return "Assign_Alloc-ID";
	case PLOAM_DOWN_KEY_CONTROL:
		return "Key_Control";
	case PLOAM_DOWN_SLEEP_ALLOW:
		return "Sleep_Allow";
	case PLOAM_DOWN_REBOOT_ONU:
		return "Reboot_ONU";
	default:
		return "unknown";
	}
}

/**
 * ploam_up_name - the name of an upstream message type
 * @msg_id: the message identifier
 *
 * Return: the name of ITU-T G.9807.1 Table C.11.3, or "unknown".
 */
const char *ploam_up_name(uint8_t msg_id)
{
	switch (msg_id) {
	case PLOAM_UP_SERIAL_NUMBER:
		return "Serial_Number_ONU";
	case PLOAM_UP_REGISTRATION:
		return "Registration";
	case PLOAM_UP_KEY_REPORT:
		return "Key_Report";
	case PLOAM_UP_ACKNOWLEDGE:
		return "Acknowledgement";
	case PLOAM_UP_SLEEP_REQUEST:
		return "Sleep_Request";
	default:
		return "unknown";
	}
}
