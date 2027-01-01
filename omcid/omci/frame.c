// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include "frame.h"

static const char * const mt_names[OMCI_MT_MASK + 1] = {
	[OMCI_MT_CREATE] = "create",
	[OMCI_MT_DELETE] = "delete",
	[OMCI_MT_SET] = "set",
	[OMCI_MT_GET] = "get",
	[OMCI_MT_GET_ALL_ALARMS] = "get-all-alarms",
	[OMCI_MT_GET_ALL_ALARMS_NEXT] = "get-all-alarms-next",
	[OMCI_MT_MIB_UPLOAD] = "mib-upload",
	[OMCI_MT_MIB_UPLOAD_NEXT] = "mib-upload-next",
	[OMCI_MT_MIB_RESET] = "mib-reset",
	[OMCI_MT_ALARM] = "alarm",
	[OMCI_MT_AVC] = "avc",
	[OMCI_MT_TEST] = "test",
	[OMCI_MT_START_SW_DOWNLOAD] = "start-sw-download",
	[OMCI_MT_DOWNLOAD_SECTION] = "download-section",
	[OMCI_MT_END_SW_DOWNLOAD] = "end-sw-download",
	[OMCI_MT_ACTIVATE_IMAGE] = "activate-image",
	[OMCI_MT_COMMIT_IMAGE] = "commit-image",
	[OMCI_MT_SYNC_TIME] = "sync-time",
	[OMCI_MT_REBOOT] = "reboot",
	[OMCI_MT_GET_NEXT] = "get-next",
	[OMCI_MT_TEST_RESULT] = "test-result",
	[OMCI_MT_GET_CURRENT_DATA] = "get-current-data",
	[OMCI_MT_SET_TABLE] = "set-table",
};

/**
 * omci_mt_name - the name of a message type
 * @mt: the message type, enum omci_mt
 *
 * Return: the name, or "?" for a type ITU-T G.988 Table 11.2.2-1 does not
 * define.
 */
const char *omci_mt_name(uint8_t mt)
{
	if (mt > OMCI_MT_MASK || !mt_names[mt])
		return "?";
	return mt_names[mt];
}

/**
 * omci_frame_parse - decode a received PDU
 * @pdu: the datagram as received from the OMCI channel, starting at the TCI
 * @len: its length
 * @frame: the decoded frame; @frame->data points into @pdu
 *
 * An extended message carries at most OMCI_EXTENDED_CONTENTS_MAX bytes of
 * contents (ITU-T G.988 clause 11.2.5).
 *
 * Return: 0 on success, -1 when the PDU is not a baseline or extended
 * OMCI message.
 */
int omci_frame_parse(const uint8_t *pdu, size_t len, struct omci_frame *frame)
{
	uint16_t clen;

	if (len < OMCI_PDU_MIN)
		return -1;

	memset(frame, 0, sizeof(*frame));
	frame->tci = omci_get_u16(pdu);
	frame->ar = pdu[2] & OMCI_MT_AR;
	frame->ak = pdu[2] & OMCI_MT_AK;
	frame->mt = pdu[2] & OMCI_MT_MASK;
	frame->class_id = omci_get_u16(pdu + 4);
	frame->instance = omci_get_u16(pdu + 6);

	switch (pdu[3]) {
	case OMCI_DEVID_BASELINE:
		if (len != OMCI_BASELINE_LEN && len != OMCI_BASELINE_LEN_MIC)
			return -1;
		frame->priority = frame->tci & OMCI_TCI_PRIORITY;
		frame->data = pdu + OMCI_BASELINE_HEADER;
		frame->len = OMCI_BASELINE_CONTENTS;
		return 0;
	case OMCI_DEVID_EXTENDED:
		clen = omci_get_u16(pdu + 8) & OMCI_EXTENDED_LEN_MASK;
		if (clen > OMCI_EXTENDED_CONTENTS_MAX ||
		    len < (size_t)OMCI_EXTENDED_HEADER + clen)
			return -1;
		frame->extended = true;
		frame->data = pdu + OMCI_EXTENDED_HEADER;
		frame->len = clen;
		return 0;
	default:
		return -1;
	}
}

/**
 * omci_msg_init - start a message
 * @msg: the builder
 * @extended: build an extended message rather than a baseline one
 * @tci: the transaction correlation identifier, priority bit included
 * @mt: the message type byte, AR and AK bits included
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 */
void omci_msg_init(struct omci_msg *msg, bool extended, uint16_t tci,
		   uint8_t mt, uint16_t class_id, uint16_t instance)
{
	memset(msg->buf, 0, OMCI_BASELINE_LEN);
	msg->extended = extended;
	omci_set_u16(msg->buf, tci);
	msg->buf[2] = mt;
	msg->buf[3] = extended ? OMCI_DEVID_EXTENDED : OMCI_DEVID_BASELINE;
	omci_set_u16(msg->buf + 4, class_id);
	omci_set_u16(msg->buf + 6, instance);
	if (extended) {
		msg->contents = OMCI_EXTENDED_HEADER;
		msg->max = OMCI_EXTENDED_CONTENTS_MAX;
	} else {
		msg->contents = OMCI_BASELINE_HEADER;
		msg->max = OMCI_BASELINE_CONTENTS;
	}
	msg->len = msg->contents;
}

/**
 * omci_msg_reply_init - start the response to a request
 * @msg: the builder
 * @req: the request; the response copies its format, TCI, class and instance
 */
void omci_msg_reply_init(struct omci_msg *msg, const struct omci_frame *req)
{
	omci_msg_init(msg, req->extended, req->tci, req->mt | OMCI_MT_AK,
		      req->class_id, req->instance);
}

/**
 * omci_msg_room - bytes of contents still available
 * @msg: the builder
 *
 * Return: the number of bytes omci_msg_put() can still add.
 */
size_t omci_msg_room(const struct omci_msg *msg)
{
	return msg->contents + msg->max - msg->len;
}

/**
 * omci_msg_content_len - bytes of contents written so far
 * @msg: the builder
 *
 * Return: the current contents length.
 */
size_t omci_msg_content_len(const struct omci_msg *msg)
{
	return msg->len - msg->contents;
}

/**
 * omci_msg_put - append contents bytes
 * @msg: the builder
 * @data: the bytes
 * @len: how many
 *
 * Return: 0, or -1 when the message has no room for them.
 */
int omci_msg_put(struct omci_msg *msg, const void *data, size_t len)
{
	if (len > omci_msg_room(msg))
		return -1;
	memcpy(msg->buf + msg->len, data, len);
	msg->len += len;
	return 0;
}

/**
 * omci_msg_put_u8 - append one contents byte
 * @msg: the builder
 * @value: the byte
 *
 * Return: 0, or -1 when the message has no room for it.
 */
int omci_msg_put_u8(struct omci_msg *msg, uint8_t value)
{
	return omci_msg_put(msg, &value, 1);
}

/**
 * omci_msg_put_u16 - append a big-endian 16-bit value
 * @msg: the builder
 * @value: the value
 *
 * Return: 0, or -1 when the message has no room for it.
 */
int omci_msg_put_u16(struct omci_msg *msg, uint16_t value)
{
	uint8_t bytes[2];

	omci_set_u16(bytes, value);
	return omci_msg_put(msg, bytes, 2);
}

/**
 * omci_msg_put_u32 - append a big-endian 32-bit value
 * @msg: the builder
 * @value: the value
 *
 * Return: 0, or -1 when the message has no room for it.
 */
int omci_msg_put_u32(struct omci_msg *msg, uint32_t value)
{
	uint8_t bytes[4];

	omci_set_u32(bytes, value);
	return omci_msg_put(msg, bytes, 4);
}

/**
 * omci_msg_put_zero - append zero bytes
 * @msg: the builder
 * @len: how many bytes
 *
 * Return: 0, or -1 when the message has no room for them.
 */
int omci_msg_put_zero(struct omci_msg *msg, size_t len)
{
	if (len > omci_msg_room(msg))
		return -1;
	memset(msg->buf + msg->len, 0, len);
	msg->len += len;
	return 0;
}

/**
 * omci_msg_set_u8 - overwrite a contents byte already written
 * @msg: the builder
 * @offset: the offset within the contents
 * @value: the value
 *
 * An offset outside the contents is ignored.
 */
void omci_msg_set_u8(struct omci_msg *msg, size_t offset, uint8_t value)
{
	if (offset < msg->max)
		msg->buf[msg->contents + offset] = value;
}

/**
 * omci_msg_set_u16 - overwrite a big-endian 16-bit contents value
 * @msg: the builder
 * @offset: the offset within the contents
 * @value: the value
 *
 * A value that does not fit into the contents is ignored.
 */
void omci_msg_set_u16(struct omci_msg *msg, size_t offset, uint16_t value)
{
	if (offset + 2 <= msg->max)
		omci_set_u16(msg->buf + msg->contents + offset, value);
}

/**
 * omci_msg_finish - complete the message for transmission
 * @msg: the builder
 *
 * A baseline message is padded to 32 contents bytes and gets the trailer
 * head, 44 bytes in all; an extended message gets its length field.
 *
 * Return: the PDU length in @msg->buf.
 */
size_t omci_msg_finish(struct omci_msg *msg)
{
	size_t trailer = OMCI_BASELINE_HEADER + OMCI_BASELINE_CONTENTS;
	size_t clen = omci_msg_content_len(msg);

	if (msg->extended) {
		omci_set_u16(msg->buf + 8, clen);
		return msg->len;
	}
	memset(msg->buf + msg->len, 0, OMCI_BASELINE_LEN - msg->len);
	omci_set_u16(msg->buf + trailer + 2, OMCI_TRAILER_CPCS_SDU_LEN);
	msg->len = OMCI_BASELINE_LEN;
	return msg->len;
}

/**
 * omci_get_reply_begin - start the contents of a Get or get current data
 *			  response
 * @msg: the response, at the start of its contents
 *
 * The result and the attribute mask come first. The extended set reserves
 * the optional-attribute and the attribute execution masks behind them
 * (ITU-T G.988 clauses A.2.8 and A.2.41); the baseline set carries them
 * after 25 bytes of values (clauses A.3.8 and A.3.41).
 *
 * Return: the room for the attribute values.
 */
size_t omci_get_reply_begin(struct omci_msg *msg)
{
	omci_msg_put_u8(msg, 0);
	omci_msg_put_u16(msg, 0);
	if (!msg->extended)
		return OMCI_GET_VALUES_BASELINE;
	omci_msg_put_u16(msg, 0);
	omci_msg_put_u16(msg, 0);
	return omci_msg_room(msg);
}

/**
 * omci_get_reply_end - complete a Get or get current data response
 * @msg: the response, begun with omci_get_reply_begin()
 * @used: the bytes of attribute values written
 * @out_mask: the attributes whose values were written
 * @opt_mask: the optional attributes the ONU does not support
 * @exec_mask: the attributes that failed
 *
 * Return: the result written: OMCI_RESULT_ATTRIBUTES_FAILED when
 * @opt_mask or @exec_mask names an attribute, else OMCI_RESULT_OK.
 */
int omci_get_reply_end(struct omci_msg *msg, size_t used, uint16_t out_mask,
		       uint16_t opt_mask, uint16_t exec_mask)
{
	int result = (opt_mask || exec_mask) ? OMCI_RESULT_ATTRIBUTES_FAILED :
					       OMCI_RESULT_OK;

	if (msg->extended) {
		omci_msg_set_u16(msg, 3, opt_mask);
		omci_msg_set_u16(msg, 5, exec_mask);
	} else {
		omci_msg_put_zero(msg, OMCI_GET_VALUES_BASELINE - used);
		omci_msg_put_u16(msg, opt_mask);
		omci_msg_put_u16(msg, exec_mask);
	}
	omci_msg_set_u8(msg, 0, result);
	omci_msg_set_u16(msg, 1, out_mask);
	return result;
}
