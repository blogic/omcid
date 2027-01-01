/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: OMCI message codec
 *
 * Parse and build OMCI messages as ITU-T G.988 (11/2022) clause 11 and
 * Annex A define them.
 */
#ifndef OMCI_FRAME_H
#define OMCI_FRAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define OMCI_PDU_MAX			1980
#define OMCI_PDU_MIN			10
#define OMCI_BASELINE_LEN		44
#define OMCI_BASELINE_LEN_MIC		48
#define OMCI_BASELINE_HEADER		8
#define OMCI_BASELINE_CONTENTS		32
#define OMCI_EXTENDED_HEADER		10
#define OMCI_EXTENDED_CONTENTS_MAX	1966
#define OMCI_EXTENDED_LEN_MASK		0x07ff
#define OMCI_GET_VALUES_BASELINE	25

#define OMCI_DEVID_BASELINE		0x0a
#define OMCI_DEVID_EXTENDED		0x0b

#define OMCI_MT_AR			0x40
#define OMCI_MT_AK			0x20
#define OMCI_MT_MASK			0x1f
#define OMCI_TCI_PRIORITY		0x8000

#define OMCI_TRAILER_CPCS_SDU_LEN	0x0028

/**
 * enum omci_mt - the OMCI message types
 * @OMCI_MT_CREATE: create an instance
 * @OMCI_MT_DELETE: delete an instance
 * @OMCI_MT_SET: set attributes
 * @OMCI_MT_GET: get attributes
 * @OMCI_MT_GET_ALL_ALARMS: latch the alarm status of every instance
 * @OMCI_MT_GET_ALL_ALARMS_NEXT: get the next part of the latched alarms
 * @OMCI_MT_MIB_UPLOAD: latch a copy of the MIB
 * @OMCI_MT_MIB_UPLOAD_NEXT: get the next part of the latched MIB
 * @OMCI_MT_MIB_RESET: clear the MIB to its default
 * @OMCI_MT_ALARM: an alarm or threshold crossing alert notification
 * @OMCI_MT_AVC: an attribute value change notification
 * @OMCI_MT_TEST: request a test
 * @OMCI_MT_START_SW_DOWNLOAD: start a software download
 * @OMCI_MT_DOWNLOAD_SECTION: one section of a software image
 * @OMCI_MT_END_SW_DOWNLOAD: end a software download
 * @OMCI_MT_ACTIVATE_IMAGE: activate a software image
 * @OMCI_MT_COMMIT_IMAGE: commit a software image
 * @OMCI_MT_SYNC_TIME: synchronize the PM interval time
 * @OMCI_MT_REBOOT: reboot the ONU or a circuit pack
 * @OMCI_MT_GET_NEXT: get the next part of a latched table attribute
 * @OMCI_MT_TEST_RESULT: the result of a test
 * @OMCI_MT_GET_CURRENT_DATA: get the current counter values of a PM
 *                            instance
 * @OMCI_MT_SET_TABLE: set table rows, extended message set only
 *
 * The values of bits 5 to 1 of the message type field, ITU-T G.988
 * Table 11.2.2-1.
 */
enum omci_mt {
	OMCI_MT_CREATE			= 4,
	OMCI_MT_DELETE			= 6,
	OMCI_MT_SET			= 8,
	OMCI_MT_GET			= 9,
	OMCI_MT_GET_ALL_ALARMS		= 11,
	OMCI_MT_GET_ALL_ALARMS_NEXT	= 12,
	OMCI_MT_MIB_UPLOAD		= 13,
	OMCI_MT_MIB_UPLOAD_NEXT		= 14,
	OMCI_MT_MIB_RESET		= 15,
	OMCI_MT_ALARM			= 16,
	OMCI_MT_AVC			= 17,
	OMCI_MT_TEST			= 18,
	OMCI_MT_START_SW_DOWNLOAD	= 19,
	OMCI_MT_DOWNLOAD_SECTION	= 20,
	OMCI_MT_END_SW_DOWNLOAD		= 21,
	OMCI_MT_ACTIVATE_IMAGE		= 22,
	OMCI_MT_COMMIT_IMAGE		= 23,
	OMCI_MT_SYNC_TIME		= 24,
	OMCI_MT_REBOOT			= 25,
	OMCI_MT_GET_NEXT		= 26,
	OMCI_MT_TEST_RESULT		= 27,
	OMCI_MT_GET_CURRENT_DATA	= 28,
	OMCI_MT_SET_TABLE		= 29,
};

/**
 * enum omci_result - the result and reason codes of a response
 * @OMCI_RESULT_OK: command processed successfully
 * @OMCI_RESULT_PROCESSING_ERROR: command processing error
 * @OMCI_RESULT_NOT_SUPPORTED: command not supported
 * @OMCI_RESULT_PARAMETER_ERROR: parameter error
 * @OMCI_RESULT_UNKNOWN_ME: unknown managed entity class
 * @OMCI_RESULT_UNKNOWN_INSTANCE: unknown managed entity instance
 * @OMCI_RESULT_DEVICE_BUSY: device busy
 * @OMCI_RESULT_INSTANCE_EXISTS: the instance exists already
 * @OMCI_RESULT_ATTRIBUTES_FAILED: attributes failed or unknown; the
 *                                 attribute masks of the response say
 *                                 which
 *
 * ITU-T G.988 Table A.1.1-1.
 */
enum omci_result {
	OMCI_RESULT_OK			= 0,
	OMCI_RESULT_PROCESSING_ERROR	= 1,
	OMCI_RESULT_NOT_SUPPORTED	= 2,
	OMCI_RESULT_PARAMETER_ERROR	= 3,
	OMCI_RESULT_UNKNOWN_ME		= 4,
	OMCI_RESULT_UNKNOWN_INSTANCE	= 5,
	OMCI_RESULT_DEVICE_BUSY		= 6,
	OMCI_RESULT_INSTANCE_EXISTS	= 7,
	OMCI_RESULT_ATTRIBUTES_FAILED	= 9,
};

/**
 * struct omci_frame - a received OMCI message
 * @data: the message contents, inside the received PDU
 * @len: the length of @data
 * @tci: the transaction correlation identifier
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 * @mt: the message type, enum omci_mt
 * @ar: the acknowledge request bit
 * @ak: the acknowledgment bit
 * @extended: the message uses the extended message set
 * @priority: a baseline message of high priority
 */
struct omci_frame {
	const uint8_t *data;
	uint16_t len;
	uint16_t tci;
	uint16_t class_id;
	uint16_t instance;
	uint8_t mt;
	bool ar;
	bool ak;
	bool extended;
	bool priority;
};

/**
 * struct omci_msg - an OMCI message under construction
 * @buf: the PDU
 * @len: the bytes of @buf written so far
 * @contents: the offset of the message contents in @buf
 * @max: the maximum length of the message contents
 * @extended: build an extended message
 */
struct omci_msg {
	uint8_t buf[OMCI_PDU_MAX];
	uint16_t len;
	uint16_t contents;
	uint16_t max;
	bool extended;
};

/**
 * omci_get_u16 - read a big-endian 16-bit value
 * @buf: the first byte of the value
 *
 * Return: the value.
 */
static inline uint16_t omci_get_u16(const uint8_t *buf)
{
	return ((uint16_t)buf[0] << 8) | buf[1];
}

/**
 * omci_get_u32 - read a big-endian 32-bit value
 * @buf: the first byte of the value
 *
 * Return: the value.
 */
static inline uint32_t omci_get_u32(const uint8_t *buf)
{
	return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
	       ((uint32_t)buf[2] << 8) | buf[3];
}

/**
 * omci_get_u64 - read a big-endian 64-bit value
 * @buf: the first byte of the value
 *
 * Return: the value.
 */
static inline uint64_t omci_get_u64(const uint8_t *buf)
{
	return ((uint64_t)omci_get_u32(buf) << 32) | omci_get_u32(buf + 4);
}

/**
 * omci_set_u16 - write a big-endian 16-bit value
 * @buf: the first byte of the destination
 * @value: the value
 */
static inline void omci_set_u16(uint8_t *buf, uint16_t value)
{
	buf[0] = value >> 8;
	buf[1] = value & 0xff;
}

/**
 * omci_set_u32 - write a big-endian 32-bit value
 * @buf: the first byte of the destination
 * @value: the value
 */
static inline void omci_set_u32(uint8_t *buf, uint32_t value)
{
	buf[0] = value >> 24;
	buf[1] = (value >> 16) & 0xff;
	buf[2] = (value >> 8) & 0xff;
	buf[3] = value & 0xff;
}

/**
 * omci_set_u64 - write a big-endian 64-bit value
 * @buf: the first byte of the destination
 * @value: the value
 */
static inline void omci_set_u64(uint8_t *buf, uint64_t value)
{
	omci_set_u32(buf, value >> 32);
	omci_set_u32(buf + 4, value & 0xffffffffu);
}

const char *omci_mt_name(uint8_t mt);
int omci_frame_parse(const uint8_t *pdu, size_t len, struct omci_frame *frame);
void omci_msg_init(struct omci_msg *msg, bool extended, uint16_t tci,
		   uint8_t mt, uint16_t class_id, uint16_t instance);
void omci_msg_reply_init(struct omci_msg *msg, const struct omci_frame *req);
size_t omci_msg_room(const struct omci_msg *msg);
size_t omci_msg_content_len(const struct omci_msg *msg);
int omci_msg_put(struct omci_msg *msg, const void *data, size_t len);
int omci_msg_put_u8(struct omci_msg *msg, uint8_t value);
int omci_msg_put_u16(struct omci_msg *msg, uint16_t value);
int omci_msg_put_u32(struct omci_msg *msg, uint32_t value);
int omci_msg_put_zero(struct omci_msg *msg, size_t len);
void omci_msg_set_u8(struct omci_msg *msg, size_t offset, uint8_t value);
void omci_msg_set_u16(struct omci_msg *msg, size_t offset, uint16_t value);
size_t omci_msg_finish(struct omci_msg *msg);
size_t omci_get_reply_begin(struct omci_msg *msg);
int omci_get_reply_end(struct omci_msg *msg, size_t used, uint16_t out_mask,
		       uint16_t opt_mask, uint16_t exec_mask);

#endif
