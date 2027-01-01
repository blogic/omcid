/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OLT_PLOAM_H
#define OLT_PLOAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PLOAM_CONTENT_LEN		36
#define PLOAM_HDR_LEN			4
#define PLOAM_BODY_LEN			(PLOAM_HDR_LEN + PLOAM_CONTENT_LEN)
#define PLOAM_SN_LEN			8
#define PLOAM_REG_ID_LEN		36
#define PLOAM_KEY_FRAGMENT_LEN		32
#define PLOAM_BURST_PATTERN_LEN		8
#define PLOAM_PON_TAG_LEN		8

#define PLOAM_ONU_ID_MASK		0x3ff
#define PLOAM_ONU_ID_MAX		1020
#define PLOAM_ONU_ID_BROADCAST		0x3ff
#define PLOAM_ONU_ID_UNASSIGNED		0x3ff
#define PLOAM_ONU_ID_PROFILE_BCAST_10G	0x3fe

#define PLOAM_ALLOC_ID_MASK		0x3fff
#define PLOAM_ALLOC_ID_DEFAULT_MAX	1020
#define PLOAM_ALLOC_ID_SN_GRANT_2G5	1023
#define PLOAM_ALLOC_ID_MAX		16383

#define PLOAM_ALLOC_ASSIGN		0x01
#define PLOAM_ALLOC_DEALLOCATE		0xff

#define PLOAM_LINE_RATE_XGPON		0
#define PLOAM_LINE_RATE_XGSPON		1
#define PLOAM_PREAMBLE_MASK_XGPON	0x1f
#define PLOAM_PREAMBLE_MASK_XGSPON	0xff

#define PLOAM_BURST_DELIMITER_LEN_MAX	8
#define PLOAM_BURST_PREAMBLE_LEN_MIN	1
#define PLOAM_BURST_PREAMBLE_LEN_MAX	8

#define PLOAM_KEY_LEN_AES128		16
#define PLOAM_KEY_INDEX_FIRST		1
#define PLOAM_KEY_INDEX_SECOND		2
#define PLOAM_KEY_CONTROL_GENERATE	0
#define PLOAM_KEY_CONTROL_CONFIRM	1
#define PLOAM_KEY_REPORT_TYPE_NEW	0
#define PLOAM_KEY_REPORT_TYPE_EXISTING	1
#define PLOAM_KEY_FRAGMENT_FIRST	0

#define PLOAM_REBOOT_DEPTH_MAX		3
#define PLOAM_REBOOT_IMAGE_MAX		1
#define PLOAM_REBOOT_STATE_ANY		0
#define PLOAM_REBOOT_STATE_INACTIVE_ONLY 1

enum ploam_down_id {
	PLOAM_DOWN_BURST_PROFILE	= 0x01,
	PLOAM_DOWN_ASSIGN_ONU_ID	= 0x03,
	PLOAM_DOWN_RANGING_TIME		= 0x04,
	PLOAM_DOWN_DEACTIVATE		= 0x05,
	PLOAM_DOWN_DISABLE_SN		= 0x06,
	PLOAM_DOWN_REQUEST_REG		= 0x09,
	PLOAM_DOWN_ASSIGN_ALLOC_ID	= 0x0a,
	PLOAM_DOWN_KEY_CONTROL		= 0x0d,
	PLOAM_DOWN_SLEEP_ALLOW		= 0x12,
	PLOAM_DOWN_REBOOT_ONU		= 0x1d,
};

enum ploam_up_id {
	PLOAM_UP_SERIAL_NUMBER		= 0x01,
	PLOAM_UP_REGISTRATION		= 0x02,
	PLOAM_UP_KEY_REPORT		= 0x05,
	PLOAM_UP_ACKNOWLEDGE		= 0x09,
	PLOAM_UP_SLEEP_REQUEST		= 0x10,
};

enum ploam_ack {
	PLOAM_ACK_OK			= 0,
	PLOAM_ACK_NO_MESSAGE		= 1,
	PLOAM_ACK_BUSY			= 2,
	PLOAM_ACK_UNKNOWN_TYPE		= 3,
	PLOAM_ACK_PARAM_ERR		= 4,
	PLOAM_ACK_PROCESS_ERR		= 5,
};

enum ploam_disable_mode {
	PLOAM_DISABLE_ALLOW_ONE		= 0x00,
	PLOAM_DISABLE_DENY_ALL		= 0x0f,
	PLOAM_DISABLE_ALLOW_ALL		= 0xf0,
	PLOAM_DISABLE_DENY_ONE		= 0xff,
};

struct ploam_burst_profile {
	uint8_t delimiter[PLOAM_BURST_PATTERN_LEN];
	uint8_t preamble[PLOAM_BURST_PATTERN_LEN];
	uint8_t pon_tag[PLOAM_PON_TAG_LEN];
	uint8_t index;
	uint8_t version;
	uint8_t line_rate;
	uint8_t fec;
	uint8_t delimiter_len;
	uint8_t preamble_len;
	uint8_t preamble_repeat;
};

struct ploam_assign_onu_id {
	uint8_t sn[PLOAM_SN_LEN];
	uint16_t onu_id;
	uint8_t line_rate;
};

struct ploam_ranging_time {
	uint32_t eqd;
	bool absolute;
	bool positive;
};

struct ploam_disable_sn {
	uint8_t sn[PLOAM_SN_LEN];
	uint8_t mode;
};

struct ploam_assign_alloc_id {
	uint16_t alloc_id;
	uint8_t type;
};

struct ploam_key_control {
	uint8_t key_index;
	uint8_t control;
	uint8_t key_length;
};

struct ploam_reboot {
	uint8_t sn[PLOAM_SN_LEN];
	uint8_t depth;
	uint8_t image;
	uint8_t state;
	uint8_t flags;
};

struct ploam_down {
	uint16_t onu_id;
	uint8_t msg_id;
	uint8_t seq_no;
	union {
		struct ploam_burst_profile burst_profile;
		struct ploam_assign_onu_id assign_onu_id;
		struct ploam_ranging_time ranging_time;
		struct ploam_disable_sn disable_sn;
		struct ploam_assign_alloc_id assign_alloc_id;
		struct ploam_key_control key_control;
		struct ploam_reboot reboot;
	};
};

struct ploam_sn {
	uint8_t sn[PLOAM_SN_LEN];
	uint32_t random_delay;
	uint8_t line_rate_capability;
};

struct ploam_registration {
	uint8_t reg_id[PLOAM_REG_ID_LEN];
};

struct ploam_key_report {
	uint8_t key[PLOAM_KEY_FRAGMENT_LEN];
	uint8_t type;
	uint8_t index;
	uint8_t num;
};

struct ploam_ack_msg {
	uint8_t code;
};

struct ploam_up {
	uint16_t onu_id;
	uint8_t msg_id;
	uint8_t seq_no;
	union {
		struct ploam_sn sn;
		struct ploam_registration registration;
		struct ploam_key_report key_report;
		struct ploam_ack_msg ack;
	};
};

int ploam_down_build(uint8_t *buf, size_t len, const struct ploam_down *msg);
int ploam_up_parse(const uint8_t *buf, size_t len, struct ploam_up *msg);
const char *ploam_down_name(uint8_t msg_id);
const char *ploam_up_name(uint8_t msg_id);

#endif
