// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "../ploam.h"

#define CHECK(cond) do { \
	checks++; \
	if (!(cond)) { \
		failures++; \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #cond); \
	} \
} while (0)

static unsigned int checks;
static unsigned int failures;

static const uint8_t t_sn[PLOAM_SN_LEN] = {
	'A', 'D', 'T', 'N', 0x00, 0x00, 0x00, 0x01,
};

static void test_burst_profile(void)
{
	struct ploam_down down = {
		.onu_id = PLOAM_ONU_ID_BROADCAST,
		.msg_id = PLOAM_DOWN_BURST_PROFILE,
		.seq_no = 7,
		.burst_profile = {
			.index = 2,
			.version = 1,
			.line_rate = PLOAM_LINE_RATE_XGSPON,
			.fec = 1,
			.delimiter_len = 8,
			.preamble_len = 8,
			.preamble_repeat = 0xf4,
		},
	};
	uint8_t body[PLOAM_BODY_LEN];
	unsigned int i;

	memset(down.burst_profile.delimiter, 0xa5, PLOAM_BURST_PATTERN_LEN);
	memset(down.burst_profile.preamble, 0xaa, PLOAM_BURST_PATTERN_LEN);
	memcpy(down.burst_profile.pon_tag, "PONHWSIM", PLOAM_PON_TAG_LEN);

	CHECK(ploam_down_build(body, sizeof(body), &down) == PLOAM_BODY_LEN);
	CHECK(body[0] == 0x03 && body[1] == 0xff);
	CHECK(body[2] == 0x01);
	CHECK(body[3] == 7);
	CHECK(body[4] == (0x2 | 0x4 | 0x10));
	CHECK(body[5] == 0x01);
	CHECK(body[6] == 8);
	for (i = 0; i < 8; i++)
		CHECK(body[7 + i] == 0xa5);
	CHECK(body[15] == 8);
	CHECK(body[16] == 0xf4);
	for (i = 0; i < 8; i++)
		CHECK(body[17 + i] == 0xaa);
	CHECK(!memcmp(body + 25, "PONHWSIM", 8));
	for (i = 33; i < PLOAM_BODY_LEN; i++)
		CHECK(body[i] == 0);

	down.burst_profile.line_rate = PLOAM_LINE_RATE_XGPON;
	CHECK(ploam_down_build(body, sizeof(body), &down) == PLOAM_BODY_LEN);
	CHECK(body[16] == 0x14);

	down.burst_profile.preamble_len = 0;
	CHECK(ploam_down_build(body, sizeof(body), &down) == -EINVAL);
	down.burst_profile.preamble_len = 8;
	down.burst_profile.delimiter_len = 9;
	CHECK(ploam_down_build(body, sizeof(body), &down) == -EINVAL);
}

static void test_assign_onu_id(void)
{
	struct ploam_down down = {
		.onu_id = PLOAM_ONU_ID_BROADCAST,
		.msg_id = PLOAM_DOWN_ASSIGN_ONU_ID,
		.seq_no = 1,
		.assign_onu_id = {
			.onu_id = 0x123,
			.line_rate = PLOAM_LINE_RATE_XGSPON,
		},
	};
	uint8_t body[PLOAM_BODY_LEN];

	memcpy(down.assign_onu_id.sn, t_sn, PLOAM_SN_LEN);
	CHECK(ploam_down_build(body, sizeof(body), &down) == PLOAM_BODY_LEN);
	CHECK(body[2] == 0x03);
	CHECK(body[4] == 0x01 && body[5] == 0x23);
	CHECK(!memcmp(body + 6, t_sn, PLOAM_SN_LEN));
	CHECK(body[14] == 0x01);
	CHECK(body[15] == 0);

	down.assign_onu_id.onu_id = 0x400;
	CHECK(ploam_down_build(body, sizeof(body), &down) == -EINVAL);
	down.assign_onu_id.onu_id = 1;
	down.onu_id = 0x400;
	CHECK(ploam_down_build(body, sizeof(body), &down) == -EINVAL);
}

static void test_ranging_time(void)
{
	struct ploam_down down = {
		.onu_id = 5,
		.msg_id = PLOAM_DOWN_RANGING_TIME,
		.seq_no = 2,
		.ranging_time = {
			.eqd = 0x01020304,
			.absolute = true,
			.positive = true,
		},
	};
	uint8_t body[PLOAM_BODY_LEN];

	CHECK(ploam_down_build(body, sizeof(body), &down) == PLOAM_BODY_LEN);
	CHECK(body[0] == 0 && body[1] == 5);
	CHECK(body[4] == 0x01);
	CHECK(body[5] == 0x01 && body[6] == 0x02 && body[7] == 0x03 &&
	      body[8] == 0x04);

	down.ranging_time.absolute = false;
	down.ranging_time.positive = false;
	CHECK(ploam_down_build(body, sizeof(body), &down) == PLOAM_BODY_LEN);
	CHECK(body[4] == 0x02);
}

static void test_simple_messages(void)
{
	struct ploam_down down = {
		.onu_id = 3,
		.msg_id = PLOAM_DOWN_ASSIGN_ALLOC_ID,
		.seq_no = 9,
		.assign_alloc_id = {
			.alloc_id = 1025,
			.type = PLOAM_ALLOC_ASSIGN,
		},
	};
	uint8_t body[PLOAM_BODY_LEN];
	unsigned int i;

	CHECK(ploam_down_build(body, sizeof(body), &down) == PLOAM_BODY_LEN);
	CHECK(body[2] == 0x0a);
	CHECK(body[4] == 0x04 && body[5] == 0x01 && body[6] == 0x01);
	down.assign_alloc_id.alloc_id = 0x4000;
	CHECK(ploam_down_build(body, sizeof(body), &down) == -EINVAL);

	memset(&down, 0, sizeof(down));
	down.onu_id = 3;
	down.msg_id = PLOAM_DOWN_KEY_CONTROL;
	down.key_control.key_index = PLOAM_KEY_INDEX_SECOND;
	down.key_control.control = PLOAM_KEY_CONTROL_CONFIRM;
	down.key_control.key_length = PLOAM_KEY_LEN_AES128;
	CHECK(ploam_down_build(body, sizeof(body), &down) == PLOAM_BODY_LEN);
	CHECK(body[2] == 0x0d);
	CHECK(body[4] == 0 && body[5] == 1 && body[6] == 2 && body[7] == 16);

	memset(&down, 0, sizeof(down));
	down.onu_id = PLOAM_ONU_ID_BROADCAST;
	down.msg_id = PLOAM_DOWN_DISABLE_SN;
	down.disable_sn.mode = PLOAM_DISABLE_DENY_ONE;
	memcpy(down.disable_sn.sn, t_sn, PLOAM_SN_LEN);
	CHECK(ploam_down_build(body, sizeof(body), &down) == PLOAM_BODY_LEN);
	CHECK(body[2] == 0x06);
	CHECK(body[4] == 0xff);
	CHECK(!memcmp(body + 5, t_sn, PLOAM_SN_LEN));

	memset(&down, 0, sizeof(down));
	down.onu_id = 3;
	down.msg_id = PLOAM_DOWN_REBOOT_ONU;
	down.reboot.depth = 0;
	down.reboot.image = 1;
	down.reboot.state = PLOAM_REBOOT_STATE_INACTIVE_ONLY;
	down.reboot.flags = 2;
	memcpy(down.reboot.sn, t_sn, PLOAM_SN_LEN);
	CHECK(ploam_down_build(body, sizeof(body), &down) == PLOAM_BODY_LEN);
	CHECK(body[2] == 0x1d);
	CHECK(!memcmp(body + 4, t_sn, PLOAM_SN_LEN));
	CHECK(body[12] == 0 && body[13] == 1 && body[14] == 1 &&
	      body[15] == 2);

	memset(&down, 0, sizeof(down));
	down.onu_id = 3;
	down.msg_id = PLOAM_DOWN_REQUEST_REG;
	CHECK(ploam_down_build(body, sizeof(body), &down) == PLOAM_BODY_LEN);
	CHECK(body[2] == 0x09);
	for (i = 4; i < PLOAM_BODY_LEN; i++)
		CHECK(body[i] == 0);

	down.msg_id = PLOAM_DOWN_DEACTIVATE;
	CHECK(ploam_down_build(body, sizeof(body), &down) == PLOAM_BODY_LEN);
	CHECK(body[2] == 0x05);

	down.msg_id = PLOAM_DOWN_SLEEP_ALLOW;
	CHECK(ploam_down_build(body, sizeof(body), &down) == -EINVAL);
	down.msg_id = PLOAM_DOWN_DEACTIVATE;
	CHECK(ploam_down_build(body, PLOAM_BODY_LEN - 1, &down) == -ENOSPC);
}

static void test_up_parse(void)
{
	uint8_t body[PLOAM_BODY_LEN] = {
		0x03, 0xff, PLOAM_UP_SERIAL_NUMBER, 0x00,
		'A', 'D', 'T', 'N', 0x00, 0x00, 0x00, 0x01,
		0xaa, 0xbb, 0xcc, 0xdd,
	};
	struct ploam_up up;
	unsigned int i;

	body[36] = 0x03;
	CHECK(!ploam_up_parse(body, sizeof(body), &up));
	CHECK(up.onu_id == PLOAM_ONU_ID_UNASSIGNED);
	CHECK(up.msg_id == PLOAM_UP_SERIAL_NUMBER);
	CHECK(up.seq_no == 0);
	CHECK(!memcmp(up.sn.sn, t_sn, PLOAM_SN_LEN));
	CHECK(up.sn.random_delay == 0xaabbccdd);
	CHECK(up.sn.line_rate_capability == 0x03);

	memset(body, 0, sizeof(body));
	body[1] = 0x05;
	body[2] = PLOAM_UP_REGISTRATION;
	body[3] = 4;
	for (i = 0; i < PLOAM_REG_ID_LEN; i++)
		body[4 + i] = i;
	CHECK(!ploam_up_parse(body, sizeof(body), &up));
	CHECK(up.onu_id == 5 && up.seq_no == 4);
	for (i = 0; i < PLOAM_REG_ID_LEN; i++)
		CHECK(up.registration.reg_id[i] == i);

	memset(body, 0, sizeof(body));
	body[1] = 0x05;
	body[2] = PLOAM_UP_KEY_REPORT;
	body[4] = 0xff;
	body[5] = 0xfe;
	body[6] = 0xf9;
	for (i = 0; i < PLOAM_KEY_FRAGMENT_LEN; i++)
		body[8 + i] = 0x80 | i;
	CHECK(!ploam_up_parse(body, sizeof(body), &up));
	CHECK(up.key_report.type == PLOAM_KEY_REPORT_TYPE_EXISTING);
	CHECK(up.key_report.index == 2);
	CHECK(up.key_report.num == 1);
	for (i = 0; i < PLOAM_KEY_FRAGMENT_LEN; i++)
		CHECK(up.key_report.key[i] == (0x80 | i));

	memset(body, 0, sizeof(body));
	body[1] = 0x05;
	body[2] = PLOAM_UP_ACKNOWLEDGE;
	body[3] = 9;
	body[4] = PLOAM_ACK_PARAM_ERR;
	CHECK(!ploam_up_parse(body, sizeof(body), &up));
	CHECK(up.ack.code == PLOAM_ACK_PARAM_ERR && up.seq_no == 9);

	body[2] = PLOAM_UP_SLEEP_REQUEST;
	CHECK(ploam_up_parse(body, sizeof(body), &up) == -EOPNOTSUPP);
	CHECK(up.msg_id == PLOAM_UP_SLEEP_REQUEST && up.onu_id == 5);
	CHECK(ploam_up_parse(body, PLOAM_BODY_LEN - 1, &up) == -ENOSPC);
}

static void test_names(void)
{
	CHECK(!strcmp(ploam_down_name(PLOAM_DOWN_ASSIGN_ONU_ID),
		      "Assign_ONU-ID"));
	CHECK(!strcmp(ploam_down_name(0x7f), "unknown"));
	CHECK(!strcmp(ploam_up_name(PLOAM_UP_KEY_REPORT), "Key_Report"));
	CHECK(!strcmp(ploam_up_name(0x7f), "unknown"));
}

int main(void)
{
	test_burst_profile();
	test_assign_onu_id();
	test_ranging_time();
	test_simple_messages();
	test_up_parse();
	test_names();
	printf("ploam: %u checks, %u failures\n", checks, failures);

	return failures ? 1 : 0;
}
