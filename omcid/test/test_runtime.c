// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: Daemon tests
 *
 * The daemon as the loop runs it, against the fake kernel and the fake
 * backend: the start sequence, the configuration, the OMCI channel, the
 * PON device notifications and the bus methods.
 */
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/stat.h>
#include <unistd.h>

#include <libubox/utils.h>

#include "omcid.h"
#include "seed.h"
#include "test.h"
#include "test/fake_backend.h"
#include "test/fake_kernel.h"
#include "test/fixtures.h"
#include "test/mcast_frames.h"

#define T_DEV_ID		1
#define T_SERIAL		"ADTN00000001"
#define T_TCI			0x0101
#define T_CLASS_ONU_DATA	2
#define T_CLASS_ONU_G		256
#define T_CLASS_UNKNOWN		9000
#define T_IPHOST_ME		1
#define T_WRITES_BEFORE_PAUSE	3
#define T_WRITES_OF_PATH	14
#define T_ADDRESS		0xc0a80702
#define T_EXTRA_ME		0x77
#define T_TCONT_ME		0x8000
#define T_ALLOC_ID		261

static struct omcid *onu = &omcid;

static void t_dev_gone(void);
static void t_dev_new(uint32_t dev_id, const char *name);
static void t_ploam(uint32_t ploam);
static void t_status_value(const char *name, uint64_t value);

/**
 * t_config - the configuration every daemon of this test starts with
 */
static void t_config(void)
{
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("veip", 0, "device", "");
	fake_config_set("uni", 0, "device", "lan1");
}

/**
 * t_dev - add a PON device with its data interface
 * @dev_id: the device id
 * @ploam: its activation state
 *
 * Return: the device.
 */
static struct pon_dev_info *t_dev(uint32_t dev_id, uint32_t ploam)
{
	struct pon_dev_info *dev = fake_dev_add(dev_id, ploam);

	dev->ifindex = fake_link_add("pon0", "pon");
	dev->has |= PON_DEV_F_IFINDEX;
	return dev;
}

/**
 * t_start - start the daemon on one device
 * @ploam: the activation state of the device
 */
static void t_start(uint32_t ploam)
{
	fake_reset();
	fake_backend_reset();
	memset(onu, 0, sizeof(*onu));
	t_config();
	t_dev(T_DEV_ID, ploam);
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
}

/**
 * t_stop - stop the daemon and forget it
 */
static void t_stop(void)
{
	omcid_stop(onu);
	memset(onu, 0, sizeof(*onu));
}

/**
 * t_request - build a baseline request with AR set
 * @pdu: the message, OMCI_BASELINE_LEN bytes
 * @tci: the transaction correlation identifier
 * @mt: the message type
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 *
 * Return: the length of the message.
 */
static size_t t_request(uint8_t *pdu, uint16_t tci, uint8_t mt,
			uint16_t class_id, uint16_t instance)
{
	memset(pdu, 0, OMCI_BASELINE_LEN);
	pdu[0] = tci >> 8;
	pdu[1] = tci;
	pdu[2] = OMCI_MT_AR | mt;
	pdu[3] = OMCI_DEVID_BASELINE;
	pdu[4] = class_id >> 8;
	pdu[5] = class_id;
	pdu[6] = instance >> 8;
	pdu[7] = instance;
	return OMCI_BASELINE_LEN;
}

/**
 * t_olt_send - deliver a request of the OLT on the OMCI channel
 * @tci: the transaction correlation identifier
 * @mt: the message type
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 */
static void t_olt_send(uint16_t tci, uint8_t mt, uint16_t class_id,
		       uint16_t instance)
{
	uint8_t pdu[OMCI_BASELINE_LEN];

	fake_omci_rx_add(pdu, t_request(pdu, tci, mt, class_id, instance));
	fake_fd_fire(onu->omcc.watch, OB_READ);
}

/**
 * test_start - the start sequence on a device in O5
 *
 * The start line names the mode and gives the capacities of the device as
 * limits, not as counts. The images an earlier run left in slots 0 and 1
 * are discarded.
 */
static void test_start(void)
{
	struct ob_msg reply;
	const struct fake_field *field;

	t_start(PON_PLOAM_STATE_O5);
	CHECK_EQ(fake_backend.image_discarded, 0x3);
	CHECK_EQ(fake_log_count("dev-set 1"), 1);
	CHECK_EQ(fake.dev_set.enable, 1);
	CHECK(fake.omci_open);
	CHECK_EQ(fake.omci_dev_id, T_DEV_ID);
	CHECK(onu->omcc_open);
	CHECK(onu->omcc_up);
	CHECK(!strcmp(onu->cfg.veip_device, "pon0"));
	CHECK(fake_timer_armed(onu->poll));
	CHECK(fake_log_has("pon device 1, mode xgs-pon, ploam O5, up to "));

	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, "ploam");
	CHECK(field && !strcmp(field->text, "O5"));
	field = fake_msg_find(&reply, "omcc_up");
	CHECK(field && field->value == 1);
	t_stop();
}

/**
 * test_start_gpon - a G-PON device with a VEIP and no subscriber port
 *
 * The identity carries the password at its 10 bytes. The MIB holds the
 * VEIP, no PPTP Ethernet UNI and none of the classes that ITU-T G.984.3
 * does not serve.
 */
static void test_start_gpon(void)
{
	struct mib *mib = &onu->omci.mib;
	struct pon_dev_info *dev;

	fake_reset();
	fake_backend_reset();
	memset(onu, 0, sizeof(*onu));
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("onu", 0, "password", "0123456789");
	fake_config_set("onu", 0, "registration_id", "HELLO");
	fake_config_set("veip", 0, "device", "");
	dev = t_dev(T_DEV_ID, PON_PLOAM_STATE_O5);
	dev->mode = PON_MODE_GPON;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);

	CHECK_EQ(fake.dev_set.mode, PON_MODE_GPON);
	CHECK_EQ(fake.dev_set.registration_id_len, PON_PASSWORD_MAX);
	CHECK_MEM(fake.dev_set.registration_id, "0123456789",
		  PON_PASSWORD_MAX);
	CHECK(!onu->omcc_up);
	CHECK(fake_log_has("pon device 1, mode gpon, ploam O5, up to "));
	CHECK_EQ(onu->cfg.n_uni, 0);
	CHECK(!strcmp(onu->cfg.veip_device, "pon0"));
	CHECK(mib_inst_find(mib, ME_CLASS_VEIP, SEED_VEIP));
	CHECK(!mib_inst_find(mib, ME_CLASS_PPTP_ETH_UNI,
			     seed_uni_instance(0)));
	CHECK(!mib_inst_find(mib, ME_CLASS_ENHANCED_SECURITY, 0));
	CHECK_EQ(onu->omci.tc_layer, OMCI_TC_LAYER_G984);
	t_stop();
}

/**
 * test_start_parked - a device that is not in O5 leaves the OMCC down
 */
static void test_start_parked(void)
{
	t_start(PON_PLOAM_STATE_O1);
	CHECK(onu->omcc_open);
	CHECK(!onu->omcc_up);
	t_stop();
}

/**
 * test_config - the options of the board profile
 */
static void test_config(void)
{
	struct omcid_config cfg;

	fake_backend_reset();
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("onu", 0, "registration_id", "HELLO");
	fake_config_set("uni", 0, "device", "lan1");
	fake_config_set("uni", 1, "device", "lan2");
	fake_config_set("iphost", 0, "mac", "02:00:00:00:00:01");
	CHECK_EQ(config_load(&cfg, "omci"), 0);
	CHECK(cfg.serial_set);
	CHECK_MEM(cfg.serial, "ADTN", 4);
	CHECK_EQ(cfg.registration_id_len, 5);
	CHECK_MEM(cfg.registration_id, "HELLO", 5);
	CHECK_EQ(cfg.n_uni, 2);
	CHECK(!strcmp(cfg.uni[1].device, "lan2"));
	CHECK_EQ(cfg.n_iphost, 1);
	CHECK(cfg.iphost[0].mac_set);
	CHECK(!cfg.veip);

	fake_backend.config_err = -ENOENT;
	CHECK_EQ(config_load(&cfg, "omci"), -1);
}

/**
 * test_config_refused - an identity that does not parse refuses the start
 *
 * A registration id in hex form takes the place of the text form only
 * when every digit parses; an empty one leaves the text form.
 */
static void test_config_refused(void)
{
	struct omcid_config cfg;

	fake_backend_reset();
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("onu", 0, "registration_id", "HELLO");
	fake_config_set("onu", 0, "registration_id_hex", "4142zz");
	CHECK_EQ(config_load(&cfg, "omci"), -1);

	fake_backend_reset();
	fake_config_set("onu", 0, "serial", "ADTN0000000Z");
	CHECK_EQ(config_load(&cfg, "omci"), -1);

	fake_backend_reset();
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("onu", 0, "registration_id", "HELLO");
	fake_config_set("onu", 0, "registration_id_hex", "4142");
	CHECK_EQ(config_load(&cfg, "omci"), 0);
	CHECK_EQ(cfg.registration_id_len, 2);
	CHECK_MEM(cfg.registration_id, "AB", 2);

	fake_backend_reset();
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("onu", 0, "registration_id", "HELLO");
	fake_config_set("onu", 0, "registration_id_hex", "");
	CHECK_EQ(config_load(&cfg, "omci"), 0);
	CHECK_EQ(cfg.registration_id_len, 5);
	CHECK_MEM(cfg.registration_id, "HELLO", 5);
}

/**
 * t_text_fill - fill a buffer with a text of one character
 * @text: the buffer, @len + 1 bytes
 * @len: the length of the text
 * @c: the character
 *
 * Return: @text.
 */
static char *t_text_fill(char *text, size_t len, char c)
{
	memset(text, c, len);
	text[len] = '\0';
	return text;
}

/**
 * test_config_long - a credential longer than its field is left out
 *
 * The daemon starts without the credential and logs one error for each;
 * nothing is cut. A credential that fits is taken whole.
 */
static void test_config_long(void)
{
	char regid[PON_REGID_MAX + 2], regid_hex[2 * PON_REGID_MAX + 3];
	char loid[OMCID_LOID_MAX + 2], loid_pw[OMCID_LOID_PW_MAX + 2];
	struct omcid_config cfg;

	fake_backend_reset();
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("onu", 0, "registration_id",
			t_text_fill(regid, PON_REGID_MAX + 1, 'A'));
	fake_config_set("onu", 0, "registration_id_hex",
			t_text_fill(regid_hex, 2 * PON_REGID_MAX + 2, 'A'));
	fake_config_set("onu", 0, "loid",
			t_text_fill(loid, OMCID_LOID_MAX + 1, 'A'));
	fake_config_set("onu", 0, "loid_password",
			t_text_fill(loid_pw, OMCID_LOID_PW_MAX + 1, 'A'));
	CHECK_EQ(config_load(&cfg, "omci"), 0);
	CHECK_EQ(cfg.registration_id_len, 0);
	CHECK_EQ(strlen(cfg.loid), 0);
	CHECK_EQ(strlen(cfg.loid_password), 0);
	CHECK_EQ(fake_backend.logs[LOG_ERR], 4);

	fake_backend_reset();
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("onu", 0, "registration_id",
			t_text_fill(regid, PON_REGID_MAX, 'B'));
	fake_config_set("onu", 0, "loid",
			t_text_fill(loid, OMCID_LOID_MAX, 'B'));
	fake_config_set("onu", 0, "loid_password",
			t_text_fill(loid_pw, OMCID_LOID_PW_MAX, 'B'));
	CHECK_EQ(config_load(&cfg, "omci"), 0);
	CHECK_EQ(cfg.registration_id_len, PON_REGID_MAX);
	CHECK_EQ(strlen(cfg.loid), OMCID_LOID_MAX);
	CHECK_EQ(strlen(cfg.loid_password), OMCID_LOID_PW_MAX);
	CHECK_EQ(fake_backend.logs[LOG_ERR], 0);
}

/**
 * test_config_password - the PLOAM password of a G-PON device
 *
 * The hex form takes the place of the text form. A password that is not
 * hex refuses the start; one longer than PON_PASSWORD_MAX bytes is left
 * out with one error for each form.
 */
static void test_config_password(void)
{
	char password[PON_PASSWORD_MAX + 2];
	char password_hex[2 * PON_PASSWORD_MAX + 3];
	struct omcid_config cfg;

	fake_backend_reset();
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("onu", 0, "password", "0123456789");
	CHECK_EQ(config_load(&cfg, "omci"), 0);
	CHECK_EQ(cfg.password_len, PON_PASSWORD_MAX);
	CHECK_MEM(cfg.password, "0123456789", PON_PASSWORD_MAX);
	CHECK_EQ(cfg.registration_id_len, 0);

	fake_backend_reset();
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("onu", 0, "password", "0123456789");
	fake_config_set("onu", 0, "password_hex", "4142");
	CHECK_EQ(config_load(&cfg, "omci"), 0);
	CHECK_EQ(cfg.password_len, 2);
	CHECK_MEM(cfg.password, "AB", 2);

	fake_backend_reset();
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("onu", 0, "password_hex", "4142zz");
	CHECK_EQ(config_load(&cfg, "omci"), -1);

	fake_backend_reset();
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("onu", 0, "password",
			t_text_fill(password, PON_PASSWORD_MAX + 1, 'A'));
	fake_config_set("onu", 0, "password_hex",
			t_text_fill(password_hex, 2 * PON_PASSWORD_MAX + 2,
				    'A'));
	CHECK_EQ(config_load(&cfg, "omci"), 0);
	CHECK_EQ(cfg.password_len, 0);
	CHECK_EQ(fake_backend.logs[LOG_ERR], 2);
}

/**
 * test_omcc_request - a request on the OMCI channel is answered
 */
static void test_omcc_request(void)
{
	t_start(PON_PLOAM_STATE_O5);
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK_EQ(fake.omci_sent, 1);
	CHECK_EQ(onu->omcc.stats.rx, 1);
	CHECK(onu->mib_reset_seen);
	CHECK(onu->apply.settling);
	t_stop();
}

static const char *const lab_requests[] = {
	"b734480a0100000004",
	"b735480a0100000004",
	"b736480a0100000002",
	"b737480a0115000080",
	"b738480a0106800080000105",
	"b739440a010c41050105800003800700000000000003",
	"b73a440a0110020005ee",
	"b73b440a00820105ffffffffffffffffffffffffffffffffffff01",
	"b73c440a002d02000001000000280008001e",
	"b73d440a010a41054105050105000002",
	"b73e440a002f0105020002030105000000010001",
	"b73f440a0054010500000000000000000000000000000000000000000000000001",
	"b740440a002f82010200030b020100000001",
	"b741480a008201057f8041054105410541054105410541054105",
	"b742480a0149020180",
	"b743440a00ab01050a0201",
	"b745480a00ab01053800810081",
	"b746480a00ab01050400f0000000f0000000000f0000000f",
	"b747480a0149020180",
};

static void t_lab_replay(const char *const *requests, unsigned int count)
{
	unsigned int i, at;

	for (i = 0; i < count; i++) {
		uint8_t pdu[OMCI_BASELINE_LEN] = { 0 };

		for (at = 0; requests[i][at * 2]; at++)
			CHECK_EQ(sscanf(requests[i] + at * 2, "%2hhx",
					&pdu[at]), 1);
		fake_omci_rx_add(pdu, sizeof(pdu));
		fake_fd_fire(onu->omcc.watch, OB_READ);
		if (fake_timer_armed(onu->apply.run))
			fake_timer_fire(onu->apply.run);
	}
}

static void t_settle_cap(void)
{
	t_lab_replay(lab_requests, 1);
	CHECK(fake_timer_armed(onu->apply.cap_timer));
	CHECK_EQ(fake_timer_ms(onu->apply.cap_timer), APPLY_SETTLE_MAX_MS);
	fake_timer_fire(onu->apply.cap_timer);
}

static void t_open_empty(void)
{
	t_olt_send(T_TCI - 1, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	fake_timer_fire(onu->apply.run);
	t_settle_cap();
	CHECK(!onu->apply.closed);
	CHECK(!onu->apply.settling);
}

static void test_change_waits(void)
{
	uint64_t commits;

	t_start(PON_PLOAM_STATE_O5);
	t_open_empty();
	commits = onu->apply.stats.commits;

	t_olt_send(T_TCI, OMCI_MT_GET, T_CLASS_ONU_DATA, 0);
	CHECK(!onu->apply.provisioning);
	t_olt_send(T_TCI + 1, OMCI_MT_CREATE, ME_CLASS_TRAFFIC_DESCRIPTOR, T_EXTRA_ME);
	CHECK(mib_inst_find(&onu->omci.mib, ME_CLASS_TRAFFIC_DESCRIPTOR, T_EXTRA_ME));
	CHECK(onu->apply.provisioning);
	CHECK(!onu->apply.settling);
	CHECK(!fake_timer_armed(onu->apply.run));
	CHECK_EQ(onu->apply.stats.commits, commits);

	t_olt_send(T_TCI + 2, OMCI_MT_DELETE, ME_CLASS_TRAFFIC_DESCRIPTOR, T_EXTRA_ME);
	CHECK_EQ(fake_timer_ms(onu->apply.quiet_timer), APPLY_SETTLE_QUIET_MS);
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK(!onu->apply.provisioning);
	CHECK_EQ(onu->apply.stats.commits, commits + 1);
	t_stop();
}

static unsigned int t_egress_filters(void)
{
	unsigned int i, n = 0;

	for (i = 0; i < onu->apply.filters.n; i++)
		n += onu->apply.filters.f[i].dir == OA_EGRESS;
	return n;
}

static void test_lab_offload(void)
{
	static const char *const tag_added[] = {
		"b748480a00ab01050400f0000000f0000000000f000000000324",
	};
	static const char *const tagged_pass[] = {
		"b750480a00540105400000",
	};
	static const char *const tagged_drop[] = {
		"b751480a00540105400001",
	};
	static const char *const tag_moved[] = {
		"b74a480a00ab01050400f0000000f0000000000f0000000501e4",
	};
	static const char *const tag_from_dscp[] = {
		"b74b480a00ab01050400f0000000f0000000000f0000000a01e4",
	};
	static const char *const tag_kept[] = {
		"b749480a00ab01050400f0000000f0000000000f0000000f",
	};
	struct pon_dev_info *dev;

	fake_reset();
	fake_backend_reset();
	memset(onu, 0, sizeof(*onu));
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("veip", 0, "device", "");
	dev = t_dev(T_DEV_ID, PON_PLOAM_STATE_O5);
	dev->mode = PON_MODE_GPON;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	CHECK_EQ(fake_log_count("gem-new 261"), 1);
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("gem-new"), 1);
	CHECK_EQ(fake_log_count("gem-del"), 0);
	CHECK_EQ(fake.n_gems, 1);
	CHECK_EQ(fake.gems[0].id, 261);
	CHECK(!fake.gems[0].no_offload);
	CHECK_EQ(fake.n_maps, MODEL_PBITS);
	CHECK_EQ(t_egress_filters(), 37);
	CHECK_EQ(apply_audit(onu), 0);

	fake.n_log = 0;
	t_lab_replay(tag_added, ARRAY_SIZE(tag_added));
	CHECK_EQ(fake_log_count("gem-"), 0);
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("map-del 261"), MODEL_PBITS);
	CHECK_EQ(fake_log_count("gem-del 261"), 1);
	CHECK_EQ(fake_log_count("gem-new 261"), 1);
	CHECK(fake.gems[0].no_offload);
	CHECK(!fake.gems[0].push_set);
	CHECK_EQ(fake.n_maps, MODEL_PBITS);
	CHECK_EQ(apply_audit(onu), 0);

	t_lab_replay(tagged_pass, ARRAY_SIZE(tagged_pass));
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("gem-new 261"), 2);
	CHECK(!fake.gems[0].no_offload);
	CHECK(fake.gems[0].push_set);
	CHECK_EQ(fake.gems[0].push_tpid, 0x8100);
	CHECK_EQ(fake.gems[0].push_vid, 100);
	CHECK_EQ(fake.gems[0].push_pbit, 0);
	CHECK_EQ(apply_audit(onu), 0);

	t_lab_replay(tag_moved, ARRAY_SIZE(tag_moved));
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("gem-new 261"), 3);
	CHECK_EQ(fake.gems[0].push_vid, 60);
	CHECK_EQ(fake.gems[0].push_pbit, 5);
	CHECK_EQ(apply_audit(onu), 0);

	t_lab_replay(tagged_drop, ARRAY_SIZE(tagged_drop));
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("gem-del 261"), 4);
	CHECK_EQ(fake_log_count("gem-new 261"), 4);
	CHECK(fake.gems[0].no_offload);
	CHECK(!fake.gems[0].push_set);
	CHECK_EQ(apply_audit(onu), 0);

	fake.n_log = 0;
	t_lab_replay(tagged_pass, ARRAY_SIZE(tagged_pass));
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("gem-new 261"), 1);
	CHECK(fake.gems[0].push_set);

	t_lab_replay(tag_from_dscp, ARRAY_SIZE(tag_from_dscp));
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("gem-new 261"), 2);
	CHECK(fake.gems[0].no_offload);
	CHECK(!fake.gems[0].push_set);
	CHECK_EQ(apply_audit(onu), 0);

	fake.n_log = 0;
	t_lab_replay(tagged_drop, ARRAY_SIZE(tagged_drop));
	t_lab_replay(tag_kept, ARRAY_SIZE(tag_kept));
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("gem-new 261"), 1);
	CHECK(!fake.gems[0].no_offload);
	CHECK(!fake.gems[0].push_set);
	CHECK_EQ(t_egress_filters(), 37);
	CHECK_EQ(apply_audit(onu), 0);
	t_stop();
}

static void t_lab_start(void)
{
	fake_backend_reset();
	memset(onu, 0, sizeof(*onu));
	fake_config_set("onu", 0, "serial", T_SERIAL);
	fake_config_set("veip", 0, "device", "");
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
}

static bool t_pon_drops(void)
{
	struct oa_tc_observed seen;
	struct tc_filters *fs = &onu->apply.filters;
	unsigned int i, j, found = 0;

	CHECK_EQ(oa_tc_observe(&onu->rtnl, onu->pon.caps.ifindex, &seen), 0);
	for (i = 0; i < fs->n; i++) {
		if (fs->f[i].control != OA_CTL_DROP || fs->f[i].chain)
			return false;
		for (j = 0; j < seen.n_filters; j++)
			found += seen.filters[j].dir == fs->f[i].dir &&
				 !seen.filters[j].chain &&
				 seen.filters[j].cookie_len ==
					 fs->f[i].cookie_len &&
				 !memcmp(seen.filters[j].cookie,
					 fs->f[i].cookie, fs->f[i].cookie_len);
	}
	return seen.n_filters == 2 && fs->n == 2 && found == 2;
}

static void t_closed_check(bool closed)
{
	const struct fake_field *field;
	struct ob_msg reply;

	CHECK_EQ(onu->apply.closed, closed);
	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, "closed");
	CHECK(field && field->value == closed);
	if (!closed)
		return;
	CHECK(t_pon_drops());
	CHECK(fake.offload_blocked);
}

static void t_close_failed(void)
{
	const struct fake_field *field;
	struct ob_msg reply;

	CHECK(!t_pon_drops());
	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, "closed");
	CHECK(field && field->value == 1);
	field = fake_msg_find(&reply, "close_failed");
	CHECK(field && field->value == 1);
	CHECK(fake_timer_armed(onu->apply.retry));
}

static void t_open_check(void)
{
	t_closed_check(false);
	CHECK(!onu->apply.desired.veip_locked);
	CHECK(!t_pon_drops());
	CHECK_EQ(t_egress_filters(), 37);
	CHECK_EQ(fake_filter_count(onu->pon.caps.ifindex),
		 onu->apply.filters.n);
	CHECK(!fake.offload_blocked);
	CHECK_EQ(apply_audit(onu), 0);
}

static void t_lab_dev(uint32_t ploam)
{
	fake_reset();
	t_dev(T_DEV_ID, ploam)->mode = PON_MODE_GPON;
}

static void t_restart(void)
{
	t_stop();
	CHECK(!fake.offload_blocked);
	fake.n_log = 0;
	t_lab_start();
	t_closed_check(true);
	CHECK_EQ(fake_log_count("offload-block 1 1"), 1);
	CHECK_EQ(fake_log_count("offload-block 1 0"), 0);
}

static void t_lab_provision(const char *const *last)
{
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	if (last)
		t_lab_replay(last, 1);
	t_closed_check(true);
	fake_timer_fire(onu->apply.quiet_timer);
}

static void test_lab_filter_list(void)
{
	static const char *const service_removed[] = {
		"c4b5460a00ab0105",
		"c4b6460a00540105",
	};
	static const char *const service_tagged[] = {
		"c4c6440a00540105003c0000000000000000000000000000000000000000"
		"00001001",
		"c4ca440a00ab01050a0201",
		"c4cc480a00ab01053800810081",
		"c4cd480a00ab01050400f0000000f0000000000f0000000001e4",
	};
	static const char *const tag_removed[] = {
		"c4d2460a00ab0105",
	};

	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_lab_provision(NULL);
	CHECK(!fake.gems[0].push_set);

	t_lab_replay(service_removed, ARRAY_SIZE(service_removed));
	t_lab_replay(service_tagged, ARRAY_SIZE(service_tagged));
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake.n_gems, 1);
	CHECK_EQ(fake.gems[0].id, 261);
	CHECK(!fake.gems[0].no_offload);
	CHECK(fake.gems[0].push_set);
	CHECK_EQ(fake.gems[0].push_tpid, 0x8100);
	CHECK_EQ(fake.gems[0].push_vid, 60);
	CHECK_EQ(fake.gems[0].push_pbit, 0);
	CHECK_EQ(apply_audit(onu), 0);

	fake.n_log = 0;
	t_lab_replay(tag_removed, ARRAY_SIZE(tag_removed));
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("gem-del 261"), 1);
	CHECK_EQ(fake_log_count("gem-new 261"), 1);
	CHECK(fake.gems[0].no_offload);
	CHECK(!fake.gems[0].push_set);
	CHECK_EQ(apply_audit(onu), 0);
	t_stop();
}

static void test_lab_lock(void)
{
	static const char *const lock[] = { "b748480a0149020180000100" };
	static const char *const unlock[] = { "b749480a01490201800000" };
	const struct fake_field *field;
	struct ob_msg reply;

	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_lab_provision(lock);
	t_closed_check(false);
	CHECK(onu->apply.desired.veip_locked);
	CHECK_EQ(onu->apply.filters.n, 2);
	CHECK_EQ(fake_log_count("offload-block 1 1"), 1);
	CHECK(fake.offload_blocked);
	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, "offload_block");
	CHECK(field && field->value == 1);
	field = fake_msg_find(&reply, "offload_block_failures");
	CHECK(field && field->value == 0);

	t_restart();
	CHECK(fake_timer_armed(onu->apply.run));
	fake_timer_fire(onu->apply.run);
	t_closed_check(true);
	t_lab_provision(lock);
	t_closed_check(false);
	CHECK(t_pon_drops());
	CHECK(fake.offload_blocked);
	CHECK_EQ(fake_log_count("offload-block"), 1);
	CHECK_EQ(fake_log_count("filter-"), 0);

	t_dev_gone();
	fake.offload_blocked = false;
	fake.n_log = 0;
	t_dev_new(T_DEV_ID + 1, "pon1");
	fake_timer_fire(onu->apply.run);
	CHECK_EQ(fake_log_count("offload-block 2 1"), 1);

	t_lab_replay(unlock, 1);
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("offload-block 2 0"), 1);
	CHECK(!fake.offload_blocked);
	t_stop();
}

static void test_restart_opens(void)
{
	static const char *const lock[] = { "b748480a0149020180000100" };

	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_lab_provision(lock);
	CHECK(t_pon_drops());

	t_restart();
	fake_timer_fire(onu->apply.run);
	t_lab_provision(NULL);
	t_open_check();
	CHECK_EQ(fake_log_count("offload-block"), 2);
	CHECK(fake_log_find("filter-add", 0) >= 0);
	CHECK(fake_log_find("filter-",
			    fake_log_find("offload-block 1 0", 0)) < 0);
	t_stop();
}

static void test_restart_closes(void)
{
	struct ob_msg reply;
	const struct fake_field *field;

	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_lab_provision(NULL);
	t_open_check();

	t_restart();
	CHECK_EQ(fake.n_gems, 1);
	CHECK_EQ(fake.n_maps, MODEL_PBITS);
	fake_timer_fire(onu->apply.run);
	t_closed_check(true);
	CHECK_EQ(fake_method_call("audit", NULL, &reply), 0);
	field = fake_msg_find(&reply, "mismatches");
	CHECK(field && !field->value);
	t_closed_check(true);
	fake_timer_fire(onu->apply.audit);
	CHECK(!fake_timer_armed(onu->apply.run));
	CHECK_EQ(fake_log_count("gem-"), 0);
	CHECK_EQ(fake_log_count("map-"), 0);
	t_lab_provision(NULL);
	t_open_check();
	t_stop();
}

static void test_closed_no_olt(void)
{
	t_lab_dev(PON_PLOAM_STATE_O1);
	t_lab_start();
	CHECK(!onu->operational);
	t_closed_check(true);
	CHECK(!fake_timer_armed(onu->apply.run));
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	CHECK(!fake_timer_armed(onu->apply.quiet_timer));
	fake_timer_fire(onu->apply.audit);
	t_closed_check(true);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], 0);
	CHECK(onu->omcc_open);
	t_stop();
}

static void test_closed_bursts(void)
{
	static const char *const lock[] = { "b748480a0149020180000100" };
	unsigned int half = ARRAY_SIZE(lab_requests) / 2;

	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(!fake_timer_armed(onu->apply.quiet_timer));
	t_lab_replay(lab_requests, half);
	t_closed_check(true);
	CHECK_EQ(fake_timer_ms(onu->apply.quiet_timer), APPLY_SETTLE_QUIET_MS);
	t_lab_replay(lab_requests + half, ARRAY_SIZE(lab_requests) - half);
	t_closed_check(true);
	fake_timer_fire(onu->apply.quiet_timer);
	t_open_check();

	t_lab_replay(lock, 1);
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK(t_pon_drops());
	CHECK(fake.offload_blocked);
	t_stop();
}

static void test_closed_empty(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_lab_provision(NULL);
	t_restart();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	fake_timer_fire(onu->apply.run);
	t_closed_check(true);
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	t_settle_cap();
	t_closed_check(false);
	CHECK(!t_pon_drops());
	CHECK(!fake.offload_blocked);
	CHECK_EQ(fake.n_gems, 0);
	CHECK_EQ(fake.n_maps, 0);
	t_stop();
}

static void t_upload(void)
{
	unsigned int i;

	t_olt_send(T_TCI, OMCI_MT_GET, T_CLASS_ONU_DATA, 0);
	t_olt_send(T_TCI + 1, OMCI_MT_MIB_UPLOAD, T_CLASS_ONU_DATA, 0);
	for (i = 0; i < 3; i++)
		t_olt_send(T_TCI + 2 + i, OMCI_MT_MIB_UPLOAD_NEXT,
			   T_CLASS_ONU_DATA, 0);
	t_closed_check(true);
}

static void test_closed_reads(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	fake_timer_fire(onu->apply.run);
	t_upload();
	CHECK_EQ(onu->omci.stats.failures, 0);
	CHECK(!onu->apply.settling);
	CHECK(!onu->apply.provisioning);
	CHECK(!fake_timer_armed(onu->apply.quiet_timer));
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	fake_timer_fire(onu->apply.audit);
	t_closed_check(true);
	t_stop();
}

static void test_closed_upload(void)
{
	static const char *const lock[] = { "b748480a0149020180000100" };

	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	fake_timer_fire(onu->apply.run);
	t_upload();
	t_lab_replay(lab_requests, 1);
	CHECK(onu->apply.settling);
	CHECK(!onu->apply.armed);
	CHECK_EQ(onu->apply.stats.settles, 1);
	CHECK(fake_log_has("settling after the first write of the OLT"));
	CHECK_EQ(fake_timer_ms(onu->apply.cap_timer), APPLY_SETTLE_MAX_MS);
	CHECK_EQ(fake_timer_ms(onu->apply.quiet_timer), APPLY_SETTLE_QUIET_MS);
	t_lab_replay(lab_requests + 1, ARRAY_SIZE(lab_requests) - 1);
	CHECK_EQ(onu->apply.stats.settles, 1);
	t_closed_check(true);
	fake_timer_fire(onu->apply.quiet_timer);
	t_open_check();
	CHECK(!onu->apply.armed);
	t_lab_replay(lab_requests, 1);
	CHECK(!onu->apply.settling);
	CHECK_EQ(fake_timer_ms(onu->apply.cap_timer), APPLY_CHANGE_MAX_MS);
	t_stop();

	fake.n_log = 0;
	t_lab_start();
	fake_timer_fire(onu->apply.run);
	t_upload();
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	t_lab_replay(lock, 1);
	t_closed_check(true);
	fake_timer_fire(onu->apply.quiet_timer);
	t_closed_check(false);
	CHECK(t_pon_drops());
	CHECK(fake.offload_blocked);
	CHECK_EQ(fake_log_count("offload-block"), 1);

	t_restart();
	fake_timer_fire(onu->apply.run);
	t_upload();
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	t_closed_check(true);
	fake_timer_fire(onu->apply.quiet_timer);
	t_open_check();
	CHECK(!onu->apply.armed);
	t_stop();
}

static void test_closed_write_cap(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	t_closed_check(true);
	fake_timer_fire(onu->apply.cap_timer);
	t_open_check();
	t_stop();
}

static void test_closed_write_reset(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_lab_replay(lab_requests, 1);
	CHECK(fake_timer_armed(onu->apply.quiet_timer));
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(!fake_timer_armed(onu->apply.quiet_timer));
	t_closed_check(true);
	t_lab_provision(NULL);
	t_open_check();
	t_stop();
}

static void test_closed_link_loss(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, 3);
	t_ploam(PON_PLOAM_STATE_O1);
	fake_timer_fire(onu->apply.quiet_timer);
	t_closed_check(true);
	fake_timer_fire(onu->apply.cap_timer);
	t_closed_check(true);
	CHECK(onu->apply.settling);

	t_ploam(PON_PLOAM_STATE_O5);
	CHECK(fake_timer_armed(onu->apply.cap_timer));
	CHECK_EQ(fake_timer_ms(onu->apply.cap_timer), APPLY_SETTLE_MAX_MS);
	CHECK(!onu->apply.provisioning);
	fake_timer_fire(onu->apply.run);
	t_closed_check(true);
	t_lab_replay(lab_requests, 1);
	CHECK(fake_timer_armed(onu->apply.quiet_timer));
	t_ploam(PON_PLOAM_STATE_O1);
	t_ploam(PON_PLOAM_STATE_O5);
	CHECK(!fake_timer_armed(onu->apply.quiet_timer));
	t_lab_provision(NULL);
	t_open_check();

	t_ploam(PON_PLOAM_STATE_O1);
	t_ploam(PON_PLOAM_STATE_O5);
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	fake_timer_fire(onu->apply.run);
	t_open_check();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, 1);
	t_ploam(PON_PLOAM_STATE_O1);
	fake_timer_fire(onu->apply.cap_timer);
	CHECK(onu->apply.settling);
	t_stop();
}

static void test_closed_device(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_dev_gone();
	fake.fail_always[FAKE_OP_TCONT_DUMP] = -ENODEV;
	fake_timer_fire(onu->apply.run);
	CHECK_EQ(fake.refusals, 0);
	CHECK(!fake_timer_armed(onu->apply.retry));
	fake.fail_always[FAKE_OP_TCONT_DUMP] = 0;
	fake.offload_blocked = false;
	fake.n_log = 0;
	t_dev_new(T_DEV_ID + 1, "pon1");
	t_closed_check(true);
	CHECK_EQ(fake_log_count("offload-block 2 1"), 1);
	t_stop();
}

static void test_closed_refused(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_lab_provision(NULL);
	t_stop();
	fake.fail_next[FAKE_OP_TC_OBSERVE] = -EINVAL;
	t_lab_start();
	t_close_failed();
	CHECK_EQ(fake_backend.logs[LOG_WARNING], 1);
	fake_timer_fire(onu->apply.run);
	t_closed_check(true);
	CHECK(!fake_timer_armed(onu->apply.retry));
	t_stop();
}

static void test_closed_refused_reset(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_lab_provision(NULL);
	t_stop();
	fake.fail_next[FAKE_OP_TC_OBSERVE] = -EINVAL;
	t_lab_start();
	t_close_failed();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, 1);
	t_closed_check(true);
	t_lab_provision(NULL);
	t_open_check();
	t_stop();
}

static void test_closed_refused_long(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_lab_provision(NULL);
	t_stop();
	fake.fail_always[FAKE_OP_TC_OBSERVE] = -EINVAL;
	t_lab_start();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	fake.n_log = 0;
	fake_timer_fire(onu->apply.quiet_timer);
	fake_timer_fire(onu->apply.cap_timer);
	CHECK(onu->apply.closed);
	CHECK(onu->apply.settling);
	CHECK_EQ(fake.n_log, 0);
	fake.fail_always[FAKE_OP_TC_OBSERVE] = 0;
	t_close_failed();
	fake_timer_fire(onu->apply.retry);
	t_closed_check(true);
	CHECK(fake_timer_armed(onu->apply.cap_timer));
	fake_timer_fire(onu->apply.cap_timer);
	t_open_check();
	t_stop();

	t_lab_dev(PON_PLOAM_STATE_O1);
	fake.fail_next[FAKE_OP_TC_OBSERVE] = -EINVAL;
	t_lab_start();
	t_close_failed();
	fake_timer_fire(onu->apply.retry);
	t_closed_check(true);
	CHECK_EQ(onu->apply.stats.commits, 0);
	t_stop();
}

static void test_closed_filter_refused(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	fake.fail_always[FAKE_OP_FILTER_REPLACE] = -EINVAL;
	t_lab_start();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	fake_timer_fire(onu->apply.run);
	t_close_failed();
	CHECK_EQ(fake.n_gems, 0);
	fake.fail_always[FAKE_OP_FILTER_REPLACE] = 0;
	fake_timer_fire(onu->apply.retry);
	t_closed_check(true);
	CHECK(fake.n_gems > 0);
	t_stop();
}

static void t_adds_first(unsigned int adds, unsigned int deletes)
{
	unsigned int i, first;

	CHECK_EQ(fake_log_count("filter-add"), adds);
	CHECK_EQ(fake_log_count("filter-del"), deletes);
	for (first = 0; first < fake.n_log; first++) {
		if (!strncmp(fake.log[first], "filter-del", 10))
			break;
	}
	for (i = first; i < fake.n_log; i++)
		CHECK(strncmp(fake.log[i], "filter-add", 10));
}

static void test_closed_order(void)
{
	unsigned int filters;

	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	fake.n_log = 0;
	fake_timer_fire(onu->apply.quiet_timer);
	filters = fake_filter_count(onu->pon.caps.ifindex);
	t_adds_first(filters, 2);

	t_restart();
	t_adds_first(2, filters);
	t_closed_check(true);
	t_stop();
}

static unsigned int t_lab_open(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_lab_provision(NULL);
	t_open_check();
	return fake_filter_count(onu->pon.caps.ifindex);
}

static unsigned int t_lock_drops(void)
{
	struct oa_tc_observed seen;
	unsigned int i, drops = 0;

	CHECK_EQ(oa_tc_observe(&onu->rtnl, onu->pon.caps.ifindex, &seen), 0);
	for (i = 0; i < seen.n_filters; i++)
		drops += !seen.filters[i].chain &&
			 seen.filters[i].prio == TC_PRIO_LOCK;
	return drops;
}

static void test_closed_drop_refused(void)
{
	static const struct {
		enum fake_op op;
		bool always;
		unsigned int skip;
		unsigned int drops;
	} rows[] = {
		{ FAKE_OP_FILTER_REPLACE, true, 0, 0 },
		{ FAKE_OP_FILTER_REPLACE, false, 0, 1 },
		{ FAKE_OP_FILTER_REPLACE, false, 1, 1 },
		{ FAKE_OP_TC_OBSERVE, false, 0, 0 },
	};
	unsigned int filters, i;

	for (i = 0; i < ARRAY_SIZE(rows); i++) {
		filters = t_lab_open();
		t_stop();
		fake.n_log = 0;
		fake.fail_skip[rows[i].op] = rows[i].skip;
		if (rows[i].always)
			fake.fail_always[rows[i].op] = -EINVAL;
		else
			fake.fail_next[rows[i].op] = -EINVAL;
		t_lab_start();
		t_close_failed();
		CHECK_EQ(fake_log_count("filter-del"), 0);
		CHECK_EQ(t_lock_drops(), rows[i].drops);
		CHECK_EQ(fake_filter_count(onu->pon.caps.ifindex),
			 filters + rows[i].drops);
		CHECK_EQ(fake.n_gems, 1);
		fake.fail_always[rows[i].op] = 0;
		fake_timer_fire(onu->apply.retry);
		t_closed_check(true);
		t_stop();
	}
}

static void test_closed_delete_refused(void)
{
	unsigned int filters = t_lab_open();

	t_stop();
	fake.fail_next[FAKE_OP_FILTER_DEL] = -EINVAL;
	t_lab_start();
	t_close_failed();
	CHECK_EQ(t_lock_drops(), 2);
	CHECK_EQ(fake_filter_count(onu->pon.caps.ifindex), 3);
	fake_timer_fire(onu->apply.retry);
	t_closed_check(true);
	t_stop();

	CHECK_EQ(t_lab_open(), filters);
	t_stop();
	fake.fail_always[FAKE_OP_FILTER_DEL] = -EINVAL;
	t_lab_start();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_settle_cap();
	CHECK(onu->apply.closed);
	t_close_failed();
	CHECK_EQ(t_lock_drops(), 2);
	CHECK_EQ(fake_filter_count(onu->pon.caps.ifindex), filters + 2);
	fake.fail_always[FAKE_OP_FILTER_DEL] = 0;
	fake_timer_fire(onu->apply.retry);
	t_closed_check(true);
	t_stop();
}

static void test_open_delete_refused(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	fake.fail_next[FAKE_OP_FILTER_DEL] = -EINVAL;
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK(!onu->apply.closed);
	CHECK_EQ(t_lock_drops(), 1);
	CHECK(fake_timer_armed(onu->apply.retry));
	fake_timer_fire(onu->apply.retry);
	CHECK_EQ(t_lock_drops(), 0);
	t_open_check();
	t_stop();
}

static void t_kept_check(void)
{
	CHECK(onu->apply.settling);
	CHECK_EQ(fake_log_count("gem-"), 0);
	CHECK_EQ(fake_log_count("map-"), 0);
	CHECK_EQ(fake_log_count("tcont-"), 0);
	CHECK_EQ(fake_log_count("filter-"), 0);
	CHECK_EQ(fake.n_gems, 1);
	CHECK_EQ(fake.n_maps, MODEL_PBITS);
}

static void t_settle_again(void)
{
	CHECK(t_lab_open() > 0);
	fake.n_log = 0;
	t_olt_send(T_TCI + 1, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	fake_timer_fire(onu->apply.run);
	t_kept_check();
}

static void t_settle_end(unsigned int sent)
{
	t_lab_replay(lab_requests + sent, ARRAY_SIZE(lab_requests) - sent);
	t_kept_check();
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK(!onu->apply.settling);
	CHECK_EQ(fake_log_count("gem-"), 0);
	CHECK_EQ(fake_log_count("map-"), 0);
	CHECK_EQ(fake_log_count("tcont-"), 0);
	t_open_check();
	t_stop();
}

static void test_settle_pause(void)
{
	unsigned int sent;

	t_settle_again();
	t_lab_replay(lab_requests, T_WRITES_BEFORE_PAUSE);
	fake_timer_fire(onu->apply.quiet_timer);
	t_kept_check();
	CHECK(!fake_timer_armed(onu->apply.quiet_timer));
	CHECK(fake_timer_armed(onu->apply.cap_timer));
	t_settle_end(T_WRITES_BEFORE_PAUSE);

	t_settle_again();
	for (sent = 1; sent < T_WRITES_OF_PATH; sent++) {
		t_lab_replay(lab_requests + sent - 1, 1);
		CHECK(fake_timer_armed(onu->apply.quiet_timer));
		fake_timer_fire(onu->apply.quiet_timer);
		t_kept_check();
	}
	t_lab_replay(lab_requests + sent - 1, 1);
	t_kept_check();
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK(!onu->apply.settling);
	CHECK_EQ(fake_log_count("gem-"), 0);
	t_stop();
}

static void test_settle_late_write(void)
{
	t_settle_again();
	CHECK(!fake_timer_armed(onu->apply.quiet_timer));
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	t_olt_send(T_TCI + 2, OMCI_MT_GET, T_CLASS_ONU_DATA, 0);
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	t_lab_replay(lab_requests, 1);
	CHECK(fake_timer_armed(onu->apply.cap_timer));
	CHECK_EQ(fake_timer_ms(onu->apply.cap_timer), APPLY_SETTLE_MAX_MS);
	ob_timer_cancel(onu->apply.cap_timer);
	t_lab_replay(lab_requests + 1, 1);
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	t_settle_end(2);

	t_settle_again();
	t_lab_replay(lab_requests, T_WRITES_BEFORE_PAUSE);
	CHECK(fake_timer_armed(onu->apply.cap_timer));
	t_olt_send(T_TCI + 3, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	CHECK(!fake_timer_armed(onu->apply.quiet_timer));
	fake_timer_fire(onu->apply.run);
	t_settle_end(0);
}

static void test_settle_closed_pause(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	t_lab_replay(lab_requests, T_WRITES_BEFORE_PAUSE);
	fake_timer_fire(onu->apply.quiet_timer);
	t_closed_check(true);
	CHECK(onu->apply.settling);
	t_lab_replay(lab_requests + T_WRITES_BEFORE_PAUSE,
		     ARRAY_SIZE(lab_requests) - T_WRITES_BEFORE_PAUSE);
	t_closed_check(true);
	fake_timer_fire(onu->apply.quiet_timer);
	t_open_check();
	t_stop();
}

static void t_settle_locked(void)
{
	CHECK(onu->apply.settling);
	CHECK(t_pon_drops());
	CHECK(fake.offload_blocked);
	CHECK_EQ(fake_log_count("gem-"), 0);
	CHECK_EQ(fake_log_count("map-"), 0);
	CHECK_EQ(fake_log_count("tcont-"), 0);
	CHECK_EQ(fake.n_gems, 1);
	CHECK_EQ(fake.n_maps, MODEL_PBITS);
}

static void test_settle_onu_lock(void)
{
	static const char *const lock[] = { "b736480a01000000020001" };

	t_settle_again();
	t_lab_replay(lock, 1);
	CHECK(onu->apply.desired.onu_locked);
	t_settle_locked();
	fake_timer_fire(onu->apply.quiet_timer);
	t_settle_locked();
	CHECK_EQ(fake_log_count("filter-add"), 2);
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	CHECK(!onu->apply.desired.onu_locked);
	CHECK(onu->apply.settling);
	CHECK_EQ(fake_log_count("gem-"), 0);
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("gem-"), 0);
	CHECK_EQ(fake_log_count("map-"), 0);
	CHECK_EQ(fake_log_count("tcont-"), 0);
	t_open_check();
	t_stop();

	t_settle_again();
	t_lab_replay(lock, 1);
	fake_timer_fire(onu->apply.cap_timer);
	CHECK(!onu->apply.settling);
	CHECK_EQ(fake.n_gems, 0);
	CHECK(t_pon_drops());
	CHECK(fake.offload_blocked);
	t_stop();
}

static void test_settle_veip_lock(void)
{
	static const char *const lock[] = { "b748480a0149020180000100" };

	t_settle_again();
	t_lab_replay(lab_requests, T_WRITES_OF_PATH);
	t_kept_check();
	fake.fail_next[FAKE_OP_FILTER_REPLACE] = -EINVAL;
	t_lab_replay(lock, 1);
	CHECK(onu->apply.settling);
	CHECK(!t_pon_drops());
	CHECK(fake.offload_blocked);
	CHECK_EQ(fake_log_count("filter-del"), 0);
	CHECK(fake_timer_armed(onu->apply.retry));
	fake_timer_fire(onu->apply.retry);
	t_settle_locked();
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK(!onu->apply.settling);
	CHECK(t_pon_drops());
	CHECK(fake.offload_blocked);
	t_stop();
}

static void test_settle_link_return(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_ploam(PON_PLOAM_STATE_O1);
	t_ploam(PON_PLOAM_STATE_O5);
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	t_closed_check(true);

	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	t_ploam(PON_PLOAM_STATE_O1);
	fake_timer_fire(onu->apply.quiet_timer);
	fake_timer_fire(onu->apply.cap_timer);
	t_closed_check(true);
	t_ploam(PON_PLOAM_STATE_O5);
	CHECK(!fake_timer_armed(onu->apply.quiet_timer));
	CHECK(fake_timer_armed(onu->apply.cap_timer));
	CHECK_EQ(fake_timer_ms(onu->apply.cap_timer), APPLY_SETTLE_MAX_MS);
	fake_timer_fire(onu->apply.run);
	t_closed_check(true);
	fake_timer_fire(onu->apply.cap_timer);
	t_open_check();
	t_stop();
}

static void test_settle_link_lost(void)
{
	t_settle_again();
	t_lab_replay(lab_requests, T_WRITES_BEFORE_PAUSE);
	t_ploam(PON_PLOAM_STATE_O1);
	fake_timer_fire(onu->apply.cap_timer);
	CHECK(onu->apply.settling);
	t_ploam(PON_PLOAM_STATE_O5);
	CHECK(fake_timer_armed(onu->apply.cap_timer));
	CHECK_EQ(fake_timer_ms(onu->apply.cap_timer), APPLY_SETTLE_MAX_MS);
	fake_timer_fire(onu->apply.run);
	t_kept_check();
	t_olt_send(T_TCI + 2, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	fake_timer_fire(onu->apply.run);
	t_settle_end(0);
}

static const char *const lab_encryption[] = {
	"a23a480a0149020180",
	"a23b460a00ab0105",
	"a23c460a00540105",
	"a23d460a002f8201",
	"a23e460a002f0105",
	"a23f480a008201057f80ffffffffffffffffffffffffffffffff",
	"a240460a00820105",
	"a241460a002d0200",
	"a242460a01100200",
	"a243460a010a4105",
	"a244460a010c4105",
	"a245480a0115000080",
	"a246440a010c41050105800003800700000000000003",
	"a247440a0110020005ee",
	"a248440a00820105ffffffffffffffffffffffffffffffffffff01",
	"a249440a002d02000001000000280008001e",
	"a24a440a010a41054105050105000002",
	"a24b440a002f0105020002030105000000010001",
	"a24c440a0054010500000000000000000000000000000000000000000000000001",
	"a24d440a002f82010200030b020100000001",
	"a24e480a008201057f8041054105410541054105410541054105",
	"a24f480a0149020180",
	"a250440a00ab01050a0201",
	"a251490a00ab010540",
	"a252480a00ab01053800810081",
	"a253480a00ab01050400f0000000f0000000000f0000000f",
};

#define T_ENCRYPTION_DELETES	11
#define T_ENCRYPTION_VEIP	21

static void t_objects_kept(void)
{
	CHECK_EQ(fake_log_count("gem-"), 0);
	CHECK_EQ(fake_log_count("map-"), 0);
	CHECK_EQ(fake_log_count("tcont-"), 0);
	CHECK_EQ(fake.n_gems, 1);
	CHECK_EQ(fake.n_maps, MODEL_PBITS);
}

static void test_change_encryption(void)
{
	uint64_t held;

	t_lab_open();
	fake.n_log = 0;
	held = onu->apply.stats.held;
	t_lab_replay(lab_encryption, ARRAY_SIZE(lab_encryption));
	CHECK(onu->apply.provisioning);
	CHECK_EQ(onu->apply.stats.held, held);
	fake_timer_fire(onu->apply.quiet_timer);
	t_objects_kept();
	CHECK_EQ(fake_log_count("filter-"), 0);
	t_open_check();
	t_stop();
}

static void test_settle_transient_lock(void)
{
	static const char *const lock[] = { "c001480a01000000020001" };
	static const char *const unlock[] = { "c002480a01000000020000" };

	t_settle_again();
	t_lab_replay(lock, 1);
	t_settle_locked();
	fake_timer_fire(onu->apply.quiet_timer);
	t_settle_locked();
	t_lab_replay(unlock, 1);
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	CHECK(onu->apply.settling);
	CHECK_EQ(t_lock_drops(), 2);
	CHECK_EQ(fake_filter_count(onu->pon.caps.ifindex), 2);
	CHECK(fake.offload_blocked);
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK(!onu->apply.settling);
	t_objects_kept();
	t_open_check();
	t_stop();
}

static void test_settle_drop_refused(void)
{
	static const char *const lock[] = { "c004480a01000000020001" };
	unsigned int filters;

	t_settle_again();
	filters = fake_filter_count(onu->pon.caps.ifindex);
	fake.fail_skip[FAKE_OP_FILTER_REPLACE] = 1;
	fake.fail_next[FAKE_OP_FILTER_REPLACE] = -EINVAL;
	t_lab_replay(lock, 1);
	CHECK_EQ(fake_filter_count(onu->pon.caps.ifindex), filters + 1);
	CHECK_EQ(t_lock_drops(), 1);
	CHECK_EQ(fake_log_count("filter-del"), 0);
	t_objects_kept();
	CHECK(fake.offload_blocked);
	CHECK(fake_timer_armed(onu->apply.retry));
	fake_timer_fire(onu->apply.retry);
	t_settle_locked();
	t_stop();
}

static void test_settle_stale_lock(void)
{
	static const char *const lock[] = { "c005480a01000000020001" };

	t_lab_open();
	fake.n_log = 0;
	t_olt_send(T_TCI + 7, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lock, 1);
	t_settle_locked();
	t_ploam(PON_PLOAM_STATE_O1);
	fake_timer_fire(onu->apply.quiet_timer);
	fake_timer_fire(onu->apply.cap_timer);
	t_settle_locked();
	CHECK(!fake_timer_armed(onu->apply.quiet_timer));
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	CHECK(!fake_timer_armed(onu->apply.retry));
	CHECK(!fake_timer_armed(onu->apply.run));

	t_ploam(PON_PLOAM_STATE_O5);
	t_olt_send(T_TCI + 8, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(fake_timer_armed(onu->apply.run));
	fake_timer_fire(onu->apply.run);
	CHECK(onu->apply.settling);
	CHECK(!onu->apply.closed);
	CHECK_EQ(t_lock_drops(), 2);
	CHECK_EQ(fake_filter_count(onu->pon.caps.ifindex), 2);
	CHECK(fake.offload_blocked);
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(t_lock_drops(), 0);
	t_open_check();

	t_ploam(PON_PLOAM_STATE_O1);
	t_ploam(PON_PLOAM_STATE_O5);
	t_olt_send(T_TCI + 9, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, T_WRITES_BEFORE_PAUSE);
	t_ploam(PON_PLOAM_STATE_O1);
	fake_timer_fire(onu->apply.cap_timer);
	fake_timer_fire(onu->apply.cap_timer);
	t_ploam(PON_PLOAM_STATE_O5);
	CHECK(onu->apply.settling);
	CHECK(fake_timer_armed(onu->apply.cap_timer));
	CHECK_EQ(fake_timer_ms(onu->apply.cap_timer), APPLY_SETTLE_MAX_MS);
	t_stop();
}

static const char *const service_locks[] = {
	"b736480a01000000020001",
	"b748480a0149020180000100",
	"b748480a00060180040001",
	"b748480a00060102040001",
};

static const char *const service_unlocks[] = {
	"b749480a01000000020000",
	"b749480a0149020180000000",
	"b749480a00060180040000",
	"b749480a00060102040000",
};

static void t_change_locked(void)
{
	CHECK(onu->apply.provisioning);
	CHECK(!onu->apply.settling);
	CHECK(t_pon_drops());
	CHECK(fake.offload_blocked);
	CHECK_EQ(fake_log_count("filter-add"), 2);
	CHECK_EQ(fake_log_count("offload-block 1 1"), 1);
	t_objects_kept();
}

static void t_change_lock(const char *const *lock, const char *const *unlock)
{
	uint64_t commits, held;

	t_lab_open();
	fake.n_log = 0;
	commits = onu->apply.stats.commits;
	held = onu->apply.stats.held;
	t_lab_replay(lab_encryption, T_ENCRYPTION_DELETES);
	CHECK_EQ(onu->apply.stats.held, held);
	t_lab_replay(lock, 1);
	CHECK_EQ(onu->apply.stats.held, held + 1);
	t_change_locked();
	t_lab_replay(lab_encryption + T_ENCRYPTION_DELETES,
		     T_ENCRYPTION_VEIP - T_ENCRYPTION_DELETES);
	t_lab_replay(lab_encryption + T_ENCRYPTION_VEIP + 1,
		     ARRAY_SIZE(lab_encryption) - T_ENCRYPTION_VEIP - 1);
	CHECK_EQ(onu->apply.stats.held, held + 1);
	CHECK_EQ(onu->apply.stats.commits, commits);
	t_change_locked();
	if (unlock)
		t_lab_replay(unlock, 1);
	t_change_locked();
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(onu->apply.stats.commits, commits + 1);
	CHECK(!onu->apply.provisioning);
}

static void test_change_lock(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(service_locks); i++) {
		t_change_lock(service_locks + i, NULL);
		CHECK(t_pon_drops());
		CHECK(fake.offload_blocked);
		CHECK_EQ(fake_log_count("offload-block"), 1);
		CHECK_EQ(fake_log_count("gem-"), 0);
		t_stop();

		t_change_lock(service_locks + i, service_unlocks + i);
		t_objects_kept();
		t_open_check();
		t_stop();
	}
}

static void test_change_lock_refused(void)
{
	static const enum fake_op ops[] = {
		FAKE_OP_TC_OBSERVE, FAKE_OP_FILTER_REPLACE,
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(ops); i++) {
		t_lab_open();
		fake.n_log = 0;
		fake.fail_next[ops[i]] = -EINVAL;
		t_lab_replay(service_locks, 1);
		CHECK(!t_pon_drops());
		CHECK_EQ(fake_log_count("filter-del"), 0);
		CHECK(fake_timer_armed(onu->apply.retry));
		fake_timer_fire(onu->apply.retry);
		t_change_locked();
		CHECK(!fake_timer_armed(onu->apply.retry));
		t_stop();
	}
}

static void t_drops_before_service(void)
{
	unsigned int i, drops = 0;

	CHECK_EQ(fake_log_count("gem-new"), 1);
	for (i = 0; i < fake.n_log && strncmp(fake.log[i], "gem-new", 7); i++)
		drops += !strncmp(fake.log[i], "filter-add", 10);
	CHECK_EQ(drops, 2);
	CHECK(t_pon_drops());
	CHECK_EQ(fake.n_maps, MODEL_PBITS);
}

static void test_lock_before_service(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_open_empty();
	CHECK_EQ(fake.n_gems, 0);
	fake.fail_always[FAKE_OP_FILTER_REPLACE] = -EINVAL;
	t_lab_replay(service_locks + 1, 1);
	t_lab_replay(lab_requests, T_WRITES_OF_PATH);
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK(!onu->apply.provisioning);
	CHECK(!t_pon_drops());
	CHECK_EQ(fake.n_gems, 0);
	CHECK_EQ(fake.n_maps, 0);
	fake.fail_always[FAKE_OP_FILTER_REPLACE] = 0;
	fake.n_log = 0;
	fake_timer_fire(onu->apply.retry);
	t_drops_before_service();
	t_stop();
}

static void test_lock_device_returns(void)
{
	t_lab_open();
	t_lab_replay(service_locks + 1, 1);
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK(t_pon_drops());
	t_dev_gone();
	fake.n_gems = 0;
	fake.n_maps = 0;
	fake.offload_blocked = false;
	fake.n_log = 0;
	t_dev_new(T_DEV_ID + 1, "pon1");
	if (fake_timer_armed(onu->apply.run))
		fake_timer_fire(onu->apply.run);
	t_drops_before_service();
	CHECK(fake.offload_blocked);
	t_stop();
}

static void test_status_traffic_dropped(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_status_value("traffic_dropped", 1);
	t_lab_provision(NULL);
	t_status_value("traffic_dropped", 0);

	fake.fail_next[FAKE_OP_FILTER_REPLACE] = -EINVAL;
	t_lab_replay(service_locks, 1);
	t_status_value("traffic_dropped", 0);
	fake_timer_fire(onu->apply.retry);
	t_status_value("traffic_dropped", 1);

	t_olt_send(T_TCI + 1, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	fake_timer_fire(onu->apply.run);
	CHECK(!onu->apply.desired.veip_locked);
	CHECK(!fake_timer_armed(onu->apply.cap_timer));
	CHECK_EQ(t_lock_drops(), 2);
	t_status_value("closed", 0);
	t_status_value("traffic_dropped", 1);

	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	t_status_value("traffic_dropped", 1);
	fake.fail_next[FAKE_OP_FILTER_DEL] = -EINVAL;
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(t_lock_drops(), 1);
	t_status_value("traffic_dropped", 0);
	fake_timer_fire(onu->apply.retry);
	CHECK_EQ(t_lock_drops(), 0);
	t_status_value("traffic_dropped", 0);
	t_open_check();

	t_lab_replay(service_locks, 1);
	t_status_value("traffic_dropped", 1);
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK(!onu->apply.provisioning);
	t_status_value("traffic_dropped", 1);
	t_dev_gone();
	t_status_value("traffic_dropped", 0);
	t_stop();
}

static void test_change_lock_absent(void)
{
	t_lab_open();
	t_lab_replay(service_locks, 1);
	t_ploam(PON_PLOAM_STATE_O1);
	t_dev_gone();
	fake.n_log = 0;
	apply_run(onu);
	CHECK_EQ(fake_log_count("filter-"), 0);
	CHECK(!fake_timer_armed(onu->apply.retry));
	t_stop();
}

static void test_lock_drop_refused(void)
{
	static const char *const lock[] = { "b748480a0149020180000100" };
	unsigned int filters = t_lab_open();

	fake.n_log = 0;
	fake.fail_skip[FAKE_OP_FILTER_REPLACE] = 1;
	fake.fail_next[FAKE_OP_FILTER_REPLACE] = -EINVAL;
	t_lab_replay(lock, 1);
	CHECK_EQ(t_lock_drops(), 1);
	fake.fail_next[FAKE_OP_FILTER_REPLACE] = -EINVAL;
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("filter-del"), 0);
	CHECK_EQ(t_lock_drops(), 1);
	CHECK_EQ(fake_filter_count(onu->pon.caps.ifindex), filters + 1);
	CHECK(fake.offload_blocked);
	fake_timer_fire(onu->apply.retry);
	CHECK(t_pon_drops());
	CHECK_EQ(t_lock_drops(), 2);
	CHECK(fake.offload_blocked);
	t_stop();
}

static void test_open_filter_refused(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	fake.n_log = 0;
	fake.fail_next[FAKE_OP_FILTER_REPLACE] = -EINVAL;
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK_EQ(fake_log_count("filter-del"), 2);
	CHECK(fake_timer_armed(onu->apply.retry));
	fake_timer_fire(onu->apply.retry);
	t_open_check();
	t_stop();
}

static void test_closed_no_interface(void)
{
	t_lab_dev(PON_PLOAM_STATE_O5);
	fake.devs[0].has &= ~PON_DEV_F_IFINDEX;
	t_lab_start();
	CHECK(onu->apply.close_failed);
	CHECK(strstr(onu->apply.last_error, "no data interface"));
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_settle_cap();
	CHECK(onu->apply.closed);
	t_stop();
}

static void test_closed_held(void)
{
	uint64_t commits;

	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	t_ploam(PON_PLOAM_STATE_O1);
	commits = onu->apply.stats.commits;
	fake.n_gems = 0;
	fake_timer_fire(onu->apply.run);
	t_closed_check(true);
	CHECK_EQ(fake.n_gems, 0);
	CHECK_EQ(onu->apply.stats.commits, commits);
	t_stop();
}

static void test_closed_uni(void)
{
	struct oa_filter_seen seen = {
		.dir = OA_INGRESS,
		.prio = TC_PRIO_CATCH_ALL,
		.handle = 1,
		.flower = true,
	};
	unsigned int lan;

	t_start(PON_PLOAM_STATE_O5);
	memcpy(seen.cookie, onu->apply.filters.f[0].cookie, OA_COOKIE_MAX);
	seen.cookie_len = onu->apply.filters.f[0].cookie_len;
	lan = fake_link_add("lan1", "");
	CHECK_EQ(fake_filter_add(lan, &seen), 0);
	fake_timer_fire(onu->apply.run);
	t_closed_check(true);
	CHECK(fake_filter_find(lan, &seen));
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_settle_cap();
	CHECK(!fake_filter_find(lan, &seen));
	t_stop();
}

/**
 * test_audit_fails - the audit method answers an error for a failed dump
 */
static void test_audit_fails(void)
{
	struct ob_msg reply;

	t_start(PON_PLOAM_STATE_O5);
	CHECK(fake_method_call("audit", NULL, &reply) >= 0);
	fake.fail_next[FAKE_OP_LINKS_DUMP] = -EIO;
	CHECK_EQ(fake_method_call("audit", NULL, &reply), -EIO);
	CHECK_EQ(fake_msg_find(&reply, "mismatches"), NULL);
	t_stop();
}

/**
 * t_iphost_poll - run the IP host poll once through its tick count
 */
static void t_iphost_poll(void)
{
	unsigned int i;

	for (i = 0; i < NETWORK_POLL_TICKS; i++)
		network_iphost_poll(onu);
}

/**
 * test_iphost_status_fails - an interface state that was not read changes
 * nothing
 */
static void test_iphost_status_fails(void)
{
	struct network_iphost *host = &onu->iphosts.host[0];
	struct mib_inst *inst;
	unsigned int queued;

	t_start(PON_PLOAM_STATE_O5);
	inst = mib_inst_find(&onu->omci.mib, ME_CLASS_IP_HOST, T_IPHOST_ME);
	if (!inst)
		inst = mib_inst_create(&onu->omci.mib,
				       me_class_find(ME_CLASS_IP_HOST),
				       T_IPHOST_ME, ME_CREATED_BY_OLT);
	CHECK(inst);
	if (!inst) {
		t_stop();
		return;
	}
	snprintf(host->iface, sizeof(host->iface), "iphost0");
	host->me_id = T_IPHOST_ME;
	host->dhcp = true;
	mib_attr_uint_set(inst, IPHOST_OPTIONS, IPHOST_OPTION_DHCP);

	fake_backend.iface_status.address = T_ADDRESS;
	t_iphost_poll();
	CHECK_EQ(mib_attr_uint(inst, IPHOST_CURRENT_ADDRESS), T_ADDRESS);
	queued = onu->omci.notify_count;

	fake_backend.iface_status_err = -EIO;
	t_iphost_poll();
	CHECK_EQ(mib_attr_uint(inst, IPHOST_CURRENT_ADDRESS), T_ADDRESS);
	CHECK_EQ(onu->omci.notify_count, queued);
	t_stop();
}

static void test_iphost_current(void)
{
	static const unsigned int manual[] = {
		IPHOST_ADDRESS, IPHOST_MASK, IPHOST_GATEWAY, IPHOST_DNS1,
		IPHOST_DNS2,
	};
	static const unsigned int current[] = {
		IPHOST_CURRENT_ADDRESS, IPHOST_CURRENT_MASK,
		IPHOST_CURRENT_GATEWAY, IPHOST_CURRENT_DNS1,
		IPHOST_CURRENT_DNS2,
	};
	struct network_iphost *host = &onu->iphosts.host[0];
	struct mib_inst *inst;
	unsigned int queued, i;

	t_start(PON_PLOAM_STATE_O5);
	inst = mib_inst_find(&onu->omci.mib, ME_CLASS_IP_HOST, T_IPHOST_ME);
	if (!inst)
		inst = mib_inst_create(&onu->omci.mib,
				       me_class_find(ME_CLASS_IP_HOST),
				       T_IPHOST_ME, ME_CREATED_BY_OLT);
	CHECK(inst);
	if (!inst) {
		t_stop();
		return;
	}
	fake_backend.iface_status.address = T_ADDRESS;
	queued = onu->omci.notify_count;
	for (i = 0; i < ARRAY_SIZE(manual); i++)
		mib_attr_uint_set(inst, manual[i], T_ADDRESS + 1 + i);
	t_iphost_poll();
	for (i = 0; i < ARRAY_SIZE(current); i++)
		CHECK_EQ(mib_attr_uint(inst, current[i]), T_ADDRESS + 1 + i);
	CHECK(onu->omci.notify_count > queued);

	snprintf(host->iface, sizeof(host->iface), "iphost0");
	host->me_id = T_IPHOST_ME;
	t_iphost_poll();
	CHECK_EQ(mib_attr_uint(inst, IPHOST_CURRENT_ADDRESS), T_ADDRESS + 1);

	host->dhcp = true;
	mib_attr_uint_set(inst, IPHOST_OPTIONS, IPHOST_OPTION_DHCP);
	t_iphost_poll();
	CHECK_EQ(mib_attr_uint(inst, IPHOST_CURRENT_ADDRESS), T_ADDRESS);

	memset(host, 0, sizeof(*host));
	t_iphost_poll();
	for (i = 0; i < ARRAY_SIZE(current); i++)
		CHECK_EQ(mib_attr_uint(inst, current[i]), 0);
	t_stop();
}

static void test_veip_state(void)
{
	struct mib_inst *veip;
	unsigned int queued;

	t_start(PON_PLOAM_STATE_O5);
	veip = mib_inst_find(&onu->omci.mib, ME_CLASS_VEIP, SEED_VEIP);
	CHECK(veip);
	if (!veip) {
		t_stop();
		return;
	}
	CHECK_EQ(mib_attr_uint(veip, VEIP_OP_STATE), 0);
	queued = onu->omci.notify_count;
	omcid_veip_poll(onu);
	CHECK_EQ(mib_attr_uint(veip, VEIP_OP_STATE), 1);
	CHECK_EQ(veip->alarms[0], 0x80);
	CHECK_EQ(onu->omci.notify_count, queued + 2);
	omcid_veip_poll(onu);
	CHECK_EQ(onu->omci.notify_count, queued + 2);

	snprintf(onu->cfg.veip_device, sizeof(onu->cfg.veip_device), "lo");
	omcid_veip_poll(onu);
	CHECK_EQ(mib_attr_uint(veip, VEIP_OP_STATE), 0);
	CHECK_EQ(veip->alarms[0], 0);
	t_stop();
}

/**
 * t_event - deliver a reboot request of the PON device
 * @type: the event type
 * @depth: the reboot depth it carries
 */
static void t_event(uint32_t type, uint32_t depth)
{
	struct pon_event ev = {
		.dev_id = onu->pon.caps.dev_id,
		.type = type,
		.has = PON_EVENT_F_DEPTH,
		.depth = depth,
	};

	fake.pon->ops->event(fake.pon, &ev);
}

/**
 * test_ploam_mib_reset - a Reboot_ONU of depth 0 resets the MIB
 */
static void test_ploam_mib_reset(void)
{
	const struct me_class *cls = me_class_find(ME_CLASS_IP_HOST);

	t_start(PON_PLOAM_STATE_O5);
	mib_inst_create(&onu->omci.mib, cls, T_EXTRA_ME, ME_CREATED_BY_OLT);
	mib_mds_set(&onu->omci.mib, 0x42);
	CHECK(!onu->apply.settling);

	t_event(PON_EVENT_TYPE_MIB_RESET_REQ, 0);
	CHECK_EQ(mib_mds_get(&onu->omci.mib), 0);
	CHECK(!mib_inst_find(&onu->omci.mib, ME_CLASS_IP_HOST, T_EXTRA_ME));
	CHECK_EQ(onu->omci.stats.mib_resets, 1);
	CHECK(onu->mib_reset_seen);
	CHECK(onu->apply.settling);
	CHECK_EQ(fake.omci_sent, 0);
	t_stop();
}

/**
 * test_ploam_reboot - a Reboot_ONU of depth 1 to 3 reaches the platform once
 *
 * The depth and the image go to the platform's helper; a repeated request
 * while the reboot is under way does not start the helper again.
 */
static void test_ploam_reboot(void)
{
	struct pon_event ev = {
		.type = PON_EVENT_TYPE_REBOOT_REQ,
		.has = PON_EVENT_F_DEPTH | PON_EVENT_F_IMAGE,
		.depth = 3,
		.image = 1,
	};
	unsigned int base;

	t_start(PON_PLOAM_STATE_O5);
	base = fake_backend.reboot_requests;
	ev.dev_id = onu->pon.caps.dev_id;
	fake.pon->ops->event(fake.pon, &ev);
	CHECK_EQ(fake_backend.reboot_requests, base + 1);
	CHECK_EQ(fake_backend.reboot_depth, 3);
	CHECK_EQ(fake_backend.reboot_image, 1);
	CHECK(onu->reboot_pending);
	t_event(PON_EVENT_TYPE_REBOOT_REQ, 1);
	CHECK_EQ(fake_backend.reboot_requests, base + 1);
	t_stop();
}

static void t_reboot_pending(uint32_t depth)
{
	struct pon_dev_info *dev = &fake.devs[0];

	dev->has |= PON_DEV_F_REBOOT_PENDING;
	dev->reboot = (struct pon_event){
		.dev_id = dev->dev_id,
		.type = depth ? PON_EVENT_TYPE_REBOOT_REQ :
				PON_EVENT_TYPE_MIB_RESET_REQ,
		.has = depth ? PON_EVENT_F_DEPTH | PON_EVENT_F_IMAGE : 0,
		.depth = depth,
		.image = 1,
	};
}

static void test_ploam_reboot_kept(void)
{
	unsigned int base;

	fake_reset();
	fake_backend_reset();
	memset(onu, 0, sizeof(*onu));
	t_config();
	t_dev(T_DEV_ID, PON_PLOAM_STATE_O1);
	t_reboot_pending(2);
	base = fake_backend.reboot_requests;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_EQ(fake_backend.reboot_requests, base + 1);
	CHECK_EQ(fake_backend.reboot_depth, 2);
	CHECK_EQ(fake_backend.reboot_image, 1);
	CHECK_EQ(fake.reboot_acks, 1);
	CHECK(!(fake.devs[0].has & PON_DEV_F_REBOOT_PENDING));
	CHECK(!onu->pon.caps.reboot_pending);

	omcid_pon_reboot_take(&onu->pon);
	CHECK_EQ(omcid_pon_dev_refresh(&onu->pon), 0);
	omcid_pon_reboot_take(&onu->pon);
	CHECK_EQ(fake_backend.reboot_requests, base + 1);
	CHECK_EQ(fake.reboot_acks, 1);
	t_stop();
}

static void test_ploam_reboot_resync(void)
{
	t_start(PON_PLOAM_STATE_O5);
	mib_mds_set(&onu->omci.mib, 0x42);
	t_reboot_pending(0);
	omcid_pon_events_read(&onu->pon, true);
	CHECK_EQ(mib_mds_get(&onu->omci.mib), 0);
	CHECK_EQ(onu->omci.stats.mib_resets, 1);
	CHECK_EQ(fake.reboot_acks, 1);
	CHECK(!(fake.devs[0].has & PON_DEV_F_REBOOT_PENDING));
	t_stop();
}

static void test_ploam_reboot_ack(void)
{
	t_start(PON_PLOAM_STATE_O5);
	fake_ntf_add(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_MIB_RESET_REQ);
	fake_fd_fire(onu->pon.evt, OB_READ);
	CHECK_EQ(onu->omci.stats.mib_resets, 1);
	CHECK_EQ(fake.reboot_acks, 1);

	fake_ntf_add(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_TCONT_ALLOC);
	fake_fd_fire(onu->pon.evt, OB_READ);
	CHECK_EQ(fake.reboot_acks, 1);

	fake.fail_next[FAKE_OP_DEV_SET] = -EIO;
	fake_ntf_add(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_MIB_RESET_REQ);
	fake_fd_fire(onu->pon.evt, OB_READ);
	CHECK_EQ(onu->omci.stats.mib_resets, 2);
	CHECK_EQ(fake.reboot_acks, 1);
	t_stop();
}

/**
 * test_ploam_ber - a PLOAM state change ends the interval of the bit error
 * alarms
 */
static void test_ploam_ber(void)
{
	struct pon_dev_info dev;

	t_start(PON_PLOAM_STATE_O5);
	onu->ber.last_set = true;
	dev = fake.devs[0];
	dev.ploam = PON_PLOAM_STATE_O2;
	fake.pon->ops->ploam(fake.pon, &dev);
	CHECK(!onu->ber.last_set);
	CHECK(!onu->omcc_up);
	t_stop();
}

/**
 * t_dev_gone - the kernel removes the PON device
 */
static void t_dev_gone(void)
{
	struct pon_dev_info gone = fake.devs[0];

	fake.n_devs = 0;
	fake.pon->ops->dev(fake.pon, PON_CMD_DEV_DEL_NTF, &gone);
}

/**
 * t_dev_new - the kernel adds a PON device
 * @dev_id: its id
 * @name: the name of its data interface
 */
static void t_dev_new(uint32_t dev_id, const char *name)
{
	struct pon_dev_info *dev = fake_dev_add(dev_id, PON_PLOAM_STATE_O5);

	dev->ifindex = fake_link_add(name, "pon");
	dev->has |= PON_DEV_F_IFINDEX;
	fake.pon->ops->dev(fake.pon, PON_CMD_DEV_ADD_NTF, dev);
}

/**
 * test_dev_returns - a device that comes back gets the identity again
 */
static void test_dev_returns(void)
{
	t_start(PON_PLOAM_STATE_O5);
	t_dev_gone();
	CHECK(!onu->omcc_open);
	CHECK(!onu->omcc_up);

	t_dev_new(T_DEV_ID + 1, "pon1");
	CHECK_EQ(onu->pon.caps.dev_id, T_DEV_ID + 1);
	CHECK_EQ(fake_log_count("dev-set 2"), 1);
	CHECK_EQ(fake.dev_set.enable, 1);
	CHECK(onu->omcc_open);
	CHECK_EQ(fake.omci_dev_id, T_DEV_ID + 1);
	CHECK(onu->omcc_up);
	CHECK(!strcmp(onu->cfg.veip_device, "pon1"));
	t_stop();
}

static void t_ploam(uint32_t ploam)
{
	struct pon_dev_info dev = fake.devs[0];

	dev.ploam = ploam;
	fake.pon->ops->ploam(fake.pon, &dev);
}

static void t_session_start(uint32_t ploam, uint8_t enable)
{
	static const uint8_t serial[PON_SERIAL_LEN] = {
		'A', 'D', 'T', 'N', 0, 0, 0, 1
	};
	struct pon_dev_info *dev;

	fake_reset();
	fake_backend_reset();
	memset(onu, 0, sizeof(*onu));
	t_config();
	dev = t_dev(T_DEV_ID, ploam);
	dev->mode = PON_MODE_GPON;
	dev->enable = enable;
	dev->has |= PON_DEV_F_ENABLE | PON_DEV_F_SERIAL;
	memcpy(dev->serial, serial, sizeof(serial));
	fake.link_enabled = enable;
	memcpy(fake.serial, dev->serial, PON_SERIAL_LEN);
	fake.serial_set = true;
	fake.stop_ploam[0] = PON_PLOAM_STATE_O2;
	fake.stop_ploam[1] = PON_PLOAM_STATE_O1;
	fake.n_stop_ploam = 2;
}

static void t_record_write(unsigned int ends, uint64_t age)
{
	FILE *file = fopen(OMCID_SESSION_RECORD, "w");

	CHECK(file);
	if (!file)
		return;
	fprintf(file, "%u %" PRIu64 "\n", ends, omcid_now() - age);
	fclose(file);
}

static void t_session_crash(void)
{
	char copy[64] = "";
	FILE *file = fopen(OMCID_SESSION_RECORD, "r");

	CHECK(file && fgets(copy, sizeof(copy), file));
	if (file)
		fclose(file);
	t_stop();
	file = fopen(OMCID_SESSION_RECORD, "w");
	CHECK(file);
	if (!file)
		return;
	fputs(copy, file);
	fclose(file);
}

static void test_session_renew(void)
{
	static const uint32_t states[] = {
		PON_PLOAM_STATE_O5, PON_PLOAM_STATE_O6,
	};
	const struct fake_field *field;
	struct ob_msg reply;
	unsigned int i;

	unlink(OMCID_SESSION_RECORD);
	for (i = 0; i < ARRAY_SIZE(states); i++) {
		t_session_start(states[i], 1);
		CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
		CHECK_EQ(fake.n_dev_set, 2);
		CHECK_EQ(fake.refusals, 0);
		CHECK_EQ(fake.dev_set.enable, 1);
		CHECK(!(fake.dev_set.has & PON_DEV_F_DISABLED));
		CHECK(fake.link_enabled);
		CHECK_EQ(fake_backend.logs[LOG_NOTICE], 2);
		CHECK(fake_log_has("<5>omcid started with an empty MIB in an OLT session"));
		CHECK_EQ(onu->pon.caps.ploam, PON_PLOAM_STATE_O1);
		CHECK(!onu->operational);
		CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
		field = fake_msg_find(&reply, "session_ends");
		CHECK(field && field->value == 1);
		field = fake_msg_find(&reply, "session_kept");
		CHECK(field && !field->value);
		t_stop();
		CHECK(access(OMCID_SESSION_RECORD, F_OK));
	}
}

static void test_session_absent(void)
{
	static const uint32_t states[] = {
		PON_PLOAM_STATE_UNKNOWN, PON_PLOAM_STATE_O1,
		PON_PLOAM_STATE_O2, PON_PLOAM_STATE_O3,
		PON_PLOAM_STATE_O4, PON_PLOAM_STATE_O7,
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(states); i++) {
		t_session_start(states[i], 1);
		CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
		CHECK_EQ(fake.n_dev_set, 1);
		CHECK_EQ(fake.dev_set.enable, 1);
		CHECK_EQ(onu->session_ends, 0);
		CHECK(!onu->session_kept);
		t_stop();
	}

	t_session_start(PON_PLOAM_STATE_O5, 0);
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_EQ(fake.n_dev_set, 1);
	CHECK_EQ(onu->session_ends, 0);
	t_stop();
}

static void test_session_disabled(void)
{
	t_session_start(PON_PLOAM_STATE_O5, 1);
	fake.stop_ploam[0] = PON_PLOAM_STATE_O7;
	fake.n_stop_ploam = 1;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_EQ(fake.n_dev_set, 2);
	CHECK_EQ(fake.dev_set.enable, 1);
	CHECK(fake.dev_set.has & PON_DEV_F_DISABLED);
	CHECK_EQ(fake_backend.onu_disabled, 1);
	t_stop();

	t_session_start(PON_PLOAM_STATE_O5, 1);
	fake_backend.onu_disabled = true;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_EQ(fake.n_dev_set, 2);
	CHECK(!(fake.dev_set.has & PON_DEV_F_DISABLED));
	CHECK_EQ(fake_backend.onu_disabled, 0);
	t_stop();
}

static void test_session_crash_loop(void)
{
	unsigned int i;

	unlink(OMCID_SESSION_RECORD);
	for (i = 1; i <= OMCID_SESSION_ENDS_MAX; i++) {
		t_session_start(PON_PLOAM_STATE_O5, 1);
		CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
		CHECK_EQ(fake.n_dev_set, 2);
		CHECK_EQ(onu->session_ends, i);
		t_session_crash();
	}

	t_session_start(PON_PLOAM_STATE_O5, 1);
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_EQ(fake.n_dev_set, 1);
	CHECK_EQ(onu->session_ends, OMCID_SESSION_ENDS_MAX);
	CHECK(onu->session_kept);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], 1);
	t_stop();

	t_session_start(PON_PLOAM_STATE_O5, 1);
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_EQ(fake.n_dev_set, 2);
	CHECK_EQ(onu->session_ends, 1);
	t_stop();

	t_record_write(OMCID_SESSION_ENDS_MAX, OMCID_SESSION_WINDOW_MS);
	t_session_start(PON_PLOAM_STATE_O5, 1);
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_EQ(fake.n_dev_set, 2);
	CHECK_EQ(onu->session_ends, 1);
	t_stop();
}

static void t_reason(const char *reason)
{
	const struct fake_field *field;
	struct ob_msg reply;

	t_closed_check(reason);
	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, "closed_reason");
	CHECK(reason ? field && !strcmp(field->text, reason) : !field);
	CHECK_EQ(fake_timer_armed(onu->session_retry), onu->session_waits);
}

static void t_kept_start(uint64_t age)
{
	t_record_write(OMCID_SESSION_ENDS_MAX, age);
	t_session_start(PON_PLOAM_STATE_O5, 1);
	fake.devs[0].has |= PON_DEV_F_OMCC | PON_DEV_F_OMCC_READY;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK(onu->session_kept);
	CHECK_EQ(fake.n_dev_set, 1);
	t_reason("session-retry");
}

static void test_session_retry(void)
{
	unsigned int ms, minute = 60000;

	t_kept_start(10 * minute);
	ms = fake_timer_ms(onu->session_retry);
	CHECK(ms <= 50 * minute && ms > 49 * minute);
	fake_timer_fire(onu->apply.run);
	fake_timer_fire(onu->apply.audit);
	t_reason("session-retry");
	t_ploam(PON_PLOAM_STATE_O6);
	CHECK(onu->session_kept);
	t_ploam(PON_PLOAM_STATE_O1);
	CHECK(!onu->session_kept);
	t_reason("session-retry");
	t_ploam(PON_PLOAM_STATE_O5);
	t_reason("session-retry");

	fake_timer_fire(onu->session_retry);
	CHECK_EQ(fake.n_dev_set, 3);
	CHECK_EQ(fake.refusals, 0);
	CHECK(fake.link_enabled);
	CHECK(!onu->operational);
	CHECK_EQ(onu->session_ends, 1);
	CHECK(!onu->session_kept);
	t_reason("provisioning");
	t_session_crash();
	t_session_start(PON_PLOAM_STATE_O5, 1);
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_EQ(onu->session_ends, 2);
	t_stop();
}

static void test_session_retry_opens(void)
{
	t_kept_start(0);
	fake_timer_fire(onu->session_retry);
	CHECK_EQ(fake.n_dev_set, 3);
	t_ploam(PON_PLOAM_STATE_O5);
	t_event(PON_EVENT_TYPE_OMCC_UP, 0);
	t_open_empty();
	t_reason(NULL);
	t_stop();
}

static void test_session_retry_late(void)
{
	t_kept_start(0);
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_reason("session-retry");
	fake_timer_fire(onu->session_retry);
	CHECK_EQ(fake.n_dev_set, 1);
	t_settle_cap();
	t_reason(NULL);
	t_stop();

	t_kept_start(0);
	t_open_empty();
	t_reason(NULL);
	fake_timer_fire(onu->session_retry);
	CHECK_EQ(fake.n_dev_set, 1);
	CHECK(onu->operational);
	t_reason(NULL);
	t_stop();

	t_kept_start(0);
	t_ploam(PON_PLOAM_STATE_O1);
	fake_timer_fire(onu->session_retry);
	CHECK_EQ(fake.n_dev_set, 1);
	t_reason("provisioning");
	t_stop();
}

static void test_session_retry_refused(void)
{
	t_kept_start(0);
	fake.fail_next[FAKE_OP_DEV_SET] = -EIO;
	fake_timer_fire(onu->session_retry);
	CHECK_EQ(fake.n_dev_set, 1);
	CHECK_EQ(fake_timer_ms(onu->session_retry), OMCID_SESSION_WINDOW_MS);
	t_reason("session-retry");
	fake_timer_fire(onu->session_retry);
	CHECK_EQ(fake.n_dev_set, 3);
	t_reason("provisioning");
	t_stop();
}

static void test_session_kept_write(void)
{
	t_kept_start(0);
	fake_timer_fire(onu->apply.run);
	t_lab_replay(lab_requests, 1);
	CHECK(onu->apply.provisioning);
	CHECK(!onu->apply.settling);
	fake_timer_fire(onu->apply.quiet_timer);
	t_reason("session-retry");
	t_ploam(PON_PLOAM_STATE_O1);
	t_ploam(PON_PLOAM_STATE_O5);
	t_lab_replay(lab_requests, 1);
	CHECK(onu->apply.settling);
	fake_timer_fire(onu->apply.cap_timer);
	t_reason(NULL);
	t_stop();

	t_kept_start(0);
	t_dev_gone();
	CHECK(!onu->session_kept);
	t_reason("provisioning");
	t_stop();
}

static void test_session_retry_link_loss(void)
{
	t_kept_start(0);
	t_ploam(PON_PLOAM_STATE_O1);
	t_ploam(PON_PLOAM_STATE_O5);
	fake.fail_next[FAKE_OP_DEV_SET] = -EIO;
	fake_timer_fire(onu->session_retry);
	CHECK(!onu->session_kept);
	t_reason("session-retry");
	t_lab_replay(lab_requests, 1);
	CHECK(onu->apply.settling);
	fake_timer_fire(onu->apply.cap_timer);
	t_reason(NULL);
	t_stop();
}

static void test_session_retry_identity(void)
{
	unsigned int errors;

	t_kept_start(0);
	fake.fail_skip[FAKE_OP_DEV_SET] = 1;
	fake.fail_next[FAKE_OP_DEV_SET] = -EIO;
	errors = fake_backend.logs[LOG_ERR];
	fake_timer_fire(onu->session_retry);
	CHECK_EQ(fake.n_dev_set, 2);
	fake.fail_always[FAKE_OP_DEV_SET] = -EIO;
	fake_timer_fire(onu->session_retry);
	fake_timer_fire(onu->session_retry);
	fake.fail_always[FAKE_OP_DEV_SET] = 0;
	CHECK_EQ(fake_backend.logs[LOG_ERR], errors + 1);
	CHECK(!fake_log_has("the kernel takes the identity again"));
	CHECK(!fake.link_enabled);
	CHECK(!onu->session_waits);
	CHECK(fake_timer_armed(onu->session_retry));
	CHECK_EQ(fake_timer_ms(onu->session_retry), OMCID_IDENTITY_RETRY_MS);
	fake_timer_fire(onu->session_retry);
	CHECK_EQ(fake.n_dev_set, 3);
	CHECK(fake.link_enabled);
	CHECK(fake_log_has("the kernel takes the identity again"));
	CHECK(!onu->identity_refused);
	CHECK_EQ(onu->session_ends, 1);
	t_reason("provisioning");
	t_stop();
}

static void test_session_dump_fails(void)
{
	t_session_start(PON_PLOAM_STATE_O5, 1);
	unlink(OMCID_SESSION_RECORD);
	fake.fail_skip[FAKE_OP_DEV_DUMP] = 1;
	fake.fail_next[FAKE_OP_DEV_DUMP] = -EIO;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_EQ(fake.refusals, 1);
	CHECK_EQ(fake.n_dev_set, 2);
	CHECK_EQ(onu->session_ends, 1);
	CHECK(!onu->session_kept);
	t_reason("provisioning");
	t_stop();

	t_record_write(OMCID_SESSION_ENDS_MAX, 0);
	t_session_start(PON_PLOAM_STATE_O5, 1);
	fake.fail_skip[FAKE_OP_DEV_DUMP] = 1;
	fake.fail_next[FAKE_OP_DEV_DUMP] = -EIO;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_EQ(fake.refusals, 1);
	CHECK(onu->session_kept);
	t_reason("session-retry");
	t_stop();
}

static void test_session_stop_refused(void)
{
	t_session_start(PON_PLOAM_STATE_O5, 1);
	unlink(OMCID_SESSION_RECORD);
	fake.fail_next[FAKE_OP_DEV_SET] = -EIO;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK(onu->session_kept);
	CHECK_EQ(fake_timer_ms(onu->session_retry), OMCID_SESSION_WINDOW_MS);
	t_reason("session-retry");
	t_stop();
}

static void test_session_no_record(void)
{
	unlink(OMCID_SESSION_RECORD);
	CHECK_EQ(mkdir(OMCID_SESSION_RECORD, 0755), 0);
	t_session_start(PON_PLOAM_STATE_O5, 1);
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_EQ(fake.n_dev_set, 1);
	CHECK(onu->session_kept);
	CHECK_EQ(fake_backend.logs[LOG_ERR], 1);
	CHECK_EQ(fake_timer_ms(onu->session_retry), OMCID_SESSION_WINDOW_MS);
	fake_timer_fire(onu->session_retry);
	CHECK_EQ(fake.n_dev_set, 3);
	t_reason("provisioning");
	t_stop();
	rmdir(OMCID_SESSION_RECORD);
}

static void t_bit_errors(const char *source, uint64_t intervals,
			 uint64_t errors, uint64_t bits)
{
	const struct fake_field *field;
	struct ob_msg reply;

	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, "source");
	CHECK(field && !strcmp(field->text, source));
	field = fake_msg_find(&reply, "intervals");
	CHECK(field && field->value == intervals);
	field = fake_msg_find(&reply, "errors");
	CHECK(field && field->value == errors);
	field = fake_msg_find(&reply, "bits");
	CHECK(field && field->value == bits);
}

static void t_gtc_sample(uint64_t frames, uint64_t errors)
{
	fake_tc_stat_set(FAKE_TC_KEY(PON_TC_STATS_GROUP_GTC,
				     PON_A_GTC_STATS_RX_FRAMES), frames);
	fake_tc_stat_set(FAKE_TC_KEY(PON_TC_STATS_GROUP_GTC,
				     PON_A_GTC_STATS_BIP_ERRORS), errors);
	omcid_pm_sample(&onu->omci, true);
	omcid_pm_sample(&onu->omci, false);
}

static void t_scheds_software(uint64_t offloaded, uint64_t software)
{
	const struct fake_field *field;
	struct ob_msg reply;

	CHECK_EQ(fake_method_call("audit", NULL, &reply), 0);
	field = fake_msg_find(&reply, "mismatches");
	CHECK(field && !field->value);
	field = fake_msg_find(&reply, "offloaded");
	CHECK(field && field->value == offloaded);
	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, "schedulers_software");
	CHECK(field && field->value == software);
}

static void test_scheds_software_status(void)
{
	struct mib_inst *tcont;

	t_start(PON_PLOAM_STATE_O5);
	tcont = mib_inst_find(&onu->omci.mib, ME_CLASS_TCONT, T_TCONT_ME);
	CHECK(tcont);
	mib_attr_uint_set(tcont, 1, T_ALLOC_ID);
	fake_timer_fire(onu->apply.run);
	t_scheds_software(1, 0);
	fake.ets_refused = true;
	t_scheds_software(0, 1);
	CHECK(!fake_timer_armed(onu->apply.run));
	t_stop();
}

struct t_reject {
	const char *mt;
	uint16_t class_id;
	const char *name;
	uint32_t count;
	const char *result;
	uint16_t instance;
	uint16_t failed;
};

static const struct fake_field *t_reject_find(const struct ob_msg *reply,
					      unsigned int index)
{
	unsigned int i;

	for (i = 0; i < reply->n_fields; i++) {
		if (strcmp(reply->field[i].name, "message_type"))
			continue;
		if (!index--)
			return &reply->field[i];
	}
	return NULL;
}

static void t_reject_check(unsigned int index, const struct t_reject *want)
{
	static const char *const names[] = {
		"message_type", "class", "name", "count", "last_result",
		"last_instance", "last_failed_mask",
	};
	const struct fake_field *field;
	struct ob_msg reply;
	unsigned int i;

	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = t_reject_find(&reply, index);
	CHECK(field);
	if (!field)
		return;
	for (i = 0; i < ARRAY_SIZE(names); i++)
		CHECK(!strcmp(field[i].name, names[i]));
	CHECK(!strcmp(field[0].text, want->mt));
	CHECK_EQ(field[1].value, want->class_id);
	CHECK(!strcmp(field[2].text, want->name));
	CHECK_EQ(field[3].value, want->count);
	CHECK(!strcmp(field[4].text, want->result));
	CHECK_EQ(field[5].value, want->instance);
	CHECK_EQ(field[6].value, want->failed);
}

static void t_rejects_count(unsigned int count, bool full)
{
	const struct fake_field *field;
	struct ob_msg reply;

	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	CHECK(!t_reject_find(&reply, count));
	CHECK(!count || t_reject_find(&reply, count - 1));
	field = fake_msg_find(&reply, "rejects_full");
	CHECK(field && field->value == full);
}

static void test_rejects_status(void)
{
	static const char *const more[] = {
		"b750480a0115000180",
		"b751480a0115ffff80",
		"b752490a000501800200",
		"b753440a00820106ffffffffffffffffffffffffffffffffffff010002",
	};
	static const struct t_reject lab = {
		"set", ME_CLASS_PRIORITY_QUEUE, "Priority queue", 1,
		"attributes failed or unknown", 0, ME_ATTR_MASK(1)
	};
	static const struct t_reject repeat = {
		"set", ME_CLASS_PRIORITY_QUEUE, "Priority queue", 2,
		"attributes failed or unknown", 1, ME_ATTR_MASK(1)
	};
	static const struct t_reject other_result = {
		"set", ME_CLASS_PRIORITY_QUEUE, "Priority queue", 3,
		"unknown instance", 0xffff, 0
	};
	static const struct t_reject get = {
		"get", ME_CLASS_CARDHOLDER, "Cardholder", 1,
		"attributes failed or unknown", 0x0180, ME_ATTR_MASK(7)
	};
	static const struct t_reject create = {
		"create", ME_CLASS_MAPPER, "IEEE 802.1p mapper service profile",
		1, "parameter error", 0x0106, ME_ATTR_MASK(MAPPER_TP_TYPE)
	};
	static const struct t_reject last = {
		"delete", T_CLASS_UNKNOWN + OMCI_REJECT_KINDS_MAX - 1,
		"unknown class", 1, "unknown managed entity",
		OMCI_REJECT_KINDS_MAX - 1, 0
	};
	uint64_t failures;
	unsigned int i;

	t_lab_dev(PON_PLOAM_STATE_O5);
	t_lab_start();
	t_rejects_count(0, false);
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_lab_replay(lab_requests, ARRAY_SIZE(lab_requests));
	t_rejects_count(1, false);
	t_reject_check(0, &lab);
	t_lab_replay(more, 1);
	t_reject_check(0, &repeat);
	t_lab_replay(more + 1, 1);
	t_reject_check(0, &other_result);
	t_lab_replay(more + 2, 1);
	t_rejects_count(2, false);
	t_reject_check(1, &get);
	t_lab_replay(more + 3, 1);
	t_rejects_count(3, false);
	t_reject_check(2, &create);

	failures = onu->omci.stats.failures;
	CHECK_EQ(failures, 5);
	t_olt_send(T_TCI + 1, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	t_rejects_count(0, false);
	CHECK_EQ(onu->omci.stats.failures, failures);
	for (i = 0; i < OMCI_REJECT_KINDS_MAX; i++)
		t_olt_send(T_TCI + 2 + i, OMCI_MT_DELETE, T_CLASS_UNKNOWN + i,
			   i);
	t_rejects_count(OMCI_REJECT_KINDS_MAX, false);
	t_olt_send(T_TCI + 2 + i, OMCI_MT_DELETE, T_CLASS_UNKNOWN + i, i);
	t_rejects_count(OMCI_REJECT_KINDS_MAX, true);
	t_reject_check(OMCI_REJECT_KINDS_MAX - 1, &last);
	t_stop();
}

static void test_bit_errors_status(void)
{
	t_start(PON_PLOAM_STATE_O5);
	t_bit_errors("none", 0, 0, 0);
	onu->pon.caps.mode = PON_MODE_GPON;
	omcid_pm_sample(&onu->omci, true);
	t_bit_errors("none", 0, 0, 0);
	t_gtc_sample(1000, 7);
	t_bit_errors("gtc", 0, 0, 0);
	t_gtc_sample(81000, 9);
	t_bit_errors("gtc", 1, 2, 24883200000ull);
	t_gtc_sample(82000, 9);
	t_bit_errors("gtc", 1, 2, 24883200000ull);
	fake.tc_stats_err = -EINVAL;
	t_gtc_sample(200000, 9);
	t_bit_errors("none", 1, 2, 24883200000ull);
	t_stop();

	t_start(PON_PLOAM_STATE_O5);
	omcid_pm_sample(&onu->omci, true);
	t_bit_errors("fec", 0, 0, 0);
	fake.fec.total_codewords += 50160000;
	fake.fec.corrected_bytes += 5;
	omcid_pm_sample(&onu->omci, true);
	t_bit_errors("fec", 1, 5, 99517440000ull);
	fake.fec_err = -EIO;
	omcid_pm_sample(&onu->omci, true);
	t_bit_errors("none", 1, 5, 99517440000ull);
	t_stop();
}

static void test_gem_encrypted(void)
{
	struct pon_gem gem = {
		.id = 261,
		.dir = PON_GEM_DIR_DOWNSTREAM,
		.tcont_index = -1,
	};

	t_start(PON_PLOAM_STATE_O5);
	fake.gem_encrypted_set = true;
	fake.gem_encrypted = true;
	CHECK_EQ(omcid_pon_gem_encrypted(&onu->pon, 261), -1);
	CHECK_EQ(pon_gem_new(&onu->pon.lib, &gem), 0);
	CHECK_EQ(omcid_pon_gem_encrypted(&onu->pon, 261), 1);
	fake.gem_encrypted = false;
	CHECK_EQ(omcid_pon_gem_encrypted(&onu->pon, 261), 0);
	fake.gem_encrypted_set = false;
	CHECK_EQ(omcid_pon_gem_encrypted(&onu->pon, 261), -1);
	t_stop();
}

static void test_omcc_gpon(void)
{
	struct mib_inst *ani;

	fake_reset();
	fake_backend_reset();
	memset(onu, 0, sizeof(*onu));
	t_config();
	t_dev(T_DEV_ID, PON_PLOAM_STATE_O1)->mode = PON_MODE_GPON;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	fake_timer_fire(onu->apply.run);

	t_ploam(PON_PLOAM_STATE_O5);
	CHECK(onu->operational);
	CHECK(!onu->omcc_up);
	CHECK(fake_timer_armed(onu->apply.run));
	ani = mib_inst_find(&onu->omci.mib, ME_CLASS_ANI_G, SEED_ANI_G);
	omci_alarm_set(&onu->omci, ani, 0, true);
	fake_timer_fire(onu->poll);
	CHECK_EQ(fake.omci_sent, 0);
	CHECK(onu->omci.notify_count > 0);

	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(onu->omcc_up);
	CHECK_EQ(onu->omcc_ups, 1);
	CHECK(fake.omci_sent >= 2);
	CHECK_EQ(onu->omci.notify_count, 0);

	t_ploam(PON_PLOAM_STATE_O3);
	CHECK(!onu->operational);
	CHECK(!onu->omcc_up);
	t_ploam(PON_PLOAM_STATE_O5);
	CHECK(onu->operational);
	CHECK(!onu->omcc_up);
	t_olt_send(T_TCI + 1, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(onu->omcc_up);
	CHECK_EQ(onu->omcc_ups, 2);

	t_ploam(PON_PLOAM_STATE_O1);
	t_olt_send(T_TCI + 2, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(!onu->omcc_up);
	t_ploam(PON_PLOAM_STATE_O5);
	CHECK(!onu->omcc_up);
	t_dev_gone();
	CHECK(!onu->operational);
	t_stop();
}

/**
 * test_omcc_reopen - a channel that cannot be owned again is retried
 *
 * The OMCC stays down in O5 until the channel is owned.
 */
static void test_omcc_reopen(void)
{
	t_start(PON_PLOAM_STATE_O5);
	t_dev_gone();
	fake.omci_open_err = -EBUSY;
	t_dev_new(T_DEV_ID, "pon1");
	CHECK(!onu->omcc_open);
	CHECK(!onu->omcc_up);
	CHECK(fake_timer_armed(onu->omcc_retry));
	CHECK_EQ(fake_timer_ms(onu->omcc_retry), OMCID_OMCC_RETRY_MIN_MS);

	fake.omci_open_err = -EBUSY;
	fake_timer_fire(onu->omcc_retry);
	CHECK(!onu->omcc_open);
	CHECK(!onu->omcc_up);
	CHECK_EQ(fake_timer_ms(onu->omcc_retry), 2 * OMCID_OMCC_RETRY_MIN_MS);

	fake_timer_fire(onu->omcc_retry);
	CHECK(onu->omcc_open);
	CHECK(onu->omcc_up);
	CHECK(fake.omci_open);
	CHECK(!fake_timer_armed(onu->omcc_retry));
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK_EQ(fake.omci_sent, 1);
	t_stop();
}

/**
 * t_overrun - lose the pending notifications as an overrun does
 */
static void t_overrun(void)
{
	fake.event_err = -ENOBUFS;
	fake_fd_fire(onu->pon.evt, OB_READ);
}

/**
 * t_dev_swap - replace the PON device without a notification
 * @dev_id: the id of the new device
 */
static void t_dev_swap(uint32_t dev_id)
{
	struct pon_dev_info *dev;

	fake.n_devs = 0;
	dev = fake_dev_add(dev_id, PON_PLOAM_STATE_O5);
	dev->ifindex = fake_link_add("pon1", "pon");
	dev->has |= PON_DEV_F_IFINDEX;
}

/**
 * test_resync_devices - a resync follows a device that went or came
 *
 * Three overruns: both notifications of a device swap lost; the addition
 * lost after the removal arrived; the removal lost.
 */
static void test_resync_devices(void)
{
	t_start(PON_PLOAM_STATE_O5);
	t_dev_swap(T_DEV_ID + 1);
	t_overrun();
	CHECK_EQ(onu->pon.resyncs, 1);
	CHECK_EQ(onu->pon.caps.dev_id, T_DEV_ID + 1);
	CHECK_EQ(fake_log_count("dev-set 2"), 1);
	CHECK_EQ(fake.omci_dev_id, T_DEV_ID + 1);
	CHECK(onu->omcc_open);
	CHECK(onu->omcc_up);
	t_stop();

	t_start(PON_PLOAM_STATE_O5);
	t_dev_gone();
	t_dev_swap(T_DEV_ID + 1);
	t_overrun();
	CHECK_EQ(onu->pon.caps.dev_id, T_DEV_ID + 1);
	CHECK_EQ(fake_log_count("dev-set 2"), 1);
	CHECK(onu->omcc_open);
	t_stop();

	t_start(PON_PLOAM_STATE_O5);
	fake.n_devs = 0;
	t_overrun();
	CHECK(!onu->pon.caps.present);
	CHECK(!onu->omcc_open);
	CHECK(!onu->omcc_up);
	t_stop();
}

/**
 * test_reboot_fails - a reboot that did not start leaves the next one free
 */
static void test_reboot_fails(void)
{
	t_start(PON_PLOAM_STATE_O5);
	t_olt_send(T_TCI, OMCI_MT_REBOOT, T_CLASS_ONU_G, 0);
	CHECK(onu->reboot_pending);
	fake_timer_fire(onu->reboot_timer);
	CHECK_EQ(fake_backend.reboots, 1);
	CHECK(!onu->reboot_pending);

	t_olt_send(T_TCI + 1, OMCI_MT_REBOOT, T_CLASS_ONU_G, 0);
	CHECK(onu->reboot_pending);
	CHECK(fake_timer_armed(onu->reboot_timer));
	fake_timer_fire(onu->reboot_timer);
	CHECK_EQ(fake_backend.reboots, 2);
	t_stop();
}

static void test_omcc_errors(void)
{
	unsigned int warnings;

	t_start(PON_PLOAM_STATE_O5);
	fake.omci_stats.has = PON_OMCI_STATS_F_RX_ERRORS |
			      PON_OMCI_STATS_F_RX_DROPPED;
	fake.omci_stats.rx_errors = 7;
	fake.omci_stats.rx_dropped = 2;
	warnings = fake_backend.logs[LOG_WARNING];
	omcid_omcc_errors_poll(onu);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings);

	fake.omci_stats.rx_errors = 9;
	omcid_omcc_errors_poll(onu);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);
	omcid_omcc_errors_poll(onu);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);

	fake.omci_stats.rx_errors = 10;
	fake.omci_stats.rx_dropped = 3;
	fake.omci_stats_err = -EIO;
	omcid_omcc_errors_poll(onu);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);
	fake.omci_stats_err = 0;
	omcid_omcc_errors_poll(onu);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 3);

	fake.omci_stats.has = PON_OMCI_STATS_F_RX_ERRORS;
	fake.omci_stats.rx_dropped = 0;
	fake.omci_stats.rx_errors = 4;
	omcid_omcc_errors_poll(onu);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 3);
	t_stop();
}

static void test_key_after_response(void)
{
	struct mib_inst *inst;

	t_start(PON_PLOAM_STATE_O5);
	inst = mib_inst_find(&onu->omci.mib, ME_CLASS_ENHANCED_SECURITY, 0);
	CHECK(inst);
	if (!inst) {
		t_stop();
		return;
	}
	mib_attr_uint_set(inst, SECURITY_OLT_RESULT_STATUS, 1);
	memset(onu->omci.security.msk, 0x5a, OMCI_KEY_LEN);
	onu->omci.security.commit = true;

	fake.omci_send_err = -EAGAIN;
	t_olt_send(0x0770, OMCI_MT_GET, ME_CLASS_ONU_DATA, 0);
	CHECK_EQ(omcc_pending(&onu->omcc), 1);
	CHECK(omci_security_key_waits(&onu->omci));
	CHECK_EQ(fake_log_count("msk-set 1"), 0);

	fake.omci_send_err = 0;
	fake_fd_fire(onu->omcc.watch, OB_WRITE);
	CHECK_EQ(fake_log_count("msk-set 1"), 1);
	CHECK(!omci_security_key_waits(&onu->omci));
	CHECK_EQ(mib_attr_uint(inst, SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_SUCCESS);
	CHECK_EQ(omcc_pending(&onu->omcc), 0);
	CHECK_EQ(fake.omci_sent, 2);
	t_stop();
}

/**
 * test_reboot_after_response - the reboot waits for its response to leave
 *
 * The socket takes nothing while the Reboot request is answered, so the
 * response stays queued; the short reboot delay starts only once it went.
 */
static void test_reboot_after_response(void)
{
	t_start(PON_PLOAM_STATE_O5);
	fake.omci_send_err = -EAGAIN;
	t_olt_send(T_TCI, OMCI_MT_REBOOT, T_CLASS_ONU_G, 0);
	CHECK_EQ(omcc_pending(&onu->omcc), 1);
	CHECK_EQ(fake_timer_ms(onu->reboot_timer), OMCID_REBOOT_GRACE_MS);
	fake_timer_fire(onu->reboot_drain);
	CHECK_EQ(fake_timer_ms(onu->reboot_timer), OMCID_REBOOT_GRACE_MS);

	fake.omci_send_err = 0;
	fake_fd_fire(onu->omcc.watch, OB_WRITE);
	CHECK_EQ(fake.omci_sent, 1);
	CHECK_EQ(omcc_pending(&onu->omcc), 0);
	CHECK_EQ(fake_timer_ms(onu->reboot_timer), OMCID_REBOOT_DRAINED_MS);
	CHECK_EQ(fake_backend.reboots, 0);
	t_stop();
}

/**
 * t_olt_queue - queue a request of the OLT without delivering it
 * @tci: the transaction correlation identifier, priority bit included
 * @mt: the message type
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 */
static void t_olt_queue(uint16_t tci, uint8_t mt, uint16_t class_id,
			uint16_t instance)
{
	uint8_t pdu[OMCI_BASELINE_LEN];

	fake_omci_rx_add(pdu, t_request(pdu, tci, mt, class_id, instance));
}

/**
 * test_high_passes_low - a high priority request passes a waiting low one
 *
 * The socket takes nothing and the low queue has no room left. A low
 * priority request waits; the high priority one behind it runs. Once the
 * socket takes the queued PDUs, the low one runs too.
 */
static void test_high_passes_low(void)
{
	uint8_t filler[OMCI_BASELINE_LEN] = { 0 };
	unsigned int i;

	t_start(PON_PLOAM_STATE_O5);
	fake.omci_send_err = -EAGAIN;
	for (i = 0; i < OMCC_QUEUE_MAX - OMCC_QUEUE_RESERVE; i++)
		omcc_send(&onu->omcc, filler, sizeof(filler), false);

	t_olt_queue(T_TCI, OMCI_MT_GET, T_CLASS_ONU_G, 0);
	t_olt_queue(OMCI_TCI_PRIORITY | T_TCI, OMCI_MT_GET, T_CLASS_ONU_G, 0);
	fake_fd_fire(onu->omcc.watch, OB_READ);
	CHECK_EQ(onu->omcc.stats.rx, 2);
	CHECK_EQ(onu->omcc.parked.count, 1);
	CHECK_EQ(onu->omci.stats.rx, 1);
	CHECK_EQ(onu->omcc.high.count, 1);
	CHECK_EQ(onu->omcc.stats.paused, 0);

	fake.omci_send_err = 0;
	fake_fd_fire(onu->omcc.watch, OB_WRITE);
	CHECK_EQ(onu->omcc.parked.count, 0);
	CHECK_EQ(onu->omci.stats.rx, 2);
	CHECK_EQ(omcc_pending(&onu->omcc), 0);
	CHECK_EQ(fake.omci_sent, OMCC_QUEUE_MAX - OMCC_QUEUE_RESERVE + 2);
	CHECK(fake_fd_events(onu->omcc.watch) & OB_READ);
	t_stop();
}

/**
 * test_extended_low - an extended request has no high priority
 *
 * The socket takes nothing and the low queue has no room left. An
 * extended request whose TCI has the most significant bit set waits like
 * any other request of the low queue (ITU-T G.988 clause 11.2.1).
 */
static void test_extended_low(void)
{
	uint8_t filler[OMCI_BASELINE_LEN] = { 0 };
	uint8_t pdu[OMCI_EXTENDED_HEADER + 2];
	unsigned int i;

	t_start(PON_PLOAM_STATE_O5);
	fake.omci_send_err = -EAGAIN;
	for (i = 0; i < OMCC_QUEUE_MAX - OMCC_QUEUE_RESERVE; i++)
		omcc_send(&onu->omcc, filler, sizeof(filler), false);

	t_request(filler, OMCI_TCI_PRIORITY | T_TCI, OMCI_MT_GET,
		  T_CLASS_ONU_G, 0);
	memcpy(pdu, filler, OMCI_BASELINE_HEADER);
	pdu[3] = OMCI_DEVID_EXTENDED;
	pdu[8] = 0;
	pdu[9] = 2;
	pdu[10] = 0x80;
	pdu[11] = 0;
	fake_omci_rx_add(pdu, sizeof(pdu));
	fake_fd_fire(onu->omcc.watch, OB_READ);
	CHECK_EQ(onu->omcc.stats.rx, 1);
	CHECK_EQ(onu->omcc.parked.count, 1);
	CHECK_EQ(onu->omci.stats.rx, 0);

	fake.omci_send_err = 0;
	fake_fd_fire(onu->omcc.watch, OB_WRITE);
	CHECK_EQ(onu->omcc.parked.count, 0);
	CHECK_EQ(onu->omci.stats.rx, 1);
	t_stop();
}

/**
 * test_parked_full - a full parked queue pauses the reading
 *
 * The socket takes nothing and the low queue has no room left. The
 * reading pauses once OMCC_PARKED_MAX low priority requests wait; the
 * pause counts once. It resumes when the parked requests ran.
 */
static void test_parked_full(void)
{
	uint8_t filler[OMCI_BASELINE_LEN] = { 0 };
	unsigned int i;

	t_start(PON_PLOAM_STATE_O5);
	fake.omci_send_err = -EAGAIN;
	for (i = 0; i < OMCC_QUEUE_MAX - OMCC_QUEUE_RESERVE; i++)
		omcc_send(&onu->omcc, filler, sizeof(filler), false);

	for (i = 0; i < OMCC_PARKED_MAX; i++)
		t_olt_queue(T_TCI + i, OMCI_MT_GET, T_CLASS_ONU_G, 0);
	fake_fd_fire(onu->omcc.watch, OB_READ);
	CHECK_EQ(onu->omcc.parked.count, OMCC_PARKED_MAX);
	CHECK(onu->omcc.paused);
	CHECK_EQ(onu->omcc.stats.paused, 1);

	t_olt_queue(T_TCI + i, OMCI_MT_GET, T_CLASS_ONU_G, 0);
	fake_fd_fire(onu->omcc.watch, OB_READ);
	CHECK_EQ(onu->omcc.stats.rx, OMCC_PARKED_MAX);
	CHECK_EQ(onu->omcc.stats.paused, 1);

	fake.omci_send_err = 0;
	fake_fd_fire(onu->omcc.watch, OB_WRITE);
	CHECK_EQ(onu->omcc.parked.count, 0);
	CHECK(!onu->omcc.paused);
	CHECK_EQ(onu->omcc.stats.paused, 1);
	t_stop();
}

/**
 * t_text_present - whether a reply holds a text field with a value
 * @reply: the reply
 * @text: the value
 *
 * Return: true when some text field of @reply holds @text.
 */
static bool t_text_present(const struct ob_msg *reply, const char *text)
{
	unsigned int i;

	for (i = 0; i < reply->n_fields; i++) {
		if (reply->field[i].is_text &&
		    !strcmp(reply->field[i].text, text))
			return true;
	}
	return false;
}

/**
 * test_keys - the key callbacks of the daemon reach libpon
 *
 * The pre-shared key of the profile reaches the core and leaves no copy
 * in the profile; a key of another length leaves the core without one.
 * The master session key waits while the OMCI channel holds a message for
 * the OLT. The master session key and the broadcast keys go to the served
 * device; a refusal comes back to the core.
 */
static void test_keys(void)
{
	static const uint8_t psk[PON_KEY_LEN] = {
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	};
	uint8_t key[PON_KEY_LEN], first[PON_KEY_LEN];
	const struct omci_ops *ops;

	fake_reset();
	fake_backend_reset();
	memset(onu, 0, sizeof(*onu));
	t_config();
	fake_config_set("onu", 0, "psk_hex",
			"00112233445566778899aabbccddeeff");
	t_dev(T_DEV_ID, PON_PLOAM_STATE_O5);
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_MEM(onu->omci.security.psk, psk, PON_KEY_LEN);
	CHECK(onu->omci.security.psk_set);
	memset(key, 0, sizeof(key));
	CHECK_MEM(onu->cfg.psk, key, PON_KEY_LEN);
	ops = onu->omci.ops;

	CHECK_EQ(ops->random(&onu->omci, first, sizeof(first)), 0);
	CHECK_EQ(ops->random(&onu->omci, key, sizeof(key)), 0);
	CHECK(memcmp(first, key, sizeof(key)) != 0);

	memset(key, 0x5a, sizeof(key));
	fake.omci_send_err = -EAGAIN;
	t_olt_send(0x0760, OMCI_MT_GET, ME_CLASS_ONU_DATA, 0);
	CHECK_EQ(omcc_pending(&onu->omcc), 1);
	CHECK_EQ(ops->msk_set(&onu->omci, key), -EAGAIN);
	CHECK_EQ(fake_log_count("msk-set 1"), 0);
	fake.omci_send_err = 0;
	fake_fd_fire(onu->omcc.watch, OB_WRITE);
	CHECK_EQ(omcc_pending(&onu->omcc), 0);
	CHECK_EQ(ops->msk_set(&onu->omci, key), 0);
	CHECK_EQ(fake_log_count("msk-set 1"), 1);
	CHECK_MEM(fake.msk, key, PON_KEY_LEN);
	CHECK_EQ(ops->bcast_key_set(&onu->omci, 1, key), 0);
	CHECK_EQ(ops->bcast_key_set(&onu->omci, 2, NULL), 0);
	CHECK_EQ(fake_log_count("bcast-key-set 1 1"), 1);
	CHECK_EQ(fake_log_count("bcast-key-del 1 2"), 1);
	fake.keys_err = -EOPNOTSUPP;
	CHECK_EQ(ops->msk_set(&onu->omci, key), -EOPNOTSUPP);
	CHECK_EQ(ops->bcast_key_set(&onu->omci, 1, NULL), -EOPNOTSUPP);
	t_stop();

	fake_reset();
	fake_backend_reset();
	t_config();
	fake_config_set("onu", 0, "psk_hex", "0011223344556677");
	t_dev(T_DEV_ID, PON_PLOAM_STATE_O5);
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK(!onu->omci.security.psk_set);
	CHECK_EQ(fake_backend.logs[LOG_ERR], 1);
	t_stop();
}

/**
 * test_alarms_tca - the alarms method names a threshold crossing alert
 *
 * An outstanding TCA of a GEM port PM instance reads with the name of its
 * TCA table entry.
 */
static void test_alarms_tca(void)
{
	const struct me_class *cls = me_class_find(ME_CLASS_GEM_CTP_PM);
	struct mib_inst *inst;
	struct ob_msg reply;

	t_start(PON_PLOAM_STATE_O5);
	inst = cls ? mib_inst_create(&onu->omci.mib, cls, 0x0101,
				     ME_CREATED_BY_OLT) : NULL;
	CHECK(inst != NULL);
	if (inst) {
		omci_alarm_set(&onu->omci, inst, cls->tcas[0].n, true);
		CHECK_EQ(fake_method_call("alarms", NULL, &reply), 0);
		CHECK(t_text_present(&reply, cls->tcas[0].name));
		CHECK(!t_text_present(&reply, "?"));
	}
	t_stop();
}

static void t_status_text(const char *name, const char *text)
{
	const struct fake_field *field;
	struct ob_msg reply;

	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, name);
	CHECK(field && !strcmp(field->text, text));
}

static void t_status_value(const char *name, uint64_t value)
{
	const struct fake_field *field;
	struct ob_msg reply;

	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, name);
	CHECK(field && field->value == value);
}

static void t_omcc_start(uint32_t mode, uint32_t ploam, uint32_t has)
{
	struct pon_dev_info *dev;

	fake_reset();
	fake_backend_reset();
	memset(onu, 0, sizeof(*onu));
	t_config();
	dev = t_dev(T_DEV_ID, ploam);
	dev->mode = mode;
	dev->has |= has;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	fake_timer_fire(onu->apply.run);
}

static void t_ntf(uint8_t cmd, uint32_t value)
{
	fake_ntf_add(cmd, value);
	fake_fd_fire(onu->pon.evt, OB_READ);
}

static void test_omcc_source(void)
{
	const struct fake_field *field;
	struct ob_msg reply;

	t_omcc_start(PON_MODE_GPON, PON_PLOAM_STATE_O5, 0);
	t_status_text("omcc_source", "first-pdu");
	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, "omcc_ready");
	CHECK(!field);
	t_stop();

	t_omcc_start(PON_MODE_XGS_PON, PON_PLOAM_STATE_O5, 0);
	t_status_text("omcc_source", "ploam");
	CHECK(onu->omcc_up);
	t_stop();

	t_omcc_start(PON_MODE_XGS_PON, PON_PLOAM_STATE_O1, PON_DEV_F_OMCC);
	t_status_text("omcc_source", "kernel");
	t_ntf(PON_CMD_PLOAM_NTF, PON_PLOAM_STATE_O5);
	CHECK(!onu->omcc_up);
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	CHECK(onu->omcc_up);
	t_stop();

	t_omcc_start(PON_MODE_GPON, PON_PLOAM_STATE_O5, PON_DEV_F_OMCC);
	t_status_text("omcc_source", "kernel");
	t_status_value("omcc_ready", 0);
	CHECK(onu->operational);
	CHECK(!onu->omcc_up);
	t_stop();

	t_omcc_start(PON_MODE_GPON, PON_PLOAM_STATE_O5,
		     PON_DEV_F_OMCC | PON_DEV_F_OMCC_READY);
	t_status_value("omcc_ready", 1);
	CHECK(onu->omcc_up);
	CHECK_EQ(onu->omcc_ups, 1);
	t_stop();
}

static void test_dev_ids(void)
{
	const struct fake_field *field;
	struct pon_dev_info *dev;
	struct ob_msg reply;

	t_omcc_start(PON_MODE_GPON, PON_PLOAM_STATE_O2, 0);
	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, "default_alloc_id");
	CHECK(!field);
	field = fake_msg_find(&reply, "omcc_port_id");
	CHECK(!field);

	dev = &fake.devs[0];
	dev->has |= PON_DEV_F_DEFAULT_ALLOC_ID | PON_DEV_F_OMCC_PORT_ID;
	dev->default_alloc_id = 5;
	dev->omcc_port_id = 10;
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	t_status_value("default_alloc_id", 5);
	t_status_value("omcc_port_id", 10);

	dev->has &= ~PON_DEV_F_OMCC_PORT_ID;
	CHECK_EQ(omcid_pon_dev_refresh(&onu->pon), 0);
	t_status_value("default_alloc_id", 5);
	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, "omcc_port_id");
	CHECK(!field);

	dev->default_alloc_id = 6;
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	t_status_value("default_alloc_id", 6);

	fake.fail_next[FAKE_OP_DEV_DUMP] = -EIO;
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, "default_alloc_id");
	CHECK(!field);
	t_stop();
}

static void t_ids_start(uint32_t mode, uint32_t alloc_id, uint32_t port_id)
{
	struct pon_dev_info *dev;

	t_omcc_start(mode, PON_PLOAM_STATE_O5,
		     PON_DEV_F_OMCC | PON_DEV_F_OMCC_READY);
	dev = &fake.devs[0];
	dev->has |= PON_DEV_F_DEFAULT_ALLOC_ID | PON_DEV_F_OMCC_PORT_ID;
	dev->default_alloc_id = alloc_id;
	dev->omcc_port_id = port_id;
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
}

static void t_alloc_id(const char *request, uint16_t stored)
{
	t_lab_replay(&request, 1);
	CHECK_EQ(mib_attr_uint(mib_inst_find(&onu->omci.mib, ME_CLASS_TCONT,
					     0x8000), 1), stored);
}

static void test_foreign_alloc_id(void)
{
	t_ids_start(PON_MODE_GPON, 5, 10);
	t_alloc_id("0101480a0106800080000105", 0x0105);
	t_alloc_id("0102480a0106800080000004", 0x0105);
	t_alloc_id("0103480a01068000800000fd", 0x0105);
	t_alloc_id("0104480a0106800080000005", 0x0005);
	t_alloc_id("0105480a01068000800000ff", 0x00ff);

	fake.devs[0].default_alloc_id = 4;
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	t_alloc_id("0106480a0106800080000004", 0x0004);

	fake.devs[0].has &= ~PON_DEV_F_DEFAULT_ALLOC_ID;
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	t_alloc_id("0107480a0106800080000006", 0x0006);
	t_stop();

	t_ids_start(PON_MODE_XGS_PON, 5, 5);
	t_alloc_id("0101480a01068000800003fc", 0xffff);
	t_alloc_id("0102480a0106800080000400", 0x0400);
	t_alloc_id("0103480a0106800080000005", 0x0005);
	t_stop();
}

static void test_omcc_port_id(void)
{
	static const char *const create[] = {
		"0101440a010c4105000a8000038007000000000000",
		"0102440a010c4106010a8000038007000000000000",
	};
	static const char *const set[] = { "0103480a010c41068000000a" };
	struct mib_inst *ctp;

	t_ids_start(PON_MODE_GPON, 5, 10);
	t_lab_replay(create, ARRAY_SIZE(create));
	CHECK(!mib_inst_find(&onu->omci.mib, ME_CLASS_GEM_CTP, 0x4105));
	ctp = mib_inst_find(&onu->omci.mib, ME_CLASS_GEM_CTP, 0x4106);
	CHECK(ctp);
	t_lab_replay(set, 1);
	CHECK(ctp && mib_attr_uint(ctp, GEM_CTP_PORT_ID) == 0x010a);
	t_stop();
}

static void test_omcc_kernel(void)
{
	struct mib_inst *ani;
	unsigned int sent;

	t_omcc_start(PON_MODE_GPON, PON_PLOAM_STATE_O1, PON_DEV_F_OMCC);
	t_ntf(PON_CMD_PLOAM_NTF, PON_PLOAM_STATE_O5);
	CHECK(onu->operational);
	CHECK(!onu->omcc_up);
	CHECK(fake_timer_armed(onu->apply.run));
	ani = mib_inst_find(&onu->omci.mib, ME_CLASS_ANI_G, SEED_ANI_G);
	omci_alarm_set(&onu->omci, ani, 0, true);
	fake_timer_fire(onu->poll);
	CHECK_EQ(fake.omci_sent, 0);
	CHECK(onu->omci.notify_count > 0);

	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	CHECK(onu->omcc_up);
	CHECK(fake_log_has("pon event omcc-up"));
	CHECK(fake.omci_sent > 0);
	CHECK_EQ(onu->omci.notify_count, 0);
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	CHECK_EQ(onu->omcc_ups, 1);
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(onu->olt_heard);

	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_DOWN);
	CHECK(onu->operational);
	CHECK(!onu->omcc_up);
	CHECK_EQ(onu->omcc_downs, 1);
	t_status_value("omcc_ready", 0);
	sent = fake.omci_sent;
	t_olt_send(T_TCI + 1, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(!onu->omcc_up);
	CHECK_EQ(fake.omci_sent, sent);
	CHECK_EQ(onu->omci.stats.rx_omcc_down, 1);

	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	CHECK(onu->omcc_up);
	t_ntf(PON_CMD_PLOAM_NTF, PON_PLOAM_STATE_O6);
	CHECK(!onu->omcc_up);
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_DOWN);
	CHECK_EQ(onu->omcc_downs, 2);
	t_ntf(PON_CMD_PLOAM_NTF, PON_PLOAM_STATE_O5);
	CHECK(onu->operational);
	CHECK(!onu->omcc_up);
	t_stop();
}

static void test_omcc_kernel_order(void)
{
	t_omcc_start(PON_MODE_GPON, PON_PLOAM_STATE_O1, PON_DEV_F_OMCC);
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	CHECK(!onu->omcc_up);
	t_ntf(PON_CMD_PLOAM_NTF, PON_PLOAM_STATE_O5);
	CHECK(onu->omcc_up);
	CHECK_EQ(onu->omcc_ups, 1);
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_DOWN);
	CHECK(!onu->omcc_up);
	CHECK(onu->operational);
	t_ntf(PON_CMD_PLOAM_NTF, PON_PLOAM_STATE_O6);
	CHECK(!onu->operational);
	CHECK_EQ(onu->omcc_downs, 1);
	t_stop();
}

static void test_omcc_request_first(void)
{
	uint8_t pdu[OMCI_BASELINE_LEN];

	t_omcc_start(PON_MODE_GPON, PON_PLOAM_STATE_O1, PON_DEV_F_OMCC);
	fake_ntf_add(PON_CMD_PLOAM_NTF, PON_PLOAM_STATE_O5);
	fake_ntf_add(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(onu->omcc_up);
	CHECK_EQ(onu->omcc_ups, 1);
	CHECK_EQ(onu->omci.stats.mib_resets, 1);
	CHECK_EQ(onu->omci.stats.rx_omcc_down, 0);
	CHECK(fake.omci_sent > 0);
	t_stop();

	t_omcc_start(PON_MODE_GPON, PON_PLOAM_STATE_O1, PON_DEV_F_OMCC);
	fake_ntf_add(PON_CMD_PLOAM_NTF, PON_PLOAM_STATE_O5);
	t_olt_send(T_TCI, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(onu->operational);
	CHECK(!onu->omcc_up);
	CHECK_EQ(onu->omci.stats.mib_resets, 0);
	CHECK_EQ(onu->omci.stats.rx_omcc_down, 1);
	CHECK_EQ(fake.omci_sent, 0);
	t_stop();

	t_omcc_start(PON_MODE_GPON, PON_PLOAM_STATE_O5, PON_DEV_F_OMCC);
	fake_ntf_add(PON_CMD_DEV_DEL_NTF, 0);
	fake_omci_rx_add(pdu, t_request(pdu, T_TCI, OMCI_MT_MIB_RESET,
					T_CLASS_ONU_DATA, 0));
	t_olt_send(T_TCI + 1, OMCI_MT_MIB_RESET, T_CLASS_ONU_DATA, 0);
	CHECK(!onu->omcc_open);
	CHECK_EQ(fake.n_omci_rx, 1);
	CHECK_EQ(onu->omci.stats.rx_omcc_down, 1);
	t_stop();
}

static void test_omcc_resync(void)
{
	t_omcc_start(PON_MODE_GPON, PON_PLOAM_STATE_O5, PON_DEV_F_OMCC);
	fake_ntf_add(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	t_overrun();
	CHECK_EQ(onu->pon.resyncs, 1);
	CHECK(onu->omcc_up);
	fake_ntf_add(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_DOWN);
	t_overrun();
	CHECK(!onu->omcc_up);
	CHECK(onu->operational);

	fake_ntf_add(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	CHECK_EQ(omcid_pon_dev_refresh(&onu->pon), 0);
	CHECK(!onu->omcc_up);
	t_overrun();
	CHECK(onu->omcc_up);
	CHECK_EQ(onu->omcc_ups, 2);
	t_overrun();
	CHECK_EQ(onu->omcc_ups, 2);
	CHECK_EQ(onu->omcc_downs, 1);
	t_stop();
}

static void test_omcc_session_renew(void)
{
	unlink(OMCID_SESSION_RECORD);
	t_session_start(PON_PLOAM_STATE_O5, 1);
	fake.devs[0].has |= PON_DEV_F_OMCC | PON_DEV_F_OMCC_READY;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK_EQ(onu->session_ends, 1);
	CHECK(!onu->pon.caps.omcc_ready);
	CHECK(!onu->omcc_up);
	CHECK_EQ(onu->omcc_ups, 0);
	t_ntf(PON_CMD_PLOAM_NTF, PON_PLOAM_STATE_O5);
	CHECK(!onu->omcc_up);
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	CHECK(onu->omcc_up);
	CHECK_EQ(onu->omcc_ups, 1);
	t_stop();

	t_record_write(OMCID_SESSION_ENDS_MAX, 0);
	t_session_start(PON_PLOAM_STATE_O5, 1);
	fake.devs[0].has |= PON_DEV_F_OMCC | PON_DEV_F_OMCC_READY;
	CHECK_EQ(omcid_start(onu, "omci", 0, -1), 0);
	CHECK(onu->session_kept);
	CHECK(onu->omcc_up);
	t_stop();
}

static void test_omcc_change_waits(void)
{
	uint64_t commits;

	t_omcc_start(PON_MODE_GPON, PON_PLOAM_STATE_O5,
		     PON_DEV_F_OMCC | PON_DEV_F_OMCC_READY);
	t_open_empty();
	commits = onu->apply.stats.commits;
	t_olt_send(T_TCI, OMCI_MT_CREATE, ME_CLASS_TRAFFIC_DESCRIPTOR, T_EXTRA_ME);
	CHECK(onu->apply.provisioning);
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_DOWN);
	t_ntf(PON_CMD_EVENT_NTF, PON_EVENT_TYPE_OMCC_UP);
	CHECK(onu->omcc_up);
	CHECK(onu->apply.provisioning);
	CHECK(!onu->apply.settling);
	CHECK(!fake_timer_armed(onu->apply.run));
	CHECK_EQ(onu->apply.stats.commits, commits);
	fake_timer_fire(onu->apply.quiet_timer);
	CHECK(!onu->apply.provisioning);
	CHECK_EQ(onu->apply.stats.commits, commits + 1);
	t_stop();
}

static void test_joins_hang(void)
{
	uint8_t row[24] = { 0x40, 0x02 };
	const struct fake_field *field;
	struct t_report report;
	struct ob_msg reply;
	unsigned int i, sent;
	uint64_t start;
	int fd;

	t_start(PON_PLOAM_STATE_O5);
	fake_link_add("lan1", "");
	onu->cfg = fx_cfg;
	fx_mib = &onu->omci.mib;
	mib_clear(fx_mib);
	mcast_fill();
	omci_set_u16(row + 2, 4000);
	omci_set_u32(row + 10, 0xe9000001);
	omci_set_u32(row + 14, 0xe90000ff);
	mib_row_add(mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 1),
		    MCAST_OPS_DYNAMIC_ACL, row, sizeof(row));
	inst(ME_CLASS_ONU_G, 0);
	apply_run(onu);
	CHECK(onu->mcast.worker);
	if (!onu->mcast.worker)
		return t_stop();
	fd = fake_tap_fd(if_nametoindex("lan1"), OA_INGRESS);
	fake.join_hangs = true;
	for (i = 0; i < 20; i++) {
		t_report_one(&report, i, MCAST_RECORD_TO_EX, 0xe9000001 + i);
		CHECK_EQ(send(fd, report.data, report.len, 0), report.len);
		sent = fake.omci_sent;
		start = omcid_now();
		fake_fd_fire(onu->mcast.listener[0].tap[0].watch, OB_READ);
		fake_timer_fire(onu->poll);
		t_olt_send(T_TCI + i, OMCI_MT_GET, T_CLASS_ONU_G, 0);
		CHECK(fake.omci_sent > sent);
		CHECK(omcid_now() - start < 100);
	}
	CHECK(onu->mcast.jobs);
	t_report_one(&report, 1, MCAST_RECORD_TO_EX, 0xe9000001);
	CHECK_EQ(send(fd, report.data, report.len, 0), report.len);
	fake_fd_fire(onu->mcast.listener[0].tap[0].watch, OB_READ);
	CHECK_EQ(fake_method_call("status", NULL, &reply), 0);
	field = fake_msg_find(&reply, "jobs_pending");
	CHECK(field && field->value == onu->mcast.jobs);
	field = fake_msg_find(&reply, "accepted");
	CHECK(field && field->value == 21);
	field = fake_msg_find(&reply, "group");
	CHECK(field && !strcmp(field->text, "233.0.0.1"));
	field = fake_msg_find(&reply, "gem");
	CHECK(field && field->value == 4000);
	field = fake_msg_find(&reply, "open");
	CHECK(field && !field->value);
	fake.join_hangs = false;
	t_stop();
}

/**
 * main - run the cases
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	test_start();
	test_start_gpon();
	test_start_parked();
	test_config();
	test_config_refused();
	test_config_long();
	test_config_password();
	test_omcc_request();
	test_change_waits();
	test_lab_offload();
	test_lab_filter_list();
	test_lab_lock();
	test_restart_opens();
	test_restart_closes();
	test_closed_no_olt();
	test_closed_bursts();
	test_closed_empty();
	test_closed_reads();
	test_closed_upload();
	test_closed_write_cap();
	test_closed_write_reset();
	test_closed_link_loss();
	test_closed_device();
	test_closed_refused();
	test_closed_refused_reset();
	test_closed_refused_long();
	test_closed_filter_refused();
	test_closed_order();
	test_closed_drop_refused();
	test_closed_delete_refused();
	test_open_delete_refused();
	test_settle_pause();
	test_settle_late_write();
	test_settle_closed_pause();
	test_settle_onu_lock();
	test_settle_veip_lock();
	test_settle_link_return();
	test_settle_link_lost();
	test_settle_transient_lock();
	test_settle_drop_refused();
	test_settle_stale_lock();
	test_change_encryption();
	test_change_lock();
	test_change_lock_refused();
	test_change_lock_absent();
	test_lock_before_service();
	test_lock_device_returns();
	test_status_traffic_dropped();
	test_lock_drop_refused();
	test_open_filter_refused();
	test_closed_no_interface();
	test_closed_held();
	test_closed_uni();
	test_audit_fails();
	test_iphost_status_fails();
	test_iphost_current();
	test_veip_state();
	test_ploam_mib_reset();
	test_ploam_reboot();
	test_ploam_reboot_kept();
	test_ploam_reboot_resync();
	test_ploam_reboot_ack();
	test_ploam_ber();
	test_dev_returns();
	test_session_renew();
	test_session_absent();
	test_session_disabled();
	test_session_crash_loop();
	test_session_retry();
	test_session_retry_opens();
	test_session_retry_late();
	test_session_retry_refused();
	test_session_kept_write();
	test_session_retry_link_loss();
	test_session_retry_identity();
	test_session_dump_fails();
	test_session_stop_refused();
	test_session_no_record();
	test_bit_errors_status();
	test_rejects_status();
	test_scheds_software_status();
	test_gem_encrypted();
	test_omcc_gpon();
	test_omcc_source();
	test_dev_ids();
	test_foreign_alloc_id();
	test_omcc_port_id();
	test_omcc_kernel();
	test_omcc_kernel_order();
	test_omcc_request_first();
	test_omcc_resync();
	test_omcc_session_renew();
	test_omcc_change_waits();
	test_omcc_reopen();
	test_resync_devices();
	test_reboot_fails();
	test_omcc_errors();
	test_key_after_response();
	test_reboot_after_response();
	test_high_passes_low();
	test_extended_low();
	test_parked_full();
	test_alarms_tca();
	test_keys();
	test_joins_hang();
	return test_report("test-runtime");
}
