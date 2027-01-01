// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <string.h>

#include "omcid.h"
#include "test.h"
#include "test/fake_backend.h"
#include "test/fake_kernel.h"

static const uint8_t serial[PON_SERIAL_LEN] = {
	'A', 'D', 'T', 'N', 0, 0, 0, 1
};

static const uint8_t serial_new[PON_SERIAL_LEN] = {
	'A', 'D', 'T', 'N', 0, 0, 0, 2
};

static struct omcid onu;

/**
 * setup - reset the fakes and the daemon for one case
 * @stored: the disabled state the platform stored
 * @link_enabled: the kernel link is enabled already, with the serial number
 *		  and the mode of the daemon
 * @ploam: the activation state the daemon last saw
 */
static void setup(bool stored, bool link_enabled, uint32_t ploam)
{
	fake_reset();
	fake_backend_reset();
	memset(&onu, 0, sizeof(onu));
	memcpy(onu.cfg.serial, serial, sizeof(serial));
	onu.cfg.serial_set = true;
	onu.pon.caps.dev_id = 1;
	onu.pon.caps.mode = PON_MODE_XGS_PON;
	onu.pon.caps.enable = link_enabled;
	onu.pon.caps.ploam = ploam;
	fake.link_enabled = link_enabled;
	fake_backend.onu_disabled = stored;
	if (!link_enabled)
		return;
	memcpy(onu.pon.caps.serial, serial, sizeof(serial));
	onu.pon.caps.serial_set = true;
	memcpy(fake.serial, serial, sizeof(serial));
	fake.serial_set = true;
	fake.mode = PON_MODE_XGS_PON;
}

/**
 * test_start - the first dev-set carries the stored disabled state
 *
 * A stored disabled state goes out with enable and the serial number; O7
 * does not store it again. Without a stored state the dev-set carries
 * no disabled state.
 */
static void test_start(void)
{
	setup(true, false, PON_PLOAM_STATE_UNKNOWN);
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK_EQ(fake.n_dev_set, 1);
	CHECK_EQ(fake_backend.onu_disabled_gets, 1);
	CHECK(fake.dev_set.has & PON_DEV_F_DISABLED);
	CHECK_EQ(fake.dev_set.disabled, 1);
	CHECK(fake.dev_set.has & PON_DEV_F_ENABLE);
	CHECK_EQ(fake.dev_set.enable, 1);
	CHECK(fake.dev_set.has & PON_DEV_F_SERIAL);
	CHECK_MEM(fake.dev_set.serial, serial, sizeof(serial));
	CHECK_EQ(onu.pon.caps.enable, 1);

	omcid_disabled_update(&onu, PON_PLOAM_STATE_O7);
	CHECK_EQ(fake_backend.onu_disabled_sets, 0);
	CHECK_EQ(fake_backend.onu_disabled, 1);

	setup(false, false, PON_PLOAM_STATE_UNKNOWN);
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK(!(fake.dev_set.has & PON_DEV_F_DISABLED));
	CHECK_EQ(fake.dev_set.enable, 1);
}

/**
 * test_registration_id - the registration id always goes out, zero padded
 *
 * A configured id fills the first bytes of the PON_REGID_MAX the dev-set
 * carries. Without one, the dev-set carries zeros, so an id removed from
 * the configuration does not stay in the MAC.
 */
static void test_registration_id(void)
{
	static const uint8_t zeros[PON_REGID_MAX];

	setup(false, false, PON_PLOAM_STATE_UNKNOWN);
	memcpy(onu.cfg.registration_id, "ABC", 3);
	onu.cfg.registration_id_len = 3;
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK(fake.dev_set.has & PON_DEV_F_REGISTRATION_ID);
	CHECK_EQ(fake.dev_set.registration_id_len, PON_REGID_MAX);
	CHECK_MEM(fake.dev_set.registration_id, "ABC", 3);
	CHECK_MEM(fake.dev_set.registration_id + 3, zeros, PON_REGID_MAX - 3);

	setup(false, false, PON_PLOAM_STATE_UNKNOWN);
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK(fake.dev_set.has & PON_DEV_F_REGISTRATION_ID);
	CHECK_EQ(fake.dev_set.registration_id_len, PON_REGID_MAX);
	CHECK_MEM(fake.dev_set.registration_id, zeros, PON_REGID_MAX);
}

/**
 * test_password - a G-PON device takes the password, zero padded
 *
 * The dev-set of a device in the G-PON mode carries the PON_PASSWORD_MAX
 * bytes of the password and leaves the registration id of the other modes
 * out. Without a password it carries zeros.
 */
static void test_password(void)
{
	static const uint8_t zeros[PON_PASSWORD_MAX];

	setup(false, false, PON_PLOAM_STATE_UNKNOWN);
	onu.pon.caps.mode = PON_MODE_GPON;
	memcpy(onu.cfg.registration_id, "ABC", 3);
	onu.cfg.registration_id_len = 3;
	memcpy(onu.cfg.password, "SECRET", 6);
	onu.cfg.password_len = 6;
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK(fake.dev_set.has & PON_DEV_F_REGISTRATION_ID);
	CHECK_EQ(fake.dev_set.mode, PON_MODE_GPON);
	CHECK_EQ(fake.dev_set.registration_id_len, PON_PASSWORD_MAX);
	CHECK_MEM(fake.dev_set.registration_id, "SECRET", 6);
	CHECK_MEM(fake.dev_set.registration_id + 6, zeros,
		  PON_PASSWORD_MAX - 6);

	setup(false, false, PON_PLOAM_STATE_UNKNOWN);
	onu.pon.caps.mode = PON_MODE_GPON;
	memcpy(onu.cfg.registration_id, "ABC", 3);
	onu.cfg.registration_id_len = 3;
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK_EQ(fake.dev_set.registration_id_len, PON_PASSWORD_MAX);
	CHECK_MEM(fake.dev_set.registration_id, zeros, PON_PASSWORD_MAX);
}

/**
 * test_state - the stored state follows O7 on an enabled link
 *
 * Entering O7 stores 1 and leaving it stores 0. O5 before O7, a repeated
 * O7 and the unknown state store nothing.
 */
static void test_state(void)
{
	setup(false, false, PON_PLOAM_STATE_UNKNOWN);
	CHECK_EQ(omcid_identity_apply(&onu), 0);

	omcid_disabled_update(&onu, PON_PLOAM_STATE_O5);
	CHECK_EQ(fake_backend.onu_disabled_sets, 0);

	omcid_disabled_update(&onu, PON_PLOAM_STATE_O7);
	CHECK_EQ(fake_backend.onu_disabled_sets, 1);
	CHECK_EQ(fake_backend.onu_disabled, 1);

	omcid_disabled_update(&onu, PON_PLOAM_STATE_O7);
	omcid_disabled_update(&onu, PON_PLOAM_STATE_UNKNOWN);
	CHECK_EQ(fake_backend.onu_disabled_sets, 1);

	omcid_disabled_update(&onu, PON_PLOAM_STATE_O1);
	CHECK_EQ(fake_backend.onu_disabled_sets, 2);
	CHECK_EQ(fake_backend.onu_disabled, 0);
}

/**
 * test_parked - a link that omcid did not enable stores nothing
 */
static void test_parked(void)
{
	setup(true, false, PON_PLOAM_STATE_UNKNOWN);
	omcid_disabled_update(&onu, PON_PLOAM_STATE_O1);
	CHECK_EQ(fake_backend.onu_disabled_sets, 0);
	CHECK_EQ(fake_backend.onu_disabled, 1);
}

/**
 * test_link_enabled - a link enabled before omcid starts
 *
 * The dev-set carries no disabled state; omcid stores the state of the
 * link when it differs from the stored one.
 */
static void test_link_enabled(void)
{
	setup(true, true, PON_PLOAM_STATE_O7);
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(fake.n_dev_set, 1);
	CHECK(!(fake.dev_set.has & PON_DEV_F_DISABLED));
	CHECK(fake.dev_set.has & PON_DEV_F_SERIAL);
	CHECK_EQ(fake.dev_set.enable, 1);
	CHECK_EQ(fake_backend.onu_disabled_sets, 0);

	setup(true, true, PON_PLOAM_STATE_O5);
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK_EQ(fake_backend.onu_disabled_sets, 1);
	CHECK_EQ(fake_backend.onu_disabled, 0);

	setup(false, true, PON_PLOAM_STATE_O7);
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK(!(fake.dev_set.has & PON_DEV_F_DISABLED));
	CHECK_EQ(fake_backend.onu_disabled_sets, 1);
	CHECK_EQ(fake_backend.onu_disabled, 1);
}

/**
 * test_serial_changed - a new serial number for an enabled link
 *
 * The link stops with enable 0, then one dev-set carries the new serial
 * number and enable 1. The link in O7 starts disabled again; the link in
 * O5 does not, and the platform stores that.
 */
static void test_serial_changed(void)
{
	setup(false, true, PON_PLOAM_STATE_O7);
	memcpy(onu.cfg.serial, serial_new, sizeof(serial_new));
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(fake.n_dev_set, 2);
	CHECK_MEM(fake.dev_set.serial, serial_new, sizeof(serial_new));
	CHECK_EQ(fake.dev_set.enable, 1);
	CHECK(fake.dev_set.has & PON_DEV_F_DISABLED);
	CHECK_EQ(fake_backend.onu_disabled, 1);
	CHECK_MEM(onu.pon.caps.serial, serial_new, sizeof(serial_new));
	CHECK_EQ(onu.pon.caps.enable, 1);

	setup(true, true, PON_PLOAM_STATE_O5);
	memcpy(onu.cfg.serial, serial_new, sizeof(serial_new));
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(fake.n_dev_set, 2);
	CHECK(!(fake.dev_set.has & PON_DEV_F_DISABLED));
	CHECK_EQ(fake_backend.onu_disabled, 0);

	setup(false, true, PON_PLOAM_STATE_O5);
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK_EQ(fake.n_dev_set, 1);
}

/**
 * test_regid_changed - a new registration id for an enabled link
 *
 * The kernel refuses a registration id that differs from the one in use
 * with -EBUSY and reports none, so omcid stops the link on the refusal and
 * sends the identity again; the link in O7 starts disabled again. The same
 * registration id goes through with one dev-set.
 */
static void test_regid_changed(void)
{
	setup(false, true, PON_PLOAM_STATE_O7);
	memcpy(fake.regid, "OLD", 3);
	fake.regid_len = 3;
	memcpy(onu.cfg.registration_id, "NEWID", 5);
	onu.cfg.registration_id_len = 5;
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK_EQ(fake.refusals, 1);
	CHECK_EQ(fake.n_dev_set, 2);
	CHECK_EQ(fake.dev_set.enable, 1);
	CHECK(fake.dev_set.has & PON_DEV_F_DISABLED);
	CHECK_EQ(fake.regid_len, PON_REGID_MAX);
	CHECK_MEM(fake.regid, "NEWID", 5);
	CHECK_EQ(onu.pon.caps.enable, 1);

	setup(false, true, PON_PLOAM_STATE_O5);
	memcpy(fake.regid, "SAME", 4);
	fake.regid_len = 4;
	memcpy(onu.cfg.registration_id, "SAME", 4);
	onu.cfg.registration_id_len = 4;
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(fake.n_dev_set, 1);
}

/**
 * test_helper_fails - the platform helper that stores the state fails
 *
 * The link is enabled without a disabled state and each failure logs an
 * error. The store is tried again with every O7 until it succeeds.
 */
static void test_helper_fails(void)
{
	setup(true, false, PON_PLOAM_STATE_UNKNOWN);
	fake_backend.onu_disabled_err = -EIO;
	CHECK_EQ(omcid_identity_apply(&onu), 0);
	CHECK_EQ(fake.n_dev_set, 1);
	CHECK(!(fake.dev_set.has & PON_DEV_F_DISABLED));
	CHECK_EQ(fake.dev_set.enable, 1);
	CHECK_EQ(fake_backend.logs[LOG_ERR], 1);

	omcid_disabled_update(&onu, PON_PLOAM_STATE_O7);
	CHECK_EQ(fake_backend.onu_disabled_sets, 1);
	CHECK_EQ(fake_backend.logs[LOG_ERR], 2);

	omcid_disabled_update(&onu, PON_PLOAM_STATE_O7);
	CHECK_EQ(fake_backend.onu_disabled_sets, 2);
	CHECK_EQ(fake_backend.logs[LOG_ERR], 3);

	fake_backend.onu_disabled_err = 0;
	fake_backend.onu_disabled = false;
	omcid_disabled_update(&onu, PON_PLOAM_STATE_O7);
	CHECK_EQ(fake_backend.onu_disabled_sets, 3);
	CHECK_EQ(fake_backend.onu_disabled, 1);
	CHECK_EQ(fake_backend.logs[LOG_ERR], 3);
}

/**
 * test_refused - two dev-sets that fail
 *
 * Without a serial number omcid sends no dev-set. A disabled state for a
 * link that the kernel runs already is refused; omcid then leaves the link
 * disabled.
 */
static void test_refused(void)
{
	setup(false, false, PON_PLOAM_STATE_UNKNOWN);
	onu.cfg.serial_set = false;
	CHECK_EQ(omcid_identity_apply(&onu), -1);
	CHECK_EQ(fake.n_dev_set, 0);

	setup(true, false, PON_PLOAM_STATE_UNKNOWN);
	fake.link_enabled = true;
	CHECK_EQ(omcid_identity_apply(&onu), -1);
	CHECK_EQ(fake.refusals, 1);
	CHECK_EQ(fake.n_dev_set, 0);
	CHECK_EQ(onu.pon.caps.enable, 0);
}

/**
 * main - run the identity cases
 *
 * Return: 0 when every check passed, 1 otherwise.
 */
int main(void)
{
	test_start();
	test_registration_id();
	test_password();
	test_state();
	test_parked();
	test_link_enabled();
	test_serial_changed();
	test_regid_changed();
	test_helper_fails();
	test_refused();
	return test_report("test-identity");
}
