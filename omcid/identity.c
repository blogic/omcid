// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <string.h>

#include "log.h"
#include "omcid.h"

static const char identity_changed[] =
	"the identity changed, the link stops for the new one";
static const char mib_empty[] =
	"omcid started with an empty MIB in an OLT session, the link restarts so that the OLT provisions again";

/**
 * disabled_load - read the disabled state that the platform stored
 * @onu: the daemon
 *
 * A failed read leaves the state unknown; the link then starts without
 * it.
 */
static void disabled_load(struct omcid *onu)
{
	struct omcid_disabled *state = &onu->disabled;

	state->stored_known = !ob_onu_disabled_get(&state->stored);
	if (!state->stored_known)
		LOG_E(
		      "cannot read the disabled state, the link starts without it");
}

/**
 * disabled_store - have the platform store the disabled state
 * @onu: the daemon
 * @disabled: the state
 *
 * Nothing is written when the platform stored @disabled already.
 *
 * Return: 0, or -1 when the platform did not store @disabled.
 */
static int disabled_store(struct omcid *onu, bool disabled)
{
	struct omcid_disabled *state = &onu->disabled;

	if (state->stored_known && state->stored == disabled)
		return 0;
	state->stored_known = !ob_onu_disabled_set(disabled);
	if (!state->stored_known) {
		LOG_E("cannot store the disabled state %u", disabled);
		return -1;
	}
	state->stored = disabled;
	LOG_N("disabled state %u stored", disabled);
	return 0;
}

/**
 * disabled_fill - add the stored disabled state to the identity request
 * @onu: the daemon
 * @cfg: the dev-set request
 *
 * The stored state becomes the state omcid acts on. The request carries
 * disabled 1 only for a link that is not enabled yet, when the platform
 * stored that the ONU is disabled.
 */
static void disabled_fill(struct omcid *onu, struct pon_dev_config *cfg)
{
	struct omcid_disabled *state = &onu->disabled;

	if (!state->stored_known)
		return;
	state->seen = state->stored;
	if (onu->pon.caps.enable || !state->stored)
		return;
	cfg->disabled = 1;
	cfg->has |= PON_DEV_F_DISABLED;
}

/**
 * omcid_disabled_update - store the disabled state when O7 is entered or left
 * @onu: the daemon
 * @ploam: the activation state from ploam-ntf or dev-get
 *
 * The platform stores 1 when the ONU enters O7 and 0 when it leaves it. Only
 * a link that omcid enabled counts: a parked link keeps no activation; the
 * state unknown says nothing. A change that the platform did not store
 * counts as a change again with the next state.
 */
void omcid_disabled_update(struct omcid *onu, uint32_t ploam)
{
	bool disabled = ploam == PON_PLOAM_STATE_O7;

	if (!onu->pon.caps.enable || ploam == PON_PLOAM_STATE_UNKNOWN)
		return;
	if (disabled == onu->disabled.seen)
		return;
	if (disabled_store(onu, disabled))
		return;
	onu->disabled.seen = disabled;
}

/**
 * link_stop - stop an enabled link that runs with another identity
 * @onu: the daemon
 * @force: stop the link whatever serial number it runs with
 * @why: the line for the log
 *
 * The kernel refuses a serial number or a registration id that differs from
 * the one in use while the link is enabled. A link that runs with another
 * serial number, or with one the kernel did not report, gets enable 0; so
 * does any enabled link with @force, which the caller sets when the kernel
 * refused the identity with -EBUSY (the kernel reports no registration id)
 * and to end a session of the OLT.
 * The platform first stores whether that link is in O7, so the dev-set that
 * starts the link again carries the disabled state of the link that stopped.
 *
 * Return: 0, or -1 when the kernel refused.
 */
static int link_stop(struct omcid *onu, bool force, const char *why)
{
	struct pon_caps *caps = &onu->pon.caps;
	struct pon_dev_config cfg = {
		.dev_id = caps->dev_id,
		.has = PON_DEV_F_ENABLE,
		.enable = 0,
	};

	if (!caps->enable)
		return 0;
	if (!force && caps->serial_set &&
	    !memcmp(caps->serial, onu->cfg.serial, PON_SERIAL_LEN))
		return 0;
	if (onu->disabled.stored_known)
		onu->disabled.seen = onu->disabled.stored;
	omcid_disabled_update(onu, caps->ploam);
	if (pon_dev_set(&onu->pon.lib, &cfg)) {
		LOG_E("dev-set enable 0 refused: %s",
		      pon_error(&onu->pon.lib));
		return -1;
	}
	caps->enable = 0;
	LOG_N("%s", why);
	return 0;
}

/**
 * omcid_session_end - stop the link to end the session of the OLT
 * @onu: the daemon
 *
 * The next omcid_identity_apply() starts the link again. The OLT can disable
 * the ONU while the link stops. The kernel stays in O7 then, so the
 * notifications are read and the platform stores the disabled state, which
 * the request that starts the link carries.
 *
 * Return: 0, or -1 when the kernel refused.
 */
int omcid_session_end(struct omcid *onu)
{
	disabled_load(onu);
	if (link_stop(onu, true, mib_empty))
		return -1;
	omcid_pon_events_read(&onu->pon, false);
	if (onu->pon.caps.ploam == PON_PLOAM_STATE_O7)
		disabled_store(onu, true);
	return 0;
}

/**
 * identity_send - send the identity request, once more after a stop
 * @onu: the daemon
 * @cfg: the dev-set request, without the disabled state
 *
 * A request the kernel refuses with -EBUSY while the link is enabled
 * carries an identity that differs from the one in use, a registration id
 * the kernel does not report: the link stops (link_stop()) and the request
 * goes again, with the disabled state of the stopped link.
 *
 * Return: 0, or the negative errno of the last request.
 */
static int identity_send(struct omcid *onu, struct pon_dev_config *cfg)
{
	int ret;

	disabled_fill(onu, cfg);
	ret = pon_dev_set(&onu->pon.lib, cfg);
	if (ret != -EBUSY || !onu->pon.caps.enable)
		return ret;
	if (link_stop(onu, true, identity_changed))
		return ret;
	disabled_fill(onu, cfg);
	return pon_dev_set(&onu->pon.lib, cfg);
}

/**
 * credential_fill - add the credential of the mode to the identity request
 * @onu: the daemon
 * @cfg: the dev-set request, with its mode
 *
 * A device in the G-PON mode takes the PLOAM password of ITU-T G.984.3 as
 * its registration id, every other mode the registration id of ITU-T
 * G.9807.1. The credential goes out at the length of its mode
 * (pon_registration_id_max()), zero padded.
 */
static void credential_fill(struct omcid *onu, struct pon_dev_config *cfg)
{
	bool gpon = cfg->mode == PON_MODE_GPON;
	const uint8_t *credential = gpon ? onu->cfg.password :
					   onu->cfg.registration_id;
	size_t len = gpon ? onu->cfg.password_len :
			    onu->cfg.registration_id_len;

	memcpy(cfg->registration_id, credential, len);
	cfg->registration_id_len = pon_registration_id_max(cfg->mode);
	cfg->has |= PON_DEV_F_REGISTRATION_ID;
}

/**
 * omcid_identity_apply - hand the identity and disabled state to the kernel
 * @onu: the daemon
 *
 * One dev-set carries the serial number, the credential of the mode and
 * enable 1. The credential is the registration id, PON_REGID_MAX bytes, or
 * for a G-PON device the password, PON_PASSWORD_MAX bytes; both zero
 * padded (credential_fill()). Without one in the configuration it goes out
 * as zeros, for the registration id the default of ITU-T G.9807.1.
 * It also carries disabled 1 when the platform stored that the ONU is
 * disabled. The request for a link that is enabled already carries no
 * disabled state; omcid then stores whether that link is in O7
 * when it differs from the stored state. A link that is enabled with
 * another serial number is stopped first (link_stop()); one whose
 * registration id the kernel refuses is stopped and the request repeated
 * (identity_send()).
 *
 * Return: 0, or -1 without a serial number or when the kernel refused.
 */
int omcid_identity_apply(struct omcid *onu)
{
	struct pon_dev_config cfg = {
		.dev_id = onu->pon.caps.dev_id,
		.has = PON_DEV_F_MODE | PON_DEV_F_SERIAL | PON_DEV_F_ENABLE,
		.mode = onu->pon.caps.mode,
		.enable = 1,
	};
	bool was_enabled;

	if (!onu->cfg.serial_set) {
		LOG_E("no serial number in the configuration");
		return -1;
	}
	disabled_load(onu);
	if (link_stop(onu, false, identity_changed))
		return -1;
	memcpy(cfg.serial, onu->cfg.serial, PON_SERIAL_LEN);
	credential_fill(onu, &cfg);
	if (identity_send(onu, &cfg)) {
		if (!onu->identity_refused)
			LOG_E("dev-set identity and enable refused: %s",
			      pon_error(&onu->pon.lib));
		onu->identity_refused = true;
		return -1;
	}
	if (onu->identity_refused)
		LOG_N("the kernel takes the identity again");
	onu->identity_refused = false;
	was_enabled = onu->pon.caps.enable;
	onu->pon.caps.enable = 1;
	memcpy(onu->pon.caps.serial, cfg.serial, PON_SERIAL_LEN);
	onu->pon.caps.serial_set = true;
	if (was_enabled)
		omcid_disabled_update(onu, onu->pon.caps.ploam);
	if ((cfg.has & PON_DEV_F_DISABLED) && cfg.disabled)
		LOG_N("identity set, the link starts disabled");
	else
		LOG_I("identity set, activation started");
	return 0;
}
