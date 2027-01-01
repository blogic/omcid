// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <string.h>

#include <netlink/netlink.h>

#include "apply/pon.h"
#include "log.h"

/**
 * struct pon_resync - the state of a dump that a resync reads
 * @pon: the client
 * @was_present: the client served a device before the resync
 * @old_seen: the dump holds the device served before
 * @first_seen: @first holds a device
 * @first: the first device of the dump
 */
struct pon_resync {
	struct omcid_pon *pon;
	bool was_present;
	bool old_seen;
	bool first_seen;
	struct pon_dev_info first;
};

/**
 * omcid_nl_trace - log one netlink message at debug level
 * @arg: unused
 * @tx: true for a request, false for an answer
 * @type: the message type
 * @seq: the sequence number
 * @flags: the netlink flags
 * @len: the message length
 */
void omcid_nl_trace(void *arg, bool tx, uint16_t type, uint32_t seq,
		    uint16_t flags, uint32_t len)
{
	LOG_D("nl: %s type %u seq %u flags 0x%x len %u", tx ? "tx" : "rx",
	      type, seq, flags, len);
}

static void ids_fill(struct pon_caps *caps, const struct pon_dev_info *dev)
{
	caps->default_alloc_id_set = dev->has & PON_DEV_F_DEFAULT_ALLOC_ID;
	caps->default_alloc_id = dev->default_alloc_id;
	caps->omcc_port_id_set = dev->has & PON_DEV_F_OMCC_PORT_ID;
	caps->omcc_port_id = dev->omcc_port_id;
}

/**
 * caps_fill - take the settings of a device
 * @pon: the client
 * @dev: the device as the kernel reported it
 *
 * The device becomes the one served. A setting that @dev does not carry
 * keeps its value, except the readiness of the OMCC, the default Alloc-ID,
 * the Port-ID of the OMCC and the pending Reboot_ONU request, which @dev then
 * does not report.
 */
static void caps_fill(struct omcid_pon *pon, const struct pon_dev_info *dev)
{
	struct pon_caps *caps = &pon->caps;

	caps->dev_id = dev->dev_id;
	caps->present = true;
	if (dev->has & PON_DEV_F_IFINDEX) {
		caps->ifindex = dev->ifindex;
		if (!if_indextoname(caps->ifindex, caps->ifname))
			caps->ifname[0] = 0;
	}
	if (dev->has & PON_DEV_F_MODE)
		caps->mode = dev->mode;
	if (dev->has & PON_DEV_F_MODES_CAP)
		caps->modes_cap = dev->modes_cap;
	if (dev->has & PON_DEV_F_MAX_TCONTS)
		caps->max_tconts = dev->max_tconts;
	if (dev->has & PON_DEV_F_MAX_GEMS)
		caps->max_gems = dev->max_gems;
	if (dev->has & PON_DEV_F_PLOAM)
		caps->ploam = dev->ploam;
	caps->omcc_reported = dev->has & PON_DEV_F_OMCC;
	caps->omcc_ready = dev->has & PON_DEV_F_OMCC_READY;
	ids_fill(caps, dev);
	caps->reboot_pending = dev->has & PON_DEV_F_REBOOT_PENDING;
	caps->reboot = dev->reboot;
	if (dev->has & PON_DEV_F_ENABLE)
		caps->enable = dev->enable;
	if (dev->has & PON_DEV_F_RESPONSE_TIME) {
		caps->response_time = dev->response_time;
		caps->response_time_set = true;
	}
	if (dev->has & PON_DEV_F_SERIAL) {
		memcpy(caps->serial, dev->serial, PON_SERIAL_LEN);
		caps->serial_set = true;
	}
}

/**
 * mine - whether a device is the one served
 * @pon: the client
 * @dev_id: the device
 *
 * Return: true when @dev_id is the device of the client.
 */
static bool mine(const struct omcid_pon *pon, uint32_t dev_id)
{
	return dev_id == pon->caps.dev_id;
}

/**
 * dev_seen - note a device of the dump
 * @arg: the client
 * @dev: the device
 *
 * While no device is served, the first one becomes the one served; the
 * dump then only refreshes that device.
 */
static void dev_seen(void *arg, const struct pon_dev_info *dev)
{
	struct omcid_pon *pon = arg;

	if (pon->caps.present && !mine(pon, dev->dev_id))
		return;
	caps_fill(pon, dev);
}

/**
 * omcid_pon_dev_refresh - re-read the device from the kernel
 * @pon: the client
 *
 * The first device the dump returns is the one this daemon serves.
 *
 * Return: 0, or a negative errno.
 */
int omcid_pon_dev_refresh(struct omcid_pon *pon)
{
	return pon_dev_dump(&pon->lib, dev_seen, pon);
}

/**
 * omcid_pon_alarms_refresh - re-read the alarm bitmap
 * @pon: the client
 *
 * Return: 0, or a negative errno.
 */
static int omcid_pon_alarms_refresh(struct omcid_pon *pon)
{
	struct pon_alarms alarms;
	int err;

	err = pon_alarm_get(&pon->lib, pon->caps.dev_id, &alarms);
	if (!err && mine(pon, alarms.dev_id))
		pon->alarms = alarms.alarms;
	return err;
}

/**
 * dev_resync_seen - note a device of the dump a resync reads
 * @arg: the resync
 * @dev: the device
 *
 * The device served before is taken again when the dump still holds it;
 * otherwise the first device of the dump is kept for the caller.
 */
static void dev_resync_seen(void *arg, const struct pon_dev_info *dev)
{
	struct pon_resync *resync = arg;

	if (resync->was_present && mine(resync->pon, dev->dev_id)) {
		resync->old_seen = true;
		caps_fill(resync->pon, dev);
		return;
	}
	if (resync->first_seen)
		return;
	resync->first = *dev;
	resync->first_seen = true;
}

/**
 * dev_resync - read the device again after lost notifications
 * @pon: the client
 *
 * A device that went is reported as gone; a device that came, or that
 * replaced the one served, is reported as present, as the lost
 * notifications would have.
 *
 * Return: 0, or a negative errno.
 */
static int dev_resync(struct omcid_pon *pon)
{
	struct pon_resync resync = {
		.pon = pon,
		.was_present = pon->caps.present,
	};
	int err;

	pon->caps.present = false;
	err = pon_dev_dump(&pon->lib, dev_resync_seen, &resync);
	if (err) {
		pon->caps.present = resync.was_present;
		return err;
	}
	if (resync.old_seen)
		return 0;
	if (resync.was_present && pon->ops->device)
		pon->ops->device(pon, false);
	if (!resync.first_seen)
		return 0;
	caps_fill(pon, &resync.first);
	if (pon->ops->device)
		pon->ops->device(pon, true);
	return 0;
}

static void reboot_ack(struct omcid_pon *pon)
{
	struct pon_dev_config cfg = {
		.dev_id = pon->caps.dev_id,
		.has = PON_DEV_F_REBOOT_ACK,
	};

	if (pon_dev_set(&pon->lib, &cfg))
		LOG_W("pon: the kernel keeps the reboot request: %s",
		      pon_error(&pon->lib));
}

/**
 * omcid_pon_reboot_take - act on a Reboot_ONU request that the kernel keeps
 * @pon: the client
 *
 * The kernel keeps the last Reboot_ONU message of the OLT until a client
 * takes it, so a request that came while no daemon listened is reported
 * here as the event it was. The kernel forgets it after the callback ran.
 */
void omcid_pon_reboot_take(struct omcid_pon *pon)
{
	struct pon_event ev = pon->caps.reboot;

	if (!pon->caps.present || !pon->caps.reboot_pending)
		return;
	pon->caps.reboot_pending = false;
	if (pon->ops->event)
		pon->ops->event(pon, &ev);
	reboot_ack(pon);
}

static void omcc_report(struct omcid_pon *pon)
{
	struct pon_event ev = {
		.dev_id = pon->caps.dev_id,
		.type = pon->caps.omcc_ready ? PON_EVENT_TYPE_OMCC_UP :
					       PON_EVENT_TYPE_OMCC_DOWN,
	};

	if (pon->caps.omcc_reported && pon->ops->event)
		pon->ops->event(pon, &ev);
}

/**
 * omcid_pon_resync - re-read everything after a lost notification
 * @pon: the client
 *
 * The readiness of the OMCC is reported each time, because
 * omcid_pon_dev_refresh() can read it before the resync does.
 *
 * Return: 0, or the first error.
 */
static int omcid_pon_resync(struct omcid_pon *pon)
{
	uint32_t old_ploam = pon->caps.ploam;
	uint32_t old_alarms = pon->alarms;
	int err;

	pon->resyncs++;
	err = dev_resync(pon);
	if (err)
		return err;
	if (!pon->caps.present)
		return 0;
	err = omcid_pon_alarms_refresh(pon);
	if (err)
		return err;
	if (pon->ops->ploam && pon->caps.ploam != old_ploam)
		pon->ops->ploam(pon, pon->caps.ploam);
	omcc_report(pon);
	omcid_pon_reboot_take(pon);
	if (pon->ops->alarms && pon->alarms != old_alarms)
		pon->ops->alarms(pon, pon->alarms);
	if (pon->ops->objects)
		pon->ops->objects(pon, 0);
	return 0;
}

/**
 * ntf_dev - a device came, went or changed
 * @lib: the libpon handle
 * @cmd: the notification
 * @dev: the device
 *
 * A device that comes while none is served becomes the one served.
 *
 * Context: the event loop, through evt_read().
 */
static void ntf_dev(struct pon *lib, uint8_t cmd,
		    const struct pon_dev_info *dev)
{
	struct omcid_pon *pon = lib->priv;

	switch (cmd) {
	case PON_CMD_DEV_ADD_NTF:
		if (pon->caps.present && !mine(pon, dev->dev_id))
			return;
		caps_fill(pon, dev);
		if (pon->ops->device)
			pon->ops->device(pon, true);
		return;
	case PON_CMD_DEV_DEL_NTF:
		if (!mine(pon, dev->dev_id))
			return;
		pon->caps.present = false;
		if (pon->ops->device)
			pon->ops->device(pon, false);
		return;
	default:
		if (mine(pon, dev->dev_id))
			caps_fill(pon, dev);
	}
}

/**
 * ntf_ploam - the PLOAM state of a device changed
 * @lib: the libpon handle
 * @dev: the device with its new state
 *
 * Context: the event loop, through evt_read().
 */
static void ntf_ploam(struct pon *lib, const struct pon_dev_info *dev)
{
	struct omcid_pon *pon = lib->priv;

	if (!mine(pon, dev->dev_id))
		return;
	pon->caps.ploam = dev->ploam;
	if (pon->ops->ploam)
		pon->ops->ploam(pon, pon->caps.ploam);
}

static void ids_seen(void *arg, const struct pon_dev_info *dev)
{
	struct omcid_pon *pon = arg;

	if (mine(pon, dev->dev_id))
		ids_fill(&pon->caps, dev);
}

static void ids_refresh(struct omcid_pon *pon)
{
	pon->caps.default_alloc_id_set = false;
	pon->caps.omcc_port_id_set = false;
	if (pon_dev_dump(&pon->lib, ids_seen, pon))
		LOG_W("pon: cannot read the identifiers of the ONU: %s",
		      pon_error(&pon->lib));
}

/**
 * ntf_event - an event of a device
 * @lib: the libpon handle
 * @ev: the event
 *
 * Context: the event loop, through evt_read().
 */
static void ntf_event(struct pon *lib, const struct pon_event *ev)
{
	struct omcid_pon *pon = lib->priv;

	if (!mine(pon, ev->dev_id))
		return;
	if (ev->type == PON_EVENT_TYPE_OMCC_UP) {
		pon->caps.omcc_ready = true;
		ids_refresh(pon);
	}
	if (ev->type == PON_EVENT_TYPE_OMCC_DOWN)
		pon->caps.omcc_ready = false;
	if (pon->ops->event)
		pon->ops->event(pon, ev);
	if (ev->type == PON_EVENT_TYPE_REBOOT_REQ ||
	    ev->type == PON_EVENT_TYPE_MIB_RESET_REQ)
		reboot_ack(pon);
}

/**
 * ntf_alarm - the alarm bitmap of a device changed
 * @lib: the libpon handle
 * @alarms: the device with its new bitmap
 *
 * Context: the event loop, through evt_read().
 */
static void ntf_alarm(struct pon *lib, const struct pon_alarms *alarms)
{
	struct omcid_pon *pon = lib->priv;

	if (!mine(pon, alarms->dev_id))
		return;
	pon->alarms = alarms->alarms;
	if (pon->ops->alarms)
		pon->ops->alarms(pon, pon->alarms);
}

/**
 * objects_changed - a T-CONT, GEM port or rule of a device changed
 * @pon: the client
 * @dev_id: the device
 * @cmd: the notification
 */
static void objects_changed(struct omcid_pon *pon, uint32_t dev_id,
			    uint8_t cmd)
{
	if (mine(pon, dev_id) && pon->ops->objects)
		pon->ops->objects(pon, cmd);
}

/**
 * ntf_tcont - a T-CONT changed
 * @lib: the libpon handle
 * @cmd: the notification
 * @tcont: the T-CONT
 *
 * Context: the event loop, through evt_read().
 */
static void ntf_tcont(struct pon *lib, uint8_t cmd,
		      const struct pon_tcont *tcont)
{
	objects_changed(lib->priv, tcont->dev_id, cmd);
}

/**
 * ntf_gem - a GEM port changed
 * @lib: the libpon handle
 * @cmd: the notification
 * @gem: the GEM port
 *
 * Context: the event loop, through evt_read().
 */
static void ntf_gem(struct pon *lib, uint8_t cmd, const struct pon_gem *gem)
{
	objects_changed(lib->priv, gem->dev_id, cmd);
}

/**
 * ntf_gem_map - a mapper rule changed
 * @lib: the libpon handle
 * @cmd: the notification
 * @map: the mapper rule
 *
 * Context: the event loop, through evt_read().
 */
static void ntf_gem_map(struct pon *lib, uint8_t cmd,
			const struct pon_gem_map *map)
{
	objects_changed(lib->priv, map->dev_id, cmd);
}

static const struct pon_notify_ops notify_ops = {
	.dev = ntf_dev,
	.ploam = ntf_ploam,
	.event = ntf_event,
	.alarm = ntf_alarm,
	.tcont = ntf_tcont,
	.gem = ntf_gem,
	.gem_map = ntf_gem_map,
};

/**
 * omcid_pon_gem_encrypted - whether the MAC decrypts a GEM port now
 * @pon: the client
 * @gem_id: the GEM port
 *
 * Return: 1 or 0 as the kernel reports it, or -1 when the kernel does not
 * have the port or does not report the state.
 */
int omcid_pon_gem_encrypted(struct omcid_pon *pon, uint32_t gem_id)
{
	struct pon_gem gem;

	if (pon_gem_get(&pon->lib, pon->caps.dev_id, gem_id, &gem))
		return -1;
	return gem.encrypted;
}

/**
 * omcid_pon_events_read - read the notifications of the pon family
 * @pon: the client
 * @failed: the event socket reported an error
 *
 * A socket error or a failed receive may lose notifications, so the
 * client reads the kernel again.
 */
void omcid_pon_events_read(struct omcid_pon *pon, bool failed)
{
	int err;

	err = pon_event_process(&pon->lib);
	if (err) {
		LOG_W("pon: notification receive failed (%s)", strerror(-err));
		failed = true;
	}
	if (failed) {
		LOG_W("pon: re-reading the kernel");
		omcid_pon_resync(pon);
	}
}

static void evt_read(void *priv, unsigned int events)
{
	omcid_pon_events_read(priv, events & OB_ERROR);
}

/**
 * omcid_pon_open - connect to the pon family and read the device
 * @pon: the client
 * @ops: the callbacks for notifications about this device
 * @priv: the caller's context
 *
 * The event socket joins the state and mgmt groups before the first dump,
 * so nothing that happens during the dump is lost.
 *
 * Return: 0, or a negative errno.
 */
int omcid_pon_open(struct omcid_pon *pon, const struct omcid_pon_ops *ops,
		   void *priv)
{
	int err;

	memset(pon, 0, sizeof(*pon));
	pon->ops = ops;
	pon->priv = priv;

	err = pon_open(&pon->lib, &notify_ops, pon);
	if (err) {
		if (err == -ENODEV)
			LOG_E("pon: the pon family is not registered");
		else
			LOG_E("pon: cannot open the generic netlink sockets");
		return err;
	}
	pon->lib.cmd.trace = omcid_nl_trace;

	err = omcid_pon_dev_refresh(pon);
	if (err) {
		LOG_E("pon: dev-get failed: %s", pon_error(&pon->lib));
		goto fail;
	}
	if (!pon->caps.present) {
		LOG_E("pon: no PON device");
		err = -ENODEV;
		goto fail;
	}
	omcid_pon_alarms_refresh(pon);

	pon->evt = ob_fd_add(pon_event_fd(&pon->lib), OB_READ | OB_ERROR,
			     evt_read, pon);
	if (!pon->evt) {
		err = -ENOMEM;
		goto fail;
	}
	return 0;

fail:
	omcid_pon_close(pon);
	return err;
}

/**
 * omcid_pon_close - release both sockets
 * @pon: the client
 */
void omcid_pon_close(struct omcid_pon *pon)
{
	ob_fd_del(pon->evt);
	pon->evt = NULL;
	pon_close(&pon->lib);
}
