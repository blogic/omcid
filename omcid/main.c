// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <net/if.h>

#include <linux/netlink.h>

#include <libubox/utils.h>

#include "ethernet.h"
#include "log.h"
#include "me/bridge_live.h"
#include "omcid.h"
#include "seed.h"

struct omcid omcid;

/**
 * omcid_now - milliseconds on the monotonic clock
 *
 * Return: the time the core and the frame ring stamp with.
 */
uint64_t omcid_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/**
 * omcid_frame_record - keep a PDU in the ring the frames method reads
 * @onu: the daemon
 * @pdu: the message
 * @len: its length
 * @tx: true for a message the ONU sent
 */
static void omcid_frame_record(struct omcid *onu, const uint8_t *pdu,
			       size_t len, bool tx)
{
	struct omcid_frame *frame = &onu->frames[onu->frame_next];

	onu->frame_next = (onu->frame_next + 1) % OMCID_FRAME_RING;
	frame->when = omcid_now();
	frame->tx = tx;
	frame->len = len > OMCI_PDU_MAX ? OMCI_PDU_MAX : len;
	memcpy(frame->data, pdu, frame->len);
	ob_trace_frame(pdu, len, tx);
}

/**
 * core_now - the clock of the core
 * @omci: the core
 *
 * Return: omcid_now().
 */
static uint64_t core_now(struct omci *omci)
{
	return omcid_now();
}

/**
 * core_tx - send a PDU of the core to the OLT
 * @omci: the core
 * @pdu: the message
 * @len: its length
 * @high: use the high priority queue
 *
 * A PDU that the channel queued also goes into the frame ring.
 *
 * Return: 0, or -1 without an OMCI channel or when the channel refused
 * the PDU.
 */
static int core_tx(struct omci *omci, const uint8_t *pdu, size_t len,
		   bool high)
{
	struct omcid *onu = omci->priv;

	if (!onu->omcc_open)
		return -1;
	if (omcc_send(&onu->omcc, pdu, len, high) < 0)
		return -1;
	omcid_frame_record(onu, pdu, len, true);
	return 0;
}

/**
 * core_seed - fill the MIB with the instances the ONU creates
 * @omci: the core
 */
static void core_seed(struct omci *omci)
{
	struct omcid *onu = omci->priv;
	struct seed_caps caps = {
		.max_tconts = onu->pon.caps.max_tconts,
		.max_gems = onu->pon.caps.max_gems,
		.mode = onu->pon.caps.mode,
		.omcc_version = OMCC_VERSION_BASELINE,
	};

	seed_mib(omci, &onu->cfg, &caps);
}

/**
 * core_mib_changed - the OLT changed the MIB
 * @omci: the core
 *
 * The reconciler decides when it runs, see apply_activity().
 */
static void core_mib_changed(struct omci *omci)
{
	struct omcid *onu = omci->priv;

	apply_activity(onu, true);
	omcid_status_event(onu, "omci.provision");
}

/**
 * core_mib_reset - the OLT reset the MIB
 * @omci: the core
 *
 * The reconciler arms its deletes.
 */
static void core_mib_reset(struct omci *omci)
{
	struct omcid *onu = omci->priv;

	onu->mib_reset_seen = true;
	LOG_N("MIB reset by the OLT");
	apply_arm(onu);
	omcid_status_event(onu, "omci.provision");
}

/**
 * reboot_now - restart the system
 * @priv: the daemon
 *
 * ob_reboot() returns only when the restart did not start; a later request
 * then tries again.
 *
 * Context: the event loop.
 */
static void reboot_now(void *priv)
{
	struct omcid *onu = priv;

	LOG_N("rebooting on the OLT's request");
	ob_reboot();
	LOG_E("the reboot did not start");
	onu->reboot_pending = false;
}

/**
 * omcc_drained - the outgoing queues are empty
 * @omcc: the channel
 */
static void omcc_drained(struct omcc *omcc)
{
	struct omcid *onu = omcc->priv;

	if (omci_security_key_waits(&onu->omci))
		omci_security_key_commit(&onu->omci);
	if (onu->reboot_pending)
		ob_timer_set(onu->reboot_timer, OMCID_REBOOT_DRAINED_MS);
}

/**
 * reboot_drain_cb - wait for the queues to drain before the reboot
 * @priv: the daemon
 *
 * Context: the event loop.
 */
static void reboot_drain_cb(void *priv)
{
	struct omcid *onu = priv;

	omcc_drained_notify(&onu->omcc);
}

/**
 * core_reboot - reboot on the OLT's request
 * @omci: the core
 *
 * The core may call this before it queues the response to the Reboot
 * request. The wait for the drained queues therefore starts from the loop,
 * after the response is queued; the reboot comes once the queues are
 * empty, or after OMCID_REBOOT_GRACE_MS.
 */
static void core_reboot(struct omci *omci)
{
	struct omcid *onu = omci->priv;

	if (onu->reboot_pending)
		return;
	onu->reboot_pending = true;
	ob_timer_set(onu->reboot_timer, OMCID_REBOOT_GRACE_MS);
	ob_timer_set(onu->reboot_drain, 0);
}

static struct omci_ops core_ops = {
	.now_ms = core_now,
	.tx = core_tx,
	.seed = core_seed,
	.mib_changed = core_mib_changed,
	.mib_reset = core_mib_reset,
	.reboot = core_reboot,
	.pm_read = omcid_pm_read,
	.pm_sample = omcid_pm_sample,
};

/**
 * omcc_state_set - note that the OMCC went up or down
 * @onu: the daemon
 * @up: the OMCC is up
 *
 * A change goes to the core and to the status event.
 */
static void omcc_state_set(struct omcid *onu, bool up)
{
	if (onu->omcc_up == up)
		return;
	onu->omcc_up = up;
	if (up) {
		onu->omcc_ups++;
		onu->omcc_up_at = omcid_now();
		LOG_N("OMCC up");
	} else {
		onu->omcc_downs++;
		LOG_N("OMCC down");
	}
	omci_omcc_set(&onu->omci, up);
	omcid_status_event(onu, "omci.omcc");
}

static void operation_state_set(struct omcid *onu, bool up)
{
	if (onu->operational == up)
		return;
	onu->operational = up;
	onu->olt_heard = false;
	if (up)
		apply_resume(onu);
}

/**
 * omcid_omcc_source - what tells that the OMCC is ready in O5
 * @onu: the daemon
 *
 * ITU-T G.984.3 clause 9.2.3.14 assigns the GEM port of the OMCC after O5,
 * so on a G-PON device O5 is not enough.
 *
 * Return: the report of the kernel when it gives one, else the first PDU of
 * the OLT on a G-PON device, else O5.
 */
enum omcc_source omcid_omcc_source(const struct omcid *onu)
{
	if (onu->pon.caps.omcc_reported)
		return OMCC_SOURCE_KERNEL;
	if (onu->pon.caps.mode == PON_MODE_GPON)
		return OMCC_SOURCE_PDU;
	return OMCC_SOURCE_PLOAM;
}

static bool omcc_ready(const struct omcid *onu)
{
	switch (omcid_omcc_source(onu)) {
	case OMCC_SOURCE_KERNEL:
		return onu->pon.caps.omcc_ready;
	case OMCC_SOURCE_PDU:
		return onu->olt_heard;
	default:
		return true;
	}
}

/**
 * omcc_state_update - set the OMCC from the PLOAM state and the channel
 * @onu: the daemon
 *
 * The OMCC is up in O5 while the daemon owns the OMCI channel and the OMCC
 * is ready, see omcid_omcc_source().
 */
static void omcc_state_update(struct omcid *onu)
{
	operation_state_set(onu, onu->omcc_open &&
			    onu->pon.caps.ploam == PON_PLOAM_STATE_O5);
	omcc_state_set(onu, onu->operational && omcc_ready(onu));
}

/**
 * omcc_rx - run a request of the OLT
 * @omcc: the channel
 * @pdu: the message
 * @len: its length
 *
 * The request goes into the frame ring and counts as activity of the
 * OLT before the core runs it.
 *
 * The notifications of the pon family come on another socket. The kernel
 * sends them before a PDU that follows them, so those that wait are read
 * first when the OMCC is not ready yet. This can close @omcc.
 */
static void omcc_rx(struct omcc *omcc, const uint8_t *pdu, size_t len)
{
	struct omcid *onu = omcc->priv;

	omcid_frame_record(onu, pdu, len, false);
	if (onu->pon.caps.omcc_reported && !onu->omcc_up)
		omcid_pon_events_read(&onu->pon, false);
	apply_activity(onu, false);
	onu->olt_heard = onu->operational;
	omcc_state_update(onu);
	omci_rx(&onu->omci, pdu, len);
	if (omci_security_key_waits(&onu->omci))
		omcc_drained_notify(&onu->omcc);
}

static const struct omcc_ops omcc_ops = {
	.rx = omcc_rx,
	.drained = omcc_drained,
};

/**
 * omcc_reopen - own the OMCI channel of the PON device again
 * @onu: the daemon
 *
 * A failure arms a retry, OMCID_OMCC_RETRY_MIN_MS doubling up to
 * OMCID_OMCC_RETRY_MAX_MS, while the device is present.
 */
static void omcc_reopen(struct omcid *onu)
{
	if (!omcc_open(&onu->omcc, &omcc_ops, onu, onu->pon.caps.dev_id)) {
		onu->omcc_open = true;
		onu->omcc_retry_ms = 0;
		return;
	}
	onu->omcc_retry_ms = onu->omcc_retry_ms ? onu->omcc_retry_ms * 2 :
			     OMCID_OMCC_RETRY_MIN_MS;
	if (onu->omcc_retry_ms > OMCID_OMCC_RETRY_MAX_MS)
		onu->omcc_retry_ms = OMCID_OMCC_RETRY_MAX_MS;
	ob_timer_set(onu->omcc_retry, onu->omcc_retry_ms);
}

/**
 * omcc_retry_cb - try the OMCI channel again
 * @priv: the daemon
 *
 * The OMCC follows a channel that is owned again (omcc_state_update()).
 *
 * Context: the event loop.
 */
static void omcc_retry_cb(void *priv)
{
	struct omcid *onu = priv;

	if (onu->omcc_open || !onu->pon.caps.present)
		return;
	omcc_reopen(onu);
	omcc_state_update(onu);
}

/**
 * pon_ploam - the PLOAM state changed
 * @pon: the client
 * @state: the new state
 *
 * The stored disabled state follows the entry into and the exit from O7.
 * The OMCC follows (omcc_state_update()). The interval of the bit error
 * alarms ends.
 */
static void pon_ploam(struct omcid_pon *pon, uint32_t state)
{
	struct omcid *onu = pon->priv;

	onu->ploam_changes++;
	LOG_I("ploam %s",
	      pon_ploam_state_name_mode(state, onu->pon.caps.mode));
	if (!omcid_session_ploam(state))
		onu->session_kept = false;
	omcid_disabled_update(onu, state);
	omcid_ber_restart(onu);
	omcc_state_update(onu);
}

/**
 * reboot_request - hand a Reboot_ONU PLOAM of depth 1 to 3 to the platform
 * @onu: the daemon
 * @ev: the reboot request event
 *
 * The platform's helper decides what the depth and the image mean
 * (ob_reboot_request()). It runs once: a reboot already under way,
 * through this path or the OMCI Reboot, ignores a repeated request.
 */
static void reboot_request(struct omcid *onu, const struct pon_event *ev)
{
	unsigned int image = ev->has & PON_EVENT_F_IMAGE ? ev->image : 0;
	unsigned int calls = ev->has & PON_EVENT_F_CALLS ? ev->calls :
			     PON_REBOOT_CALLS_ANY;

	if (!(ev->has & PON_EVENT_F_DEPTH)) {
		LOG_W("a reboot request without a depth, ignored");
		return;
	}
	LOG_N("the OLT requested a reboot over PLOAM, depth %u image %u",
	      ev->depth, image);
	LOG_N("the reboot condition on calls in progress is %u", calls);
	if (onu->reboot_pending)
		return;
	if (ob_reboot_request(ev->depth, image))
		return;
	onu->reboot_pending = true;
}

/**
 * pon_event - act on an event of the PON device
 * @pon: the client
 * @ev: the event
 *
 * A Reboot_ONU PLOAM of depth 0 asks for the MIB reset of ITU-T G.988
 * clause 9.1.3 (ITU-T G.9807.1 Table C.11.23A). The kernel reports it as
 * PON_EVENT_TYPE_MIB_RESET_REQ; it runs as the OMCI message does. Depths 1
 * to 3 go to the platform through reboot_request(). The OMCC follows its
 * readiness (omcc_state_update()).
 */
static void pon_event(struct omcid_pon *pon, const struct pon_event *ev)
{
	struct omcid *onu = pon->priv;

	switch (ev->type) {
	case PON_EVENT_TYPE_MIB_RESET_REQ:
		LOG_N("the OLT requested a MIB reset over PLOAM, calls %u",
		      ev->has & PON_EVENT_F_CALLS ? ev->calls :
		      PON_REBOOT_CALLS_ANY);
		omci_mib_reset(&onu->omci);
		break;
	case PON_EVENT_TYPE_REBOOT_REQ:
		reboot_request(onu, ev);
		break;
	case PON_EVENT_TYPE_TCONT_ALLOC:
		LOG_I("alloc-id %u assigned", ev->alloc_id);
		break;
	case PON_EVENT_TYPE_TCONT_DEALLOC:
		LOG_I("alloc-id %u deallocated", ev->alloc_id);
		break;
	case PON_EVENT_TYPE_OMCC_UP:
	case PON_EVENT_TYPE_OMCC_DOWN:
		LOG_I("pon event %s", pon_event_type_name(ev->type));
		omcc_state_update(onu);
		break;
	default:
		LOG_I("pon event %u", ev->type);
	}
}

/**
 * pon_alarms - the alarm bitmap of the PON device changed
 * @pon: the client
 * @alarms: the new bitmap
 */
static void pon_alarms(struct omcid_pon *pon, uint32_t alarms)
{
	struct omcid *onu = pon->priv;

	omcid_alarms_apply(onu, alarms);
}

/**
 * pon_objects - a T-CONT, GEM port or classifier rule changed
 * @pon: the client
 * @cmd: the notification
 *
 * The reconciler runs soon.
 */
static void pon_objects(struct omcid_pon *pon, uint8_t cmd)
{
	struct omcid *onu = pon->priv;

	apply_schedule(onu);
}

/**
 * device_names_fill - take the names the PON device lends
 * @onu: the daemon
 *
 * The VEIP device defaults to the data interface of the PON device. An IP
 * host without a configured hardware address takes one derived from that
 * of the data interface. Both follow a device that came back.
 */
static void device_names_fill(struct omcid *onu)
{
	uint8_t base[6];
	uint32_t nic;
	unsigned int i;

	if (onu->veip_derived)
		snprintf(onu->cfg.veip_device, sizeof(onu->cfg.veip_device),
			 "%s", onu->pon.caps.ifname);
	if (omcid_netdev_mac_read(onu, onu->pon.caps.ifname, base))
		return;
	for (i = 0; i < onu->cfg.n_iphost; i++) {
		struct omcid_iphost *iphost = &onu->cfg.iphost[i];

		if (iphost->mac_set && !iphost->mac_derived)
			continue;
		nic = base[3] << 16 | base[4] << 8 | base[5];
		nic += OMCID_IPHOST_MAC_OFFSET + i;
		memcpy(iphost->mac, base, 3);
		iphost->mac[3] = nic >> 16;
		iphost->mac[4] = nic >> 8;
		iphost->mac[5] = nic;
		iphost->mac_set = true;
		iphost->mac_derived = true;
	}
}

/**
 * pon_device - the PON device went away or came back
 * @pon: the client
 * @present: true when it came back
 *
 * A device that comes back may be a new one: it gets the names it lends,
 * the OMCI channel and the identity again. A refused identity is logged;
 * the daemon goes on. A channel that cannot be owned is tried again; the
 * OMCC stays down until then.
 */
static void pon_device(struct omcid_pon *pon, bool present)
{
	struct omcid *onu = pon->priv;

	if (!present) {
		LOG_W("the PON device went away");
		if (onu->omcc_open)
			omcc_close(&onu->omcc);
		onu->omcc_open = false;
		onu->apply.offload_blocked = false;
		onu->apply.traffic_dropped = false;
		onu->session_kept = false;
		onu->session_waits = false;
		omcc_state_update(onu);
		ob_timer_cancel(onu->session_retry);
		ob_timer_cancel(onu->omcc_retry);
		onu->omcc_retry_ms = 0;
		return;
	}
	LOG_N("the PON device is back");
	omcid_pon_dev_refresh(pon);
	device_names_fill(onu);
	if (onu->apply.closed)
		apply_close(onu);
	if (!onu->omcc_open)
		omcc_reopen(onu);
	omcid_identity_apply(onu);
	omcc_state_update(onu);
	omcid_pon_reboot_take(pon);
}

static const struct omcid_pon_ops pon_ops = {
	.ploam = pon_ploam,
	.event = pon_event,
	.alarms = pon_alarms,
	.objects = pon_objects,
	.device = pon_device,
};

/**
 * netdev_attr_int - read a number from the sysfs directory of a device
 * @onu: the daemon
 * @dev: the device name
 * @name: the attribute
 *
 * Return: the number, or -1 when the attribute cannot be read.
 */
static int netdev_attr_int(const struct omcid *onu, const char *dev,
			   const char *name)
{
	char text[16];
	int value;

	if (omcid_netdev_attr_read(onu, dev, name, text, sizeof(text)) ||
	    sscanf(text, "%d", &value) != 1)
		return -1;
	return value;
}

/**
 * netdev_duplex - read the duplex of a device from sysfs
 * @onu: the daemon
 * @dev: the device name
 *
 * Return: the duplex, OA_DUPLEX_ANY when it cannot be read.
 */
static enum oa_duplex netdev_duplex(const struct omcid *onu, const char *dev)
{
	char text[16];

	if (omcid_netdev_attr_read(onu, dev, "duplex", text, sizeof(text)))
		return OA_DUPLEX_ANY;
	if (!strcmp(text, "full"))
		return OA_DUPLEX_FULL;
	if (!strcmp(text, "half"))
		return OA_DUPLEX_HALF;
	return OA_DUPLEX_ANY;
}

/**
 * uni_links_poll - hand the link state of the subscriber ports to the MIB
 * @onu: the daemon
 */
static void uni_links_poll(struct omcid *onu)
{
	unsigned int i;

	for (i = 0; i < onu->cfg.n_uni; i++) {
		const char *dev = onu->cfg.uni[i].device;
		bool up = netdev_attr_int(onu, dev, "carrier") == 1;
		int speed = up ? netdev_attr_int(onu, dev, "speed") : -1;
		uint8_t ind = speed > 0 ?
			      eth_config_ind(speed, netdev_duplex(onu, dev)) : 0;

		omcid_uni_link_set(onu, seed_uni_instance(i), up, ind);
		if (!up)
			mcast_uni_down(onu, i);
	}
}

/**
 * omcid_veip_poll - hand the state of the VEIP device to the MIB
 * @onu: the daemon
 */
void omcid_veip_poll(struct omcid *onu)
{
	struct mib_inst *veip = mib_inst_find(&onu->omci.mib, ME_CLASS_VEIP,
					      SEED_VEIP);
	bool absent;

	if (!veip)
		return;
	absent = netdev_attr_int(onu, onu->cfg.veip_device, "ifindex") <= 0;
	if (mib_attr_uint(veip, VEIP_OP_STATE) != absent) {
		mib_attr_uint_set(veip, VEIP_OP_STATE, absent);
		omci_avc(&onu->omci, veip, VEIP_OP_STATE);
	}
	omci_alarm_set(&onu->omci, veip, VEIP_ALARM_CONNECTING_FAIL, absent);
}

static void omcc_discards_log(uint64_t count, uint64_t before,
			      const char *reason)
{
	if (count > before)
		LOG_W("OMCC: %llu messages of the OLT discarded: %s",
		      (unsigned long long)(count - before), reason);
}

/**
 * omcid_omcc_errors_poll - log the OMCI messages that the kernel discarded
 * @onu: the daemon
 */
void omcid_omcc_errors_poll(struct omcid *onu)
{
	const struct pon_omci_stats *before = &onu->omcc_stats;
	struct pon_omci_stats stats;
	uint32_t both;

	if (pon_omci_stats_get(&onu->pon.lib, onu->pon.caps.dev_id, &stats))
		return;
	both = onu->omcc_stats_read ? stats.has & before->has : 0;
	if (both & PON_OMCI_STATS_F_RX_ERRORS)
		omcc_discards_log(stats.rx_errors, before->rx_errors,
				  "the integrity check failed");
	if (both & PON_OMCI_STATS_F_RX_DROPPED)
		omcc_discards_log(stats.rx_dropped, before->rx_dropped,
				  "no socket took them");
	onu->omcc_stats = stats;
	onu->omcc_stats_read = true;
}

/**
 * poll_cb - the periodic poll, every OMCID_POLL_MS
 * @priv: the daemon
 *
 * Context: the event loop.
 */
static void poll_cb(void *priv)
{
	struct omcid *onu = priv;

	uni_links_poll(onu);
	omcid_veip_poll(onu);
	bridge_live_poll(onu);
	omcid_omcc_errors_poll(onu);
	network_iphost_poll(onu);
	mcast_poll(onu);
	omci_poll(&onu->omci);
	ob_timer_set(onu->poll, OMCID_POLL_MS);
}

/**
 * omcid_start - bring the daemon up to the point where the loop runs it
 * @onu: the daemon, zeroed
 * @package: the name of the configuration, normally "omci"
 * @flags: the log flags of ob_init()
 * @level: the log threshold, or -1 for the one the configuration names
 *
 * Reads the configuration, owns the PON device and its OMCI channel,
 * seeds the MIB, publishes the omci object, ends an OLT session the new MIB
 * does not match and hands the identity to the kernel.
 *
 * Return: 0, or -1 when the daemon cannot serve.
 */
int omcid_start(struct omcid *onu, const char *package, unsigned int flags,
		int level)
{
	if (ob_init("omcid", flags))
		return -1;
	if (config_load(&onu->cfg, package))
		return -1;
	ob_log_threshold(level >= 0 ? level : onu->cfg.log_level);
	onu->started = omcid_now();
	onu->poll = ob_timer_new(poll_cb, onu);
	onu->reboot_timer = ob_timer_new(reboot_now, onu);
	onu->omcc_retry = ob_timer_new(omcc_retry_cb, onu);
	onu->reboot_drain = ob_timer_new(reboot_drain_cb, onu);
	onu->session_retry = ob_timer_new(omcid_session_retry, onu);
	if (!onu->poll || !onu->reboot_timer || !onu->omcc_retry ||
	    !onu->reboot_drain || !onu->session_retry)
		return -1;

	if (omcid_pon_open(&onu->pon, &pon_ops, onu))
		return -1;
	LOG_I(
	      "pon device %u, mode %s, ploam %s, up to %u T-CONTs and %u GEM ports",
	      onu->pon.caps.dev_id, pon_mode_name(onu->pon.caps.mode),
	      pon_ploam_state_name_mode(onu->pon.caps.ploam,
					onu->pon.caps.mode),
	      onu->pon.caps.max_tconts, onu->pon.caps.max_gems);
	onu->veip_derived = onu->cfg.veip && !onu->cfg.veip_device[0];
	device_names_fill(onu);
	if (pon_nl_open(&onu->rtnl, NETLINK_ROUTE)) {
		LOG_E("cannot open a route netlink socket");
		return -1;
	}
	onu->rtnl.trace = omcid_nl_trace;
	if (oa_ethtool_open(&onu->ethtool)) {
		LOG_E("cannot reach the ethtool netlink family");
		return -1;
	}
	onu->ethtool.c.trace = omcid_nl_trace;
	oa_tc_init();

	omcid_swdl_init(onu);
	omcid_swdl_ops_set(&core_ops);
	omcid_keys_ops_set(&core_ops);
	if (omci_init(&onu->omci, &core_ops, onu))
		return -1;
	if (onu->cfg.psk_set)
		omci_security_psk_set(&onu->omci, onu->cfg.psk);
	explicit_bzero(onu->cfg.psk, sizeof(onu->cfg.psk));
	omcid_hooks_register(onu);
	if (mcast_init(onu) || apply_init(onu))
		return -1;
	apply_close(onu);

	if (omcc_open(&onu->omcc, &omcc_ops, onu, onu->pon.caps.dev_id))
		return -1;
	onu->omcc_open = true;

	omcid_status_init(onu);

	omcid_session_renew(onu);
	if (omcid_identity_apply(onu))
		return -1;
	pon_alarms(&onu->pon, onu->pon.alarms);
	omcc_state_update(onu);
	omcid_pon_reboot_take(&onu->pon);

	ob_timer_set(onu->poll, OMCID_POLL_MS);
	return 0;
}

/**
 * omcid_stop - release what omcid_start() took
 * @onu: the daemon
 */
void omcid_stop(struct omcid *onu)
{
	ob_timer_free(onu->poll);
	ob_timer_free(onu->reboot_timer);
	ob_timer_free(onu->omcc_retry);
	ob_timer_free(onu->reboot_drain);
	ob_timer_free(onu->session_retry);
	omcc_close(&onu->omcc);
	pon_nl_close(&onu->rtnl);
	oa_ethtool_close(&onu->ethtool);
	omcid_pon_close(&onu->pon);
	apply_done(onu);
	mcast_free(onu);
	omci_free(&onu->omci);
	omcid_session_record_clear();
	ob_done();
}

#ifndef OMCID_TEST
/**
 * usage - print the options
 * @prog: the name of the program
 */
static void usage(const char *prog)
{
	fprintf(stderr, "usage: %s [-c uci-package] [-d] [-s]\n"
		"  -c  configuration package, default omci\n"
		"  -d  log to stderr as well as syslog\n"
		"  -s  log at debug level\n", prog);
}

/**
 * main - the OMCI daemon
 * @argc: the argument count
 * @argv: -c the configuration package, -d log to stderr, -s log at debug
 *	  level
 *
 * Return: 0 after a signal ended the loop, 1 when the daemon could not
 * start, 2 on a usage error.
 */
int main(int argc, char **argv)
{
	const char *package = "omci";
	unsigned int flags = 0;
	int level = -1;
	int opt;

	while ((opt = getopt(argc, argv, "c:dsh")) != -1) {
		switch (opt) {
		case 'c':
			package = optarg;
			break;
		case 'd':
			flags |= OB_LOG_STDERR;
			break;
		case 's':
			level = LOG_DEBUG;
			break;
		default:
			usage(argv[0]);
			return 2;
		}
	}

	if (omcid_start(&omcid, package, flags, level))
		return 1;
	ob_run();
	omcid_stop(&omcid);
	return 0;
}
#endif
