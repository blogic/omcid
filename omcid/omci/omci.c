// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <string.h>

#include <libubox/utils.h>

#include "me_class.h"
#include "omci.h"

static const uint16_t g987_classes[] = {
	ME_CLASS_ENHANCED_SECURITY,
	ME_CLASS_XGTC_PM,
	ME_CLASS_DS_MGMT_PM,
	ME_CLASS_US_MGMT_PM,
	ME_CLASS_ENHANCED_FEC_PM,
};

/**
 * omci_class_served - whether the ONU serves a class over its TC layer
 * @omci: the core
 * @cls: the class, or NULL
 *
 * The classes of the XG-PON TC layer (ITU-T G.988 clauses 9.2.15, 9.2.16,
 * 9.2.17 and 9.2.22) are not served over ITU-T G.984.3. Nor is the enhanced
 * security control (clause 9.13.11), which ITU-T G.984.3 Annex B makes
 * optional.
 *
 * Return: true when the dictionary supports @cls and the TC layer has it.
 */
bool omci_class_served(const struct omci *omci, const struct me_class *cls)
{
	unsigned int i;

	if (!cls || !(cls->flags & ME_CLASS_SUPPORTED))
		return false;
	if (omci->tc_layer != OMCI_TC_LAYER_G984)
		return true;
	for (i = 0; i < ARRAY_SIZE(g987_classes); i++) {
		if (cls->id == g987_classes[i])
			return false;
	}
	return true;
}

/**
 * omci_init - prepare the core and seed the MIB
 * @omci: the core
 * @ops: the callbacks into the daemon
 * @priv: the daemon's context
 *
 * Return: 0, or -1 when a required callback is missing.
 */
int omci_init(struct omci *omci, const struct omci_ops *ops, void *priv)
{
	if (!ops || !ops->seed || !ops->tx || !ops->now_ms)
		return -1;

	memset(omci, 0, sizeof(*omci));
	omci->ops = ops;
	omci->priv = priv;
	mib_init(&omci->mib);
	INIT_LIST_HEAD(&omci->notify_queue);
	pm_init(omci);
	security_init(omci);
	ops->seed(omci);
	return 0;
}

/**
 * omci_free - release everything the core allocated
 * @omci: the core
 */
void omci_free(struct omci *omci)
{
	notify_queue_free(omci);
	upload_free(omci);
	alarms_free(omci);
	latches_free(omci);
	pm_free(omci);
	swdl_free(omci);
	mib_clear(&omci->mib);
}

/**
 * omci_hooks_register - install the behavior of one class
 * @omci: the core
 * @ops: the hooks; the structure must outlive the core
 *
 * Hooks registered earlier for the same class are replaced.
 *
 * Return: 0, or -1 when the table is full.
 */
int omci_hooks_register(struct omci *omci, const struct me_ops *ops)
{
	unsigned int i;

	for (i = 0; i < omci->n_hooks; i++) {
		if (omci->hooks[i]->class_id == ops->class_id) {
			omci->hooks[i] = ops;
			return 0;
		}
	}
	if (omci->n_hooks >= OMCI_HOOKS_MAX)
		return -1;
	omci->hooks[omci->n_hooks++] = ops;
	return 0;
}

/**
 * omci_hooks_find - the behavior of a class
 * @omci: the core
 * @class_id: the class
 *
 * Return: the hooks, or NULL when the class has none.
 */
const struct me_ops *omci_hooks_find(struct omci *omci, uint16_t class_id)
{
	unsigned int i;

	for (i = 0; i < omci->n_hooks; i++) {
		if (omci->hooks[i]->class_id == class_id)
			return omci->hooks[i];
	}
	return NULL;
}

/**
 * omci_omcc_set - tell the core whether the management channel is up
 * @omci: the core
 * @up: true once the ONU reached O5, false when it left
 *
 * A new channel is a new session: the duplicate caches and the extended
 * set negotiation start over. The queued notifications go out when the
 * channel comes up, except the test results (notify_session_end()).
 */
void omci_omcc_set(struct omci *omci, bool up)
{
	unsigned int i;

	if (omci->omcc_up == up)
		return;
	omci->omcc_up = up;
	if (up) {
		omci_flush(omci);
		return;
	}
	for (i = 0; i < OMCI_ENTITY_COUNT; i++)
		omci->entity[i].valid = false;
	omci->extended_seen = false;
	notify_session_end(omci);
	security_session_end(omci);
}

/**
 * omci_rx - process one PDU from the OLT
 * @omci: the core
 * @pdu: the datagram, starting at the TCI
 * @len: its length
 *
 * A PDU that arrives while the management channel is down is counted and
 * dropped; so is an acknowledgment.
 *
 * Return: 0, or -1 when the PDU was not an OMCI message.
 */
int omci_rx(struct omci *omci, const uint8_t *pdu, size_t len)
{
	struct omci_frame req;

	omci->stats.rx++;
	if (!omci->omcc_up) {
		omci->stats.rx_omcc_down++;
		return 0;
	}
	if (omci_frame_parse(pdu, len, &req) < 0) {
		omci->stats.rx_bad++;
		return -1;
	}
	if (req.extended)
		omci->stats.rx_extended++;
	else
		omci->stats.rx_baseline++;
	if (req.ak)
		return 0;
	if (req.extended)
		omci->extended_seen = true;
	return omci_dispatch(omci, &req);
}

/**
 * omci_poll - run the timers
 * @omci: the core
 *
 * Call it about once a second: it expires latches and snapshots, runs the
 * alarm-reporting control timers and the PM interval, hands an
 * authenticated master session key to the daemon, then flushes the
 * pending notifications.
 */
void omci_poll(struct omci *omci)
{
	uint64_t now = omci_now(omci);

	upload_poll(omci, now);
	pm_poll(omci, now);
	swdl_poll(omci, now);
	security_poll(omci);
	notify_poll(omci, now);
}
