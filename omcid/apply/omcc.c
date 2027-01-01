// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <string.h>

#include "apply/omcc.h"
#include "log.h"

/**
 * fd_flags_set - watch the socket for other events
 * @omcc: the channel
 * @flags: OB_READ, OB_WRITE or both; OB_ERROR is always watched
 */
static void fd_flags_set(struct omcc *omcc, unsigned int flags)
{
	if (!omcc->watch || omcc->flags == flags)
		return;
	omcc->flags = flags;
	ob_fd_events(omcc->watch, flags | OB_ERROR);
}

/**
 * queue_pick - the outgoing queue to write from next
 * @omcc: the channel
 *
 * Return: the high queue while it holds a PDU, else the low queue while it
 * holds one, else NULL.
 */
static struct omcc_queue *queue_pick(struct omcc *omcc)
{
	if (omcc->high.count)
		return &omcc->high;
	if (omcc->low.count)
		return &omcc->low;
	return NULL;
}

/**
 * queue_push - append a PDU to a queue
 * @queue: the queue, with room for one more entry
 * @pdu: the message
 * @len: its length, at most OMCI_PDU_MAX
 */
static void queue_push(struct omcc_queue *queue, const uint8_t *pdu,
		       size_t len)
{
	struct omcc_pdu *slot =
		&queue->pdu[(queue->head + queue->count) % OMCC_QUEUE_MAX];

	slot->len = len;
	memcpy(slot->data, pdu, len);
	queue->count++;
}

/**
 * pdu_write - hand one PDU to the socket
 * @omcc: the channel
 * @pdu: the message
 * @len: its length
 *
 * A PDU the socket refuses for another reason than a full buffer counts
 * as failed and is not tried again.
 *
 * Return: 0, -EAGAIN when the socket takes nothing now, or another negative
 * errno.
 */
static int pdu_write(struct omcc *omcc, const uint8_t *pdu, size_t len)
{
	int err = pon_omci_send(&omcc->chan, pdu, len);

	if (err == -EAGAIN)
		return err;
	if (err)
		omcc->stats.tx_failed++;
	else
		omcc->stats.tx++;
	return err;
}

/**
 * queue_has_room - whether a queue takes the answer to one more request
 * @queue: the queue
 *
 * Return: true while OMCC_QUEUE_RESERVE entries stay free for
 * notifications.
 */
static bool queue_has_room(const struct omcc_queue *queue)
{
	return queue->count < OMCC_QUEUE_MAX - OMCC_QUEUE_RESERVE;
}

/**
 * reading_allowed - whether the channel may read another request
 * @omcc: the channel
 *
 * Return: true while the high queue has room and a low priority request
 * can still be parked.
 */
static bool reading_allowed(const struct omcc *omcc)
{
	return queue_has_room(&omcc->high) &&
	       omcc->parked.count < OMCC_PARKED_MAX;
}

/**
 * pause_check - pause the reading once the high or the parked queue fills up
 * @omcc: the channel
 *
 * A full low queue parks low priority requests; it does not pause the
 * reading.
 */
static void pause_check(struct omcc *omcc)
{
	if (!omcc->paused && !reading_allowed(omcc)) {
		omcc->paused = true;
		omcc->stats.paused++;
	}
}

/**
 * omcc_flush - write queued PDUs while the socket takes them
 * @omcc: the channel
 *
 * High priority first, then low (ITU-T G.988 clause B.2.2). Reading
 * resumes once the high queue has room and the parked requests fit again.
 * The drained callback fires when both outgoing queues are empty. While a
 * parked request can run, the descriptor is watched for writing, so that
 * the loop comes back to run it.
 */
static void omcc_flush(struct omcc *omcc)
{
	struct omcc_queue *queue;
	unsigned int flags = OB_READ;

	while ((queue = queue_pick(omcc))) {
		struct omcc_pdu *slot = &queue->pdu[queue->head];
		int err = pdu_write(omcc, slot->data, slot->len);

		if (err == -EAGAIN) {
			flags = OB_WRITE | (omcc->paused ? 0 : OB_READ);
			fd_flags_set(omcc, flags);
			return;
		}
		queue->head = (queue->head + 1) % OMCC_QUEUE_MAX;
		queue->count--;
	}

	if (omcc->paused && reading_allowed(omcc))
		omcc->paused = false;
	if (omcc->paused)
		flags = 0;
	if (omcc->parked.count && queue_has_room(&omcc->low))
		flags |= OB_WRITE;
	fd_flags_set(omcc, flags);

	if (omcc->want_drained && omcc->ops->drained) {
		omcc->want_drained = false;
		omcc->ops->drained(omcc);
	}
}

/**
 * omcc_send - queue a PDU for the OLT
 * @omcc: the channel
 * @pdu: the message, starting at the TCI, without an integrity field
 * @len: its length
 * @high: use the high priority queue
 *
 * Return: 0, or -1 when the queue is full.
 */
int omcc_send(struct omcc *omcc, const uint8_t *pdu, size_t len, bool high)
{
	struct omcc_queue *queue = high ? &omcc->high : &omcc->low;

	if (len > OMCI_PDU_MAX)
		return -1;
	if (queue->count >= OMCC_QUEUE_MAX) {
		omcc->stats.tx_full++;
		return -1;
	}
	queue_push(queue, pdu, len);
	omcc->stats.tx_queued++;

	pause_check(omcc);
	omcc_flush(omcc);
	return 0;
}

/**
 * omcc_pending - PDUs waiting to be written
 * @omcc: the channel
 *
 * Return: the count over both queues.
 */
unsigned int omcc_pending(const struct omcc *omcc)
{
	return omcc->high.count + omcc->low.count;
}

/**
 * omcc_drained_notify - ask for the drained callback once the queues empty
 * @omcc: the channel
 */
void omcc_drained_notify(struct omcc *omcc)
{
	omcc->want_drained = true;
	omcc_flush(omcc);
}

/**
 * pdu_is_high - whether a request asks for the high priority
 * @pdu: the message, starting at the TCI, at least OMCI_PDU_MIN bytes
 *
 * Only the baseline message set carries a priority in the TCI; in the
 * extended set the bit is part of the identifier (ITU-T G.988 clause
 * 11.2.1).
 *
 * Return: true for a baseline message whose TCI has the priority bit set.
 */
static bool pdu_is_high(const uint8_t *pdu)
{
	if (pdu[3] != OMCI_DEVID_BASELINE)
		return false;
	return ((pdu[0] << 8 | pdu[1]) & OMCI_TCI_PRIORITY) != 0;
}

/**
 * pdu_park - keep a low priority request until the low queue has room
 * @omcc: the channel
 * @pdu: the message
 * @len: its length
 *
 * Reading pauses once OMCC_PARKED_MAX requests wait.
 */
static void pdu_park(struct omcc *omcc, const uint8_t *pdu, size_t len)
{
	queue_push(&omcc->parked, pdu, len);
	omcc->stats.parked++;
	pause_check(omcc);
}

/**
 * parked_run - run the parked requests while the low queue has room
 * @omcc: the channel
 */
static void parked_run(struct omcc *omcc)
{
	struct omcc_queue *queue = &omcc->parked;
	uint8_t buf[OMCI_PDU_MAX];
	size_t len;

	if (!queue->count)
		return;
	while (queue->count && queue_has_room(&omcc->low)) {
		len = queue->pdu[queue->head].len;
		memcpy(buf, queue->pdu[queue->head].data, len);
		queue->head = (queue->head + 1) % OMCC_QUEUE_MAX;
		queue->count--;
		omcc->ops->rx(omcc, buf, len);
	}
	omcc_flush(omcc);
}

/**
 * pdu_read - read one request and run it
 * @omcc: the channel
 *
 * A low priority request waits while earlier ones wait or while the low
 * queue has no room for its answer (ITU-T G.988 clause B.2.2 runs the two
 * priorities as distinct protocol entities).
 *
 * Return: the length read, 0 for a PDU that was dropped or lost, or a
 * negative errno; -EAGAIN when nothing is left.
 */
static int pdu_read(struct omcc *omcc)
{
	uint8_t buf[OMCI_PDU_MAX];
	int len = pon_omci_recv(&omcc->chan, buf, sizeof(buf));

	omcc->stats.tx_refused = omcc->chan.tx_refused;
	if (len < 0 && len != -EAGAIN) {
		omcc->stats.errors++;
		LOG_W("omcc: device %u: %s", omcc->dev_id, strerror(-len));
		return len == -ENOBUFS ? 0 : len;
	}
	if (len <= 0)
		return len;
	if (len < OMCI_PDU_MIN) {
		omcc->stats.rx_short++;
		return 0;
	}
	omcc->stats.rx++;
	if (!pdu_is_high(buf) &&
	    (omcc->parked.count || !queue_has_room(&omcc->low))) {
		pdu_park(omcc, buf, len);
		return len;
	}
	omcc->ops->rx(omcc, buf, len);
	return len;
}

/**
 * sock_cb - the channel is readable, writable or failed
 * @priv: the channel
 * @events: what occurred
 *
 * Context: the event loop.
 */
static void sock_cb(void *priv, unsigned int events)
{
	struct omcc *omcc = priv;

	if (events & OB_ERROR)
		pdu_read(omcc);
	if (events & OB_WRITE)
		omcc_flush(omcc);
	parked_run(omcc);
	if (!(events & OB_READ))
		return;

	while (omcc->watch && !omcc->paused && pdu_read(omcc) >= 0)
		;
}

/**
 * omcc_open - own the OMCI channel of the PON device
 * @omcc: the channel
 * @ops: the receive and drained callbacks
 * @priv: the caller's context
 * @dev_id: the PON device
 *
 * Return: 0, or a negative errno; -EBUSY when another process owns the
 * channel.
 */
int omcc_open(struct omcc *omcc, const struct omcc_ops *ops, void *priv,
	      uint32_t dev_id)
{
	int err;

	memset(omcc, 0, sizeof(*omcc));
	omcc->ops = ops;
	omcc->priv = priv;
	omcc->dev_id = dev_id;

	err = pon_omci_open(&omcc->chan, dev_id);
	if (err) {
		LOG_E("omcc: cannot own the OMCI channel of device %u: %s",
		      dev_id,
		      omcc->chan.nl.err_msg[0] ? omcc->chan.nl.err_msg :
						 strerror(-err));
		return err;
	}

	omcc->flags = OB_READ;
	omcc->watch = ob_fd_add(pon_omci_fd(&omcc->chan), OB_READ | OB_ERROR,
				sock_cb, omcc);
	if (!omcc->watch) {
		omcc_close(omcc);
		return -ENOMEM;
	}
	LOG_I("omcc: owns the OMCI channel of device %u", dev_id);
	return 0;
}

/**
 * omcc_close - drop the socket and everything queued
 * @omcc: the channel
 */
void omcc_close(struct omcc *omcc)
{
	ob_fd_del(omcc->watch);
	omcc->watch = NULL;
	pon_omci_close(&omcc->chan);
	omcc->flags = 0;
	omcc->high.count = 0;
	omcc->low.count = 0;
	omcc->parked.count = 0;
}
