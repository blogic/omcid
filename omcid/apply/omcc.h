/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: management channel
 *
 * The management channel: the OMCI channel of the kernel's pon family,
 * with the two-priority queues of ITU-T G.988 clause B.2.2 on the way
 * out. On the way in, a low priority request that meets a full low queue
 * waits in a small queue of its own, so that high priority requests go
 * on.
 */
#ifndef OMCID_OMCC_H
#define OMCID_OMCC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <libomci-backend/backend.h>
#include <libpon/pon.h>

#include "omci/frame.h"

#define OMCC_QUEUE_MAX		32
#define OMCC_QUEUE_RESERVE	4
#define OMCC_PARKED_MAX		8

struct omcc;

/**
 * struct omcc_pdu - an entry of a queue
 * @len: the length of @data
 * @data: the PDU
 */
struct omcc_pdu {
	uint16_t len;
	uint8_t data[OMCI_PDU_MAX];
};

/**
 * struct omcc_queue - a ring of PDUs
 * @pdu: the entries
 * @head: the entry that leaves next
 * @count: the number of entries in use
 */
struct omcc_queue {
	struct omcc_pdu pdu[OMCC_QUEUE_MAX];
	unsigned int head;
	unsigned int count;
};

/**
 * struct omcc_stats - the counters of the channel
 * @rx: the requests read
 * @rx_short: the PDUs shorter than OMCI_PDU_MIN, dropped
 * @tx: the PDUs the socket took
 * @tx_queued: the PDUs queued
 * @tx_failed: the PDUs the socket refused
 * @tx_refused: the transmits the kernel refused, as the channel reports
 * @tx_full: the PDUs refused as their queue was full
 * @paused: the times the reading paused for a high queue without room for
 *	    an answer or for OMCC_PARKED_MAX parked requests
 * @parked: the low priority requests that waited in the parked queue
 * @errors: the failed reads
 */
struct omcc_stats {
	uint64_t rx;
	uint64_t rx_short;
	uint64_t tx;
	uint64_t tx_queued;
	uint64_t tx_failed;
	uint64_t tx_refused;
	uint64_t tx_full;
	uint64_t paused;
	uint64_t parked;
	uint64_t errors;
};

/**
 * struct omcc_ops - the callbacks of the channel
 * @rx: run a request
 * @drained: both outgoing queues are empty, after omcc_drained_notify()
 */
struct omcc_ops {
	void (*rx)(struct omcc *omcc, const uint8_t *pdu, size_t len);
	void (*drained)(struct omcc *omcc);
};

/**
 * struct omcc - the management channel
 * @watch: the watch of the socket on the event loop
 * @chan: the OMCI channel of libpon
 * @ops: the callbacks
 * @priv: the caller's context
 * @high: the outgoing queue of high priority
 * @low: the outgoing queue of low priority
 * @parked: the incoming low priority requests that wait for room in @low
 * @stats: the counters
 * @dev_id: the PON device
 * @flags: the events the watch waits for, besides OB_ERROR
 * @paused: the reading waits for room in @high or in @parked
 * @want_drained: @ops->drained fires once both outgoing queues are empty
 */
struct omcc {
	struct ob_fd *watch;
	struct pon_omci chan;
	const struct omcc_ops *ops;
	void *priv;
	struct omcc_queue high;
	struct omcc_queue low;
	struct omcc_queue parked;
	struct omcc_stats stats;
	uint32_t dev_id;
	unsigned int flags;
	bool paused;
	bool want_drained;
};

int omcc_open(struct omcc *omcc, const struct omcc_ops *ops, void *priv,
	      uint32_t dev_id);
void omcc_close(struct omcc *omcc);
int omcc_send(struct omcc *omcc, const uint8_t *pdu, size_t len, bool high);
unsigned int omcc_pending(const struct omcc *omcc);
void omcc_drained_notify(struct omcc *omcc);

#endif
