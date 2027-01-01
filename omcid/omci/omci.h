/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: OMCI protocol core
 *
 * The ONU side of ITU-T G.988. The core owns the MIB, answers the OLT
 * and raises notifications. It touches no system interface; everything
 * outside comes through struct omci_ops.
 */
#ifndef OMCI_H
#define OMCI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <libubox/list.h>

#include "frame.h"
#include "hooks.h"
#include "me_tables.h"
#include "mib.h"
#include "notify.h"
#include "pm.h"
#include "security.h"
#include "swdl.h"
#include "upload.h"

#define OMCI_HOOKS_MAX		64
#define OMCI_REJECT_KINDS_MAX	32

/**
 * enum omci_entity_id - the protocol entities of the ONU
 * @OMCI_ENTITY_LOW: the low priority entity of the baseline message set
 * @OMCI_ENTITY_HIGH: the high priority entity of the baseline message set
 * @OMCI_ENTITY_EXTENDED: the entity of the extended message set
 * @OMCI_ENTITY_COUNT: the number of entities
 *
 * ITU-T G.988 clause B.2.2.
 */
enum omci_entity_id {
	OMCI_ENTITY_LOW,
	OMCI_ENTITY_HIGH,
	OMCI_ENTITY_EXTENDED,
	OMCI_ENTITY_COUNT,
};

/**
 * struct omci_entity - the last response of a protocol entity
 * @pdu: the response as sent
 * @len: the length of @pdu
 * @tci: the TCI of the request it answers
 * @mt: the message type of that request
 * @result: the result of that request
 * @valid: @pdu holds a response that a repeated request gets again
 */
struct omci_entity {
	uint8_t pdu[OMCI_PDU_MAX];
	uint16_t len;
	uint16_t tci;
	uint8_t mt;
	uint8_t result;
	bool valid;
};

/**
 * struct omci_reject - a kind of refused request that the log named
 * @class_id: the managed entity class of the request
 * @instance: the managed entity instance of the last refusal
 * @failed: the attributes that the response to the last refusal names as
 *          failed or unsupported
 * @mt: its message type
 * @result: the result of the last refusal, enum omci_result
 * @count: the refusals of this kind since it was logged first
 */
struct omci_reject {
	uint32_t count;
	uint16_t class_id;
	uint16_t instance;
	uint16_t failed;
	uint8_t mt;
	uint8_t result;
};

/**
 * struct omci_stats - the counters of the core
 * @rx: PDUs received
 * @rx_baseline: baseline messages received
 * @rx_extended: extended messages received
 * @rx_bad: PDUs that are not OMCI messages
 * @rx_omcc_down: PDUs dropped while the management channel was down
 * @rx_unacknowledged: requests without AR, executed but not answered
 * @tx: messages the transport took: responses, repeated responses and
 *      notifications
 * @duplicates: repeated requests answered from the protocol entity
 * @unsupported: requests for a message type the ONU or the class does
 *               not support
 * @unknown_class: requests for a class the ONU does not support
 * @unknown_instance: requests for an instance that does not exist
 * @failures: requests with a result other than success
 * @alarms: alarm notifications sent
 * @avcs: attribute value change notifications sent
 * @test_results: test result notifications sent
 * @notify_dropped: notifications the full queue could not take; also
 *                  the extended test results a session end dropped
 * @mib_resets: MIB resets
 * @mib_uploads: MIB uploads
 */
struct omci_stats {
	uint64_t rx;
	uint64_t rx_baseline;
	uint64_t rx_extended;
	uint64_t rx_bad;
	uint64_t rx_omcc_down;
	uint64_t rx_unacknowledged;
	uint64_t tx;
	uint64_t duplicates;
	uint64_t unsupported;
	uint64_t unknown_class;
	uint64_t unknown_instance;
	uint64_t failures;
	uint64_t alarms;
	uint64_t avcs;
	uint64_t test_results;
	uint64_t notify_dropped;
	uint64_t mib_resets;
	uint64_t mib_uploads;
};

/**
 * struct omci_ops - the callbacks of the core into the daemon
 * @now_ms: the time in milliseconds on a monotonic clock
 * @tx: send a PDU; @high is true for the response to a high priority
 *      request; a negative return means the transport did not take it
 * @seed: fill an empty MIB with the instances the ONU creates
 * @mib_changed: the MIB data sync counter moved
 * @mib_reset: the OLT reset the MIB
 * @reboot: reboot the ONU; called after the response to the reboot
 *          command is queued
 * @pm_read: read the source totals of a PM instance into @counters,
 *           indexed by mask number; return the ME_ATTR_MASK() bits of the
 *           counters the source does not keep, or a negative value when
 *           the source cannot be read
 * @pm_sample: called with @begin true before the PM instances are
 *             sampled and with @begin false after them
 * @image_begin: start the download of a software image of @size bytes
 * @image_write: write a part of the image at @offset
 * @image_verify: check the complete image of @size bytes
 * @image_discard: drop the image of an aborted download
 * @random: fill @buf with @len bytes of a random source fit for keys
 * @msk_set: hand the master session key of an OMCI authentication to the
 *           PON MAC, which derives its keys from it
 * @bcast_key_set: hand the broadcast key of a key index, as the OLT wrote
 *                 it (encrypted with the KEK), to the PON MAC; a NULL @key
 *                 clears the index
 *
 * @tx, @seed and @now_ms are required; every other callback is optional.
 * The image, random and key callbacks return 0 on success.
 */
struct omci_ops {
	uint64_t (*now_ms)(struct omci *omci);
	int (*tx)(struct omci *omci, const uint8_t *pdu, size_t len, bool high);
	void (*seed)(struct omci *omci);
	void (*mib_changed)(struct omci *omci);
	void (*mib_reset)(struct omci *omci);
	void (*reboot)(struct omci *omci);
	int (*pm_read)(struct omci *omci, struct mib_inst *inst,
		       uint64_t *counters);
	void (*pm_sample)(struct omci *omci, bool begin);
	int (*image_begin)(struct omci *omci, uint16_t instance,
			   uint32_t size);
	int (*image_write)(struct omci *omci, uint16_t instance,
			   uint32_t offset, const uint8_t *data, size_t len);
	int (*image_verify)(struct omci *omci, uint16_t instance,
			    uint32_t size);
	void (*image_discard)(struct omci *omci, uint16_t instance);
	int (*random)(struct omci *omci, uint8_t *buf, size_t len);
	int (*msk_set)(struct omci *omci, const uint8_t *msk);
	int (*bcast_key_set)(struct omci *omci, unsigned int index,
			     const uint8_t *key);
};

/**
 * enum omci_tc_layer - the TC layer the OMCC runs over
 * @OMCI_TC_LAYER_G987: ITU-T G.987.3 and its successors, G.9807.1 among them
 * @OMCI_TC_LAYER_G984: ITU-T G.984.3
 * @OMCI_TC_LAYER_XG_PON: ITU-T G.987.3 on an XG-PON device
 */
enum omci_tc_layer {
	OMCI_TC_LAYER_G987,
	OMCI_TC_LAYER_G984,
	OMCI_TC_LAYER_XG_PON,
};

/**
 * struct omci - the OMCI protocol core
 * @ops: the callbacks into the daemon
 * @priv: the context of the daemon
 * @mib: the MIB
 * @entity: the last response of each protocol entity
 * @upload: the MIB upload snapshot
 * @alarm_snapshot: the get all alarms snapshot
 * @latches: the table attributes latched for get next
 * @notify_queue: the queued notifications, struct omci_notify
 * @notify_count: the number of queued notifications
 * @pm: the performance monitoring state
 * @swdl: the software download state
 * @security: the OMCI authentication state
 * @stats: the counters
 * @hooks: the class hooks, @n_hooks of them
 * @n_hooks: the number of registered class hooks
 * @rejects: the kinds of refused request logged since the start or the
 *           last MIB reset, @n_rejects of them
 * @n_rejects: the number of entries of @rejects
 * @rejects_full: a kind that @rejects had no room for was refused
 * @alarm_seq: the sequence number of the last alarm sent
 * @tc_layer: the TC layer, which decides the classes the ONU serves
 * @omcc_up: the management channel is up
 * @extended_seen: the OLT sent an extended message in this session, so
 *                 notifications may use the extended message set
 */
struct omci {
	const struct omci_ops *ops;
	void *priv;
	struct mib mib;
	struct omci_entity entity[OMCI_ENTITY_COUNT];
	struct omci_upload upload;
	struct omci_alarm_snapshot alarm_snapshot;
	struct omci_latch latches[OMCI_LATCH_MAX];
	struct list_head notify_queue;
	unsigned int notify_count;
	struct omci_pm pm;
	struct omci_swdl swdl;
	struct omci_security security;
	struct omci_stats stats;
	const struct me_ops *hooks[OMCI_HOOKS_MAX];
	unsigned int n_hooks;
	struct omci_reject rejects[OMCI_REJECT_KINDS_MAX];
	unsigned int n_rejects;
	bool rejects_full;
	uint8_t alarm_seq;
	enum omci_tc_layer tc_layer;
	bool omcc_up;
	bool extended_seen;
};

int omci_init(struct omci *omci, const struct omci_ops *ops, void *priv);
void omci_free(struct omci *omci);
int omci_hooks_register(struct omci *omci, const struct me_ops *ops);
const struct me_ops *omci_hooks_find(struct omci *omci, uint16_t class_id);
bool omci_class_served(const struct omci *omci, const struct me_class *cls);
void omci_omcc_set(struct omci *omci, bool up);
int omci_rx(struct omci *omci, const uint8_t *pdu, size_t len);
void omci_poll(struct omci *omci);

/**
 * omci_now - the current time as the daemon reports it
 * @omci: the core
 *
 * Return: milliseconds on a monotonic clock.
 */
static inline uint64_t omci_now(struct omci *omci)
{
	return omci->ops->now_ms(omci);
}

int omci_dispatch(struct omci *omci, const struct omci_frame *req);
const char *omci_result_name(int result);
uint32_t omci_mt_action(uint8_t mt);
void omci_mib_reset(struct omci *omci);

#endif
