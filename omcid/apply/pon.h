/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: PON device client
 *
 * The device this daemon serves, through libpon: its settings as the
 * kernel last reported them, its alarm level and the notifications on the
 * event loop. The kernel is the authority; nothing here remembers what it
 * sent.
 */
#ifndef OMCID_PON_H
#define OMCID_PON_H

#include <stdbool.h>
#include <stdint.h>

#include <net/if.h>

#include <libomci-backend/backend.h>

#include <libpon/pon.h>

struct omcid_pon;

/**
 * struct pon_caps - the device as the kernel last reported it
 * @dev_id: the device
 * @ifindex: the data interface of the device, 0 for none
 * @ifname: the name of @ifindex, empty when unknown
 * @mode: the PON mode
 * @modes_cap: the PON modes the device supports
 * @max_tconts: the number of T-CONTs the device supports
 * @max_gems: the number of GEM ports the device supports
 * @ploam: the PLOAM state
 * @enable: the link is enabled
 * @response_time: the response time in nanoseconds, valid with
 *		   @response_time_set
 * @serial: the serial number, valid with @serial_set
 * @serial_set: the kernel reported @serial
 * @response_time_set: the kernel reported @response_time
 * @omcc_reported: the kernel reports whether the OMCC is ready
 * @omcc_ready: the OMCC can carry a PDU, valid with @omcc_reported
 * @default_alloc_id: the default Alloc-ID of the ONU, valid with
 *		      @default_alloc_id_set
 * @omcc_port_id: the Port-ID of the GEM port of the OMCC, valid with
 *		  @omcc_port_id_set
 * @default_alloc_id_set: the kernel reported @default_alloc_id
 * @omcc_port_id_set: the kernel reported @omcc_port_id
 * @reboot: the Reboot_ONU request that the kernel keeps, valid with
 *	    @reboot_pending
 * @reboot_pending: the kernel keeps a Reboot_ONU request that no client took
 * @present: the device exists
 */
struct pon_caps {
	uint32_t dev_id;
	uint32_t ifindex;
	char ifname[IF_NAMESIZE];
	uint32_t mode;
	uint32_t modes_cap;
	uint32_t max_tconts;
	uint32_t max_gems;
	uint32_t ploam;
	uint32_t enable;
	uint32_t response_time;
	uint8_t serial[PON_SERIAL_LEN];
	bool serial_set;
	bool response_time_set;
	bool omcc_reported;
	bool omcc_ready;
	uint32_t default_alloc_id;
	uint32_t omcc_port_id;
	bool default_alloc_id_set;
	bool omcc_port_id_set;
	struct pon_event reboot;
	bool reboot_pending;
	bool present;
};

/**
 * struct omcid_pon_ops - the callbacks for the device served
 * @ploam: the PLOAM state changed
 * @event: the device reported an event
 * @alarms: the alarm bitmap changed
 * @objects: a T-CONT, GEM port or mapper rule changed; @cmd is 0
 *	     after a resync
 * @device: the device went away or came back
 */
struct omcid_pon_ops {
	void (*ploam)(struct omcid_pon *pon, uint32_t state);
	void (*event)(struct omcid_pon *pon, const struct pon_event *ev);
	void (*alarms)(struct omcid_pon *pon, uint32_t alarms);
	void (*objects)(struct omcid_pon *pon, uint8_t cmd);
	void (*device)(struct omcid_pon *pon, bool present);
};

/**
 * struct omcid_pon - the client of the pon family
 * @lib: the libpon handle
 * @evt: the watch of the event socket on the event loop
 * @ops: the callbacks
 * @priv: the caller's context
 * @caps: the device served
 * @alarms: the alarm bitmap of the device
 * @resyncs: the number of times the client read the kernel again
 */
struct omcid_pon {
	struct pon lib;
	struct ob_fd *evt;
	const struct omcid_pon_ops *ops;
	void *priv;
	struct pon_caps caps;
	uint32_t alarms;
	uint64_t resyncs;
};

void omcid_nl_trace(void *arg, bool tx, uint16_t type, uint32_t seq,
		    uint16_t flags, uint32_t len);
int omcid_pon_open(struct omcid_pon *pon, const struct omcid_pon_ops *ops,
		   void *priv);
void omcid_pon_close(struct omcid_pon *pon);
int omcid_pon_dev_refresh(struct omcid_pon *pon);
void omcid_pon_reboot_take(struct omcid_pon *pon);
int omcid_pon_gem_encrypted(struct omcid_pon *pon, uint32_t gem_id);
void omcid_pon_events_read(struct omcid_pon *pon, bool failed);

#endif
