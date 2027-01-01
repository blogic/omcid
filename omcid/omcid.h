/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: daemon
 *
 * The daemon: the protocol core, the kernel clients and the system side.
 */
#ifndef OMCID_H
#define OMCID_H

#include <stdbool.h>
#include <stdint.h>

#include <libomci-apply/apply.h>
#include <libomci-backend/backend.h>

#include "apply/apply.h"
#include "apply/mcast.h"
#include "apply/network.h"
#include "apply/omcc.h"
#include "apply/pon.h"
#include "ber.h"
#include "config.h"
#include "ethernet.h"
#include "omci/omci.h"

#define OMCID_SYSFS_PATH_MAX	256
#define OMCID_POLL_MS		1000
#define OMCID_REBOOT_GRACE_MS	5000
#define OMCID_REBOOT_DRAINED_MS	100
#define OMCID_OMCC_RETRY_MIN_MS	1000
#define OMCID_OMCC_RETRY_MAX_MS	30000
#define OMCID_FRAME_RING	64
#define OMCID_IPHOST_MAC_OFFSET	2
#define OMCID_SESSION_ENDS_MAX	3
#define OMCID_SESSION_WINDOW_MS	3600000
#define OMCID_IDENTITY_RETRY_MS	10000

#define VEIP_OP_STATE			2
#define VEIP_ALARM_CONNECTING_FAIL	0

enum omcc_source {
	OMCC_SOURCE_KERNEL,
	OMCC_SOURCE_PDU,
	OMCC_SOURCE_PLOAM,
};

/**
 * struct omcid_frame - a PDU in the ring the frames method reads
 * @when: the time of the PDU, in milliseconds of omcid_now()
 * @len: the length of @data
 * @tx: the ONU sent the PDU
 * @data: the PDU, cut at OMCI_PDU_MAX bytes
 */
struct omcid_frame {
	uint64_t when;
	uint16_t len;
	bool tx;
	uint8_t data[OMCI_PDU_MAX];
};

/**
 * struct omcid_swdl - the image store of a software download
 * @instance: the software image instance the store serves
 * @open: the store takes sections of @instance
 */
struct omcid_swdl {
	uint16_t instance;
	bool open;
};

/**
 * struct omcid_disabled - the disabled state that the platform stores
 * @stored: the state the platform stored
 * @stored_known: the platform read or wrote @stored without an error
 * @seen: the state omcid last acted on, which the entry into and the exit
 *	  from O7 are compared with
 */
struct omcid_disabled {
	bool stored;
	bool stored_known;
	bool seen;
};

/**
 * struct omcid_fec - the FEC counters of one sample of the PM counters
 * @sample: the counters
 * @sampled: @sample holds the read of the current sample
 */
struct omcid_fec {
	struct pon_fec_stats sample;
	bool sampled;
};

/**
 * struct omcid - the daemon
 * @cfg: the board profile
 * @omci: the protocol core
 * @swdl: the image store of a software download
 * @disabled: the disabled state that the platform stores
 * @fec: the FEC counters of the current sample
 * @ber: the bit error ratio behind signal fail and signal degrade
 * @pon: the client of the pon family
 * @rtnl: the route netlink socket
 * @ethtool: the client of the ethtool netlink family
 * @sysfs_net: the directory that holds the network devices, NULL for the
 *	       sysfs class directory
 * @omcc: the OMCI channel
 * @apply: the reconciler
 * @mcast: the multicast control function
 * @iphosts: the IP hosts that the network code polls
 * @poll: the timer of the periodic poll
 * @reboot_timer: the timer that reboots the system
 * @reboot_drain: the timer that waits for the empty queues before a reboot
 * @omcc_retry: the timer that tries to own the OMCI channel again
 * @session_retry: the timer that ends a kept OLT session, or that starts the
 *		   link again after the end
 * @omcc_retry_ms: the delay of the next try, 0 before the first
 * @frames: the ring of the last PDUs
 * @frame_next: the slot of @frames the next PDU takes
 * @started: the start time, in milliseconds of omcid_now()
 * @omcc_up_at: the time the OMCC last went up
 * @omcc_ups: the number of times the OMCC went up
 * @omcc_downs: the number of times the OMCC went down
 * @ploam_changes: the number of changes of the PLOAM state
 * @operational: O5 with the OMCI channel owned
 * @olt_heard: the OLT sent a PDU since the ONU became operational
 * @omcc_up: the OMCC is up: @operational, and ready as omcid_omcc_source()
 *	     tells
 * @omcc_open: the daemon owns the OMCI channel
 * @omcc_stats: the counters of the OMCI channel at the last poll
 * @omcc_stats_read: @omcc_stats holds a read
 * @reboot_pending: a reboot waits for the queues to drain
 * @mib_reset_seen: the OLT reset the MIB since the start
 * @session_ends: the OLT sessions omcid ended since the last clean stop, see
 *		  omcid_session_renew()
 * @session_kept: the OLT session is older than this start, and omcid did not
 *		  end it
 * @identity_refused: the kernel refused the last identity request
 * @session_waits: @session_retry is set to end the session
 * @veip_derived: the VEIP device follows the data interface of the PON
 *		  device
 */
struct omcid {
	struct omcid_config cfg;
	struct omci omci;
	struct omcid_swdl swdl;
	struct omcid_disabled disabled;
	struct omcid_fec fec;
	struct omcid_ber ber;
	struct omcid_pon pon;
	struct pon_nl rtnl;
	struct oa_ethtool ethtool;
	const char *sysfs_net;
	struct omcc omcc;
	struct apply apply;
	struct omcid_mcast mcast;
	struct network_iphosts iphosts;
	struct ob_timer *poll;
	struct ob_timer *reboot_timer;
	struct ob_timer *reboot_drain;
	struct ob_timer *omcc_retry;
	struct ob_timer *session_retry;
	unsigned int omcc_retry_ms;
	struct omcid_frame frames[OMCID_FRAME_RING];
	unsigned int frame_next;
	uint64_t started;
	uint64_t omcc_up_at;
	unsigned int omcc_ups;
	unsigned int omcc_downs;
	unsigned int ploam_changes;
	bool operational;
	bool olt_heard;
	bool omcc_up;
	bool omcc_open;
	struct pon_omci_stats omcc_stats;
	bool omcc_stats_read;
	bool reboot_pending;
	bool mib_reset_seen;
	unsigned int session_ends;
	bool session_kept;
	bool session_waits;
	bool identity_refused;
	bool veip_derived;
};

extern struct omcid omcid;

int omcid_start(struct omcid *onu, const char *package, unsigned int flags,
		int level);
void omcid_stop(struct omcid *onu);
uint64_t omcid_now(void);
enum omcc_source omcid_omcc_source(const struct omcid *onu);
void omcid_status_init(struct omcid *onu);
void omcid_status_event(struct omcid *onu, const char *name);
void omcid_hooks_register(struct omcid *onu);
void omcid_alarms_apply(struct omcid *onu, uint32_t alarms);
int omcid_identity_apply(struct omcid *onu);
int omcid_session_end(struct omcid *onu);
bool omcid_session_ploam(uint32_t ploam);
void omcid_session_renew(struct omcid *onu);
void omcid_session_retry(void *priv);
void omcid_session_record_clear(void);
void omcid_disabled_update(struct omcid *onu, uint32_t ploam);
void omcid_uni_link_set(struct omcid *onu, uint16_t instance, bool up,
			uint8_t config_ind);
void omcid_veip_poll(struct omcid *onu);
void omcid_omcc_errors_poll(struct omcid *onu);
const char *omcid_sysfs_net(const struct omcid *onu);
int omcid_netdev_attr_open(const struct omcid *onu, const char *dev,
			   const char *name);
int omcid_netdev_attr_read(const struct omcid *onu, const char *dev,
			   const char *name, char *value, size_t size);
int omcid_netdev_mac_read(const struct omcid *onu, const char *dev,
			  uint8_t *mac);
int omcid_pm_read(struct omci *omci, struct mib_inst *inst,
		  uint64_t *counters);
void omcid_pm_sample(struct omci *omci, bool begin);
void omcid_swdl_ops_set(struct omci_ops *ops);
void omcid_keys_ops_set(struct omci_ops *ops);
void omcid_swdl_init(struct omcid *onu);

#endif
