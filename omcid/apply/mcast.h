/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: the multicast control function
 *
 * Listens to the IGMP and MLD frames of the subscriber ports with a multicast
 * operations profile (ITU-T G.988 clauses 9.3.27 and 9.3.28), and lets the
 * worker open and close the downstream flows that the join table asks for.
 * The filters that do not depend on a join are in the plan of the reconciler.
 *
 * The frames come from a subscriber. The work of one turn of the event loop
 * has a limit, of which each port has an equal share, and what exceeds it
 * waits in the socket or is lost there. No filter is written in the event
 * loop.
 */
#ifndef OMCID_APPLY_MCAST_H
#define OMCID_APPLY_MCAST_H

#include <libomci-backend/backend.h>

#include "apply/mcast_worker.h"
#include "mcast/table.h"

#define MCAST_WORK_MAX		128
#define MCAST_REST_MS		10
#define MCAST_WORKER_RETRY_MS	1000
#define MCAST_WORKER_RETRY_MAX_MS	60000
#define MCAST_LISTENER_VEIP	OMCID_UNI_MAX
#define MCAST_START_RESPONSE_DS	10

struct omcid;

/**
 * enum mcast_tap_kind - what a tap of a subscriber port listens to
 * @MCAST_TAP_REPORTS: the frames of the subscribers
 * @MCAST_TAP_QUERIES: the frames to the subscribers
 * @MCAST_TAP_COUNT: the number of taps of a port
 */
enum mcast_tap_kind {
	MCAST_TAP_REPORTS,
	MCAST_TAP_QUERIES,
	MCAST_TAP_COUNT,
};

/**
 * struct mcast_tap - a socket that takes IGMP and MLD frames of a device
 * @onu: the daemon
 * @port: the index of the subscriber port in the join table
 * @kind: enum mcast_tap_kind
 * @device: the network device, empty while the port is not used
 * @ifindex: the device, 0 while the tap is closed
 * @fd: the socket
 * @watch: its entry in the event loop
 */
struct mcast_tap {
	struct omcid *onu;
	unsigned int port;
	uint8_t kind;
	char device[IFNAMSIZ];
	unsigned int ifindex;
	int fd;
	struct ob_fd *watch;
};

/**
 * struct mcast_listener - a subscriber port as the control function sees it
 * @query_due: whether a general query has to ask who listens
 * @work: the work left for this turn of the event loop
 * @tap: its sockets
 *
 * A UNI has both taps at its own device. The reports of the VEIP come from
 * the report device, and its queries go into the VEIP device.
 */
struct mcast_listener {
	bool query_due;
	unsigned int work;
	struct mcast_tap tap[MCAST_TAP_COUNT];
};

/**
 * struct mcast_installed - what the data path can have of a flow
 * @device: the network device of its filters
 * @dir: their direction, enum oa_dir
 * @n: the number of filters that can be there
 * @hash: the hash of the filters of the last job
 */
struct mcast_installed {
	char device[IFNAMSIZ];
	uint8_t dir;
	uint8_t n;
	uint32_t hash;
};

/**
 * struct omcid_mcast_stats - the counters of the control function
 * @frames: the frames taken from the taps
 * @malformed: the frames that are no valid report or query
 * @rests: the times a port used up its share of MCAST_WORK_MAX
 * @jobs: the jobs given to the worker
 * @job_errors: the jobs that failed
 * @worker_starts: the times the worker started
 */
struct omcid_mcast_stats {
	uint64_t frames;
	uint64_t malformed;
	uint64_t rests;
	uint64_t jobs;
	uint64_t job_errors;
	uint64_t worker_starts;
};

/**
 * struct omcid_mcast - the multicast control function
 * @table: the join table
 * @listener: the subscriber ports, with the index of the join table
 * @installed: what the data path can have of each flow
 * @worker: the entry of the worker in the event loop, NULL without a worker
 * @worker_fd: the socket of the worker
 * @worker_at: the time before which no worker is started
 * @worker_retry_ms: the delay before the next start
 * @jobs: the jobs that the worker has
 * @rest: the timer that ends a rest
 * @stats: the counters
 */
struct omcid_mcast {
	struct mcast_table table;
	struct mcast_listener listener[MCAST_PORT_MAX];
	struct mcast_installed installed[MCAST_FLOW_MAX];
	struct ob_fd *worker;
	int worker_fd;
	uint64_t worker_at;
	unsigned int worker_retry_ms;
	unsigned int jobs;
	struct ob_timer *rest;
	struct omcid_mcast_stats stats;
};

int mcast_init(struct omcid *onu);
void mcast_free(struct omcid *onu);
void mcast_sync(struct omcid *onu);
void mcast_settled(struct omcid *onu);
void mcast_poll(struct omcid *onu);
void mcast_uni_down(struct omcid *onu, unsigned int uni);
void mcast_filters_check(struct omcid *onu, const char *device,
			 const struct oa_tc_observed *tc);
bool mcast_filter_known(const struct omcid *onu, const char *device,
			const struct oa_filter_seen *seen);

#endif
