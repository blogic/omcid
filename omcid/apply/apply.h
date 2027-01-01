/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: reconciler
 *
 * The reconciler: the desired state against what the kernel holds, read
 * back through dumps. It keeps no record of what it applied, only of
 * what it created, so that a previous process's objects survive until the
 * OLT resets the MIB.
 */
#ifndef OMCID_APPLY_H
#define OMCID_APPLY_H

#include <stdbool.h>
#include <stdint.h>

#include <libomci-backend/backend.h>
#include <libpon/pon.h>

#include "apply/observe.h"
#include "apply/tcrules.h"
#include "model/model.h"

#define APPLY_DEBOUNCE_MS	50
#define APPLY_RETRY_MIN_MS	100
#define APPLY_RETRY_MAX_MS	5000
#define APPLY_RETRY_LOUD	3
#define APPLY_HASH_BASIS	2166136261u
#define APPLY_HASH_PRIME	16777619u
#define APPLY_AUDIT_MS		30000
#define APPLY_SETTLE_QUIET_MS	1000
#define APPLY_SETTLE_MAX_MS	30000
#define APPLY_CHANGE_MAX_MS	10000
#define APPLY_ERR_MAX		160
#define APPLY_LINKS_MINE_MAX	(MODEL_GEM_MAX + MODEL_MAPDEV_MAX)
#define APPLY_FILTERS_MINE_MAX	(TC_FILTER_MAX * (TC_DEVICE_MAX + 1))

struct omcid;

/**
 * struct observed - what the kernel holds, as the last dumps read it
 * @tconts: the T-CONTs
 * @gems: the GEM ports
 * @maps: the rules of the 802.1p mappers
 * @n_tconts: the number of entries of @tconts
 * @n_gems: the number of entries of @gems
 * @n_maps: the number of entries of @maps
 * @tc: the tc state of the data interface of the PON device
 * @links: the GEM and gem-mapper network devices and the subscriber ports
 */
struct observed {
	struct model_tcont tconts[MODEL_TCONT_MAX];
	struct model_gem gems[MODEL_GEM_MAX];
	struct pon_gem_map maps[MODEL_MAPPER_RULES_MAX];
	unsigned int n_tconts;
	unsigned int n_gems;
	unsigned int n_maps;
	struct oa_tc_observed tc;
	struct oa_links links;
};

/**
 * struct apply_stats - the counters of the reconciler
 * @commits: the runs while the OMCC was up
 * @creates: the T-CONTs, GEM ports and mapper rules created
 * @deletes: the T-CONTs, GEM ports and mapper rules deleted
 * @failures: the failed operations
 * @retries: the runs of the retry timer
 * @audits: the audits
 * @mismatches: the mismatches of all audits
 * @held: the runs held while the ONU was not operational or the OLT changed
 *	  the MIB
 * @tc_replaces: the qdiscs and filters installed
 * @tc_deletes: the qdiscs and filters removed
 * @link_creates: the GEM and gem-mapper network devices created
 * @link_deletes: the GEM and gem-mapper network devices deleted
 * @settles: the settles, see apply_arm() and apply_activity()
 * @offload_block_failures: the refused requests of the offload block
 */
struct apply_stats {
	uint64_t commits;
	uint64_t creates;
	uint64_t deletes;
	uint64_t failures;
	uint64_t retries;
	uint64_t audits;
	uint64_t mismatches;
	uint64_t held;
	uint64_t tc_replaces;
	uint64_t tc_deletes;
	uint64_t link_creates;
	uint64_t link_deletes;
	uint64_t settles;
	uint64_t offload_block_failures;
};

/**
 * struct apply_filter - a filter this process installed
 * @ifindex: the network device of the filter
 * @seen: the position of the filter
 */
struct apply_filter {
	unsigned int ifindex;
	struct oa_filter_seen seen;
};

/**
 * struct apply_limits - what the reconciler leaves out, as last reported
 * @gems: the GEM ports the model left out
 * @gem_settings: the GEM ports whose settings another one with the same
 *		  Port-ID overrides
 * @devices: the network devices that got no filters
 * @links: the network devices the link dump left out
 * @maps: the steering rules the model left out
 * @filters: the filters of the data interface over the limit
 * @rules: the VLAN rules no filter can express
 * @scheds: the schedulers the hardware cannot serve as configured
 * @colors: the priority queues with a color marking
 * @bridges: the bridge configurations the model cannot build
 * @tconts: the T-CONTs at an index of MODEL_TCONT_MAX or above
 * @mac_filters: the MAC filter table rows and filtered pre-assign groups
 *		 of the bridge ports that are not applied
 * @rates: the rate limits of the dot1 rate limiters that are not applied
 * @mcast: the multicast features of the bridges that are not applied,
 *	   one per bit of enum mcast_unsupported
 */
struct apply_limits {
	unsigned int gems;
	unsigned int gem_settings;
	unsigned int devices;
	unsigned int links;
	unsigned int maps;
	unsigned int filters;
	unsigned int rules;
	unsigned int scheds;
	unsigned int colors;
	unsigned int bridges;
	unsigned int tconts;
	unsigned int mac_filters;
	unsigned int rates;
	unsigned int mcast;
};

/**
 * struct apply - the reconciler
 * @run: the timer of a scheduled run
 * @retry: the timer of a retry after a failed run
 * @audit: the timer of the periodic audit
 * @quiet_timer: the timer that ends the wait for the OLT once it is quiet
 * @cap_timer: the timer that ends the wait for the OLT at the latest
 * @desired: the desired state the model built from the MIB
 * @observed: what the kernel holds
 * @filters: the desired filters of the data interface
 * @plan: the desired filters of the subscriber ports and GEM network
 *	  devices
 * @port_tc: the tc state of one port, read for the port at hand
 * @links_mine: the GEM network devices this process created
 * @n_links_mine: the number of entries of @links_mine
 * @tcont_mine: the T-CONT indexes this process set
 * @tcont_set_now: the T-CONT indexes the current run set
 * @sched_mine: the T-CONT indexes with a scheduler this process
 *		installed
 * @gem_mine: the GEM ports this process created
 * @n_gem_mine: the number of entries of @gem_mine
 * @map_mine: the mapper rules this process created
 * @n_map_mine: the number of entries of @map_mine
 * @filter_mine: the filters this process installed, allocated as they
 *		 come, up to APPLY_FILTERS_MINE_MAX entries
 * @n_filter_mine: the number of entries of @filter_mine
 * @filter_mine_size: the number of entries @filter_mine has room for
 * @stats: the counters
 * @limits: what the reconciler leaves out, as last reported
 * @retry_ms: the delay of the next retry, 0 after a run without failure
 * @last_mismatches: the mismatches of the last audit
 * @last_repairable: the mismatches of the last audit that a run can repair
 * @scheds_software: the schedulers in place that the hardware does not run,
 *		     as last counted
 * @run_hash: the FNV-1a hash of the failures of the current run
 * @last_run_hash: @run_hash of the previous run
 * @repeats: the runs in a row with the same failures at the longest delay
 * @quiet: the failures go to the log at debug level
 * @armed: the MIB reset allowed deletes of objects this process did not
 *	   create
 * @settling: the reconciler waits for the OLT to provision after a MIB
 *	      reset, or after its first write since the start
 * @provisioning: the OLT changed the MIB and is not quiet yet
 * @pending: a run is scheduled
 * @offload_blocked: the kernel took the offload block of this process
 * @offload_block_failed: the last request of the offload block was refused
 * @closed: no provisioning of the OLT ended since the start
 * @close_failed: the drop filters of @closed are not in place
 * @traffic_dropped: every drop filter of a lock or of @closed is in place
 * @last_error: the text of the last failure
 */
struct apply {
	struct ob_timer *run;
	struct ob_timer *retry;
	struct ob_timer *audit;
	struct ob_timer *quiet_timer;
	struct ob_timer *cap_timer;
	struct desired desired;
	struct observed observed;
	struct tc_filters filters;
	struct tc_plan plan;
	struct oa_tc_observed port_tc;
	char links_mine[APPLY_LINKS_MINE_MAX][IFNAMSIZ];
	unsigned int n_links_mine;
	bool tcont_mine[MODEL_TCONT_MAX];
	bool tcont_set_now[MODEL_TCONT_MAX];
	bool sched_mine[MODEL_TCONT_MAX];
	uint32_t gem_mine[MODEL_GEM_MAX];
	unsigned int n_gem_mine;
	struct pon_gem_map map_mine[MODEL_MAPPER_RULES_MAX];
	unsigned int n_map_mine;
	struct apply_filter *filter_mine;
	unsigned int n_filter_mine;
	unsigned int filter_mine_size;
	struct apply_stats stats;
	struct apply_limits limits;
	unsigned int retry_ms;
	unsigned int last_mismatches;
	unsigned int last_repairable;
	unsigned int scheds_software;
	uint32_t run_hash;
	uint32_t last_run_hash;
	unsigned int repeats;
	bool quiet;
	bool armed;
	bool settling;
	bool provisioning;
	bool pending;
	bool offload_blocked;
	bool offload_block_failed;
	bool closed;
	bool close_failed;
	bool traffic_dropped;
	char last_error[APPLY_ERR_MAX];
};

int apply_init(struct omcid *onu);
void apply_done(struct omcid *onu);
void apply_schedule(struct omcid *onu);
void apply_close(struct omcid *onu);
void apply_resume(struct omcid *onu);
void apply_desired_build(struct omcid *onu);
void apply_arm(struct omcid *onu);
void apply_activity(struct omcid *onu, bool mib_changed);
int apply_run(struct omcid *onu);
int apply_audit(struct omcid *onu);
void apply_scheds_check(struct omcid *onu);

#endif
