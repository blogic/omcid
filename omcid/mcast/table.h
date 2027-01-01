/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: the join table
 *
 * Which subscriber listens to which group, and the downstream flows that
 * this opens (ITU-T G.988 clauses 9.3.27 and 9.3.28). The caller gives the
 * records of the reports and the time; the table gives back the flows that
 * the data path has to open and to close. Nothing here touches the system.
 *
 * A flow stays in the table until the data path confirms that it is
 * closed. So the caller needs no queue: it asks for the next flow that
 * differs from the data path when it can take one.
 */
#ifndef OMCID_MCAST_TABLE_H
#define OMCID_MCAST_TABLE_H

#include <stdbool.h>
#include <stdint.h>

#include "mcast/frame.h"
#include "model/model.h"

#define MCAST_PORT_MAX		(OMCID_UNI_MAX + 1)
#define MCAST_MEMBER_MAX	256
#define MCAST_FLOW_MAX		256
#define MCAST_FLOW_NONE		-1
#define MCAST_RETRY_MS		5000

/**
 * enum mcast_verdict - what becomes of a group record
 * @MCAST_ACCEPTED: the access control list has the group
 * @MCAST_UNAUTHORISED: it does not
 * @MCAST_REFUSED: a limit of the port or of the table refuses the group
 */
enum mcast_verdict {
	MCAST_ACCEPTED,
	MCAST_UNAUTHORISED,
	MCAST_REFUSED,
};

/**
 * enum mcast_flow_state - a flow in the data path
 * @MCAST_FLOW_ABSENT: it is not there
 * @MCAST_FLOW_PRESENT: it is there
 * @MCAST_FLOW_UNKNOWN: it can be there
 */
enum mcast_flow_state {
	MCAST_FLOW_ABSENT,
	MCAST_FLOW_PRESENT,
	MCAST_FLOW_UNKNOWN,
};

/**
 * struct mcast_port - a subscriber port with an access control
 * @used: whether the port is one
 * @profile: its multicast operations profile, or NULL for a port that can
 *	     join every group
 * @package_vid: the VID (UNI) that a report must have, or
 *		 MCAST_VID_UNSPECIFIED
 * @max_groups: the number of groups it can join, 0 for no limit
 * @gem_port: the GEM port of its groups while @profile is NULL
 */
struct mcast_port {
	bool used;
	const struct model_mcast_profile *profile;
	uint16_t package_vid;
	uint16_t max_groups;
	uint16_t gem_port;
};

/**
 * struct mcast_flow - a downstream flow that joins opened
 * @port: the subscriber port
 * @family: enum mcast_family
 * @group: the group address
 * @source: the source address, all zero for any
 * @gem_port: the GEM port-ID
 * @vlan: the VLAN ID (ANI)
 * @members: the number of memberships that use it
 * @state: enum mcast_flow_state
 * @pending: whether the data path works on it
 * @retry_at: the time before which the data path is not asked again
 */
struct mcast_flow {
	uint8_t port;
	uint8_t family;
	uint8_t group[MCAST_IP_LEN];
	uint8_t source[MCAST_IP_LEN];
	uint16_t gem_port;
	uint16_t vlan;
	unsigned int members;
	uint8_t state;
	bool pending;
	uint64_t retry_at;
};

/**
 * struct mcast_member - a subscriber that listens to a group
 * @used: whether the entry is one
 * @port: the subscriber port
 * @family: enum mcast_family
 * @vid: the VLAN ID of its reports
 * @group: the group address
 * @source: the source address, all zero for any
 * @client: the address of the subscriber
 * @flow: the index of its flow
 * @counts: whether it is the one that counts for its group on the port
 * @expires: the time when it ends without another report
 */
struct mcast_member {
	bool used;
	uint8_t port;
	uint8_t family;
	uint16_t vid;
	uint8_t group[MCAST_IP_LEN];
	uint8_t source[MCAST_IP_LEN];
	uint8_t client[MCAST_IP_LEN];
	unsigned int flow;
	bool counts;
	uint64_t expires;
};

/**
 * struct mcast_stats - the counters of the join table
 * @joins: the accepted joins, repeated ones included
 * @unauthorised: the records of a group that is not in the list
 * @refused: the joins above a limit
 */
struct mcast_stats {
	uint64_t joins;
	uint64_t unauthorised;
	uint64_t refused;
};

/**
 * struct mcast_table - the join table
 * @port: the subscriber ports
 * @member: the memberships
 * @flow: the flows
 * @qrv: the robustness value of the last upstream query
 * @stats: the counters
 */
struct mcast_table {
	struct mcast_port port[MCAST_PORT_MAX];
	struct mcast_member member[MCAST_MEMBER_MAX];
	struct mcast_flow flow[MCAST_FLOW_MAX];
	uint8_t qrv;
	struct mcast_stats stats;
};

void mcast_table_init(struct mcast_table *table);
void mcast_table_ports_set(struct mcast_table *table,
			   const struct mcast_port *ports);
void mcast_table_port_clear(struct mcast_table *table, unsigned int port);
void mcast_table_query(struct mcast_table *table,
		       const struct mcast_frame *frame);
enum mcast_verdict mcast_table_record(struct mcast_table *table,
				      unsigned int port,
				      const struct mcast_frame *frame,
				      const struct mcast_record *record,
				      uint64_t now);
void mcast_table_expire(struct mcast_table *table, uint64_t now);
int mcast_flow_next(struct mcast_table *table, uint64_t now);
void mcast_flow_done(struct mcast_table *table, unsigned int index, bool open,
		     bool failed, uint64_t now);
void mcast_flow_lost(struct mcast_table *table, unsigned int index);
void mcast_flows_unknown(struct mcast_table *table);
bool mcast_flow_known(const struct mcast_table *table, unsigned int index);

#endif
