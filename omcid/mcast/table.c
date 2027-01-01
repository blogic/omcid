// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <string.h>

#include "mcast/table.h"

#define MS_PER_CS	10

static const uint8_t ip_any[MCAST_IP_LEN];

static bool ip_same(const uint8_t *one, const uint8_t *other)
{
	return !memcmp(one, other, MCAST_IP_LEN);
}

static bool group_valid(uint8_t family, const uint8_t *group)
{
	return family == MCAST_FAMILY_IPV4 ? group[0] >> 4 == 0xe :
					     group[0] == 0xff;
}

static bool group_link_local(uint8_t family, const uint8_t *group)
{
	if (family == MCAST_FAMILY_IPV4)
		return group[0] == 224 && !group[1] && !group[2];
	return group[1] == 0x02;
}

/**
 * mcast_table_init - make an empty join table
 * @table: the table
 */
void mcast_table_init(struct mcast_table *table)
{
	memset(table, 0, sizeof(*table));
	table->qrv = MCAST_ROBUSTNESS_DEFAULT;
}

static unsigned int port_robustness(const struct mcast_table *table,
				    const struct mcast_port *port)
{
	return port->profile && port->profile->robustness ?
	       port->profile->robustness : table->qrv;
}

static uint64_t port_age(const struct mcast_table *table,
			 const struct mcast_port *port)
{
	uint64_t interval = MCAST_QUERY_INTERVAL_DEFAULT * MCAST_CS_PER_S;
	uint64_t response = MCAST_QUERY_RESPONSE_DEFAULT * MCAST_CS_PER_DS;

	if (port->profile) {
		interval = port->profile->timers.query_interval;
		response = port->profile->timers.query_response_interval;
	}
	return (port_robustness(table, port) * interval + response) * MS_PER_CS;
}

static uint64_t port_leave_age(const struct mcast_table *table,
			       const struct mcast_port *port)
{
	uint64_t interval = MCAST_LAST_MEMBER_DEFAULT * MCAST_CS_PER_DS;

	if (port->profile && port->profile->immediate_leave)
		return 0;
	if (port->profile)
		interval = port->profile->timers.last_member_interval;
	return port_robustness(table, port) * interval * MS_PER_CS;
}

static bool flow_free(const struct mcast_flow *flow)
{
	return !flow->members && !flow->pending &&
	       flow->state == MCAST_FLOW_ABSENT;
}

static bool member_group(const struct mcast_member *member,
			 const struct mcast_member *key)
{
	return member->used && member->port == key->port &&
	       member->family == key->family &&
	       ip_same(member->group, key->group);
}

static void member_end(struct mcast_table *table, struct mcast_member *member)
{
	unsigned int i;

	member->used = false;
	table->flow[member->flow].members--;
	for (i = 0; member->counts && i < MCAST_MEMBER_MAX; i++) {
		if (!member_group(&table->member[i], member))
			continue;
		table->member[i].counts = true;
		return;
	}
}

static bool range_has(const struct acl_range *range, uint8_t family,
		      const uint8_t *group, const uint8_t *source)
{
	bool ipv6 = range->lead[0];
	unsigned int lead = ipv6 ? sizeof(range->lead) : 0;
	size_t len = mcast_ip_len(family);
	uint32_t low = omci_get_u32(group + lead);

	if (ipv6 != (family == MCAST_FAMILY_IPV6) ||
	    memcmp(range->lead, group, lead) || low < range->first ||
	    low > range->last)
		return false;
	return range->source_any || ip_same(source, ip_any) ||
	       !memcmp(range->source + sizeof(range->source) - len, source,
		       len);
}

static bool flow_authorise(const struct mcast_port *port, uint8_t family,
			   const uint8_t *group, const uint8_t *source,
			   struct mcast_flow *flow)
{
	const struct model_mcast_acl *acl;
	size_t len = mcast_ip_len(family);
	unsigned int i;

	memset(flow, 0, sizeof(*flow));
	flow->family = family;
	memcpy(flow->group, group, sizeof(flow->group));
	memcpy(flow->source, source, sizeof(flow->source));
	flow->gem_port = port->gem_port;
	flow->vlan = ACL_VLAN_ANY;
	if (!port->profile)
		return true;
	acl = &port->profile->dynamic_acl;
	for (i = 0; i < acl->n; i++) {
		const struct acl_range *range = &acl->ranges[i];

		if (!range_has(range, family, group, source))
			continue;
		flow->gem_port = range->gem_port;
		flow->vlan = range->vlan;
		if (!range->source_any)
			memcpy(flow->source, range->source +
			       sizeof(range->source) - len, len);
		return true;
	}
	return false;
}

static int flow_get(struct mcast_table *table, const struct mcast_flow *key)
{
	int i, found = MCAST_FLOW_NONE;

	for (i = 0; i < MCAST_FLOW_MAX; i++) {
		const struct mcast_flow *flow = &table->flow[i];

		if (flow_free(flow)) {
			if (found < 0)
				found = i;
			continue;
		}
		if (flow->port == key->port && flow->family == key->family &&
		    flow->gem_port == key->gem_port &&
		    flow->vlan == key->vlan &&
		    ip_same(flow->group, key->group) &&
		    ip_same(flow->source, key->source))
			return i;
	}
	if (found >= 0)
		table->flow[found] = *key;
	return found;
}

static struct mcast_member *member_find(struct mcast_table *table,
					const struct mcast_member *key)
{
	unsigned int i;

	for (i = 0; i < MCAST_MEMBER_MAX; i++) {
		struct mcast_member *member = &table->member[i];

		if (member->used && member->port == key->port &&
		    member->vid == key->vid && member->family == key->family &&
		    ip_same(member->group, key->group) &&
		    ip_same(member->source, key->source) &&
		    ip_same(member->client, key->client))
			return member;
	}
	return NULL;
}

static struct mcast_member *member_new(struct mcast_table *table,
				       const struct mcast_member *key)
{
	const struct mcast_port *port = &table->port[key->port];
	unsigned int ports = 0, members = 0, groups = 0, i;
	struct mcast_member *room = NULL;
	bool joined = false;

	for (i = 0; i < MCAST_PORT_MAX; i++)
		ports += table->port[i].used;
	for (i = 0; i < MCAST_MEMBER_MAX; i++) {
		struct mcast_member *member = &table->member[i];

		if (!member->used) {
			room = room ? room : member;
			continue;
		}
		if (member->port != key->port)
			continue;
		members++;
		groups += member->counts;
		joined |= member_group(member, key);
	}
	if (members >= MCAST_MEMBER_MAX / ports ||
	    (port->max_groups && !joined && groups >= port->max_groups))
		return NULL;
	if (room)
		room->counts = !joined;
	return room;
}

static enum mcast_verdict member_join(struct mcast_table *table,
				      const struct mcast_member *key,
				      uint64_t now)
{
	const struct mcast_port *port = &table->port[key->port];
	struct mcast_member *member = member_find(table, key);
	struct mcast_flow flow;
	bool counts;
	int index;

	if (member) {
		member->expires = now + port_age(table, port);
		table->stats.joins++;
		return MCAST_ACCEPTED;
	}
	if (!flow_authorise(port, key->family, key->group, key->source, &flow))
		return MCAST_UNAUTHORISED;
	flow.port = key->port;
	member = member_new(table, key);
	index = member ? flow_get(table, &flow) : MCAST_FLOW_NONE;
	if (index < 0) {
		table->stats.refused++;
		return MCAST_REFUSED;
	}
	counts = member->counts;
	*member = *key;
	member->counts = counts;
	member->used = true;
	member->flow = index;
	member->expires = now + port_age(table, port);
	table->flow[index].members++;
	table->stats.joins++;
	return MCAST_ACCEPTED;
}

static bool source_listed(const struct mcast_record *record, uint8_t family,
			  const uint8_t *source)
{
	size_t len = mcast_ip_len(family);
	unsigned int i;

	for (i = 0; i < record->n_sources && i < MCAST_SOURCES_MAX; i++)
		if (!memcmp(record->sources + i * len, source, len))
			return true;
	return false;
}

static bool record_ends(const struct mcast_record *record,
			const struct mcast_member *member)
{
	bool any = ip_same(member->source, ip_any);

	switch (record->type) {
	case MCAST_RECORD_IS_IN:
	case MCAST_RECORD_TO_IN:
		return any || !source_listed(record, member->family,
					     member->source);
	case MCAST_RECORD_IS_EX:
	case MCAST_RECORD_TO_EX:
		return !any;
	case MCAST_RECORD_BLOCK:
		return !any && source_listed(record, member->family,
					     member->source);
	default:
		return false;
	}
}

static void record_leave(struct mcast_table *table,
			 const struct mcast_member *key,
			 const struct mcast_record *record, uint64_t now)
{
	uint64_t age = port_leave_age(table, &table->port[key->port]);
	unsigned int i;

	for (i = 0; i < MCAST_MEMBER_MAX; i++) {
		struct mcast_member *member = &table->member[i];

		if (!member->used || member->port != key->port ||
		    member->vid != key->vid || member->family != key->family ||
		    !ip_same(member->group, key->group) ||
		    !ip_same(member->client, key->client) ||
		    !record_ends(record, member))
			continue;
		if (!age)
			member_end(table, member);
		else if (member->expires > now + age)
			member->expires = now + age;
	}
}

static enum mcast_verdict record_join(struct mcast_table *table,
				      struct mcast_member *key,
				      const struct mcast_record *record,
				      uint64_t now)
{
	enum mcast_verdict verdict = MCAST_UNAUTHORISED, one;
	size_t len = mcast_ip_len(key->family);
	bool accepted = false;
	unsigned int i;

	if (record->type == MCAST_RECORD_IS_EX ||
	    record->type == MCAST_RECORD_TO_EX)
		return member_join(table, key, now);
	for (i = 0; i < record->n_sources && i < MCAST_SOURCES_MAX; i++) {
		memcpy(key->source, record->sources + i * len, len);
		if (ip_same(key->source, ip_any))
			continue;
		one = member_join(table, key, now);
		accepted |= one == MCAST_ACCEPTED;
		verdict = one;
	}
	return accepted ? MCAST_ACCEPTED : verdict;
}

static bool vid_admitted(const struct mcast_port *port, uint16_t vid)
{
	if (port->package_vid == MCAST_VID_UNSPECIFIED)
		return true;
	if (port->package_vid == MCAST_VID_TAGGED)
		return vid != MCAST_VID_UNTAGGED;
	return port->package_vid == vid;
}

/**
 * mcast_table_record - apply a group record of a report
 * @table: the table
 * @index: the subscriber port
 * @frame: the report
 * @record: the record
 * @now: the time in milliseconds
 *
 * A link-local group needs no membership. A record that gives groups up
 * takes the verdict of its group.
 *
 * Return: the verdict.
 */
enum mcast_verdict mcast_table_record(struct mcast_table *table,
				      unsigned int index,
				      const struct mcast_frame *frame,
				      const struct mcast_record *record,
				      uint64_t now)
{
	struct mcast_member key = { .port = index, .family = frame->family,
				    .vid = frame->vid };
	const struct mcast_port *port = &table->port[index];
	enum mcast_verdict verdict = MCAST_UNAUTHORISED;
	struct mcast_flow flow;

	if (!port->used || record->type < MCAST_RECORD_IS_IN ||
	    record->type > MCAST_RECORD_BLOCK ||
	    !group_valid(frame->family, record->group))
		return MCAST_REFUSED;
	if (group_link_local(frame->family, record->group))
		return MCAST_ACCEPTED;
	memcpy(key.group, record->group, sizeof(key.group));
	memcpy(key.client, frame->client, sizeof(key.client));
	if (vid_admitted(port, frame->vid)) {
		record_leave(table, &key, record, now);
		if (record->type == MCAST_RECORD_BLOCK || !(record->n_sources ||
		     record->type == MCAST_RECORD_IS_EX ||
		     record->type == MCAST_RECORD_TO_EX))
			verdict = flow_authorise(port, frame->family,
						 key.group, ip_any, &flow) ?
				  MCAST_ACCEPTED : MCAST_UNAUTHORISED;
		else
			verdict = record_join(table, &key, record, now);
	}
	if (verdict == MCAST_UNAUTHORISED)
		table->stats.unauthorised++;
	return verdict;
}

/**
 * mcast_table_query - take the robustness value of an upstream query
 * @table: the table
 * @frame: the query
 */
void mcast_table_query(struct mcast_table *table,
		       const struct mcast_frame *frame)
{
	if (frame->kind == MCAST_KIND_QUERY && frame->qrv)
		table->qrv = frame->qrv;
}

/**
 * mcast_table_port_clear - end every membership of a port
 * @table: the table
 * @port: the port
 */
void mcast_table_port_clear(struct mcast_table *table, unsigned int port)
{
	unsigned int i;

	for (i = 0; i < MCAST_MEMBER_MAX; i++)
		if (table->member[i].used && table->member[i].port == port)
			member_end(table, &table->member[i]);
}

static bool member_judge(struct mcast_table *table, struct mcast_member *member)
{
	const struct mcast_port *port = &table->port[member->port];
	struct mcast_flow flow;
	int index;

	if (!port->used || !vid_admitted(port, member->vid) ||
	    !flow_authorise(port, member->family, member->group,
			    member->source, &flow))
		return false;
	flow.port = member->port;
	index = flow_get(table, &flow);
	if (index < 0)
		return false;
	table->flow[index].members++;
	table->flow[member->flow].members--;
	member->flow = index;
	return true;
}

/**
 * mcast_table_ports_set - give the ports new settings
 * @table: the table
 * @ports: MCAST_PORT_MAX ports
 *
 * Every membership is judged again. One that the new settings do not
 * authorise ends.
 */
void mcast_table_ports_set(struct mcast_table *table,
			   const struct mcast_port *ports)
{
	unsigned int i;

	memcpy(table->port, ports, sizeof(table->port));
	for (i = 0; i < MCAST_MEMBER_MAX; i++)
		if (table->member[i].used &&
		    !member_judge(table, &table->member[i]))
			member_end(table, &table->member[i]);
}

/**
 * mcast_table_expire - end the memberships without a report in time
 * @table: the table
 * @now: the time in milliseconds
 */
void mcast_table_expire(struct mcast_table *table, uint64_t now)
{
	unsigned int i;

	for (i = 0; i < MCAST_MEMBER_MAX; i++)
		if (table->member[i].used && table->member[i].expires <= now)
			member_end(table, &table->member[i]);
}

/**
 * mcast_flow_next - a flow that the data path has to open or to close
 * @table: the table
 * @now: the time in milliseconds
 *
 * The flow is pending until mcast_flow_done(). It has to be open while it
 * has members.
 *
 * Return: the index of the flow, or MCAST_FLOW_NONE.
 */
int mcast_flow_next(struct mcast_table *table, uint64_t now)
{
	int i;

	for (i = 0; i < MCAST_FLOW_MAX; i++) {
		struct mcast_flow *flow = &table->flow[i];

		if (flow->pending || flow->retry_at > now ||
		    flow->state == (flow->members ? MCAST_FLOW_PRESENT :
						    MCAST_FLOW_ABSENT))
			continue;
		flow->pending = true;
		return i;
	}
	return MCAST_FLOW_NONE;
}

/**
 * mcast_flow_done - the data path is done with a flow
 * @table: the table
 * @index: the flow
 * @open: whether it had to open the flow
 * @failed: whether it could not; the flow is tried again after
 *	    MCAST_RETRY_MS
 * @now: the time in milliseconds
 */
void mcast_flow_done(struct mcast_table *table, unsigned int index, bool open,
		     bool failed, uint64_t now)
{
	struct mcast_flow *flow = &table->flow[index];

	flow->pending = false;
	flow->retry_at = failed ? now + MCAST_RETRY_MS : 0;
	if (failed)
		flow->state = MCAST_FLOW_UNKNOWN;
	else
		flow->state = open ? MCAST_FLOW_PRESENT : MCAST_FLOW_ABSENT;
}

/**
 * mcast_flow_lost - the data path has another state of a flow
 * @table: the table
 * @index: the flow
 *
 * The flow is opened or closed again. One that the data path works on stays
 * as it is.
 */
void mcast_flow_lost(struct mcast_table *table, unsigned int index)
{
	struct mcast_flow *flow = &table->flow[index];

	if (flow->pending || flow_free(flow))
		return;
	flow->retry_at = 0;
	flow->state = MCAST_FLOW_UNKNOWN;
}

/**
 * mcast_flows_unknown - the data path lost track of the flows
 * @table: the table
 *
 * Every flow that is or was in the data path is opened or closed again.
 */
void mcast_flows_unknown(struct mcast_table *table)
{
	unsigned int i;

	for (i = 0; i < MCAST_FLOW_MAX; i++) {
		if (table->flow[i].pending)
			table->flow[i].state = MCAST_FLOW_UNKNOWN;
		table->flow[i].pending = false;
		mcast_flow_lost(table, i);
	}
}

/**
 * mcast_flow_known - whether the data path can have a flow
 * @table: the table
 * @index: the flow
 *
 * Return: true when the table waits for it or has it.
 */
bool mcast_flow_known(const struct mcast_table *table, unsigned int index)
{
	return index < MCAST_FLOW_MAX && !flow_free(&table->flow[index]);
}
