// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <libubox/utils.h>

#include "log.h"
#include "omcid.h"

static struct ob_msg *msg;

static const char * const gem_state_names[] = {
	"live", "no-tcont", "unsupported-key-ring", "unsupported-tcont",
	"joined"
};

static const char * const omcc_source_names[] = {
	[OMCC_SOURCE_KERNEL] = "kernel",
	[OMCC_SOURCE_PDU] = "first-pdu",
	[OMCC_SOURCE_PLOAM] = "ploam",
};

static const char * const ber_source_names[] = {
	[BER_SOURCE_NONE] = "none",
	[BER_SOURCE_FEC] = "fec",
	[BER_SOURCE_GTC] = "gtc",
};

static const char * const control_names[] = {
	"pass", "drop", "continue", "goto"
};

static const char * const vlan_op_names[] = {
	"pop", "push", "modify"
};

static const char * const port_kind_names[] = {
	"uni", "veip", "gem", "mapper", "multicast", "iphost", "unknown"
};

static const char * const mcast_unsupported_names[] = {
	"dynamic_acl", "static_acl", "bandwidth",
	"service_packages", "preview", "ds_uni_vid", "profiles",
	"querier_ip", "veip", "gem_ports",
};

static struct desired model_des;
static struct tc_filters model_filters;
static struct tc_plan model_plan;

/**
 * name_of - the name of a value from a table
 * @names: the table
 * @count: the number of entries of @names
 * @value: the value
 *
 * Return: the name, or "?" for a value the table does not name.
 */
static const char *name_of(const char * const *names, size_t count,
			   uint32_t value)
{
	return value < count && names[value] ? names[value] : "?";
}

/**
 * hex_string - print bytes as hex digits
 * @out: the text
 * @max: the size of @out
 * @data: the bytes
 * @len: the number of bytes
 *
 * The text ends with the last byte that fits in @max.
 */
static void hex_string(char *out, size_t max, const uint8_t *data, size_t len)
{
	size_t i;

	for (i = 0; i < len && i * 2 + 2 < max; i++)
		snprintf(out + i * 2, 3, "%02x", data[i]);
	out[i * 2] = '\0';
}

static void rejects_add(const struct omci *omci)
{
	unsigned int i;
	void *list;

	list = ob_msg_array_open(msg, "rejects");
	for (i = 0; i < omci->n_rejects; i++) {
		const struct omci_reject *reject = &omci->rejects[i];
		const struct me_class *cls = me_class_find(reject->class_id);
		void *table = ob_msg_table_open(msg, NULL);

		ob_msg_string(msg, "message_type", omci_mt_name(reject->mt));
		ob_msg_u32(msg, "class", reject->class_id);
		ob_msg_string(msg, "name", cls ? cls->name : "unknown class");
		ob_msg_u32(msg, "count", reject->count);
		ob_msg_string(msg, "last_result",
			      omci_result_name(reject->result));
		ob_msg_u32(msg, "last_instance", reject->instance);
		ob_msg_u32(msg, "last_failed_mask", reject->failed);
		ob_msg_table_close(msg, table);
	}
	ob_msg_array_close(msg, list);
	ob_msg_u8(msg, "rejects_full", omci->rejects_full);
}

static void joins_add(struct omcid *onu)
{
	const struct mcast_table *mcast = &onu->mcast.table;
	char text[INET6_ADDRSTRLEN];
	void *list, *table;
	unsigned int i;

	list = ob_msg_array_open(msg, "joins");
	for (i = 0; i < ARRAY_SIZE(mcast->flow); i++) {
		const struct mcast_flow *flow = &mcast->flow[i];
		int af = flow->family == MCAST_FAMILY_IPV4 ? AF_INET : AF_INET6;

		if (!flow->members)
			continue;
		table = ob_msg_table_open(msg, NULL);
		ob_msg_string(msg, "device",
			      flow->port == MCAST_LISTENER_VEIP ?
			      onu->apply.desired.veip_device :
			      onu->cfg.uni[flow->port].device);
		ob_msg_string(msg, "group",
			      inet_ntop(af, flow->group, text, sizeof(text)));
		ob_msg_string(msg, "source",
			      inet_ntop(af, flow->source, text, sizeof(text)));
		ob_msg_u32(msg, "gem", flow->gem_port);
		ob_msg_u32(msg, "vlan", flow->vlan);
		ob_msg_u32(msg, "members", flow->members);
		ob_msg_u8(msg, "open", flow->state == MCAST_FLOW_PRESENT);
		ob_msg_table_close(msg, table);
	}
	ob_msg_array_close(msg, list);
}

static void mcast_status_add(struct omcid *onu)
{
	const struct omcid_mcast *mcast = &onu->mcast;
	void *table = ob_msg_table_open(msg, "mcast");

	ob_msg_u8(msg, "worker", !!mcast->worker);
	ob_msg_u64(msg, "worker_starts", mcast->stats.worker_starts);
	ob_msg_u32(msg, "jobs_pending", mcast->jobs);
	ob_msg_u64(msg, "jobs", mcast->stats.jobs);
	ob_msg_u64(msg, "job_errors", mcast->stats.job_errors);
	ob_msg_u64(msg, "frames", mcast->stats.frames);
	ob_msg_u64(msg, "malformed", mcast->stats.malformed);
	ob_msg_u64(msg, "rests", mcast->stats.rests);
	ob_msg_u64(msg, "accepted", mcast->table.stats.joins);
	ob_msg_u64(msg, "unauthorised", mcast->table.stats.unauthorised);
	ob_msg_u64(msg, "refused", mcast->table.stats.refused);
	joins_add(onu);
	ob_msg_table_close(msg, table);
}

/**
 * stats_add - the counters of the core, the channel, libpon and the
 * reconciler
 * @onu: the daemon
 */
static void stats_add(struct omcid *onu)
{
	struct omci_stats *stats = &onu->omci.stats;
	void *table;

	table = ob_msg_table_open(msg, "omci");
	ob_msg_u64(msg, "rx", stats->rx);
	ob_msg_u64(msg, "rx_baseline", stats->rx_baseline);
	ob_msg_u64(msg, "rx_extended", stats->rx_extended);
	ob_msg_u64(msg, "rx_bad", stats->rx_bad);
	ob_msg_u64(msg, "rx_omcc_down", stats->rx_omcc_down);
	ob_msg_u64(msg, "rx_unacknowledged", stats->rx_unacknowledged);
	ob_msg_u64(msg, "tx", stats->tx);
	ob_msg_u64(msg, "duplicates", stats->duplicates);
	ob_msg_u64(msg, "unsupported", stats->unsupported);
	ob_msg_u64(msg, "unknown_class", stats->unknown_class);
	ob_msg_u64(msg, "unknown_instance", stats->unknown_instance);
	ob_msg_u64(msg, "failures", stats->failures);
	ob_msg_u64(msg, "alarms", stats->alarms);
	ob_msg_u64(msg, "avcs", stats->avcs);
	ob_msg_u64(msg, "test_results", stats->test_results);
	ob_msg_u64(msg, "notify_dropped", stats->notify_dropped);
	ob_msg_u64(msg, "mib_resets", stats->mib_resets);
	ob_msg_u64(msg, "mib_uploads", stats->mib_uploads);
	rejects_add(&onu->omci);
	ob_msg_table_close(msg, table);

	table = ob_msg_table_open(msg, "omcc");
	ob_msg_u32(msg, "dev_id", onu->omcc.dev_id);
	ob_msg_u64(msg, "rx", onu->omcc.stats.rx);
	ob_msg_u64(msg, "rx_short", onu->omcc.stats.rx_short);
	ob_msg_u64(msg, "tx", onu->omcc.stats.tx);
	ob_msg_u64(msg, "tx_queued", onu->omcc.stats.tx_queued);
	ob_msg_u64(msg, "tx_failed", onu->omcc.stats.tx_failed);
	ob_msg_u64(msg, "tx_refused", onu->omcc.stats.tx_refused);
	ob_msg_u64(msg, "tx_full", onu->omcc.stats.tx_full);
	ob_msg_u64(msg, "paused", onu->omcc.stats.paused);
	ob_msg_u64(msg, "parked", onu->omcc.stats.parked);
	ob_msg_u32(msg, "pending", omcc_pending(&onu->omcc));
	ob_msg_table_close(msg, table);

	table = ob_msg_table_open(msg, "pon");
	ob_msg_u64(msg, "requests", onu->pon.lib.cmd.requests);
	ob_msg_u64(msg, "refusals", onu->pon.lib.cmd.refusals);
	ob_msg_u64(msg, "notifications", onu->pon.lib.notifications);
	ob_msg_u64(msg, "resyncs", onu->pon.resyncs);
	if (onu->pon.lib.cmd.err_msg[0])
		ob_msg_string(msg, "last_error", onu->pon.lib.cmd.err_msg);
	ob_msg_table_close(msg, table);

	table = ob_msg_table_open(msg, "bit_errors");
	ob_msg_string(msg, "source", ber_source_names[onu->ber.source]);
	ob_msg_u64(msg, "intervals", onu->ber.intervals);
	ob_msg_u64(msg, "errors", onu->ber.interval.errors);
	ob_msg_u64(msg, "bits", onu->ber.interval.bits);
	ob_msg_table_close(msg, table);

	table = ob_msg_table_open(msg, "rtnl");
	ob_msg_u64(msg, "requests", onu->rtnl.requests);
	ob_msg_u64(msg, "refusals", onu->rtnl.refusals);
	if (onu->rtnl.err_msg[0])
		ob_msg_string(msg, "last_error", onu->rtnl.err_msg);
	ob_msg_table_close(msg, table);

	table = ob_msg_table_open(msg, "apply");
	ob_msg_u8(msg, "armed", onu->apply.armed);
	ob_msg_u8(msg, "settling", onu->apply.settling);
	ob_msg_u8(msg, "closed", onu->apply.closed);
	ob_msg_u8(msg, "close_failed", onu->apply.close_failed);
	if (onu->apply.closed)
		ob_msg_string(msg, "closed_reason",
			      onu->session_waits ? "session-retry" :
			      "provisioning");
	ob_msg_u8(msg, "traffic_dropped", onu->apply.traffic_dropped);
	ob_msg_u64(msg, "commits", onu->apply.stats.commits);
	ob_msg_u64(msg, "creates", onu->apply.stats.creates);
	ob_msg_u64(msg, "deletes", onu->apply.stats.deletes);
	ob_msg_u64(msg, "failures", onu->apply.stats.failures);
	ob_msg_u64(msg, "retries", onu->apply.stats.retries);
	ob_msg_u64(msg, "held", onu->apply.stats.held);
	ob_msg_u64(msg, "tc_replaces", onu->apply.stats.tc_replaces);
	ob_msg_u64(msg, "tc_deletes", onu->apply.stats.tc_deletes);
	ob_msg_u64(msg, "link_creates", onu->apply.stats.link_creates);
	ob_msg_u64(msg, "link_deletes", onu->apply.stats.link_deletes);
	ob_msg_u64(msg, "settles", onu->apply.stats.settles);
	ob_msg_u64(msg, "audits", onu->apply.stats.audits);
	ob_msg_u32(msg, "mismatches", onu->apply.last_mismatches);
	ob_msg_u32(msg, "schedulers_software", onu->apply.scheds_software);
	ob_msg_u8(msg, "offload_block", onu->apply.offload_blocked);
	ob_msg_u64(msg, "offload_block_failures",
		   onu->apply.stats.offload_block_failures);
	if (onu->apply.last_error[0])
		ob_msg_string(msg, "last_error", onu->apply.last_error);
	ob_msg_table_close(msg, table);

	mcast_status_add(onu);
}

/**
 * kernel_map_add - a mapper rule of the kernel, as a table of the reply
 * @map: the rule
 *
 * The ifindex is left out for the mapper of the PON data interface.
 */
static void kernel_map_add(const struct pon_gem_map *map)
{
	void *table = ob_msg_table_open(msg, NULL);

	ob_msg_u32(msg, "gem", map->gem_id);
	ob_msg_u32(msg, "pbit", map->pbit);
	if (map->ifindex)
		ob_msg_u32(msg, "ifindex", map->ifindex);
	ob_msg_table_close(msg, table);
}

/**
 * mapdev_add - a desired kernel mapper, as a table of the reply
 * @mapdev: the mapper
 * @device: the network device of the mapper
 *
 * The P-bits without a GEM port are left out of the rules.
 */
static void mapdev_add(const struct model_mapdev *mapdev, const char *device)
{
	void *table = ob_msg_table_open(msg, NULL);
	void *list, *rule;
	unsigned int pbit;

	ob_msg_string(msg, "device", device);
	if (mapdev->me_id)
		ob_msg_u32(msg, "me", mapdev->me_id);
	list = ob_msg_array_open(msg, "rules");
	for (pbit = 0; pbit < MODEL_PBITS; pbit++) {
		if (mapdev->gem_of_pbit[pbit] == MAPPER_GEM_NONE)
			continue;
		rule = ob_msg_table_open(msg, NULL);
		ob_msg_u32(msg, "pbit", pbit);
		ob_msg_u32(msg, "gem", mapdev->gem_of_pbit[pbit]);
		ob_msg_table_close(msg, rule);
	}
	ob_msg_array_close(msg, list);
	ob_msg_table_close(msg, table);
}

/**
 * map_add - a steering rule, as a table of the reply
 * @map: the rule
 *
 * A field the rule leaves open is left out.
 */
static void map_add(const struct model_map *map)
{
	void *table = ob_msg_table_open(msg, NULL);

	if (model_map_scope(map) == MODEL_SCOPE_NONE)
		ob_msg_u32(msg, "gem", map->gem_id);
	else
		ob_msg_u32(msg, "to_scope", model_map_scope(map));
	if (map->scope != MODEL_SCOPE_ROOT)
		ob_msg_u32(msg, "scope", map->scope);
	if (map->tag >= 0)
		ob_msg_string(msg, "tag", map->tag ? "tagged" : "untagged");
	if (map->vid >= 0)
		ob_msg_u32(msg, "vid", map->vid);
	if (map->pbit >= 0)
		ob_msg_u32(msg, "pbit", map->pbit);
	if (map->dscp >= 0)
		ob_msg_u32(msg, "dscp", map->dscp);
	ob_msg_table_close(msg, table);
}

/**
 * sched_add - a desired scheduler, as a table of the reply
 * @sched: the scheduler
 */
static void sched_add(const struct model_sched *sched)
{
	void *table = ob_msg_table_open(msg, NULL);
	void *list;
	unsigned int i;

	ob_msg_u32(msg, "tcont_index", sched->tcont_index);
	ob_msg_u32(msg, "nstrict", sched->nstrict);
	list = ob_msg_array_open(msg, "quanta");
	for (i = 0; i < MODEL_QUEUES; i++)
		ob_msg_u32(msg, NULL, sched->quanta[i]);
	ob_msg_array_close(msg, list);
	list = ob_msg_array_open(msg, "queues");
	for (i = 0; i < MODEL_QUEUES; i++)
		ob_msg_u32(msg, NULL, sched->queue_me[i]);
	ob_msg_array_close(msg, list);
	ob_msg_table_close(msg, table);
}

/**
 * vlan_add - a VLAN setting of the model, as a table of the reply
 * @name: the name of the table
 * @vlan: the setting, left out when not present
 */
static void vlan_add(const char *name, const struct model_vlan *vlan)
{
	void *table;

	if (!vlan->present)
		return;
	table = ob_msg_table_open(msg, name);
	ob_msg_u32(msg, "me", vlan->me_id);
	ob_msg_u32(msg, "input_tpid", vlan->input_tpid);
	ob_msg_u32(msg, "output_tpid", vlan->output_tpid);
	ob_msg_u32(msg, "downstream_mode", vlan->downstream_mode);
	ob_msg_u32(msg, "rules", vlan->n_rules);
	ob_msg_u32(msg, "rules_dropped", vlan->rules_dropped);
	ob_msg_table_close(msg, table);
}

/**
 * filter_add - a desired filter, as a table of the reply
 * @filter: the filter
 *
 * A match field the filter leaves open is left out.
 */
static void filter_add(const struct oa_filter *filter)
{
	const struct oa_match *match = &filter->match;
	void *table = ob_msg_table_open(msg, NULL);
	void *list;
	unsigned int i;
	char hex[12];

	ob_msg_string(msg, "dir",
		      filter->dir == OA_INGRESS ? "ingress" : "egress");
	ob_msg_u32(msg, "chain", filter->chain);
	ob_msg_u32(msg, "prio", filter->prio);
	snprintf(hex, sizeof(hex), "%08x", filter->handle);
	ob_msg_string(msg, "handle", hex);
	if (match->vlans >= 0)
		ob_msg_u32(msg, "vlans", match->vlans);
	if (match->tagged >= 0)
		ob_msg_u8(msg, "tagged", match->tagged);
	if (match->outer_vid >= 0)
		ob_msg_u32(msg, "vid", match->outer_vid);
	if (match->outer_pbit >= 0)
		ob_msg_u32(msg, "pbit", match->outer_pbit);
	if (match->outer_tpid)
		ob_msg_u32(msg, "tpid", match->outer_tpid);
	if (match->inner_vid >= 0)
		ob_msg_u32(msg, "cvid", match->inner_vid);
	if (match->inner_pbit >= 0)
		ob_msg_u32(msg, "cpbit", match->inner_pbit);
	if (match->eth_type)
		ob_msg_u32(msg, "eth_type", match->eth_type);
	if (match->ppp_proto)
		ob_msg_u32(msg, "ppp_proto", match->ppp_proto);
	if (match->dscp >= 0)
		ob_msg_u32(msg, "dscp", match->dscp);
	if (match->ip_proto)
		ob_msg_u32(msg, "ip_proto", match->ip_proto);
	if (match->src_port)
		ob_msg_u32(msg, "src_port", match->src_port);
	if (match->dst_port)
		ob_msg_u32(msg, "dst_port", match->dst_port);
	if (match->icmp_type >= 0)
		ob_msg_u32(msg, "icmp_type", match->icmp_type);
	if (match->tcp_flags)
		ob_msg_u32(msg, "tcp_flags", match->tcp_flags);
	if (filter->n_vlan_ops) {
		list = ob_msg_array_open(msg, "vlan");
		for (i = 0; i < filter->n_vlan_ops; i++) {
			const struct oa_vlan_op *op = &filter->vlan_ops[i];
			void *entry = ob_msg_table_open(msg, NULL);

			ob_msg_string(msg, "op",
				      name_of(vlan_op_names,
					      ARRAY_SIZE(vlan_op_names),
					      op->kind));
			if (op->kind != OA_VLAN_POP) {
				ob_msg_u32(msg, "vid", op->vid);
				if (op->pbit >= 0)
					ob_msg_u32(msg, "pbit", op->pbit);
				ob_msg_u32(msg, "tpid", op->tpid);
			}
			ob_msg_table_close(msg, entry);
		}
		ob_msg_array_close(msg, list);
	}
	if (filter->priority >= 0)
		ob_msg_u32(msg, "priority", filter->priority);
	if (filter->police_set) {
		void *police = ob_msg_table_open(msg, "police");

		ob_msg_u32(msg, "cir", filter->police.cir);
		ob_msg_u32(msg, "pir", filter->police.pir);
		ob_msg_u32(msg, "cbs", filter->police.cbs);
		ob_msg_u32(msg, "pbs", filter->police.pbs);
		ob_msg_table_close(msg, police);
	}
	ob_msg_string(msg, "control",
		      name_of(control_names, ARRAY_SIZE(control_names),
			      filter->control));
	if (filter->control == OA_CTL_GOTO_CHAIN)
		ob_msg_u32(msg, "goto", filter->goto_chain);
	ob_msg_table_close(msg, table);
}

/**
 * mcast_add - the multicast settings of a bridge, as fields of the reply
 * @br: the bridge
 */
static void mcast_add(const struct model_bridge *br)
{
	ob_msg_u32(msg, "igmp_version", br->mcast.igmp_version);
	ob_msg_u32(msg, "mld_version", br->mcast.mld_version);
	ob_msg_u64(msg, "mcast_query_interval", br->mcast.query_interval);
	ob_msg_u64(msg, "mcast_membership_interval",
		   br->mcast.membership_interval);
}

static void mcast_unsupported_add(const struct model_bridge *br)
{
	unsigned int i;
	void *list;

	list = ob_msg_array_open(msg, "mcast_unsupported");
	for (i = 0; i < ARRAY_SIZE(mcast_unsupported_names); i++)
		if (br->mcast_unsupported & (1u << i))
			ob_msg_string(msg, NULL, mcast_unsupported_names[i]);
	ob_msg_array_close(msg, list);
}

/**
 * port_mcast_add - the multicast settings of a bridge port, as fields of
 * the reply
 * @port: the bridge port
 *
 * The fields of the multicast operations profile follow only when the
 * port has one.
 */
static void port_mcast_add(const struct model_bridge_port *port)
{
	ob_msg_u8(msg, "fast_leave", port->brport.fast_leave);
	ob_msg_u32(msg, "mcast_router", port->brport.mcast_router);
	ob_msg_u32(msg, "mcast_max_groups", port->brport.mcast_max_groups);
	if (!port->mcast.profile_set)
		return;
	ob_msg_u32(msg, "mcast_profile", port->mcast.profile_me);
	ob_msg_u32(msg, "igmp_us_control", port->mcast.us_control);
	ob_msg_u32(msg, "igmp_us_tci", port->mcast.us_tci);
	ob_msg_u32(msg, "igmp_us_rate", port->mcast.us_rate);
	ob_msg_u32(msg, "mcast_ds_control", port->mcast.ds_control);
	ob_msg_u32(msg, "mcast_ds_tci", port->mcast.ds_tci);
}

/**
 * bridges_add - the bridges and the port filters, as arrays of the reply
 * @desired: the desired state
 * @plan: the filters of the subscriber ports and GEM network devices
 */
static void bridges_add(struct desired *desired, struct tc_plan *plan)
{
	unsigned int i, j, n;
	void *list, *table, *pl, *pt, *gl;

	list = ob_msg_array_open(msg, "bridges");
	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *br = &desired->bridges[i];

		table = ob_msg_table_open(msg, NULL);
		ob_msg_u32(msg, "me", br->me_id);
		ob_msg_u8(msg, "sfu", br->sfu);
		if (br->bridged)
			ob_msg_string(msg, "device", br->device);
		if (br->iphost_set) {
			ob_msg_u32(msg, "iphost", br->iphost.me_id);
			ob_msg_u8(msg, "iphost_enabled", br->iphost.enabled);
			ob_msg_u8(msg, "iphost_dhcp", br->iphost.dhcp);
			if (br->iphost.device[0])
				ob_msg_string(msg, "iphost_device",
					      br->iphost.device);
		}
		ob_msg_u8(msg, "learning", br->learning);
		ob_msg_u8(msg, "unknown_discard", br->unknown_discard);
		if (br->sfu)
			mcast_add(br);
		mcast_unsupported_add(br);
		pl = ob_msg_array_open(msg, "ports");
		for (j = 0; j < br->n_ports; j++) {
			const struct model_bridge_port *port = &br->ports[j];

			pt = ob_msg_table_open(msg, NULL);
			ob_msg_u32(msg, "me", port->me_id);
			ob_msg_string(msg, "kind",
				      name_of(port_kind_names,
					      ARRAY_SIZE(port_kind_names),
					      port->kind));
			ob_msg_u32(msg, "tp_pointer", port->tp_pointer);
			if (port->device[0])
				ob_msg_string(msg, "device", port->device);
			if (port->kind == PORT_UNI)
				ob_msg_u8(msg, "locked", port->locked);
			ob_msg_u8(msg, "vlan_filter", port->filter.present);
			ob_msg_u8(msg, "vlan_tagging", port->vlan.present);
			if (br->sfu)
				port_mcast_add(port);
			gl = ob_msg_array_open(msg, "gems");
			for (n = 0; n < port->n_gems; n++)
				ob_msg_u32(msg, NULL, port->gem_ids[n]);
			ob_msg_array_close(msg, gl);
			ob_msg_table_close(msg, pt);
		}
		ob_msg_array_close(msg, pl);
		ob_msg_table_close(msg, table);
	}
	ob_msg_array_close(msg, list);
	ob_msg_u32(msg, "bridges_unsupported", desired->bridges_unsupported);
	ob_msg_u32(msg, "mcast_subscribers_unsupported",
		   desired->mcast_subscribers_unsupported);

	list = ob_msg_array_open(msg, "port_filters");
	for (i = 0; i < plan->n; i++) {
		const struct tc_device *dev = plan->dev[i];

		table = ob_msg_table_open(msg, NULL);
		ob_msg_string(msg, "device", dev->name);
		ob_msg_u32(msg, "unsupported", dev->filters.unsupported);
		pl = ob_msg_array_open(msg, "filters");
		for (j = 0; j < dev->filters.n; j++)
			filter_add(&dev->filters.f[j]);
		ob_msg_array_close(msg, pl);
		ob_msg_table_close(msg, table);
	}
	ob_msg_array_close(msg, list);
	ob_msg_u32(msg, "port_filters_dropped", plan->dropped);
}

/**
 * tc_desired_add - the desired tc state of the data interface, as fields
 * of the reply
 * @desired: the desired state
 * @fs: the desired filters of the data interface
 */
static void tc_desired_add(struct desired *desired, struct tc_filters *fs)
{
	unsigned int i;
	void *list;

	list = ob_msg_array_open(msg, "schedulers");
	for (i = 0; i < desired->n_scheds; i++)
		sched_add(&desired->scheds[i]);
	ob_msg_array_close(msg, list);
	ob_msg_u32(msg, "schedulers_unsupported",
		   desired->scheds_unsupported);
	ob_msg_u32(msg, "colour_markings_unsupported",
		   desired->colors_unsupported);
	vlan_add("vlan_uni", &desired->uni_vlan);
	if (model_pon_port(desired))
		vlan_add("vlan_ani", &model_pon_port(desired)->vlan);

	list = ob_msg_array_open(msg, "filters");
	for (i = 0; i < fs->n; i++)
		filter_add(&fs->f[i]);
	ob_msg_array_close(msg, list);
	ob_msg_u32(msg, "filters_unsupported", fs->unsupported);
	ob_msg_u32(msg, "filters_dropped", fs->dropped);
}

/**
 * tc_observed_add - the tc state the dump reported, as fields of the reply
 * @tc: the tc state of the data interface
 */
static void tc_observed_add(struct oa_tc_observed *tc)
{
	unsigned int i, j;
	void *list, *table, *array;
	char hex[12];

	ob_msg_u8(msg, "kernel_mq_root", tc->mq_root);
	ob_msg_u8(msg, "kernel_clsact", tc->clsact);
	list = ob_msg_array_open(msg, "kernel_schedulers");
	for (i = 0; i < tc->n_qdiscs; i++) {
		const struct oa_qdisc_seen *seen = &tc->qdiscs[i];

		table = ob_msg_table_open(msg, NULL);
		ob_msg_u32(msg, "tcont_index", seen->tcont_index);
		snprintf(hex, sizeof(hex), "%08x", seen->handle);
		ob_msg_string(msg, "handle", hex);
		ob_msg_u8(msg, "ets", seen->ets);
		ob_msg_u8(msg, "offloaded", seen->offloaded);
		if (seen->ets) {
			ob_msg_u32(msg, "nbands", seen->nbands);
			ob_msg_u32(msg, "nstrict", seen->nstrict);
			array = ob_msg_array_open(msg, "quanta");
			for (j = 0; j < MODEL_QUEUES; j++)
				ob_msg_u32(msg, NULL, seen->quanta[j]);
			ob_msg_array_close(msg, array);
		}
		ob_msg_table_close(msg, table);
	}
	ob_msg_array_close(msg, list);
	list = ob_msg_array_open(msg, "kernel_filters");
	for (i = 0; i < tc->n_filters; i++) {
		const struct oa_filter_seen *seen = &tc->filters[i];

		table = ob_msg_table_open(msg, NULL);
		ob_msg_string(msg, "dir",
			      seen->dir == OA_INGRESS ? "ingress" : "egress");
		ob_msg_u32(msg, "chain", seen->chain);
		ob_msg_u32(msg, "prio", seen->prio);
		snprintf(hex, sizeof(hex), "%08x", seen->handle);
		ob_msg_string(msg, "handle", hex);
		ob_msg_u8(msg, "flower", seen->flower);
		ob_msg_table_close(msg, table);
	}
	ob_msg_array_close(msg, list);
	ob_msg_u32(msg, "kernel_filters_dropped", tc->filters_dropped);
}

static void push_add(const struct model_push *push)
{
	void *table;

	if (!push->set)
		return;
	table = ob_msg_table_open(msg, "push");
	ob_msg_u32(msg, "tpid", push->tpid);
	ob_msg_u32(msg, "vid", push->vid);
	ob_msg_u32(msg, "pbit", push->pbit);
	ob_msg_table_close(msg, table);
}

/**
 * desired_add - the T-CONTs, GEM ports, steering rules and mappers, as
 * arrays of the reply
 * @desired: the desired state
 * @observed: what the kernel holds, or NULL to leave it out
 *
 * An absent T-CONT index or queue of a GEM port reads 0xffff.
 */
static void desired_add(struct desired *desired, struct observed *observed)
{
	unsigned int i;
	void *list, *table;

	list = ob_msg_array_open(msg, "tconts");
	for (i = 0; i < desired->n_tconts; i++) {
		table = ob_msg_table_open(msg, NULL);
		ob_msg_u32(msg, "me", desired->tconts[i].me_id);
		ob_msg_u32(msg, "index", desired->tconts[i].index);
		ob_msg_u32(msg, "alloc_id", desired->tconts[i].alloc_id);
		ob_msg_table_close(msg, table);
	}
	ob_msg_array_close(msg, list);

	list = ob_msg_array_open(msg, "gems");
	for (i = 0; i < desired->n_gems; i++) {
		struct model_gem *gem = &desired->gems[i];

		table = ob_msg_table_open(msg, NULL);
		ob_msg_u32(msg, "me", gem->me_id);
		ob_msg_u32(msg, "gem", gem->gem_id);
		ob_msg_u32(msg, "dir", gem->dir);
		ob_msg_u32(msg, "tcont_index",
			   gem->tcont_index < 0 ? 0xffff : gem->tcont_index);
		ob_msg_u32(msg, "key_ring", gem->key_ring);
		ob_msg_u32(msg, "hwq",
			   gem->hwq < 0 ? 0xffff : (uint32_t)gem->hwq);
		if (gem->no_offload)
			ob_msg_u8(msg, "no_offload", 1);
		push_add(&gem->push);
		if (gem->flow_vid)
			ob_msg_u32(msg, "flow_vid", gem->flow_vid);
		ob_msg_string(msg, "state",
			      name_of(gem_state_names,
				      ARRAY_SIZE(gem_state_names),
				      gem->state));
		if (gem->netdev)
			ob_msg_string(msg, "netdev", gem->ifname);
		if (gem->flood)
			ob_msg_u8(msg, "flood", true);
		if (gem->steered)
			ob_msg_u8(msg, "steered", true);
		if (gem->mapper[0])
			ob_msg_string(msg, "mapper", gem->mapper);
		ob_msg_table_close(msg, table);
	}
	ob_msg_array_close(msg, list);
	ob_msg_u32(msg, "gems_dropped", desired->gems_dropped);

	list = ob_msg_array_open(msg, "maps");
	for (i = 0; i < desired->n_maps; i++)
		map_add(&desired->maps[i]);
	ob_msg_array_close(msg, list);
	ob_msg_u32(msg, "maps_dropped", desired->maps_dropped);

	list = ob_msg_array_open(msg, "mappers");
	mapdev_add(&desired->veip_mapper, desired->veip_device);
	for (i = 0; i < desired->n_mapdevs; i++)
		mapdev_add(&desired->mapdevs[i], desired->mapdevs[i].ifname);
	ob_msg_array_close(msg, list);

	if (!observed)
		return;
	ob_msg_u32(msg, "kernel_links_dropped", observed->links.dropped);
	list = ob_msg_array_open(msg, "kernel_tconts");
	for (i = 0; i < observed->n_tconts; i++) {
		table = ob_msg_table_open(msg, NULL);
		ob_msg_u32(msg, "index", observed->tconts[i].index);
		ob_msg_u32(msg, "alloc_id", observed->tconts[i].alloc_id);
		ob_msg_table_close(msg, table);
	}
	ob_msg_array_close(msg, list);
	list = ob_msg_array_open(msg, "kernel_gems");
	for (i = 0; i < observed->n_gems; i++) {
		struct model_gem *gem = &observed->gems[i];

		table = ob_msg_table_open(msg, NULL);
		ob_msg_u32(msg, "gem", gem->gem_id);
		ob_msg_u32(msg, "dir", gem->dir);
		ob_msg_u32(msg, "tcont_index",
			   gem->tcont_index < 0 ? 0xffff : gem->tcont_index);
		ob_msg_u32(msg, "key_ring", gem->key_ring);
		ob_msg_u32(msg, "hwq",
			   gem->hwq < 0 ? 0xffff : (uint32_t)gem->hwq);
		if (gem->no_offload)
			ob_msg_u8(msg, "no_offload", 1);
		push_add(&gem->push);
		if (gem->flow_vid)
			ob_msg_u32(msg, "flow_vid", gem->flow_vid);
		ob_msg_table_close(msg, table);
	}
	ob_msg_array_close(msg, list);
	list = ob_msg_array_open(msg, "kernel_maps");
	for (i = 0; i < observed->n_maps; i++)
		kernel_map_add(&observed->maps[i]);
	ob_msg_array_close(msg, list);
	tc_observed_add(&observed->tc);
}

/**
 * model_cb - the model method: the desired state the MIB describes now
 * @priv: the daemon
 * @req: no arguments
 * @reply: the desired state; the desired tc state; the bridges
 *
 * The model is built into buffers of its own, so the reconciler keeps its
 * state.
 *
 * Context: the event loop.
 *
 * Return: 0.
 */
static int model_cb(void *priv, const struct ob_req *req, struct ob_msg *reply)
{
	struct omcid *onu = priv;

	model_build(&onu->omci.mib, &onu->cfg, onu->omci.tc_layer,
		    &model_des);
	model_des.mcast_report_ready = model_des.mcast_report &&
				       onu->apply.desired.mcast_report_ready;
	tcrules_compile(&model_des, &model_filters);
	tcrules_devices_compile(&model_des, &model_plan);
	msg = reply;
	desired_add(&model_des, NULL);
	tc_desired_add(&model_des, &model_filters);
	bridges_add(&model_des, &model_plan);
	return 0;
}

/**
 * audit_cb - the audit method: compare the kernel with the MIB now
 * @priv: the daemon
 * @req: no arguments
 * @reply: the mismatches; the last error; the desired state; the observed
 *	   state
 *
 * Context: the event loop.
 *
 * Return: 0, or the negative errno of a dump that failed; the last error of
 * the status method then names the dump.
 */
static int audit_cb(void *priv, const struct ob_req *req, struct ob_msg *reply)
{
	struct omcid *onu = priv;
	int mismatches;

	apply_desired_build(onu);
	mismatches = apply_audit(onu);
	if (mismatches < 0)
		return mismatches;
	apply_scheds_check(onu);
	msg = reply;
	ob_msg_u32(msg, "mismatches", mismatches);
	if (onu->apply.last_error[0])
		ob_msg_string(msg, "last_error", onu->apply.last_error);
	desired_add(&onu->apply.desired, &onu->apply.observed);
	tc_desired_add(&onu->apply.desired, &onu->apply.filters);
	bridges_add(&onu->apply.desired, &onu->apply.plan);
	return 0;
}

/**
 * status_cb - the status method: the state of the link, the MIB and the
 * counters
 * @priv: the daemon
 * @req: no arguments
 * @reply: the state; the device; the counters
 *
 * Context: the event loop.
 *
 * Return: 0.
 */
static int status_cb(void *priv, const struct ob_req *req, struct ob_msg *reply)
{
	struct omcid *onu = priv;
	struct pon_caps *caps = &onu->pon.caps;
	char serial[32];
	void *table;

	msg = reply;
	ob_msg_string(msg, "ploam",
		      pon_ploam_state_name_mode(caps->ploam, caps->mode));
	ob_msg_u8(msg, "omcc_up", onu->omcc_up);
	ob_msg_string(msg, "omcc_source",
		      omcc_source_names[omcid_omcc_source(onu)]);
	ob_msg_u32(msg, "omcc_ups", onu->omcc_ups);
	ob_msg_u32(msg, "omcc_downs", onu->omcc_downs);
	ob_msg_u32(msg, "ploam_changes", onu->ploam_changes);
	ob_msg_u64(msg, "uptime_ms", omcid_now() - onu->started);
	if (onu->omcc_up)
		ob_msg_u64(msg, "omcc_up_ms", omcid_now() - onu->omcc_up_at);
	ob_msg_u32(msg, "mib_data_sync", mib_mds_get(&onu->omci.mib));
	ob_msg_u32(msg, "instances", onu->omci.mib.count);
	ob_msg_u32(msg, "alarm_seq", onu->omci.alarm_seq);
	ob_msg_u8(msg, "extended_seen", onu->omci.extended_seen);
	ob_msg_u32(msg, "notifications_pending", onu->omci.notify_count);
	ob_msg_u8(msg, "mib_reset_seen", onu->mib_reset_seen);
	ob_msg_u32(msg, "session_ends", onu->session_ends);
	ob_msg_u8(msg, "session_kept", onu->session_kept);

	table = ob_msg_table_open(msg, "device");
	ob_msg_u32(msg, "id", caps->dev_id);
	ob_msg_string(msg, "mode", pon_mode_name(caps->mode));
	ob_msg_u32(msg, "max_tconts", caps->max_tconts);
	ob_msg_u32(msg, "max_gems", caps->max_gems);
	ob_msg_u32(msg, "enable", caps->enable);
	ob_msg_u32(msg, "alarms", onu->pon.alarms);
	if (caps->omcc_reported)
		ob_msg_u8(msg, "omcc_ready", caps->omcc_ready);
	if (caps->default_alloc_id_set)
		ob_msg_u32(msg, "default_alloc_id", caps->default_alloc_id);
	if (caps->omcc_port_id_set)
		ob_msg_u32(msg, "omcc_port_id", caps->omcc_port_id);
	if (caps->response_time_set)
		ob_msg_u32(msg, "response_time_ns", caps->response_time);
	if (caps->serial_set) {
		pon_serial_format(caps->serial, serial, sizeof(serial));
		ob_msg_string(msg, "serial", serial);
	}
	ob_msg_table_close(msg, table);

	stats_add(onu);
	return 0;
}

/**
 * inst_add - an ME instance, as a table of the reply
 * @inst: the instance
 * @values: add the attributes too
 *
 * An attribute of 1, 2, 4 or 8 bytes reads as a number, a table as its
 * size. Any other attribute reads as hex digits of its first 60 bytes.
 */
static void inst_add(struct mib_inst *inst, bool values)
{
	const struct me_class *cls = inst->cls;
	char hex[128];
	unsigned int i;
	void *table, *attrs;

	table = ob_msg_table_open(msg, NULL);
	ob_msg_u32(msg, "class", inst->class_id);
	ob_msg_string(msg, "name", cls->name);
	ob_msg_u32(msg, "instance", inst->instance);
	ob_msg_string(msg, "creator",
		      inst->creator == ME_CREATED_BY_OLT ? "olt" : "onu");
	if (!values) {
		ob_msg_table_close(msg, table);
		return;
	}
	attrs = ob_msg_table_open(msg, "attributes");
	for (i = 0; i < cls->n_attrs; i++) {
		const struct me_attr *attr = &cls->attrs[i];

		if (attr->flags & ME_ATTR_TABLE) {
			snprintf(hex, sizeof(hex), "table, %zu bytes",
				 mib_rows_size(inst, attr->n));
			ob_msg_string(msg, attr->name, hex);
			continue;
		}
		if (attr->size == 1 || attr->size == 2 || attr->size == 4 ||
		    attr->size == 8) {
			ob_msg_u64(msg, attr->name,
				   mib_attr_uint(inst, attr->n));
			continue;
		}
		hex_string(hex, sizeof(hex), inst->blob + attr->offset,
			   attr->size > 60 ? 60 : attr->size);
		ob_msg_string(msg, attr->name, hex);
	}
	ob_msg_table_close(msg, attrs);
	ob_msg_table_close(msg, table);
}

/**
 * mib_cb - the mib method: the instances of the MIB
 * @priv: the daemon
 * @req: the class and the instance, both optional
 * @reply: the MIB data sync; the instances
 *
 * The attributes follow only when the request names a class.
 *
 * Context: the event loop.
 *
 * Return: 0.
 */
static int mib_cb(void *priv, const struct ob_req *req, struct ob_msg *reply)
{
	struct omcid *onu = priv;
	struct mib_inst *inst;
	int class_id = -1, instance = -1;
	uint32_t value;
	void *list;

	if (!ob_req_u32(req, "class", &value))
		class_id = value;
	if (!ob_req_u32(req, "instance", &value))
		instance = value;

	msg = reply;
	ob_msg_u32(msg, "mib_data_sync", mib_mds_get(&onu->omci.mib));
	list = ob_msg_array_open(msg, "instances");
	mib_for_each_inst(&onu->omci.mib, inst) {
		if (class_id >= 0 && inst->class_id != class_id)
			continue;
		if (instance >= 0 && inst->instance != instance)
			continue;
		inst_add(inst, class_id >= 0);
	}
	ob_msg_array_close(msg, list);
	return 0;
}

/**
 * alarm_name - the name of an alarm number of a class
 * @cls: the class
 * @n: the alarm number
 *
 * A PM class names its threshold crossing alerts in its TCA table; they
 * use the alarm numbers.
 *
 * Return: the name from the alarm or the TCA table, or "?".
 */
static const char *alarm_name(const struct me_class *cls, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < cls->n_alarms; i++) {
		if (cls->alarms[i].n == n)
			return cls->alarms[i].name;
	}
	for (i = 0; i < cls->n_tcas; i++) {
		if (cls->tcas[i].n == n)
			return cls->tcas[i].name;
	}
	return "?";
}

/**
 * alarms_cb - the alarms method: the active alarms of every instance
 * @priv: the daemon
 * @req: no arguments
 * @reply: the alarm sequence number; the instances with an active alarm
 *
 * Context: the event loop.
 *
 * Return: 0.
 */
static int alarms_cb(void *priv, const struct ob_req *req, struct ob_msg *reply)
{
	struct omcid *onu = priv;
	struct mib_inst *inst;
	void *list;

	msg = reply;
	ob_msg_u32(msg, "sequence", onu->omci.alarm_seq);
	list = ob_msg_array_open(msg, "active");
	mib_for_each_inst(&onu->omci.mib, inst) {
		unsigned int n;
		void *table = NULL, *array = NULL;

		for (n = 0; n < MIB_ALARM_BITS; n++) {
			if (!omci_alarm_get(inst, n))
				continue;
			if (!table) {
				table = ob_msg_table_open(msg, NULL);
				ob_msg_u32(msg, "class", inst->class_id);
				ob_msg_string(msg, "name", inst->cls->name);
				ob_msg_u32(msg, "instance", inst->instance);
				ob_msg_u8(msg, "arc", notify_arc_active(inst));
				array = ob_msg_array_open(msg, "alarms");
			}
			ob_msg_string(msg, NULL, alarm_name(inst->cls, n));
		}
		if (table) {
			ob_msg_array_close(msg, array);
			ob_msg_table_close(msg, table);
		}
	}
	ob_msg_array_close(msg, list);
	return 0;
}

/**
 * frames_cb - the frames method: the last PDUs of the frame ring
 * @priv: the daemon
 * @req: the count, 16 when absent, at most OMCID_FRAME_RING
 * @reply: the PDUs, oldest first
 *
 * Context: the event loop.
 *
 * Return: 0.
 */
static int frames_cb(void *priv, const struct ob_req *req, struct ob_msg *reply)
{
	struct omcid *onu = priv;
	unsigned int i;
	uint32_t count = 16;
	char hex[OMCI_PDU_MAX * 2 + 1];
	void *list;

	ob_req_u32(req, "count", &count);
	if (count > OMCID_FRAME_RING)
		count = OMCID_FRAME_RING;

	msg = reply;
	list = ob_msg_array_open(msg, "frames");
	for (i = 0; i < count; i++) {
		unsigned int idx = (onu->frame_next + OMCID_FRAME_RING - count +
				    i) % OMCID_FRAME_RING;
		struct omcid_frame *frame = &onu->frames[idx];
		struct omci_frame parsed;
		void *table;

		if (!frame->len)
			continue;
		table = ob_msg_table_open(msg, NULL);
		ob_msg_u64(msg, "age_ms", omcid_now() - frame->when);
		ob_msg_string(msg, "dir", frame->tx ? "tx" : "rx");
		if (!omci_frame_parse(frame->data, frame->len, &parsed)) {
			ob_msg_u32(msg, "tci", parsed.tci);
			ob_msg_string(msg, "type", omci_mt_name(parsed.mt));
			ob_msg_u8(msg, "ar", parsed.ar);
			ob_msg_u8(msg, "ak", parsed.ak);
			ob_msg_u8(msg, "extended", parsed.extended);
			ob_msg_u32(msg, "class", parsed.class_id);
			ob_msg_u32(msg, "instance", parsed.instance);
		}
		ob_msg_u32(msg, "len", frame->len);
		hex_string(hex, sizeof(hex), frame->data, frame->len);
		ob_msg_string(msg, "pdu", hex);
		ob_msg_table_close(msg, table);
	}
	ob_msg_array_close(msg, list);
	return 0;
}

/**
 * log_cb - the log method: set the log threshold
 * @priv: the daemon
 * @req: the syslog level
 * @reply: nothing
 *
 * Context: the event loop.
 *
 * Return: 0, or -EINVAL without a level.
 */
static int log_cb(void *priv, const struct ob_req *req, struct ob_msg *reply)
{
	uint32_t level;

	if (ob_req_u32(req, "level", &level))
		return -EINVAL;
	ob_log_threshold(level);
	return 0;
}

/**
 * reprovision_cb - the reprovision method: run the reconciler soon
 * @priv: the daemon
 * @req: no arguments
 * @reply: nothing
 *
 * Context: the event loop.
 *
 * Return: 0.
 */
static int reprovision_cb(void *priv, const struct ob_req *req,
			  struct ob_msg *reply)
{
	struct omcid *onu = priv;

	apply_schedule(onu);
	return 0;
}

static const struct ob_method omci_methods[] = {
	{ .name = "status", .cb = status_cb },
	{ .name = "mib", .cb = mib_cb, .args = { "class", "instance" } },
	{ .name = "alarms", .cb = alarms_cb },
	{ .name = "model", .cb = model_cb },
	{ .name = "audit", .cb = audit_cb },
	{ .name = "frames", .cb = frames_cb, .args = { "count" } },
	{ .name = "log", .cb = log_cb, .args = { "level" } },
	{ .name = "reprovision", .cb = reprovision_cb },
};

/**
 * omcid_status_init - publish the omci object
 * @onu: the daemon
 */
void omcid_status_init(struct omcid *onu)
{
	int err = ob_object_add("omci", omci_methods, ARRAY_SIZE(omci_methods),
				onu);

	if (err)
		LOG_E("status: cannot add the omci object: %s", strerror(-err));
}

/**
 * omcid_status_event - broadcast a state change
 * @onu: the daemon
 * @name: the event name, omci.omcc or omci.provision
 */
void omcid_status_event(struct omcid *onu, const char *name)
{
	struct ob_msg *event = ob_event_begin();

	ob_msg_u8(event, "omcc_up", onu->omcc_up);
	ob_msg_string(event, "ploam",
		      pon_ploam_state_name_mode(onu->pon.caps.ploam,
						onu->pon.caps.mode));
	ob_msg_u32(event, "mib_data_sync", mib_mds_get(&onu->omci.mib));
	ob_event_send(name, event);
}
