// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <linux/if_ether.h>

#include "apply/mcast.h"
#include "log.h"
#include "omci/omci.h"
#include "omcid.h"

static const struct model_bridge_port *listener_port(const struct omcid *onu,
						     unsigned int index)
{
	const struct desired *desired = &onu->apply.desired;
	const char *device =
		onu->mcast.listener[index].tap[MCAST_TAP_REPORTS].device;
	unsigned int i, j;

	if (index == MCAST_LISTENER_VEIP)
		return model_veip_mcast_port(desired);
	for (i = 0; device[0] && i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		for (j = 0; bridge->mcast_gated && j < bridge->n_ports; j++) {
			if (bridge->ports[j].kind == PORT_UNI &&
			    !strcmp(bridge->ports[j].device, device))
				return &bridge->ports[j];
		}
	}
	return NULL;
}

static const struct mcast_tap *
listener_sender(const struct mcast_listener *listener)
{
	bool veip = listener->tap[0].port == MCAST_LISTENER_VEIP;

	return &listener->tap[veip ? MCAST_TAP_REPORTS : MCAST_TAP_QUERIES];
}

static void tap_close(struct mcast_tap *tap)
{
	if (!tap->ifindex)
		return;
	ob_fd_del(tap->watch);
	close(tap->fd);
	tap->watch = NULL;
	tap->ifindex = 0;
}

static uint8_t tap_dir(const struct mcast_tap *tap)
{
	bool received = tap->kind == MCAST_TAP_REPORTS;

	if (tap->port == MCAST_LISTENER_VEIP)
		received = !received;
	return received ? OA_INGRESS : OA_EGRESS;
}

static void work_spend(struct mcast_listener *listener, unsigned int work)
{
	listener->work -= work < listener->work ? work : listener->work;
}

static bool record_forwarded(const struct mcast_port *port,
			     enum mcast_verdict verdict)
{
	return verdict == MCAST_ACCEPTED ||
	       (verdict == MCAST_UNAUTHORISED && port->profile &&
		port->profile->unauthorised_forward);
}

static void report_send(const struct mcast_listener *listener,
			struct mcast_report *report)
{
	const struct mcast_tap *tap = listener_sender(listener);
	size_t len = mcast_report_end(report);

	if (len && tap->ifindex)
		oa_membership_send(tap->fd, report->data, len);
}

static void report_take(const struct mcast_tap *tap, const uint8_t *data,
			size_t len, struct mcast_frame *frame)
{
	struct omcid_mcast *mcast = &tap->onu->mcast;
	static struct mcast_report report;
	struct mcast_record record;
	uint64_t now = omcid_now();

	mcast_report_begin(&report, data, len, frame);
	while (mcast_record_next(frame, &record)) {
		if (record_forwarded(&mcast->table.port[tap->port],
				     mcast_table_record(&mcast->table,
							tap->port, frame,
							&record, now)))
			mcast_report_add(&report, &record);
		work_spend(&mcast->listener[tap->port], 1 + record.n_sources);
	}
	report_send(&mcast->listener[tap->port], &report);
}

static void frame_take(struct mcast_tap *tap, const uint8_t *data, size_t len)
{
	struct omcid_mcast *mcast = &tap->onu->mcast;
	struct mcast_frame frame;

	mcast->stats.frames++;
	if (!mcast_frame_parse(data, len, &frame)) {
		mcast->stats.malformed++;
		return;
	}
	if (frame.kind == MCAST_KIND_QUERY && tap->kind == MCAST_TAP_QUERIES)
		mcast_table_query(&mcast->table, &frame);
	if (frame.kind == MCAST_KIND_REPORT && tap->kind == MCAST_TAP_REPORTS)
		report_take(tap, data, len, &frame);
}

static void taps_watch(struct mcast_listener *listener, unsigned int events)
{
	unsigned int i;

	for (i = 0; i < MCAST_TAP_COUNT; i++)
		if (listener->tap[i].ifindex)
			ob_fd_events(listener->tap[i].watch, events);
}

static unsigned int ports_used(const struct omcid_mcast *mcast)
{
	unsigned int i, used = 0;

	for (i = 0; i < MCAST_PORT_MAX; i++)
		used += mcast->table.port[i].used;
	return used;
}

static void work_share(struct omcid_mcast *mcast)
{
	unsigned int i, used = ports_used(mcast);

	for (i = 0; i < MCAST_PORT_MAX; i++)
		mcast->listener[i].work = MCAST_WORK_MAX / (used ? used : 1);
}

static void worker_lost(struct omcid *onu)
{
	struct omcid_mcast *mcast = &onu->mcast;

	ob_fd_del(mcast->worker);
	close(mcast->worker_fd);
	mcast->worker = NULL;
	mcast->jobs = 0;
	mcast->worker_at = omcid_now() + mcast->worker_retry_ms;
	mcast->worker_retry_ms *= 2;
	if (mcast->worker_retry_ms > MCAST_WORKER_RETRY_MAX_MS)
		mcast->worker_retry_ms = MCAST_WORKER_RETRY_MAX_MS;
	mcast_flows_unknown(&mcast->table);
	LOG_W("multicast: the worker ended");
}

static void flow_range(const struct mcast_flow *flow, struct acl_range *range)
{
	static const uint8_t any[MCAST_IP_LEN];
	bool ipv6 = flow->family == MCAST_FAMILY_IPV6;

	memset(range, 0, sizeof(*range));
	range->valid = true;
	range->source_any = !memcmp(flow->source, any, sizeof(any));
	range->gem_port = flow->gem_port;
	range->vlan = flow->vlan;
	if (ipv6)
		memcpy(range->lead, flow->group, sizeof(range->lead));
	memcpy(range->source + (ipv6 ? 0 : ACL_LEAD_SIZE), flow->source,
	       mcast_ip_len(flow->family));
	range->first = omci_get_u32(flow->group + (ipv6 ? ACL_LEAD_SIZE : 0));
	range->last = range->first;
}

static bool flow_job(struct omcid *onu, unsigned int index,
		     struct mcast_job *job)
{
	struct mcast_installed *installed = &onu->mcast.installed[index];
	const struct mcast_flow *flow = &onu->mcast.table.flow[index];
	const struct model_bridge_port *port = listener_port(onu, flow->port);
	struct acl_range range;

	memset(job, 0, sizeof(*job));
	job->index = index;
	job->open = flow->members;
	if (job->open) {
		flow_range(flow, &range);
		if (!port ||
		    !tcrules_flow_compile(&onu->apply.desired, port, &range,
					  index, &job->flow))
			return false;
		installed->dir = job->flow.filter[0].dir;
		installed->hash = job->flow.hash;
		snprintf(installed->device, sizeof(installed->device), "%s",
			 job->flow.device);
	}
	if (installed->n > job->flow.n)
		job->n_delete = installed->n - job->flow.n;
	else
		installed->n = job->flow.n;
	job->dir = installed->dir;
	snprintf(job->flow.device, sizeof(job->flow.device), "%s",
		 installed->device);
	return true;
}

static void flows_push(struct omcid *onu)
{
	struct omcid_mcast *mcast = &onu->mcast;
	uint64_t now = omcid_now();
	struct mcast_job job;
	int index;

	while (mcast->worker && mcast->jobs < MCAST_JOBS_MAX) {
		index = mcast_flow_next(&mcast->table, now);
		if (index == MCAST_FLOW_NONE)
			return;
		if (!flow_job(onu, index, &job)) {
			mcast_flow_done(&mcast->table, index, true, true, now);
			continue;
		}
		if (mcast_worker_send(mcast->worker_fd, &job)) {
			worker_lost(onu);
			return;
		}
		mcast->jobs++;
		mcast->stats.jobs++;
	}
}

static void job_finish(struct omcid *onu, const struct mcast_done *done)
{
	struct omcid_mcast *mcast = &onu->mcast;

	if (done->index >= MCAST_FLOW_MAX || !mcast->jobs)
		return;
	mcast->jobs--;
	mcast->worker_retry_ms = MCAST_WORKER_RETRY_MS;
	if (done->error) {
		mcast->stats.job_errors++;
		LOG_D("multicast: flow %u: %s", done->index,
		      strerror(-done->error));
	} else {
		mcast->installed[done->index].n = done->n;
	}
	mcast_flow_done(&mcast->table, done->index, done->open, done->error,
			omcid_now());
}

static void worker_cb(void *priv, unsigned int events)
{
	struct omcid *onu = priv;
	struct mcast_done done;
	int err;

	while (!(err = mcast_worker_recv(onu->mcast.worker_fd, &done)))
		job_finish(onu, &done);
	if (err != -EAGAIN)
		worker_lost(onu);
	flows_push(onu);
}

static void worker_check(struct omcid *onu)
{
	struct omcid_mcast *mcast = &onu->mcast;
	int fd;

	if (mcast->worker || omcid_now() < mcast->worker_at ||
	    !ports_used(mcast))
		return;
	fd = mcast_worker_start();
	if (fd >= 0)
		mcast->worker = ob_fd_add(fd, OB_READ, worker_cb, onu);
	if (mcast->worker) {
		mcast->worker_fd = fd;
		mcast->stats.worker_starts++;
		return;
	}
	if (fd >= 0)
		close(fd);
	mcast->worker_at = omcid_now() + mcast->worker_retry_ms;
	LOG_W("multicast: cannot start the worker");
}

static void rest_cb(void *priv)
{
	struct omcid *onu = priv;
	unsigned int i;

	work_share(&onu->mcast);
	for (i = 0; i < MCAST_PORT_MAX; i++)
		taps_watch(&onu->mcast.listener[i], OB_READ);
}

static void tap_cb(void *priv, unsigned int events)
{
	static uint8_t data[OA_PACKET_MAX];
	struct mcast_tap *tap = priv;
	struct omcid_mcast *mcast = &tap->onu->mcast;
	struct mcast_listener *listener = &mcast->listener[tap->port];
	int len = 0;

	while (listener->work) {
		len = oa_membership_recv(tap->fd, data);
		if (len == -EAGAIN)
			break;
		work_spend(listener, 1);
		if (len > 0)
			frame_take(tap, data, len);
	}
	if (!listener->work) {
		mcast->stats.rests++;
		taps_watch(listener, 0);
	}
	ob_timer_set(mcast->rest, MCAST_REST_MS);
	flows_push(tap->onu);
}

static void tap_open(struct mcast_tap *tap, unsigned int ifindex)
{
	const struct mcast_listener *listener =
		&tap->onu->mcast.listener[tap->port];
	int fd = oa_membership_open(ifindex, tap_dir(tap));

	if (fd < 0) {
		LOG_W("multicast: cannot listen to %s: %s", tap->device,
		      strerror(-fd));
		return;
	}
	tap->watch = ob_fd_add(fd, listener->work ? OB_READ : 0, tap_cb,
			       tap);
	if (!tap->watch) {
		close(fd);
		return;
	}
	tap->fd = fd;
	tap->ifindex = ifindex;
}

static void listener_check(struct mcast_listener *listener)
{
	unsigned int i;

	for (i = 0; i < MCAST_TAP_COUNT; i++) {
		struct mcast_tap *tap = &listener->tap[i];
		unsigned int ifindex = tap->device[0] ?
				       if_nametoindex(tap->device) : 0;

		if (tap->ifindex == ifindex)
			continue;
		tap_close(tap);
		if (ifindex)
			tap_open(tap, ifindex);
	}
}

static int uni_index(const struct omcid *onu, const char *device)
{
	unsigned int i;

	for (i = 0; device[0] && i < onu->cfg.n_uni; i++)
		if (!strcmp(onu->cfg.uni[i].device, device))
			return i;
	return -1;
}

static void port_fill(const struct desired *desired,
		      const struct model_bridge_port *port,
		      struct mcast_port *out)
{
	const struct model_bridge *bridge = model_port_bridge(desired, port);
	unsigned int i;

	out->used = true;
	out->profile = model_mcast_profile_of(desired, port);
	out->package_vid = out->profile ? port->mcast.package_vid :
					  MCAST_VID_UNSPECIFIED;
	out->max_groups = port->brport.mcast_max_groups;
	for (i = 0; i < bridge->n_ports; i++) {
		const struct model_gem *gem =
			model_mcast_gem_of(desired, &bridge->ports[i]);

		if (!gem)
			continue;
		out->gem_port = gem->gem_id;
		return;
	}
}

static void ports_collect(const struct omcid *onu, struct mcast_port *ports)
{
	const struct desired *desired = &onu->apply.desired;
	unsigned int i, j;

	if (desired->mcast_report_ready)
		port_fill(desired, model_veip_mcast_port(desired),
			  &ports[MCAST_LISTENER_VEIP]);
	for (i = 0; i < desired->n_bridges; i++) {
		const struct model_bridge *bridge = &desired->bridges[i];

		for (j = 0; bridge->mcast_gated && j < bridge->n_ports; j++) {
			const struct model_bridge_port *port =
				&bridge->ports[j];
			int index = port->kind == PORT_UNI ?
				    uni_index(onu, port->device) : -1;

			if (index >= 0)
				port_fill(desired, port, &ports[index]);
		}
	}
}

static const char *listener_device(const struct omcid *onu,
				   const struct mcast_tap *tap)
{
	if (tap->port != MCAST_LISTENER_VEIP)
		return onu->cfg.uni[tap->port].device;
	return tap->kind == MCAST_TAP_REPORTS ? MCAST_REPORT_DEVICE :
						onu->apply.desired.veip_device;
}

static void listener_set(const struct omcid *onu,
			 struct mcast_listener *listener, bool used)
{
	unsigned int i;

	for (i = 0; i < MCAST_TAP_COUNT; i++) {
		struct mcast_tap *tap = &listener->tap[i];

		snprintf(tap->device, sizeof(tap->device), "%s",
			 used ? listener_device(onu, tap) : "");
	}
	listener_check(listener);
}

static void flows_compare(struct omcid *onu)
{
	struct omcid_mcast *mcast = &onu->mcast;
	struct acl_range range;
	struct tc_flow flow;
	unsigned int i;

	for (i = 0; i < MCAST_FLOW_MAX; i++) {
		const struct model_bridge_port *port =
			listener_port(onu, mcast->table.flow[i].port);

		if (!mcast->table.flow[i].members || !port)
			continue;
		flow_range(&mcast->table.flow[i], &range);
		if (!tcrules_flow_compile(&onu->apply.desired, port, &range, i,
					  &flow) ||
		    flow.hash != mcast->installed[i].hash)
			mcast_flow_lost(&mcast->table, i);
	}
}

/**
 * mcast_sync - take the settings of the subscriber ports from the model
 * @onu: the daemon, with a new desired state
 *
 * A port that is new asks for a general query. The memberships that the new
 * settings do not authorise end.
 */
void mcast_sync(struct omcid *onu)
{
	struct omcid_mcast *mcast = &onu->mcast;
	struct mcast_port ports[MCAST_PORT_MAX] = { 0 };
	unsigned int i;

	ports_collect(onu, ports);
	for (i = 0; i < MCAST_PORT_MAX; i++) {
		struct mcast_listener *listener = &mcast->listener[i];

		if (ports[i].used && !mcast->table.port[i].used)
			listener->query_due = true;
		listener_set(onu, listener, ports[i].used);
	}
	mcast_table_ports_set(&mcast->table, ports);
	flows_compare(onu);
	worker_check(onu);
	flows_push(onu);
}

static void listener_query(struct omcid *onu, unsigned int index)
{
	struct mcast_listener *listener = &onu->mcast.listener[index];
	const struct mcast_tap *tap = listener_sender(listener);
	uint8_t data[MCAST_QUERY_MAX], mac[ETH_ALEN];
	unsigned int family;
	size_t len;

	if (!tap->ifindex || oa_membership_mac(tap->fd, mac))
		return;
	listener->query_due = false;
	for (family = 0; family < MCAST_FAMILY_COUNT; family++) {
		len = mcast_query_write(data, family,
					onu->mcast.table.port[index].package_vid,
					mac, MCAST_START_RESPONSE_DS);
		oa_membership_send(tap->fd, data, len);
	}
}

/**
 * mcast_settled - the data path has the filters of the desired state
 * @onu: the daemon
 */
void mcast_settled(struct omcid *onu)
{
	unsigned int i;

	for (i = 0; i < MCAST_PORT_MAX; i++)
		if (onu->mcast.listener[i].query_due)
			listener_query(onu, i);
	flows_compare(onu);
	flows_push(onu);
}

/**
 * mcast_poll - end the memberships without a report in time
 * @onu: the daemon
 *
 * Also opens the taps of a device that is new, starts a worker that ended, and
 * asks for a run of the reconciler once the distribution created or deleted
 * the report device.
 */
void mcast_poll(struct omcid *onu)
{
	const struct desired *desired = &onu->apply.desired;
	unsigned int i;

	if (desired->mcast_report && desired->mcast_report_ready !=
				     !!if_nametoindex(MCAST_REPORT_DEVICE))
		apply_schedule(onu);
	mcast_table_expire(&onu->mcast.table, omcid_now());
	for (i = 0; i < MCAST_PORT_MAX; i++)
		listener_check(&onu->mcast.listener[i]);
	worker_check(onu);
	flows_push(onu);
}

/**
 * mcast_uni_down - a UNI has no carrier
 * @onu: the daemon
 * @uni: the index of the UNI in the configuration
 *
 * Its subscribers are gone, and with them their groups.
 */
void mcast_uni_down(struct omcid *onu, unsigned int uni)
{
	if (!onu->mcast.table.port[uni].used)
		return;
	mcast_table_port_clear(&onu->mcast.table, uni);
	flows_push(onu);
}

static bool flow_present(const struct mcast_installed *installed,
			 unsigned int index, const struct oa_tc_observed *tc)
{
	unsigned int i, found = 0;

	for (i = 0; i < tc->n_filters; i++)
		found += tc->filters[i].dir == installed->dir &&
			 tcrules_flow_index(&tc->filters[i]) == (int)index;
	return found >= installed->n;
}

/**
 * mcast_filters_check - find the flows that a device lost
 * @onu: the daemon
 * @device: the network device
 * @tc: the filters the device has
 *
 * A device that was created again has none of them.
 */
void mcast_filters_check(struct omcid *onu, const char *device,
			 const struct oa_tc_observed *tc)
{
	struct omcid_mcast *mcast = &onu->mcast;
	unsigned int i;

	for (i = 0; i < MCAST_FLOW_MAX; i++) {
		if (!mcast->table.flow[i].members ||
		    strcmp(mcast->installed[i].device, device))
			continue;
		if (!flow_present(&mcast->installed[i], i, tc))
			mcast_flow_lost(&mcast->table, i);
	}
}

/**
 * mcast_filter_known - whether the control function answers for a filter
 * @onu: the daemon
 * @device: the network device
 * @seen: a filter of a flow
 *
 * Return: false for a filter that another process left behind.
 */
bool mcast_filter_known(const struct omcid *onu, const char *device,
			const struct oa_filter_seen *seen)
{
	int index = tcrules_flow_index(seen);
	const struct mcast_installed *installed;
	struct oa_filter_seen end;

	if (index < 0 || !mcast_flow_known(&onu->mcast.table, index))
		return false;
	installed = &onu->mcast.installed[index];
	end = tcrules_flow_seen(installed->dir, index, installed->n);
	return seen->dir == end.dir && seen->handle < end.handle &&
	       !strcmp(installed->device, device);
}

/**
 * mcast_init - prepare the control function
 * @onu: the daemon
 *
 * Return: 0, or a negative errno.
 */
int mcast_init(struct omcid *onu)
{
	struct omcid_mcast *mcast = &onu->mcast;
	unsigned int i, j;

	memset(mcast, 0, sizeof(*mcast));
	mcast_table_init(&mcast->table);
	for (i = 0; i < MCAST_PORT_MAX; i++) {
		for (j = 0; j < MCAST_TAP_COUNT; j++) {
			struct mcast_tap *tap = &mcast->listener[i].tap[j];

			tap->onu = onu;
			tap->port = i;
			tap->kind = j;
		}
	}
	work_share(mcast);
	mcast->worker_retry_ms = MCAST_WORKER_RETRY_MS;
	mcast->rest = ob_timer_new(rest_cb, onu);
	return mcast->rest ? 0 : -ENOMEM;
}

/**
 * mcast_free - close the taps and let the worker end
 * @onu: the daemon
 */
void mcast_free(struct omcid *onu)
{
	struct omcid_mcast *mcast = &onu->mcast;
	unsigned int i, j;

	for (i = 0; i < MCAST_PORT_MAX; i++)
		for (j = 0; j < MCAST_TAP_COUNT; j++)
			tap_close(&mcast->listener[i].tap[j]);
	if (mcast->worker) {
		ob_fd_del(mcast->worker);
		close(mcast->worker_fd);
		mcast->worker = NULL;
	}
	ob_timer_free(mcast->rest);
	mcast->rest = NULL;
}
