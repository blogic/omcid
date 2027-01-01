// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <arpa/inet.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "internal.h"

/**
 * enum status_attr - the attributes of an interface status that are read
 * @STATUS_UP: whether the interface is up
 * @STATUS_IPV4: the IPv4 addresses
 * @STATUS_ROUTE: the routes
 * @STATUS_DNS: the DNS servers
 * @STATUS_INACTIVE: the settings that are not in use, such as a default
 *		     route the interface does not install
 * @__STATUS_MAX: the number of attributes
 */
enum status_attr {
	STATUS_UP,
	STATUS_IPV4,
	STATUS_ROUTE,
	STATUS_DNS,
	STATUS_INACTIVE,
	__STATUS_MAX,
};

static const struct blobmsg_policy status_policy[__STATUS_MAX] = {
	[STATUS_UP] = { .name = "up", .type = BLOBMSG_TYPE_BOOL },
	[STATUS_IPV4] = { .name = "ipv4-address", .type = BLOBMSG_TYPE_ARRAY },
	[STATUS_ROUTE] = { .name = "route", .type = BLOBMSG_TYPE_ARRAY },
	[STATUS_DNS] = { .name = "dns-server", .type = BLOBMSG_TYPE_ARRAY },
	[STATUS_INACTIVE] = { .name = "inactive", .type = BLOBMSG_TYPE_TABLE },
};

/**
 * enum addr_attr - the attributes of an address of an interface status
 * @ADDR_ADDRESS: the address
 * @ADDR_MASK: the prefix length
 * @__ADDR_MAX: the number of attributes
 */
enum addr_attr {
	ADDR_ADDRESS,
	ADDR_MASK,
	__ADDR_MAX,
};

static const struct blobmsg_policy addr_policy[__ADDR_MAX] = {
	[ADDR_ADDRESS] = { .name = "address", .type = BLOBMSG_TYPE_STRING },
	[ADDR_MASK] = { .name = "mask", .type = BLOBMSG_TYPE_INT32 },
};

/**
 * enum route_attr - the attributes of a route of an interface status
 * @ROUTE_TARGET: the destination
 * @ROUTE_MASK: the prefix length of the destination
 * @ROUTE_NEXTHOP: the gateway
 * @__ROUTE_MAX: the number of attributes
 */
enum route_attr {
	ROUTE_TARGET,
	ROUTE_MASK,
	ROUTE_NEXTHOP,
	__ROUTE_MAX,
};

static const struct blobmsg_policy route_policy[__ROUTE_MAX] = {
	[ROUTE_TARGET] = { .name = "target", .type = BLOBMSG_TYPE_STRING },
	[ROUTE_MASK] = { .name = "mask", .type = BLOBMSG_TYPE_INT32 },
	[ROUTE_NEXTHOP] = { .name = "nexthop", .type = BLOBMSG_TYPE_STRING },
};

static const char *const wan_names[] = { OB_WAN_IFACE, OB_WAN6_IFACE };

/**
 * struct published - the network set as the stack published it
 * @buf: the procd data of the last set
 * @sent: a copy of the data procd took last, or NULL
 * @dirty: the data in @buf has not reached procd yet
 * @warned: a failed publication was logged as a warning since the last
 *	    success
 * @path: what carries the WAN service in the last set, 0 for nothing
 * @restart: the interfaces of @wan_names to restart, because what carried
 *	     the service is replaced or gone
 */
struct published {
	struct blob_buf buf;
	struct blob_attr *sent;
	bool dirty;
	bool warned;
	uint32_t path;
	bool restart[ARRAY_SIZE(wan_names)];
};

/**
 * struct held - the comparison of what procd holds with what was sent
 * @want: the data that was sent
 * @same: procd holds the same data
 */
struct held {
	const struct blob_attr *want;
	bool same;
};

static struct published pub;

/**
 * publish_level - the log level of a failed publication
 *
 * The first failure after a success warns; the retries that fail the same
 * way go to the debug level.
 *
 * Return: LOG_WARNING or LOG_DEBUG.
 */
static int publish_level(void)
{
	int level = pub.warned ? LOG_DEBUG : LOG_WARNING;

	pub.warned = true;
	return level;
}

/**
 * publish - hand the set to procd and reload netifd
 *
 * Return: 0, or -EAGAIN when the set did not go out.
 */
static int publish(void)
{
	struct blob_attr *copy;
	struct blob_buf msg = {};
	int err;

	pub.dirty = true;

	blob_buf_init(&msg, 0);
	blobmsg_add_string(&msg, "name", ob_name);
	blobmsg_add_field(&msg, BLOBMSG_TYPE_TABLE, "data",
			  blobmsg_data(pub.buf.head),
			  blobmsg_data_len(pub.buf.head));

	err = ob_rpc_invoke("service", "set_data", msg.head, NULL, NULL);
	blob_buf_free(&msg);
	if (err) {
		ob_log(publish_level(), "procd: set_data: %s",
		       ubus_strerror(err));
		return -EAGAIN;
	}

	blob_buf_init(&msg, 0);
	err = ob_rpc_invoke("network", "reload", msg.head, NULL, NULL);
	blob_buf_free(&msg);
	if (err) {
		ob_log(publish_level(), "procd: network reload: %s",
		       ubus_strerror(err));
		return -EAGAIN;
	}

	copy = blob_memdup(pub.buf.head);
	if (!copy) {
		ob_log(publish_level(),
		       "procd: out of memory, the next publication repeats");
		return -EAGAIN;
	}
	free(pub.sent);
	pub.sent = copy;

	pub.dirty = false;
	pub.warned = false;
	ob_log(LOG_NOTICE, "procd: published, netifd reloading");
	return 0;
}

static void up_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	struct blob_attr *tb[__STATUS_MAX];
	bool *up = req->priv;

	blobmsg_parse(status_policy, __STATUS_MAX, tb, blob_data(msg),
		      blob_len(msg));
	*up = tb[STATUS_UP] && blobmsg_get_bool(tb[STATUS_UP]);
}

static int iface_invoke(const char *name, const char *method,
			ubus_data_handler_t cb, void *priv)
{
	struct blob_buf msg = {};
	char object[48];
	int err;

	snprintf(object, sizeof(object), "network.interface.%s", name);
	blob_buf_init(&msg, 0);
	err = ob_rpc_invoke(object, method, msg.head, cb, priv);
	blob_buf_free(&msg);
	return err;
}

static int iface_restart(const char *name)
{
	bool up = false;
	int err;

	err = iface_invoke(name, "status", up_cb, &up);
	if (err && err != UBUS_STATUS_NOT_FOUND) {
		ob_log(publish_level(), "netifd: status of %s: %s", name,
		       ubus_strerror(err));
		return -EAGAIN;
	}
	if (!up)
		return 0;
	err = iface_invoke(name, "restart", NULL, NULL);
	if (err == UBUS_STATUS_CONNECTION_FAILED) {
		ob_log(publish_level(), "netifd: restart of %s: %s", name,
		       ubus_strerror(err));
		return -EAGAIN;
	}
	if (err && err != UBUS_STATUS_TIMEOUT) {
		ob_log(LOG_WARNING, "netifd: restart of %s: %s", name,
		       ubus_strerror(err));
		return 0;
	}
	ob_log(LOG_NOTICE, "netifd: the path of %s changed, restart sent%s",
	       name, err ? ", no answer yet" : "");
	return err ? -ETIMEDOUT : 0;
}

static int wan_restart(void)
{
	unsigned int i;
	int err;

	for (i = 0; i < ARRAY_SIZE(wan_names); i++) {
		if (!pub.restart[i])
			continue;
		err = iface_restart(wan_names[i]);
		pub.restart[i] = err == -EAGAIN;
		if (err)
			return -EAGAIN;
	}
	pub.warned = false;
	return 0;
}

static void wan_follow(const struct ob_network *net)
{
	unsigned int i;

	for (i = 0; i < net->n_ifaces; i++) {
		if (net->ifaces[i].role == OB_IFACE_WAN)
			break;
	}
	if (i == net->n_ifaces)
		return;
	if (pub.path && pub.path != net->ifaces[i].path)
		memset(pub.restart, true, sizeof(pub.restart));
	pub.path = net->ifaces[i].path;
}

/**
 * ob_network_stop - free the published set
 */
void ob_network_stop(void)
{
	blob_buf_free(&pub.buf);
	free(pub.sent);
	memset(&pub, 0, sizeof(pub));
}

/**
 * ob_network_publish - declare the bridges and interfaces the stack wants
 * @net: the whole set
 *
 * Every publication carries the whole set: what an earlier set named and
 * this one does not is taken down. The distribution owns every bring-up;
 * the caller creates only the network devices the distribution cannot
 * create, then names them as ports or as the device of an interface. A
 * set equal to the one published before costs nothing. When the path of the
 * WAN in the set before is replaced or gone, each WAN interface that is up
 * starts again, so that its client asks for a new lease. One that is not up
 * asks already.
 *
 * Return: 0; -EINVAL when a count of @net exceeds its array; or -EAGAIN
 * when the distribution did not take the set or a restart is left, then call
 * ob_network_retry().
 */
int ob_network_publish(const struct ob_network *net)
{
	if (!ob_network_valid(net))
		return -EINVAL;
	blob_buf_init(&pub.buf, 0);
	ob_network_fill(&pub.buf, net);
	wan_follow(net);

	if (!pub.dirty && pub.sent &&
	    blob_len(pub.sent) == blob_len(pub.buf.head) &&
	    !memcmp(pub.sent, pub.buf.head, blob_raw_len(pub.buf.head)))
		return wan_restart();

	return publish() ? -EAGAIN : wan_restart();
}

/**
 * ob_network_retry - send again what a failed publication left behind
 *
 * The bus may be away when the set changes. The set is kept, so the next
 * attempt sends the same one. The same holds for a restart of the WAN. A
 * call ends at the first request that gets no answer.
 */
void ob_network_retry(void)
{
	if (pub.dirty && pub.buf.head && publish())
		return;
	wan_restart();
}

/**
 * held_cb - compare what procd holds for this service with the set sent
 * @req: the get_data request
 * @type: unused
 * @msg: the data of the services procd holds
 */
static void held_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	struct held *held = req->priv;
	struct blob_attr *svc, *inst;
	size_t rem, rem2;

	blobmsg_for_each_attr(svc, msg, rem) {
		if (strcmp(blobmsg_name(svc), ob_name))
			continue;
		blobmsg_for_each_attr(inst, svc, rem2) {
			if (ob_network_held(inst, held->want))
				held->same = true;
		}
	}
}

/**
 * ob_network_reconcile - publish again when the distribution lost the set
 *
 * Nothing tells the stack that procd lost its service data. A set
 * believed published is never sent again, so the devices and interfaces
 * it declares would stay gone until the set changed or the daemon
 * restarted. Read back what procd holds and publish again when it is not
 * what went out.
 */
void ob_network_reconcile(void)
{
	struct held held = { .want = pub.sent };
	struct blob_buf msg = {};

	if (pub.dirty || !pub.sent)
		return;

	blob_buf_init(&msg, 0);
	blobmsg_add_string(&msg, "name", ob_name);
	if (ob_rpc_invoke("service", "get_data", msg.head, held_cb, &held)) {
		blob_buf_free(&msg);
		return;
	}
	blob_buf_free(&msg);

	if (held.same)
		return;

	ob_log(LOG_WARNING,
	       "procd: the published set is gone, publishing it again");
	publish();
}

/**
 * ip_parse - an IPv4 address from its text
 * @text: the dotted quad
 *
 * Return: the address in host byte order, or 0 for a text that is not one.
 */
static uint32_t ip_parse(const char *text)
{
	struct in_addr addr;

	if (inet_pton(AF_INET, text, &addr) != 1)
		return 0;
	return ntohl(addr.s_addr);
}

/**
 * prefix_mask - the netmask of a prefix length
 * @prefix: the prefix length
 *
 * Return: the netmask in host byte order.
 */
static uint32_t prefix_mask(unsigned int prefix)
{
	if (!prefix)
		return 0;
	if (prefix >= 32)
		return 0xffffffff;
	return 0xffffffff << (32 - prefix);
}

/**
 * status_address - take the first IPv4 address of an interface status
 * @cur: the status, filled
 * @list: the ipv4-address array, or NULL
 */
static void status_address(struct ob_iface_status *cur, struct blob_attr *list)
{
	struct blob_attr *tb[__ADDR_MAX], *cur_attr;
	size_t rem;

	if (!list)
		return;
	blobmsg_for_each_attr(cur_attr, list, rem) {
		blobmsg_parse(addr_policy, __ADDR_MAX, tb,
			      blobmsg_data(cur_attr),
			      blobmsg_data_len(cur_attr));
		if (!tb[ADDR_ADDRESS])
			continue;
		cur->address = ip_parse(blobmsg_get_string(tb[ADDR_ADDRESS]));
		cur->mask = tb[ADDR_MASK] ?
			    prefix_mask(blobmsg_get_u32(tb[ADDR_MASK])) : 0;
		return;
	}
}

/**
 * status_gateway - take the gateway of the default route of an interface
 * @cur: the status, filled
 * @list: the route array, or NULL
 */
static void status_gateway(struct ob_iface_status *cur, struct blob_attr *list)
{
	struct blob_attr *tb[__ROUTE_MAX], *cur_attr;
	size_t rem;

	if (!list)
		return;
	blobmsg_for_each_attr(cur_attr, list, rem) {
		blobmsg_parse(route_policy, __ROUTE_MAX, tb,
			      blobmsg_data(cur_attr),
			      blobmsg_data_len(cur_attr));
		if (!tb[ROUTE_TARGET] || !tb[ROUTE_NEXTHOP] ||
		    strcmp(blobmsg_get_string(tb[ROUTE_TARGET]), "0.0.0.0") ||
		    (tb[ROUTE_MASK] && blobmsg_get_u32(tb[ROUTE_MASK])))
			continue;
		cur->gateway = ip_parse(blobmsg_get_string(tb[ROUTE_NEXTHOP]));
		return;
	}
}

/**
 * status_dns - take the first two DNS servers of an interface status
 * @cur: the status, filled
 * @list: the dns-server array, or NULL
 */
static void status_dns(struct ob_iface_status *cur, struct blob_attr *list)
{
	struct blob_attr *cur_attr;
	unsigned int n = 0;
	size_t rem;

	if (!list)
		return;
	blobmsg_for_each_attr(cur_attr, list, rem) {
		if (blobmsg_type(cur_attr) != BLOBMSG_TYPE_STRING || n >= 2)
			continue;
		cur->dns[n++] = ip_parse(blobmsg_get_string(cur_attr));
	}
}

/**
 * status_cb - read the status netifd reports for an interface
 * @req: the status request
 * @type: unused
 * @msg: the status
 *
 * A gateway or DNS servers the interface does not use, because it takes
 * no default route or no peer DNS, come from its inactive settings.
 */
static void status_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	struct ob_iface_status *cur = req->priv;
	struct blob_attr *tb[__STATUS_MAX];

	blobmsg_parse(status_policy, __STATUS_MAX, tb, blob_data(msg),
		      blob_len(msg));
	if (!tb[STATUS_UP] || !blobmsg_get_bool(tb[STATUS_UP]))
		return;
	cur->up = true;
	status_address(cur, tb[STATUS_IPV4]);
	status_gateway(cur, tb[STATUS_ROUTE]);
	status_dns(cur, tb[STATUS_DNS]);
	if (!tb[STATUS_INACTIVE])
		return;
	blobmsg_parse(status_policy, __STATUS_MAX, tb,
		      blobmsg_data(tb[STATUS_INACTIVE]),
		      blobmsg_data_len(tb[STATUS_INACTIVE]));
	if (!cur->gateway)
		status_gateway(cur, tb[STATUS_ROUTE]);
	if (!cur->dns[0])
		status_dns(cur, tb[STATUS_DNS]);
}

/**
 * ob_iface_status - the IPv4 state of an interface the stack declared
 * @name: the interface name, as the published set names it
 * @out: up, the address, the mask, the default gateway and two DNS
 *	 servers, in host byte order; all zero while the interface is down
 *
 * The gateway and the DNS servers of an interface that takes no default
 * route and no peer DNS are reported too.
 *
 * Return: 0, or -EIO when the distribution did not answer.
 */
int ob_iface_status(const char *name, struct ob_iface_status *out)
{
	memset(out, 0, sizeof(*out));
	if (!iface_invoke(name, "status", status_cb, out))
		return 0;
	memset(out, 0, sizeof(*out));
	return -EIO;
}
