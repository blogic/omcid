// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "internal.h"
#include "test.h"

#define T_WAN		"network.interface.wan"
#define T_WAN6		"network.interface.wan6"

char ob_name[OB_NAME_MAX] = "test";

static struct ob_network net;
static struct blob_buf status;
static int bus_err, status_err, restart_err;
static unsigned int n_status, n_log;
static bool wan_up, wan6_up;
static unsigned int n_wan, n_wan6, n_reload;

void ob_log(int priority, const char *fmt, ...)
{
	n_log++;
}

const char *ubus_strerror(int error)
{
	return "error";
}

static int t_iface_invoke(const char *method, bool *up, unsigned int *restarts,
			   ubus_data_handler_t cb, void *priv)
{
	struct ubus_request req = { .priv = priv };

	if (!strcmp(method, "restart")) {
		CHECK(*up);
		if (restart_err && restart_err != UBUS_STATUS_TIMEOUT)
			return restart_err;
		*up = false;
		(*restarts)++;
		return restart_err;
	}
	CHECK(!strcmp(method, "status"));
	n_status++;
	if (status_err)
		return status_err;
	blob_buf_init(&status, 0);
	blobmsg_add_u8(&status, "up", *up);
	cb(&req, 0, status.head);
	return 0;
}

int ob_rpc_invoke(const char *object, const char *method, struct blob_attr *msg,
		  ubus_data_handler_t cb, void *priv)
{
	if (bus_err)
		return bus_err;
	if (!strcmp(object, T_WAN))
		return t_iface_invoke(method, &wan_up, &n_wan, cb, priv);
	if (!strcmp(object, T_WAN6))
		return t_iface_invoke(method, &wan6_up, &n_wan6, cb, priv);
	if (!strcmp(object, "network") && !strcmp(method, "reload"))
		n_reload++;
	return 0;
}

static void t_restarts_check(unsigned int restarts)
{
	CHECK(n_wan == restarts);
	CHECK(n_wan6 == restarts);
}

static void t_wan_set(bool up)
{
	wan_up = up;
	wan6_up = up;
}

static void t_publish(uint32_t path)
{
	memset(&net, 0, sizeof(net));
	net.n_ifaces = 1;
	net.ifaces[0].role = OB_IFACE_WAN;
	net.ifaces[0].path = path;
	snprintf(net.ifaces[0].device, sizeof(net.ifaces[0].device), "pon0");
	CHECK(ob_network_publish(&net) == (bus_err ? -EAGAIN : 0));
}

static void t_start(void)
{
	ob_network_stop();
	bus_err = status_err = restart_err = 0;
	t_wan_set(false);
	n_wan = n_wan6 = n_reload = n_status = n_log = 0;
}

/**
 * test_boot - no restart at a boot or a restart of the daemon
 *
 * The set before the provisioning has no path. The client can have a lease
 * before the set that names the path.
 */
static void test_boot(void)
{
	t_start();
	t_publish(0);
	t_wan_set(true);
	t_publish(261);
	t_publish(261);
	ob_network_retry();
	t_restarts_check(0);
	CHECK(n_reload == 1);
}

/**
 * test_link_loss - no restart beside the one that the carrier gives
 *
 * The path stays the same, or it is another one while the client that
 * started at the carrier has no lease.
 */
static void test_link_loss(void)
{
	t_start();
	t_publish(261);
	t_wan_set(true);
	t_publish(261);
	t_restarts_check(0);
	t_wan_set(false);
	t_publish(261);
	t_publish(300);
	t_restarts_check(0);
}

/**
 * test_replaced - one restart when the OLT deletes the path and creates it
 */
static void test_replaced(void)
{
	static const uint32_t between[] = { 267, 0 };
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(between); i++) {
		t_start();
		t_publish(261);
		t_wan_set(true);
		t_publish(between[i]);
		t_restarts_check(1);
		t_publish(261);
		t_restarts_check(1);
		t_wan_set(true);
		ob_network_retry();
		t_restarts_check(1);
		t_publish(between[i]);
		t_restarts_check(2);
	}
}

/**
 * test_short_path - a short other path in a provisioning
 *
 * It gives no restart before the first lease and one after it.
 */
static void test_short_path(void)
{
	t_start();
	t_publish(0);
	t_publish(267);
	t_publish(261);
	t_restarts_check(0);
	t_wan_set(true);
	t_publish(267);
	t_publish(261);
	t_restarts_check(1);
}

/**
 * test_one_up - only the interface that is up starts again
 */
static void test_one_up(void)
{
	t_start();
	t_publish(261);
	wan_up = true;
	t_publish(267);
	CHECK(n_wan == 1);
	CHECK(n_wan6 == 0);
}

/**
 * test_retry - a restart the bus did not take goes out later, once
 *
 * A new set goes out with it.
 */
static void test_retry(void)
{
	t_start();
	t_publish(261);
	t_wan_set(true);
	bus_err = UBUS_STATUS_CONNECTION_FAILED;
	t_publish(267);
	ob_network_retry();
	t_restarts_check(0);
	bus_err = 0;
	ob_network_retry();
	ob_network_retry();
	t_restarts_check(1);

	t_wan_set(true);
	bus_err = UBUS_STATUS_CONNECTION_FAILED;
	net.n_ifaces = 2;
	net.ifaces[0].path = 261;
	net.ifaces[1].role = OB_IFACE_L2;
	snprintf(net.ifaces[1].device, sizeof(net.ifaces[1].device), "gmap11");
	CHECK(ob_network_publish(&net) == -EAGAIN);
	bus_err = 0;
	ob_network_retry();
	t_restarts_check(2);
	CHECK(n_reload == 2);
	t_wan_set(true);
	t_publish(267);
	t_restarts_check(3);
	CHECK(n_reload == 3);
}

static void t_replace(void)
{
	t_start();
	t_publish(261);
	t_wan_set(true);
	n_log = 0;
	net.ifaces[0].path = 267;
}

/**
 * test_status_error - a status that does not come asks one interface only
 * @err: the error
 *
 * The restarts stay and go out once netifd answers.
 */
static void test_status_error(int err)
{
	t_replace();
	status_err = err;
	CHECK(ob_network_publish(&net) == -EAGAIN);
	CHECK(n_status == 1);
	CHECK(n_log == 1);
	ob_network_retry();
	CHECK(n_status == 2);
	t_restarts_check(0);
	status_err = 0;
	ob_network_retry();
	ob_network_retry();
	t_restarts_check(1);
	CHECK(n_status == 4);
}

/**
 * test_status_absent - an interface that netifd does not know is not up
 */
static void test_status_absent(void)
{
	t_replace();
	status_err = UBUS_STATUS_NOT_FOUND;
	CHECK(!ob_network_publish(&net));
	CHECK(n_status == 2);
	status_err = 0;
	ob_network_retry();
	t_restarts_check(0);
}

/**
 * test_restart_timeout - a restart without an answer goes out once
 *
 * The one of wan6 follows with the next call. A client that has a new lease
 * by then keeps it.
 */
static void test_restart_timeout(void)
{
	t_replace();
	restart_err = UBUS_STATUS_TIMEOUT;
	CHECK(ob_network_publish(&net) == -EAGAIN);
	CHECK(n_wan == 1);
	CHECK(n_wan6 == 0);
	CHECK(n_log == 1);
	wan_up = true;
	ob_network_retry();
	t_restarts_check(1);
	wan6_up = true;
	ob_network_retry();
	t_restarts_check(1);
	CHECK(n_log == 2);
}

/**
 * test_restart_refused - a restart that netifd refuses is logged and dropped
 */
static void test_restart_refused(void)
{
	t_replace();
	restart_err = UBUS_STATUS_UNKNOWN_ERROR;
	CHECK(!ob_network_publish(&net));
	CHECK(n_log == 2);
	restart_err = 0;
	ob_network_retry();
	t_restarts_check(0);
}

/**
 * main - run the tests
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	test_boot();
	test_link_loss();
	test_replaced();
	test_short_path();
	test_one_up();
	test_retry();
	test_status_error(UBUS_STATUS_TIMEOUT);
	test_status_error(UBUS_STATUS_NO_DATA);
	test_status_absent();
	test_restart_timeout();
	test_restart_refused();
	ob_network_stop();
	blob_buf_free(&status);
	printf("test-publish: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
