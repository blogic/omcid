// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

#include <libubox/uloop.h>

#include "internal.h"
#include "test.h"

#define T_WAIT_MS	200
#define T_CALLS		2

static unsigned int calls;
static unsigned int errors;

/**
 * ob_trace_start - nothing to trace
 */
void ob_trace_start(void)
{
}

/**
 * ob_trace_stop - nothing to trace
 */
void ob_trace_stop(void)
{
}

/**
 * ob_rpc_start - no bus
 */
void ob_rpc_start(void)
{
}

/**
 * ob_rpc_stop - no bus
 */
void ob_rpc_stop(void)
{
}

/**
 * ob_network_stop - no network set
 */
void ob_network_stop(void)
{
}

/**
 * t_fd_cb - count the calls and the errors of a descriptor
 * @priv: unused
 * @events: what occurred
 */
static void t_fd_cb(void *priv, unsigned int events)
{
	calls++;
	if (events & OB_ERROR)
		errors++;
	if (calls >= T_CALLS)
		uloop_end();
}

/**
 * test_refused - a descriptor the loop refuses gives no handle
 */
static void test_refused(void)
{
	CHECK(!ob_fd_add(-1, OB_READ, t_fd_cb, NULL));
}

/**
 * test_error_reported - an error reaches the callback unasked
 *
 * The write end of a pipe closes. The read end, watched for OB_READ only,
 * reports OB_ERROR and stays watched.
 */
static void test_error_reported(void)
{
	struct uloop_timeout timeout = { .cb = t_timeout };
	struct ob_fd *watch;
	int fds[2];

	CHECK(!pipe(fds));
	close(fds[1]);
	watch = ob_fd_add(fds[0], OB_READ, t_fd_cb, NULL);
	CHECK(watch);
	uloop_timeout_set(&timeout, T_WAIT_MS);
	uloop_run();
	uloop_timeout_cancel(&timeout);
	CHECK(calls >= T_CALLS);
	CHECK(errors >= 1);
	ob_fd_del(watch);
	close(fds[0]);
}

/**
 * main - run the cases of the descriptors of the event loop
 *
 * The cases cover a descriptor the loop refuses and an error the caller
 * did not ask for.
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	uloop_init();
	test_refused();
	test_error_reported();
	uloop_done();
	printf("test-loop: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
