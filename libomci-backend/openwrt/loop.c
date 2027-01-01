// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

#include <libubox/uloop.h>
#include <libubox/ulog.h>

#include "internal.h"

/**
 * struct ob_fd - a descriptor the loop watches
 * @ufd: the uloop descriptor
 * @cb: called with the events that occurred
 * @priv: passed to @cb
 */
struct ob_fd {
	struct uloop_fd ufd;
	ob_fd_cb cb;
	void *priv;
};

/**
 * struct ob_timer - a one-shot timer
 * @timeout: the uloop timeout
 * @cb: called when the timer expires
 * @priv: passed to @cb
 */
struct ob_timer {
	struct uloop_timeout timeout;
	ob_timer_cb cb;
	void *priv;
};

char ob_name[OB_NAME_MAX];

/**
 * signal_cb - end the event loop at SIGTERM or SIGINT
 * @sig: the signal
 */
static void signal_cb(struct uloop_signal *sig)
{
	uloop_end();
}

static struct uloop_signal sigterm = { .signo = SIGTERM, .cb = signal_cb };
static struct uloop_signal sigint = { .signo = SIGINT, .cb = signal_cb };

/**
 * ob_init - start the log, the event loop, the trace rings and the bus
 * @name: the name of the daemon: the log identity, the prefix of the
 *	  trace rings, the service the network set is published under
 * @flags: OB_LOG_STDERR to log to stderr as well
 *
 * SIGTERM and SIGINT end ob_run().
 *
 * Return: 0, or a negative errno.
 */
int ob_init(const char *name, unsigned int flags)
{
	int channels = ULOG_SYSLOG;

	if (flags & OB_LOG_STDERR)
		channels |= ULOG_STDIO;
	snprintf(ob_name, sizeof(ob_name), "%s", name);
	ulog_open(channels, LOG_DAEMON, ob_name);
	if (uloop_init())
		return -EIO;
	ob_trace_start();
	uloop_signal_add(&sigterm);
	uloop_signal_add(&sigint);
	ob_rpc_start();
	return 0;
}

/**
 * ob_run - run the event loop until ob_stop() or a signal ends it
 */
void ob_run(void)
{
	uloop_run();
}

/**
 * ob_stop - make ob_run() return
 */
void ob_stop(void)
{
	uloop_end();
}

/**
 * ob_done - release what ob_init() set up
 */
void ob_done(void)
{
	ob_network_stop();
	ob_rpc_stop();
	ob_trace_stop();
	uloop_done();
}

/**
 * events_to_uloop - the uloop flags of a set of events
 * @events: OB_READ, OB_WRITE
 *
 * ULOOP_ERROR_CB is always set: without it, uloop drops a descriptor that
 * fails without a word to the caller.
 *
 * Return: the flags.
 */
static unsigned int events_to_uloop(unsigned int events)
{
	unsigned int flags = ULOOP_ERROR_CB;

	if (events & OB_READ)
		flags |= ULOOP_READ;
	if (events & OB_WRITE)
		flags |= ULOOP_WRITE;
	return flags;
}

/**
 * fd_cb - hand the events of a descriptor to its callback
 * @ufd: the uloop descriptor
 * @flags: the ULOOP_ flags that occurred
 *
 * An error is reported once as OB_ERROR and then cleared.
 */
static void fd_cb(struct uloop_fd *ufd, unsigned int flags)
{
	struct ob_fd *watch = container_of(ufd, struct ob_fd, ufd);
	unsigned int events = 0;

	if (flags & ULOOP_READ)
		events |= OB_READ;
	if (flags & ULOOP_WRITE)
		events |= OB_WRITE;
	if (ufd->error) {
		ufd->error = false;
		events |= OB_ERROR;
	}
	watch->cb(watch->priv, events);
}

/**
 * ob_fd_add - watch a descriptor
 * @fd: the descriptor
 * @events: OB_READ, OB_WRITE; OB_ERROR is accepted and always implied
 * @cb: called with the events that occurred
 * @priv: passed to @cb
 *
 * An error on the descriptor is always reported, as OB_ERROR, whatever
 * @events asks for; the callback must read from the descriptor to consume
 * it, or remove the descriptor.
 *
 * Return: the handle, or NULL when it cannot be allocated or the loop
 * refuses the descriptor.
 */
struct ob_fd *ob_fd_add(int fd, unsigned int events, ob_fd_cb cb, void *priv)
{
	struct ob_fd *watch = calloc(1, sizeof(*watch));

	if (!watch)
		return NULL;
	watch->ufd.fd = fd;
	watch->ufd.cb = fd_cb;
	watch->cb = cb;
	watch->priv = priv;
	if (ob_fd_events(watch, events)) {
		free(watch);
		return NULL;
	}
	return watch;
}

/**
 * ob_fd_events - change the events a descriptor is watched for
 * @watch: the handle
 * @events: OB_READ, OB_WRITE; without either the descriptor is not
 *	    watched until the next call. OB_ERROR is always implied.
 *
 * Return: 0, or a negative errno.
 */
int ob_fd_events(struct ob_fd *watch, unsigned int events)
{
	return uloop_fd_add(&watch->ufd, events_to_uloop(events)) < 0 ?
	       -EIO : 0;
}

/**
 * ob_fd_del - stop watching a descriptor and free the handle
 * @watch: the handle, or NULL
 *
 * The descriptor stays open.
 */
void ob_fd_del(struct ob_fd *watch)
{
	if (!watch)
		return;
	if (watch->ufd.registered)
		uloop_fd_delete(&watch->ufd);
	free(watch);
}

/**
 * timer_cb - hand the expiry of a timer to its callback
 * @ut: the uloop timeout
 */
static void timer_cb(struct uloop_timeout *ut)
{
	struct ob_timer *timer = container_of(ut, struct ob_timer, timeout);

	timer->cb(timer->priv);
}

/**
 * ob_timer_new - allocate a one-shot timer
 * @cb: called when the timer expires
 * @priv: passed to @cb
 *
 * Return: the handle, or NULL.
 */
struct ob_timer *ob_timer_new(ob_timer_cb cb, void *priv)
{
	struct ob_timer *timer = calloc(1, sizeof(*timer));

	if (!timer)
		return NULL;
	timer->timeout.cb = timer_cb;
	timer->cb = cb;
	timer->priv = priv;
	return timer;
}

/**
 * ob_timer_set - arm a timer, or arm it again
 * @timer: the handle
 * @ms: milliseconds from now
 */
void ob_timer_set(struct ob_timer *timer, unsigned int ms)
{
	uloop_timeout_set(&timer->timeout, ms);
}

/**
 * ob_timer_cancel - stop a timer
 * @timer: the handle, or NULL
 */
void ob_timer_cancel(struct ob_timer *timer)
{
	if (timer)
		uloop_timeout_cancel(&timer->timeout);
}

/**
 * ob_timer_free - stop a timer and free the handle
 * @timer: the handle, or NULL
 */
void ob_timer_free(struct ob_timer *timer)
{
	ob_timer_cancel(timer);
	free(timer);
}
