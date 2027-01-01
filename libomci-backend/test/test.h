/* SPDX-License-Identifier: LGPL-2.1-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef LIBOMCI_BACKEND_TEST_H
#define LIBOMCI_BACKEND_TEST_H

#include <stdio.h>

#include <libubox/uloop.h>

#define CHECK(cond) do { \
	checks++; \
	if (!(cond)) { \
		failures++; \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #cond); \
	} \
} while (0)

static unsigned int checks;
static unsigned int failures;

/**
 * t_timeout - end a wait
 * @timeout: the timer
 */
static inline void t_timeout(struct uloop_timeout *timeout)
{
	uloop_end();
}

#endif
