/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: the worker of the multicast flows
 *
 * A process of its own writes the filters that joins open and close. The
 * kernel can take the RTNL lock for a filter, and another holder can keep that
 * lock for a long time. So this process waits, and the event loop, which
 * answers the OLT, does not.
 */
#ifndef OMCID_APPLY_MCAST_WORKER_H
#define OMCID_APPLY_MCAST_WORKER_H

#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>

#include "apply/tcrules.h"

#define MCAST_JOBS_MAX		8

/**
 * struct mcast_job - a flow to open or to close
 * @index: the index of the flow
 * @open: whether to open it
 * @dir: the direction of its filters, enum oa_dir
 * @n_delete: the number of its filters to delete, after the first @flow.n
 * @flow: the device, and the filters to install
 */
struct mcast_job {
	uint32_t index;
	bool open;
	uint8_t dir;
	uint8_t n_delete;
	struct tc_flow flow;
};

/**
 * struct mcast_done - a job that the worker finished
 * @index: the index of the flow
 * @open: whether the job was to open it
 * @n: the number of its filters that are there without an error
 * @error: 0, or a negative errno
 */
struct mcast_done {
	uint32_t index;
	bool open;
	uint8_t n;
	int32_t error;
};

int mcast_worker_start(void);
int mcast_worker_send(int fd, const struct mcast_job *job);
int mcast_worker_recv(int fd, struct mcast_done *done);

#endif
