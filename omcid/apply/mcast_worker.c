// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>

#include <linux/netlink.h>

#include "apply/mcast_worker.h"

#define WORKER_FD	3

static int job_delete(struct pon_nl *rtnl, unsigned int ifindex,
		      const struct mcast_job *job)
{
	unsigned int i;
	int err;

	for (i = 0; i < job->n_delete; i++) {
		struct oa_filter_seen seen =
			tcrules_flow_seen(job->dir, job->index,
					  job->flow.n + i);

		err = oa_tc_filter_del(rtnl, ifindex, &seen);
		if (err && err != -ENOENT)
			return err;
	}
	return 0;
}

static int job_run(struct pon_nl *rtnl, const struct mcast_job *job)
{
	unsigned int ifindex = if_nametoindex(job->flow.device);
	unsigned int i;
	int err;

	if (!ifindex)
		return job->open ? -ENODEV : 0;
	for (i = 0; i < job->flow.n; i++) {
		err = oa_tc_filter_replace(rtnl, ifindex, &job->flow.filter[i]);
		if (err)
			return err;
	}
	return job_delete(rtnl, ifindex, job);
}

static int worker_run(int fd)
{
	struct mcast_job job;
	struct pon_nl rtnl;

	if (pon_nl_open(&rtnl, NETLINK_ROUTE))
		return 1;
	while (recv(fd, &job, sizeof(job), 0) == sizeof(job)) {
		struct mcast_done done = {
			.index = job.index,
			.open = job.open,
			.n = job.flow.n,
			.error = job_run(&rtnl, &job),
		};

		if (send(fd, &done, sizeof(done), MSG_NOSIGNAL) < 0)
			return 1;
	}
	return 0;
}

static void worker_child(int fd)
{
	sigset_t none;

	sigemptyset(&none);
	signal(SIGCHLD, SIG_DFL);
	signal(SIGINT, SIG_IGN);
	signal(SIGTERM, SIG_DFL);
	sigprocmask(SIG_SETMASK, &none, NULL);
	prctl(PR_SET_PDEATHSIG, SIGKILL);
	if (dup2(fd, WORKER_FD) != WORKER_FD)
		_exit(1);
	syscall(SYS_close_range, WORKER_FD + 1, ~0U, 0);
	_exit(worker_run(WORKER_FD));
}

/**
 * mcast_worker_start - start the worker
 *
 * It ends when its socket is closed. While the kernel holds it, that takes
 * until the call returns; the daemon does not wait for it.
 *
 * Return: the socket of the worker, which does not block, or a negative
 * errno.
 */
int mcast_worker_start(void)
{
	int fds[2], err;
	pid_t pid;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds))
		return -errno;
	pid = fork();
	if (!pid)
		worker_child(fds[1]);
	err = -errno;
	close(fds[1]);
	if (pid > 0 && !fcntl(fds[0], F_SETFL, O_NONBLOCK))
		return fds[0];
	close(fds[0]);
	return err;
}

/**
 * mcast_worker_send - give a job to the worker
 * @fd: the socket of the worker
 * @job: the job
 *
 * At most MCAST_JOBS_MAX jobs can wait for their result.
 *
 * Return: 0, or a negative errno.
 */
int mcast_worker_send(int fd, const struct mcast_job *job)
{
	return send(fd, job, sizeof(*job), MSG_NOSIGNAL) < 0 ? -errno : 0;
}

/**
 * mcast_worker_recv - take the result of a job
 * @fd: the socket of the worker
 * @done: the result, written
 *
 * Return: 0, -EAGAIN when none waits, or -EPIPE when the worker ended.
 */
int mcast_worker_recv(int fd, struct mcast_done *done)
{
	ssize_t len = recv(fd, done, sizeof(*done), 0);

	if (len == sizeof(*done))
		return 0;
	return len < 0 && (errno == EAGAIN || errno == EINTR) ? -EAGAIN : -EPIPE;
}
