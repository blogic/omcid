// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "internal.h"

#define FACTORY_RESET	"/usr/libexec/omci/factory-reset"
#define REBOOT_ONU	"/usr/libexec/omci/reboot-onu"
#ifndef ONU_DISABLED
#define ONU_DISABLED	"/usr/libexec/omci/onu-disabled"
#endif

/**
 * ob_reboot - restart the system
 *
 * Does not return when the restart starts.
 */
void ob_reboot(void)
{
	execl("/sbin/reboot", "reboot", (char *)NULL);
	ob_log(LOG_ERR, "cannot run /sbin/reboot: %s", strerror(errno));
}

/**
 * ob_factory_reset - hand a factory reset request to the platform
 * @vendor: the vendor id of the OLT that asked, four characters
 *
 * What a factory reset means belongs to the platform, so this runs its
 * helper and decides nothing.
 *
 * Return: 0 when the helper started, or a negative errno.
 */
int ob_factory_reset(const char *vendor)
{
	pid_t pid = fork();

	if (pid < 0) {
		int err = errno;

		ob_log(LOG_ERR, "cannot run %s: %s", FACTORY_RESET,
		       strerror(err));
		return -err;
	}
	if (!pid) {
		execl(FACTORY_RESET, FACTORY_RESET, vendor, (char *)NULL);
		_exit(127);
	}
	return 0;
}

/**
 * ob_reboot_request - hand the OLT's request for a reboot to the platform
 * @depth: the reboot depth of ITU-T G.9807.1 Table C.11.23A, 1 to 3
 * @image: the reboot image, 0 for the committed image, 1 for the other
 *
 * What a reboot of each depth and image means belongs to the platform, so
 * this runs its helper and decides nothing.
 *
 * Return: 0 when the helper started, or a negative errno.
 */
int ob_reboot_request(unsigned int depth, unsigned int image)
{
	char depth_text[12];
	char image_text[12];
	pid_t pid;

	snprintf(depth_text, sizeof(depth_text), "%u", depth);
	snprintf(image_text, sizeof(image_text), "%u", image);
	pid = fork();
	if (pid < 0) {
		int err = errno;

		ob_log(LOG_ERR, "cannot run %s: %s", REBOOT_ONU, strerror(err));
		return -err;
	}
	if (!pid) {
		execl(REBOOT_ONU, REBOOT_ONU, depth_text, image_text,
		      (char *)NULL);
		_exit(127);
	}
	return 0;
}

/**
 * onu_disabled_start - start the helper that keeps the disabled state
 * @call: the verb, get or set
 * @value: the state for set, or NULL
 * @out: the descriptor the helper writes to, or -1 to leave its stdout
 *
 * Return: the process ID, or a negative errno.
 */
static pid_t onu_disabled_start(const char *call, const char *value, int out)
{
	pid_t pid = fork();

	if (pid < 0) {
		int err = errno;

		ob_log(LOG_ERR, "cannot run %s: %s", ONU_DISABLED,
		       strerror(err));
		return -err;
	}
	if (pid)
		return pid;
	if (out >= 0)
		dup2(out, STDOUT_FILENO);
	execl(ONU_DISABLED, ONU_DISABLED, call, value, (char *)NULL);
	_exit(127);
}

/**
 * onu_disabled_wait - wait for the helper that keeps the disabled state
 * @pid: its process ID
 * @call: the verb it ran, for the log
 *
 * Return: 0 when it exited with 0, -EIO when it failed, or another
 * negative errno.
 */
static int onu_disabled_wait(pid_t pid, const char *call)
{
	int status;

	while (waitpid(pid, &status, 0) < 0) {
		int err = errno;

		if (err == EINTR)
			continue;
		ob_log(LOG_ERR, "cannot wait for %s %s: %s", ONU_DISABLED, call,
		       strerror(err));
		return -err;
	}
	if (WIFEXITED(status) && !WEXITSTATUS(status))
		return 0;
	ob_log(LOG_ERR, "%s %s failed, status 0x%x", ONU_DISABLED, call,
	       status);
	return -EIO;
}

/**
 * onu_disabled_read - read the one character the helper prints
 * @fd: the read end of its stdout
 * @text: the character
 *
 * Return: 1, 0 at the end of the output, or -1 with errno set.
 */
static ssize_t onu_disabled_read(int fd, char *text)
{
	ssize_t len;

	do {
		len = read(fd, text, 1);
	} while (len < 0 && errno == EINTR);
	return len;
}

/**
 * ob_onu_disabled_get - read the disabled state the platform keeps
 * @disabled: true when the OLT disabled the ONU, written on success
 *
 * Runs the helper of the platform and waits for it.
 *
 * Return: 0, or a negative errno.
 */
int ob_onu_disabled_get(bool *disabled)
{
	char text = 0;
	int fds[2];
	ssize_t len;
	pid_t pid;
	int err;

	if (pipe2(fds, O_CLOEXEC) < 0) {
		err = errno;
		ob_log(LOG_ERR, "cannot run %s: %s", ONU_DISABLED,
		       strerror(err));
		return -err;
	}
	pid = onu_disabled_start("get", NULL, fds[1]);
	close(fds[1]);
	if (pid < 0) {
		close(fds[0]);
		return pid;
	}
	len = onu_disabled_read(fds[0], &text);
	close(fds[0]);
	err = onu_disabled_wait(pid, "get");
	if (err)
		return err;
	if (len != 1 || (text != '0' && text != '1')) {
		ob_log(LOG_ERR, "%s get printed neither 0 nor 1", ONU_DISABLED);
		return -EPROTO;
	}
	*disabled = text == '1';
	return 0;
}

/**
 * ob_onu_disabled_set - hand the disabled state to the platform to keep
 * @disabled: true when the OLT disabled the ONU
 *
 * Runs the helper of the platform and waits for it.
 *
 * Return: 0 when the helper stored the state, or a negative errno.
 */
int ob_onu_disabled_set(bool disabled)
{
	pid_t pid = onu_disabled_start("set", disabled ? "1" : "0", -1);

	if (pid < 0)
		return pid;
	return onu_disabled_wait(pid, "set");
}
