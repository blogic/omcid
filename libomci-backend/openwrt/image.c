// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <sys/stat.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libubox/uloop.h>

#include "internal.h"

#ifndef IMAGE_VERIFY
#define IMAGE_VERIFY	"/usr/libexec/omci/swdl-verify"
#endif
#ifndef IMAGE_BASE
#define IMAGE_BASE	"/tmp"
#endif
#define IMAGE_PATH_MAX	(OB_NAME_MAX + 256)
#define IMAGE_NAME_MAX	32
#define IMAGE_DIR_MODE	0700
#define IMAGE_VERSION_MAX 64

/**
 * struct image - the image being stored or checked
 * @verify: the process of the check
 * @slot: the image slot
 * @size: the size the image will have
 * @fd: the file of the image, or -1 while none is open
 * @out: the read end of the output of the check, or -1
 * @done: called with the verdict of the check
 * @priv: passed to @done
 */
struct image {
	struct uloop_process verify;
	unsigned int slot;
	uint32_t size;
	int fd;
	int out;
	ob_image_cb done;
	void *priv;
};

static struct image img = { .fd = -1, .out = -1 };

/**
 * image_dir - the directory the images are staged in
 * @path: the path
 * @max: the room in @path
 */
static void image_dir(char *path, size_t max)
{
	snprintf(path, max, "%s/%s", IMAGE_BASE, ob_name);
}

/**
 * image_name - the file name of an image in its directory
 * @name: the name
 * @max: the room in @name
 * @slot: the image slot
 */
static void image_name(char *name, size_t max, unsigned int slot)
{
	snprintf(name, max, "image%u", slot);
}

/**
 * image_path - the path of an image
 * @path: the path
 * @max: the room in @path
 * @slot: the image slot
 */
static void image_path(char *path, size_t max, unsigned int slot)
{
	snprintf(path, max, "%s/%s/image%u", IMAGE_BASE, ob_name, slot);
}

/**
 * image_dir_open - open the directory the images are staged in
 *
 * The directory is created with IMAGE_DIR_MODE. One that already exists
 * must be a directory of this user with that mode, not a link: under a
 * directory every user may write to, another user could have placed it.
 * The checks run on the descriptor that is returned, so the directory
 * checked is the directory used.
 *
 * Return: the descriptor of the directory, or a negative errno; -EPERM for
 * a link or a directory that is not private.
 */
static int image_dir_open(void)
{
	char path[IMAGE_PATH_MAX];
	struct stat st;
	int fd, err;

	image_dir(path, sizeof(path));
	if (mkdir(path, IMAGE_DIR_MODE) && errno != EEXIST) {
		err = errno;
		ob_log(LOG_ERR, "swdl: cannot create %s: %s", path,
		       strerror(err));
		return -err;
	}
	fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		err = errno;
		if (err == ELOOP || err == ENOTDIR) {
			ob_log(LOG_ERR, "swdl: %s is not a private directory",
			       path);
			return -EPERM;
		}
		ob_log(LOG_ERR, "swdl: cannot open %s: %s", path,
		       strerror(err));
		return -err;
	}
	if (fstat(fd, &st)) {
		err = errno;
		close(fd);
		ob_log(LOG_ERR, "swdl: cannot read %s: %s", path,
		       strerror(err));
		return -err;
	}
	if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
	    (st.st_mode & 07777) != IMAGE_DIR_MODE) {
		close(fd);
		ob_log(LOG_ERR, "swdl: %s is not a private directory", path);
		return -EPERM;
	}
	return fd;
}

/**
 * out_close - close the read end of the output of the check
 */
static void out_close(void)
{
	if (img.out >= 0)
		close(img.out);
	img.out = -1;
}

/**
 * verify_stop - end a check that still runs
 *
 * The check runs in a process group of its own, so the helper and what
 * it started go together; the helper is reaped before this returns.
 */
static void verify_stop(void)
{
	pid_t pid = img.verify.pid;

	out_close();
	if (!img.verify.pending)
		return;
	uloop_process_delete(&img.verify);
	if (kill(-pid, SIGKILL))
		kill(pid, SIGKILL);
	while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
		;
	ob_log(LOG_NOTICE, "swdl: the check of image %u stopped", img.slot);
}

/**
 * mem_available_kb - the memory available to a new allocation
 *
 * Return: MemAvailable of /proc/meminfo in KiB, or 0 when it cannot be
 * read.
 */
static uint64_t mem_available_kb(void)
{
	FILE *file = fopen("/proc/meminfo", "r");
	char line[128];
	unsigned long long kb = 0;

	if (!file)
		return 0;
	while (fgets(line, sizeof(line), file)) {
		if (sscanf(line, "MemAvailable: %llu kB", &kb) == 1)
			break;
	}
	fclose(file);
	return kb;
}

/**
 * ob_image_begin - start to store a software image
 * @slot: the image slot
 * @size: the size the image will have
 *
 * The image is staged in memory, so one above half of the available
 * memory is refused. A download or a check that still runs ends.
 *
 * Return: 0, or a negative errno.
 */
int ob_image_begin(unsigned int slot, uint32_t size)
{
	uint64_t avail = mem_available_kb() * 1024;
	char name[IMAGE_NAME_MAX];
	int dir, err;

	if (avail && size > avail / 2) {
		ob_log(LOG_WARNING,
		       "swdl: image of %u bytes refused, %llu bytes available",
		       size, (unsigned long long)avail);
		return -ENOMEM;
	}
	verify_stop();
	if (img.fd >= 0)
		close(img.fd);
	img.fd = -1;
	dir = image_dir_open();
	if (dir < 0)
		return dir;
	image_name(name, sizeof(name), slot);
	img.fd = openat(dir, name, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW |
			O_CLOEXEC, 0600);
	err = errno;
	close(dir);
	if (img.fd < 0) {
		ob_log(LOG_ERR, "swdl: cannot create image %u: %s", slot,
		       strerror(err));
		return -err;
	}
	img.slot = slot;
	img.size = size;
	ob_log(LOG_NOTICE, "swdl: download of image %u started, %u bytes", slot,
	       size);
	return 0;
}

/**
 * ob_image_write - store a part of the image
 * @slot: the image slot ob_image_begin() named
 * @offset: where the part starts
 * @data: the part
 * @len: its length
 *
 * Return: 0, or a negative errno; -EINVAL for another slot or for a part
 * that ends beyond the size ob_image_begin() named.
 */
int ob_image_write(unsigned int slot, uint32_t offset, const uint8_t *data,
		   size_t len)
{
	if (img.fd < 0 || img.slot != slot)
		return -EINVAL;
	if ((uint64_t)offset + len > img.size)
		return -EINVAL;
	while (len) {
		ssize_t written = pwrite(img.fd, data, len, offset);

		if (written < 0) {
			int err = errno;

			if (err == EINTR)
				continue;
			ob_log(LOG_ERR, "swdl: write failed: %s",
			       strerror(err));
			return -err;
		}
		data += written;
		offset += written;
		len -= written;
	}
	return 0;
}

/**
 * version_read - read the version the check printed
 * @version: the version, the first line of the output without its end
 * @max: the room in @version
 *
 * The read does not wait: a process the helper left behind may hold the
 * output open.
 *
 * Return: true when the output held a version.
 */
static bool version_read(char *version, size_t max)
{
	size_t len = 0;
	ssize_t got;

	while (img.out >= 0 && len < max - 1) {
		got = read(img.out, version + len, max - 1 - len);
		if (got < 0 && errno == EINTR)
			continue;
		if (got <= 0)
			break;
		len += got;
	}
	out_close();
	version[len] = 0;
	version[strcspn(version, "\r\n")] = 0;
	return version[0] != 0;
}

/**
 * verify_done - hand the verdict of a check that ended to the caller
 * @process: the process of the check
 * @status: its wait status
 *
 * The image passes when the helper exits with 0. The first line the
 * helper printed is the version of a passed image.
 */
static void verify_done(struct uloop_process *process, int status)
{
	bool ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
	char version[IMAGE_VERSION_MAX];
	bool known = version_read(version, sizeof(version));

	ob_log(LOG_NOTICE, "swdl: image %u %s the check%s%s", img.slot,
	       ok ? "passed" : "failed", ok && known ? ", version " : "",
	       ok && known ? version : "");
	img.done(img.priv, img.slot, ok, ok && known ? version : NULL);
}

/**
 * ob_image_verify - check a stored image
 * @slot: the image slot
 * @done: called with the verdict once the check ends
 * @priv: passed to @done
 *
 * The check runs as a process of its own and may take seconds. What it
 * prints on its standard output is the version of the image.
 *
 * Return: 0 when the check started, or a negative errno.
 */
int ob_image_verify(unsigned int slot, ob_image_cb done, void *priv)
{
	char path[IMAGE_PATH_MAX];
	int out[2], err;
	pid_t pid;

	if (img.fd < 0 || img.slot != slot)
		return -EINVAL;
	close(img.fd);
	img.fd = -1;
	image_path(path, sizeof(path), slot);
	if (pipe2(out, O_CLOEXEC)) {
		err = errno;
		ob_log(LOG_ERR, "swdl: cannot open a pipe: %s", strerror(err));
		return -err;
	}
	fcntl(out[0], F_SETFL, O_NONBLOCK);

	pid = fork();
	if (pid < 0) {
		err = errno;
		close(out[0]);
		close(out[1]);
		ob_log(LOG_ERR, "swdl: cannot fork: %s", strerror(err));
		return -err;
	}
	if (!pid) {
		setpgid(0, 0);
		if (dup2(out[1], STDOUT_FILENO) < 0)
			_exit(127);
		execl(IMAGE_VERIFY, IMAGE_VERIFY, path, (char *)NULL);
		_exit(127);
	}
	close(out[1]);
	img.out = out[0];
	setpgid(pid, pid);
	img.done = done;
	img.priv = priv;
	img.verify.pid = pid;
	img.verify.cb = verify_done;
	uloop_process_add(&img.verify);
	ob_log(LOG_INFO, "swdl: checking %s", path);
	return 0;
}

/**
 * ob_image_discard - drop a stored image and a check that still runs
 * @slot: the image slot
 *
 * The download and the check end only when they are of @slot; the check
 * ends without a verdict. The discard is logged only when an image was
 * stored.
 */
void ob_image_discard(unsigned int slot)
{
	char path[IMAGE_PATH_MAX];

	if (img.slot == slot) {
		if (img.fd >= 0)
			close(img.fd);
		img.fd = -1;
		verify_stop();
	}
	image_path(path, sizeof(path), slot);
	if (!unlink(path))
		ob_log(LOG_NOTICE, "swdl: image %u discarded", slot);
}
