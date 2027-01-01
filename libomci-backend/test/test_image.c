// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <sys/stat.h>
#include <sys/wait.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <libubox/uloop.h>

#include "internal.h"
#include "test.h"

#define T_SIZE		8
#define T_WAIT_MS	5000

static unsigned int verdicts;
static bool verdict;
static char verdict_version[16];

char ob_name[OB_NAME_MAX];

/**
 * t_done - the verdict of a check
 * @priv: unused
 * @slot: the image slot
 * @ok: the verdict
 * @version: the version the check found, NULL for none
 */
static void t_done(void *priv, unsigned int slot, bool ok, const char *version)
{
	verdicts++;
	verdict = ok;
	snprintf(verdict_version, sizeof(verdict_version), "%s",
		 version ? version : "(none)");
	uloop_end();
}

/**
 * t_wait - run the loop until a verdict or T_WAIT_MS
 */
static void t_wait(void)
{
	struct uloop_timeout timeout = { .cb = t_timeout };

	uloop_timeout_set(&timeout, T_WAIT_MS);
	uloop_run();
	uloop_timeout_cancel(&timeout);
}

/**
 * t_children - whether a child of this process is left
 *
 * Return: true when one is left, reaped or not.
 */
static bool t_children(void)
{
	return waitpid(-1, NULL, WNOHANG) >= 0;
}

/**
 * t_image - store a whole image
 * @slot: the image slot
 * @text: its first bytes, padded to T_SIZE with zeros
 *
 * Return: 0, or the first error.
 */
static int t_image(unsigned int slot, const char *text)
{
	uint8_t data[T_SIZE] = { 0 };
	int err;

	memcpy(data, text, strlen(text));
	err = ob_image_begin(slot, T_SIZE);
	if (!err)
		err = ob_image_write(slot, 0, data, sizeof(data));
	return err;
}

/**
 * test_dir - the staging directory must be private
 */
static void test_dir(void)
{
	char path[256];

	snprintf(ob_name, sizeof(ob_name), "shared");
	snprintf(path, sizeof(path), "%s/shared", IMAGE_BASE);
	rmdir(path);
	CHECK(!mkdir(path, 0777));
	CHECK(!chmod(path, 0777));
	CHECK(ob_image_begin(0, T_SIZE) == -EPERM);
	rmdir(path);

	snprintf(ob_name, sizeof(ob_name), "link");
	snprintf(path, sizeof(path), "%s/link", IMAGE_BASE);
	unlink(path);
	CHECK(!symlink(IMAGE_BASE, path));
	CHECK(ob_image_begin(0, T_SIZE) == -EPERM);
	unlink(path);

	snprintf(ob_name, sizeof(ob_name), "omcid");
	CHECK(ob_image_begin(0, T_SIZE) == 0);
	ob_image_discard(0);
}

/**
 * test_bounds - a write must end within the size of the image
 */
static void test_bounds(void)
{
	uint8_t data[2 * T_SIZE] = { 0 };

	CHECK(ob_image_begin(0, T_SIZE) == 0);
	CHECK(ob_image_write(0, 0, data, T_SIZE) == 0);
	CHECK(ob_image_write(0, T_SIZE / 2, data, T_SIZE) == -EINVAL);
	CHECK(ob_image_write(0, UINT32_MAX - 1, data, T_SIZE) == -EINVAL);
	CHECK(ob_image_write(1, 0, data, 1) == -EINVAL);
	ob_image_discard(0);
}

/**
 * test_verify - a check reports its verdict and the version it printed
 */
static void test_verify(void)
{
	verdicts = 0;
	CHECK(t_image(0, "good") == 0);
	CHECK(ob_image_verify(0, t_done, NULL) == 0);
	t_wait();
	CHECK(verdicts == 1 && verdict);
	CHECK(!strcmp(verdict_version, "r1-good"));

	verdicts = 0;
	CHECK(t_image(0, "bare") == 0);
	CHECK(ob_image_verify(0, t_done, NULL) == 0);
	t_wait();
	CHECK(verdicts == 1 && verdict);
	CHECK(!strcmp(verdict_version, "(none)"));

	verdicts = 0;
	CHECK(t_image(0, "bad") == 0);
	CHECK(ob_image_verify(0, t_done, NULL) == 0);
	t_wait();
	CHECK(verdicts == 1 && !verdict);
	CHECK(!strcmp(verdict_version, "(none)"));
	ob_image_discard(0);
}

/**
 * test_discard - a discard ends the download and the check of its slot
 *
 * The check ends without a verdict and leaves no process behind. A discard
 * of another slot leaves the download alone.
 */
static void test_discard(void)
{
	uint8_t data[1] = { 0 };

	verdicts = 0;
	CHECK(t_image(0, "hang") == 0);
	CHECK(ob_image_verify(0, t_done, NULL) == 0);
	CHECK(t_children());
	ob_image_discard(0);
	CHECK(!t_children());
	CHECK(verdicts == 0);

	CHECK(t_image(1, "hang") == 0);
	CHECK(ob_image_verify(1, t_done, NULL) == 0);
	CHECK(ob_image_begin(0, T_SIZE) == 0);
	CHECK(!t_children());
	ob_image_discard(1);
	CHECK(ob_image_write(0, 0, data, sizeof(data)) == 0);
	ob_image_discard(0);
	CHECK(verdicts == 0);
}

/**
 * main - run the cases of the image store
 *
 * The store works against a staging directory and a check helper of the
 * build. The cases cover the directory it trusts; the bounds of a write;
 * the check; the end of the check when the image is discarded.
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	mkdir(IMAGE_BASE, 0700);
	snprintf(ob_name, sizeof(ob_name), "omcid");
	uloop_init();
	test_dir();
	test_bounds();
	test_verify();
	test_discard();
	uloop_done();
	printf("test-image: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
