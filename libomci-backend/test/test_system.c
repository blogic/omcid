// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <sys/stat.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "internal.h"
#include "test.h"

/**
 * t_state_write - put a text into the state file
 * @text: the text, NULL to remove the file
 */
static void t_state_write(const char *text)
{
	FILE *file;

	unlink(TEST_STATE);
	if (!text)
		return;
	file = fopen(TEST_STATE, "w");
	if (!file)
		return;
	fputs(text, file);
	fclose(file);
}

/**
 * t_get - the state as ob_onu_disabled_get() reads it
 * @disabled: the state
 *
 * Return: what ob_onu_disabled_get() returned.
 */
static int t_get(bool *disabled)
{
	*disabled = true;
	return ob_onu_disabled_get(disabled);
}

/**
 * test_get - a file the helper did not write reads as enabled
 */
static void test_get(void)
{
	bool disabled;

	t_state_write(NULL);
	CHECK(t_get(&disabled) == 0 && !disabled);
	t_state_write("");
	CHECK(t_get(&disabled) == 0 && !disabled);
	t_state_write("x\n");
	CHECK(t_get(&disabled) == 0 && !disabled);
	t_state_write("1\n");
	CHECK(t_get(&disabled) == 0 && disabled);
}

/**
 * test_set - a stored state reads back
 */
static void test_set(void)
{
	bool disabled;

	t_state_write(NULL);
	CHECK(ob_onu_disabled_set(true) == 0);
	CHECK(t_get(&disabled) == 0 && disabled);
	CHECK(ob_onu_disabled_set(false) == 0);
	CHECK(t_get(&disabled) == 0 && !disabled);
}

/**
 * test_set_fails - a state the helper cannot store is an error
 */
static void test_set_fails(void)
{
	bool disabled;

	if (!geteuid())
		return;
	t_state_write(NULL);
	CHECK(!chmod(TEST_STATE_DIR, 0500));
	CHECK(ob_onu_disabled_set(true) == -EIO);
	CHECK(!chmod(TEST_STATE_DIR, 0700));
	CHECK(t_get(&disabled) == 0 && !disabled);
}

/**
 * main - run the cases of the disabled state the platform keeps
 *
 * The state goes through the shipped helper with its state file moved
 * into the build. The cases cover a missing, an empty and a foreign file;
 * a set and a get; a set the helper cannot store.
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	mkdir(TEST_STATE_DIR, 0700);
	test_get();
	test_set();
	test_set_fails();
	t_state_write(NULL);
	printf("test-system: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
