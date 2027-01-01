// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <libubox/utils.h>

#include "optics.h"
#include "test.h"

#define T_ROOT_TEMPLATE	"hwmon-test-XXXXXX"
#define T_NAME		"an8901"
#define T_PATH_MAX	512

/**
 * struct t_leaf - one file of a fake hwmon directory
 * @name: the file name
 * @value: the contents the file holds
 */
struct t_leaf {
	const char *name;
	const char *value;
};

static const struct t_leaf t_leaves[] = {
	{ "name", T_NAME "\n" },
	{ "temp1_input", "63727\n" },
	{ "in0_input", "3360\n" },
	{ "curr1_input", "16\n" },
	{ "power1_input", "4393\n" },
	{ "power2_input", "19\n" },
	{ "curr1_crit_alarm", "1\n" },
};

static char t_root[] = T_ROOT_TEMPLATE;

/**
 * t_path - a path below the test root
 * @buf: the path, written
 * @dir: the hwmon directory
 * @leaf: the file in it, or NULL for the directory itself
 */
static void t_path(char *buf, const char *dir, const char *leaf)
{
	if (leaf)
		snprintf(buf, T_PATH_MAX, "%s/%s/%s", t_root, dir, leaf);
	else
		snprintf(buf, T_PATH_MAX, "%s/%s", t_root, dir);
}

/**
 * t_hwmon_add - create a hwmon directory with its files
 * @dir: the directory name below the test root
 * @name: the name the driver registered
 * @skip: a file to leave out, or NULL
 */
static void t_hwmon_add(const char *dir, const char *name, const char *skip)
{
	char path[T_PATH_MAX];
	unsigned int i;
	FILE *file;

	t_path(path, dir, NULL);
	mkdir(path, 0755);
	for (i = 0; i < ARRAY_SIZE(t_leaves); i++) {
		const char *value = t_leaves[i].value;

		if (skip && !strcmp(skip, t_leaves[i].name))
			continue;
		if (!strcmp(t_leaves[i].name, "name"))
			value = name;
		t_path(path, dir, t_leaves[i].name);
		file = fopen(path, "w");
		CHECK(file);
		if (!file)
			continue;
		fputs(value, file);
		fclose(file);
	}
}

/**
 * t_hwmon_remove - remove a hwmon directory and its files
 * @dir: the directory name below the test root
 */
static void t_hwmon_remove(const char *dir)
{
	char path[T_PATH_MAX];
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(t_leaves); i++) {
		t_path(path, dir, t_leaves[i].name);
		unlink(path);
	}
	t_path(path, dir, NULL);
	rmdir(path);
}

/**
 * test_read - read every value from the directory with the right name
 *
 * A directory of another driver comes first and is skipped.
 */
static void test_read(void)
{
	struct optics optics;

	t_hwmon_add("hwmon0", "other\n", NULL);
	t_hwmon_add("hwmon1", T_NAME "\n", NULL);
	CHECK_EQ(optics_hwmon_read(t_root, T_NAME, &optics), 0);
	CHECK(optics.valid);
	CHECK_EQ(optics.temperature_mc, 63727);
	CHECK_EQ(optics.voltage_mv, 3360);
	CHECK_EQ(optics.bias_ma, 16);
	CHECK_EQ(optics.tx_uw, 4393);
	CHECK_EQ(optics.rx_uw, 19);
	CHECK(optics.bias_high_alarm);
	CHECK(optics.temperature_known);
	CHECK(optics.voltage_known);
	CHECK(optics.bias_known);
	CHECK(optics.tx_known);
	CHECK(optics.rx_known);
	CHECK(optics.bias_high_alarm_known);
	t_hwmon_remove("hwmon0");
	t_hwmon_remove("hwmon1");
}

/**
 * test_no_bias_alarm - a module without the bias alarm file
 *
 * The values are read; the bias alarm is unknown and not raised.
 */
static void test_no_bias_alarm(void)
{
	struct optics optics;

	t_hwmon_add("hwmon2", T_NAME "\n", "curr1_crit_alarm");
	CHECK_EQ(optics_hwmon_read(t_root, T_NAME, &optics), 0);
	CHECK(optics.valid);
	CHECK_EQ(optics.rx_uw, 19);
	CHECK(!optics.bias_high_alarm);
	CHECK(!optics.bias_high_alarm_known);
	t_hwmon_remove("hwmon2");
}

/**
 * test_value_missing - a missing file loses its own value and no other
 */
static void test_value_missing(void)
{
	struct optics optics;
	unsigned int i;

	for (i = 1; i < ARRAY_SIZE(t_leaves); i++) {
		const char *skip = t_leaves[i].name;

		t_hwmon_add("hwmon3", T_NAME "\n", skip);
		CHECK_EQ(optics_hwmon_read(t_root, T_NAME, &optics), 0);
		CHECK(optics.valid);
		CHECK_EQ(optics.temperature_known,
			 !!strcmp(skip, "temp1_input"));
		CHECK_EQ(optics.temperature_mc,
			 optics.temperature_known ? 63727 : 0);
		CHECK_EQ(optics.voltage_known, !!strcmp(skip, "in0_input"));
		CHECK_EQ(optics.voltage_mv, optics.voltage_known ? 3360 : 0);
		CHECK_EQ(optics.bias_known, !!strcmp(skip, "curr1_input"));
		CHECK_EQ(optics.bias_ma, optics.bias_known ? 16 : 0);
		CHECK_EQ(optics.tx_known, !!strcmp(skip, "power1_input"));
		CHECK_EQ(optics.tx_uw, optics.tx_known ? 4393 : 0);
		CHECK_EQ(optics.rx_known, !!strcmp(skip, "power2_input"));
		CHECK_EQ(optics.rx_uw, optics.rx_known ? 19 : 0);
		CHECK_EQ(optics.bias_high_alarm_known,
			 !!strcmp(skip, "curr1_crit_alarm"));
		t_hwmon_remove("hwmon3");
	}
}

static void test_value_refused(void)
{
	struct optics optics;
	char path[T_PATH_MAX];

	t_hwmon_add("hwmon3", T_NAME "\n", "power1_input");
	t_path(path, "hwmon3", "power1_input");
	mkdir(path, 0755);
	CHECK_EQ(optics_hwmon_read(t_root, T_NAME, &optics), 0);
	CHECK(!optics.tx_known);
	CHECK(optics.rx_known);
	CHECK_EQ(optics.rx_uw, 19);
	rmdir(path);
	t_hwmon_remove("hwmon3");
}

/**
 * test_name_missing - no directory carries the name of the driver
 */
static void test_name_missing(void)
{
	struct optics optics;

	t_hwmon_add("hwmon4", "other\n", NULL);
	CHECK_EQ(optics_hwmon_read(t_root, T_NAME, &optics), -1);
	CHECK(!optics.valid);
	t_hwmon_remove("hwmon4");
}

/**
 * main - run the hwmon cases in a temporary directory
 *
 * Return: 0 when every check passed, 1 otherwise or when the directory
 * cannot be made.
 */
int main(void)
{
	if (!mkdtemp(t_root)) {
		perror("mkdtemp");
		return 1;
	}
	test_read();
	test_no_bias_alarm();
	test_value_missing();
	test_value_refused();
	test_name_missing();
	rmdir(t_root);
	return test_report("test-hwmon");
}
