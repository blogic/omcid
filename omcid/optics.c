// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "optics.h"

#define HWMON_DIR	"/sys/class/hwmon"

/**
 * file_read - read a short text file
 * @path: the file
 * @buf: the text, written without its trailing newlines and spaces
 * @len: the size of @buf
 *
 * Return: 0, or -1 when the file cannot be opened or is empty.
 */
static int file_read(const char *path, char *buf, size_t len)
{
	FILE *file = fopen(path, "r");
	size_t n;

	if (!file)
		return -1;

	n = fread(buf, 1, len - 1, file);
	fclose(file);
	if (!n)
		return -1;

	buf[n] = '\0';
	while (n && (buf[n - 1] == '\n' || buf[n - 1] == ' '))
		buf[--n] = '\0';

	return 0;
}

/**
 * value_read - read one integer of a hwmon
 * @dir: the directory of the hwmon
 * @leaf: the file in it
 * @out: the value, written on success
 *
 * Return: 0, or -1 when the file cannot be read or holds no integer.
 */
static int value_read(const char *dir, const char *leaf, long long *out)
{
	char path[PATH_MAX];
	char buf[32];

	if (snprintf(path, sizeof(path), "%s/%s", dir, leaf) >=
	    (int)sizeof(path))
		return -1;
	if (file_read(path, buf, sizeof(buf)))
		return -1;

	return sscanf(buf, "%lld", out) == 1 ? 0 : -1;
}

/**
 * hwmon_find - the directory of the hwmon a driver registered by name
 * @root: the directory that holds the hwmon directories
 * @name: the name the driver registered
 * @dir: the directory, written on success
 * @len: the size of @dir
 *
 * The hwmon numbering follows the probe order of every driver in the
 * system, so the directory is found by its name and never by a fixed index.
 *
 * Return: 0, or -1 when no hwmon has the name or its path does not fit.
 */
static int hwmon_find(const char *root, const char *name, char *dir, size_t len)
{
	struct dirent *ent;
	DIR *root_dir = opendir(root);
	int ret = -1;

	if (!root_dir)
		return -1;

	while ((ent = readdir(root_dir))) {
		char path[PATH_MAX];
		char buf[64];

		if (strncmp(ent->d_name, "hwmon", 5))
			continue;

		if (snprintf(path, sizeof(path), "%s/%s/name", root,
			     ent->d_name) >= (int)sizeof(path))
			continue;
		if (file_read(path, buf, sizeof(buf)))
			continue;
		if (strcmp(buf, name))
			continue;

		if (snprintf(dir, len, "%s/%s", root, ent->d_name) >= (int)len)
			break;
		ret = 0;
		break;
	}

	closedir(root_dir);

	return ret;
}

/**
 * optics_hwmon_read - read the optical module's diagnostics below a directory
 * @root: the directory that holds the hwmon directories
 * @name: the hwmon name the optics driver registered
 * @out: filled on success, with @out->valid true
 *
 * Each value is read on its own. The driver of a module can lack a value or
 * refuse to read it, for example without the calibration it needs; the flag of
 * that value is then false and the others stay.
 *
 * Return: 0 when the hwmon was found, -1 otherwise.
 */
int optics_hwmon_read(const char *root, const char *name, struct optics *out)
{
	long long temp = 0, volt = 0, bias = 0, tx = 0, rx = 0, high_alarm = 0;
	char dir[PATH_MAX];

	memset(out, 0, sizeof(*out));

	if (hwmon_find(root, name, dir, sizeof(dir)))
		return -1;

	out->temperature_known = !value_read(dir, "temp1_input", &temp);
	out->voltage_known = !value_read(dir, "in0_input", &volt);
	out->bias_known = !value_read(dir, "curr1_input", &bias);
	out->tx_known = !value_read(dir, "power1_input", &tx);
	out->rx_known = !value_read(dir, "power2_input", &rx);
	out->bias_high_alarm_known = !value_read(dir, "curr1_crit_alarm",
						 &high_alarm);
	out->temperature_mc = (int32_t)temp;
	out->voltage_mv = (uint32_t)volt;
	out->bias_ma = (uint32_t)bias;
	out->tx_uw = (uint32_t)tx;
	out->rx_uw = (uint32_t)rx;
	out->bias_high_alarm = high_alarm;
	out->valid = true;

	return 0;
}

/**
 * optics_read - read the optical module's diagnostics
 * @name: the hwmon name the optics driver registered
 * @out: filled on success, with @out->valid true
 *
 * Return: 0 when the hwmon was found, -1 otherwise, as optics_hwmon_read()
 * below /sys/class/hwmon.
 */
int optics_read(const char *name, struct optics *out)
{
	return optics_hwmon_read(HWMON_DIR, name, out);
}
