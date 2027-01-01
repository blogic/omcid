// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <libubox/utils.h>

#include "omcid.h"

#define SYSFS_NET	"/sys/class/net"

/**
 * omcid_sysfs_net - the directory that holds the network devices
 * @onu: the daemon
 *
 * Return: @onu->sysfs_net when set, else the sysfs class directory.
 */
const char *omcid_sysfs_net(const struct omcid *onu)
{
	return onu->sysfs_net ? onu->sysfs_net : SYSFS_NET;
}

/**
 * omcid_netdev_attr_open - open a sysfs attribute of a network device
 * @onu: the daemon
 * @dev: the device name
 * @name: the path of the attribute below the directory of the device
 *
 * Return: a file descriptor to read from, or -1.
 */
int omcid_netdev_attr_open(const struct omcid *onu, const char *dev,
			   const char *name)
{
	char path[OMCID_SYSFS_PATH_MAX];

	snprintf(path, sizeof(path), "%s/%s/%s", omcid_sysfs_net(onu), dev,
		 name);
	return open(path, O_RDONLY | O_CLOEXEC);
}

/**
 * omcid_netdev_attr_read - read one sysfs attribute of a network device
 * @onu: the daemon
 * @dev: the device name
 * @name: the path of the attribute below the directory of the device
 * @value: the first line of the attribute, without its line end
 * @size: the size of @value
 *
 * Return: 0, or -1 when the attribute cannot be read.
 */
int omcid_netdev_attr_read(const struct omcid *onu, const char *dev,
			   const char *name, char *value, size_t size)
{
	int fd = omcid_netdev_attr_open(onu, dev, name);
	ssize_t len;

	if (fd < 0)
		return -1;
	len = read(fd, value, size - 1);
	close(fd);
	if (len <= 0)
		return -1;
	value[len] = 0;
	value[strcspn(value, "\n")] = 0;
	return 0;
}

/**
 * omcid_netdev_mac_read - the hardware address of a network device
 * @onu: the daemon
 * @dev: the device name
 * @mac: the six bytes, written on success
 *
 * Return: 0, or -1 when the device has no readable address.
 */
int omcid_netdev_mac_read(const struct omcid *onu, const char *dev,
			  uint8_t *mac)
{
	unsigned int bytes[6];
	unsigned int i;
	char text[32];

	if (omcid_netdev_attr_read(onu, dev, "address", text, sizeof(text)))
		return -1;
	if (sscanf(text, "%x:%x:%x:%x:%x:%x", &bytes[0], &bytes[1], &bytes[2],
		   &bytes[3], &bytes[4], &bytes[5]) != ARRAY_SIZE(bytes))
		return -1;
	for (i = 0; i < ARRAY_SIZE(bytes); i++)
		mac[i] = bytes[i];
	return 0;
}
