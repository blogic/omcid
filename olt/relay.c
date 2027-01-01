// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <libubox/ulog.h>
#include <libubox/utils.h>

#include "olt.h"

static bool addr_is_unicast(const uint8_t *addr)
{
	return !(addr[0] & 0x01);
}

static struct olt_fdb_entry *fdb_find(const uint8_t *addr)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(olt.fdb); i++)
		if (olt.fdb[i].used && !memcmp(olt.fdb[i].addr, addr,
					       OLT_ETH_ALEN))
			return &olt.fdb[i];

	return NULL;
}

static void fdb_learn(struct olt_onu *onu, uint16_t gem_id,
		      const uint8_t *addr)
{
	struct olt_fdb_entry *entry;
	unsigned int i;

	if (!addr_is_unicast(addr))
		return;
	entry = fdb_find(addr);
	if (!entry) {
		for (i = 0; i < ARRAY_SIZE(olt.fdb); i++) {
			if (olt.fdb[i].used)
				continue;
			entry = &olt.fdb[i];
			entry->used = true;
			memcpy(entry->addr, addr, OLT_ETH_ALEN);
			break;
		}
	}
	if (!entry)
		return;
	entry->onu = onu->onu_id;
	entry->gem_id = gem_id;
}

static void gem_learn(struct olt_onu *onu, uint16_t gem_id)
{
	unsigned int i;
	char sn[32];

	for (i = 0; i < onu->gem_count; i++)
		if (onu->gems[i] == gem_id)
			return;
	if (onu->gem_count == ARRAY_SIZE(onu->gems))
		return;
	onu->gems[onu->gem_count++] = gem_id;
	olt_serial_format(onu->sn, sn, sizeof(sn));
	olt_control_event("gem %s %u", sn, gem_id);
}

static void gem_down(struct olt_onu *onu, uint16_t gem_id,
		     const uint8_t *frame, size_t len)
{
	int err;

	err = olt_wire_send(onu->wire, onu->addr, OLT_KIND_GEM, gem_id, frame,
			    len);
	if (err)
		olt.dropped++;
	else
		olt.gem_down++;
}

static void flood(const uint8_t *frame, size_t len, const struct olt_onu *from)
{
	struct olt_onu *onu;
	unsigned int i, j;

	for (i = 0; i < ARRAY_SIZE(olt.onus); i++) {
		onu = &olt.onus[i];
		if (onu == from || onu->step < OLT_ONU_OPERATING)
			continue;
		for (j = 0; j < onu->gem_count; j++)
			gem_down(onu, onu->gems[j], frame, len);
	}
}

static void relay_down(const uint8_t *frame, size_t len,
		       const struct olt_onu *from)
{
	struct olt_fdb_entry *entry;
	struct olt_onu *onu;

	if (len < OLT_ETH_HLEN)
		return;
	if (addr_is_unicast(frame)) {
		entry = fdb_find(frame);
		if (entry) {
			onu = &olt.onus[entry->onu];
			if (onu->step >= OLT_ONU_OPERATING)
				gem_down(onu, entry->gem_id, frame, len);
			return;
		}
	}
	flood(frame, len, from);
}

static void tap_rx(struct uloop_fd *ufd, unsigned int events)
{
	uint8_t frame[OLT_FRAME_MAX];
	ssize_t len;

	for (;;) {
		len = read(ufd->fd, frame, sizeof(frame));
		if (len < 0) {
			if (errno == EAGAIN || errno == EINTR)
				return;
			OLT_ERR("%s: read: %s", olt.tap_name, strerror(errno));
			return;
		}
		relay_down(frame, len, NULL);
	}
}

/**
 * olt_relay_open - create the uplink of the OLT
 * @name: the name of the TAP network device
 *
 * The frames the ONUs send upstream that are for nobody on the PON are
 * received on the device, and a frame written to it goes down to the ONU
 * its destination was learned on, or to every learned GEM port of every
 * ONU when the destination is unknown or not unicast.
 *
 * Return: 0, or a negative errno.
 */
int olt_relay_open(const char *name)
{
	struct ifreq ifr = {
		.ifr_flags = IFF_TAP | IFF_NO_PI,
	};
	int fd;

	fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
	if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
		int err = -errno;

		close(fd);
		return err;
	}
	snprintf(olt.tap_name, sizeof(olt.tap_name), "%s", ifr.ifr_name);
	olt.tap.fd = fd;
	olt.tap.cb = tap_rx;
	uloop_fd_add(&olt.tap, ULOOP_READ);
	OLT_INFO("uplink %s created", olt.tap_name);

	return 0;
}

/**
 * olt_relay_up - relay one GEM frame an ONU sent upstream
 * @onu: the ONU
 * @gem_id: the GEM port it arrived on
 * @frame: the Ethernet frame
 * @len: its length
 *
 * The source address is learned on the GEM port. A frame for the address
 * of another ONU goes down to it; every other frame is received on the
 * uplink, when there is one.
 */
void olt_relay_up(struct olt_onu *onu, uint16_t gem_id, const uint8_t *frame,
		  size_t len)
{
	struct olt_fdb_entry *entry;
	ssize_t written;

	if (len < OLT_ETH_HLEN)
		return;
	gem_learn(onu, gem_id);
	fdb_learn(onu, gem_id, frame + OLT_ETH_ALEN);

	if (addr_is_unicast(frame)) {
		entry = fdb_find(frame);
		if (entry && entry->onu != onu->onu_id) {
			relay_down(frame, len, onu);
			return;
		}
	}
	if (!olt.tap.registered)
		return;
	written = write(olt.tap.fd, frame, len);
	if (written < 0)
		olt.dropped++;
}

/**
 * olt_relay_forget - drop what was learned about an ONU
 * @onu: the ONU, about to activate again
 */
void olt_relay_forget(struct olt_onu *onu)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(olt.fdb); i++)
		if (olt.fdb[i].used && olt.fdb[i].onu == onu->onu_id)
			olt.fdb[i].used = false;
	onu->gem_count = 0;
}
