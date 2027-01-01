// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <linux/if_packet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <libubox/ulog.h>

#include "olt.h"

static const uint8_t olt_bcast[OLT_ETH_ALEN] = {
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};

static void wire_rx_one(struct olt_wire *wire, const uint8_t *frame,
			size_t len)
{
	const uint8_t *src = frame + OLT_ETH_ALEN;
	const uint8_t *payload = frame + OLT_WIRE_HDR_LEN;
	struct olt_onu *onu;
	uint16_t gem_id;
	uint8_t kind;

	if (len < OLT_WIRE_HDR_LEN)
		return;
	if (olt_get_be16(frame + 2 * OLT_ETH_ALEN) != OLT_ETH_P)
		return;
	kind = frame[OLT_ETH_HLEN];
	gem_id = olt_get_be16(frame + OLT_ETH_HLEN + 2);
	len -= OLT_WIRE_HDR_LEN;

	switch (kind) {
	case OLT_KIND_PLOAM:
		olt_onu_rx_ploam(wire, src, payload, len);
		return;
	case OLT_KIND_OMCI:
		onu = olt_onu_by_addr(src);
		if (!onu || onu->wire != wire) {
			olt.dropped++;
			return;
		}
		olt.omci_up++;
		olt_control_omci_up(onu, payload, len);
		return;
	case OLT_KIND_GEM:
		onu = olt_onu_by_addr(src);
		if (!onu || onu->wire != wire) {
			olt.dropped++;
			return;
		}
		olt.gem_up++;
		olt_relay_up(onu, gem_id, payload, len);
		return;
	default:
		olt.dropped++;
		return;
	}
}

static void wire_rx(struct uloop_fd *ufd, unsigned int events)
{
	struct olt_wire *wire = container_of(ufd, struct olt_wire, ufd);
	uint8_t frame[OLT_FRAME_MAX];
	struct sockaddr_ll addr;
	socklen_t addr_len;
	ssize_t len;

	for (;;) {
		addr_len = sizeof(addr);
		len = recvfrom(ufd->fd, frame, sizeof(frame), MSG_DONTWAIT,
			       (struct sockaddr *)&addr, &addr_len);
		if (len < 0) {
			if (errno == EAGAIN || errno == EINTR)
				return;
			OLT_INFO("%s: receive: %s", wire->name,
				  strerror(errno));
			return;
		}
		if (addr.sll_pkttype == PACKET_OUTGOING)
			continue;
		wire_rx_one(wire, frame, len);
	}
}

/**
 * olt_wire_open - attach the OLT to one wire
 * @name: the network device of the wire, the fibre seen from the OLT
 *
 * Opens a raw packet socket bound to the device for the EtherType of the
 * simulated fibre and reads it from the event loop.
 *
 * Return: 0, or a negative errno.
 */
int olt_wire_open(const char *name)
{
	struct sockaddr_ll addr = {
		.sll_family = AF_PACKET,
		.sll_protocol = htons(OLT_ETH_P),
	};
	struct olt_wire *wire;
	struct ifreq ifr = {};
	int fd, err;

	wire = calloc(1, sizeof(*wire));
	if (!wire)
		return -ENOMEM;
	snprintf(wire->name, sizeof(wire->name), "%s", name);

	fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
		    htons(OLT_ETH_P));
	if (fd < 0) {
		err = -errno;
		goto free;
	}
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
	if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
		err = -errno;
		goto close;
	}
	wire->ifindex = ifr.ifr_ifindex;
	if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
		err = -errno;
		goto close;
	}
	memcpy(wire->addr, ifr.ifr_hwaddr.sa_data, OLT_ETH_ALEN);
	addr.sll_ifindex = wire->ifindex;
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		err = -errno;
		goto close;
	}

	wire->ufd.fd = fd;
	wire->ufd.cb = wire_rx;
	uloop_fd_add(&wire->ufd, ULOOP_READ | ULOOP_ERROR_CB);
	list_add_tail(&wire->list, &olt.wires);
	OLT_INFO("wire %s attached, ifindex %d", name, wire->ifindex);

	return 0;

close:
	close(fd);
free:
	free(wire);
	return err;
}

/**
 * olt_wire_send - send one frame down a wire
 * @wire: the wire
 * @dst: the address of the ONU, or NULL for the broadcast address
 * @kind: what the frame carries, OLT_KIND_*
 * @gem_id: the GEM port of a GEM frame or an OMCI PDU, 0 otherwise
 * @payload: the PLOAM body, the PDU or the Ethernet frame
 * @len: its length
 *
 * Return: 0, or a negative errno.
 */
int olt_wire_send(struct olt_wire *wire, const uint8_t *dst, uint8_t kind,
		  uint16_t gem_id, const void *payload, size_t len)
{
	uint8_t frame[OLT_FRAME_MAX];
	ssize_t sent;

	if (len > sizeof(frame) - OLT_WIRE_HDR_LEN)
		return -EMSGSIZE;

	memcpy(frame, dst ? dst : olt_bcast, OLT_ETH_ALEN);
	memcpy(frame + OLT_ETH_ALEN, wire->addr, OLT_ETH_ALEN);
	olt_put_be16(frame + 2 * OLT_ETH_ALEN, OLT_ETH_P);
	frame[OLT_ETH_HLEN] = kind;
	frame[OLT_ETH_HLEN + 1] = 0;
	olt_put_be16(frame + OLT_ETH_HLEN + 2, gem_id);
	memcpy(frame + OLT_WIRE_HDR_LEN, payload, len);

	sent = send(wire->ufd.fd, frame, OLT_WIRE_HDR_LEN + len, MSG_DONTWAIT);
	if (sent < 0)
		return -errno;

	return 0;
}

/**
 * olt_wire_broadcast - send one frame to the broadcast address of every wire
 * @kind: what the frame carries, OLT_KIND_*
 * @payload: the PLOAM body, or NULL for a serial number grant
 * @len: its length
 */
void olt_wire_broadcast(uint8_t kind, const void *payload, size_t len)
{
	struct olt_wire *wire;
	int err;

	list_for_each_entry(wire, &olt.wires, list) {
		err = olt_wire_send(wire, NULL, kind, 0, payload, len);
		if (err)
			OLT_DEBUG("%s: send: %s", wire->name, strerror(-err));
	}
}

/**
 * olt_wire_close_all - detach from every wire
 */
void olt_wire_close_all(void)
{
	struct olt_wire *wire, *next;

	list_for_each_entry_safe(wire, next, &olt.wires, list) {
		uloop_fd_delete(&wire->ufd);
		close(wire->ufd.fd);
		list_del(&wire->list);
		free(wire);
	}
}
