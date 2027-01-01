/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: network set
 *
 * What the OLT's MIB asks of the distribution, as the network set of
 * libomci-backend: the SFU bridges with their ports; the network devices
 * that carry no bridge; the uplink of the VEIP service; the IP hosts.
 * The distribution owns every bring-up. omcid creates only the GEM network
 * devices, whose link kind is its own. It reads the addresses of the IP
 * hosts back into the IP host config data (ITU-T G.988 clause 9.4.1).
 */
#ifndef OMCID_NETWORK_H
#define OMCID_NETWORK_H

#include <stdbool.h>
#include <stdint.h>

#include <net/if.h>

#include <libomci-backend/backend.h>

#include "config.h"

#define NETWORK_POLL_TICKS	5

/**
 * struct network_iphost - one IP host as declared to the distribution
 * @iface: the interface name
 * @device: the network device the IP host rides
 * @me_id: the ME id of its IP host config data
 * @dhcp: the address comes from DHCP
 * @ping: the IP host answers pings
 * @traceroute: the IP host answers traceroute messages
 * @address: the static address
 * @mask: the static subnet mask
 * @gateway: the static default gateway
 * @dns: the static primary and secondary DNS servers
 * @added: the IP host is declared
 */
struct network_iphost {
	char iface[IFNAMSIZ];
	char device[IFNAMSIZ];
	uint16_t me_id;
	bool dhcp;
	bool ping;
	bool traceroute;
	uint32_t address;
	uint32_t mask;
	uint32_t gateway;
	uint32_t dns[2];
	bool added;
};

/**
 * struct network_iphosts - the IP hosts of the daemon
 * @host: the IP hosts as declared
 * @ticks: the calls of network_iphost_poll() since its last poll
 */
struct network_iphosts {
	struct network_iphost host[OMCID_IPHOST_MAX];
	unsigned int ticks;
};

struct omcid;
struct desired;

unsigned int network_fill(const struct desired *des, const char *wan_device,
			  const struct network_iphost *hosts,
			  unsigned int n_hosts, struct ob_network *net);
void network_publish(struct omcid *onu);
void network_iphost_poll(struct omcid *onu);

#endif
