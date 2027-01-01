// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdio.h>
#include <string.h>

#include "internal.h"

/**
 * count_clamp - a count of a caller's set, bounded by its array
 * @count: the count
 * @max: the entries of the array
 *
 * Return: @count, or @max when @count is larger.
 */
static unsigned int count_clamp(unsigned int count, unsigned int max)
{
	return count > max ? max : count;
}

/**
 * ip_text - the text of an IPv4 address
 * @value: the address in host byte order
 * @out: the text
 * @len: the room in @out
 */
static void ip_text(uint32_t value, char *out, size_t len)
{
	snprintf(out, len, "%u.%u.%u.%u", value >> 24, (value >> 16) & 0xff,
		 (value >> 8) & 0xff, value & 0xff);
}

/**
 * static_add - the static IPv4 settings of a host interface
 * @buf: the set
 * @host: the interface
 */
static void static_add(struct blob_buf *buf, const struct ob_iface *host)
{
	unsigned int i;
	char text[16];
	void *list;

	list = blobmsg_open_array(buf, "ipaddr");
	ip_text(host->address, text, sizeof(text));
	blobmsg_add_string(buf, NULL, text);
	blobmsg_close_array(buf, list);
	ip_text(host->mask, text, sizeof(text));
	blobmsg_add_string(buf, "netmask", text);
	if (host->gateway) {
		ip_text(host->gateway, text, sizeof(text));
		blobmsg_add_string(buf, "gateway", text);
	}
	if (!host->dns[0] && !host->dns[1])
		return;
	list = blobmsg_open_array(buf, "dns");
	for (i = 0; i < 2; i++) {
		if (!host->dns[i])
			continue;
		ip_text(host->dns[i], text, sizeof(text));
		blobmsg_add_string(buf, NULL, text);
	}
	blobmsg_close_array(buf, list);
}

/**
 * host_declare - an IP host interface in the iphost zone
 * @buf: the set
 * @host: the interface
 *
 * The interface takes no default route and no peer DNS; it takes its
 * address by DHCP or from its static settings.
 */
static void host_declare(struct blob_buf *buf, const struct ob_iface *host)
{
	void *table = blobmsg_open_table(buf, host->name);

	blobmsg_add_string(buf, "device", host->device);
	blobmsg_add_string(buf, "zone", OB_IPHOST_ZONE);
	blobmsg_add_u8(buf, "defaultroute", 0);
	blobmsg_add_u8(buf, "peerdns", 0);
	if (host->dhcp) {
		blobmsg_add_string(buf, "proto", "dhcp");
	} else {
		blobmsg_add_string(buf, "proto", "static");
		static_add(buf, host);
	}
	blobmsg_close_table(buf, table);
}

static void stp_declare(struct blob_buf *buf, const struct ob_bridge_stp *stp)
{
	blobmsg_add_u8(buf, "stp", stp->enabled);
	if (!stp->enabled)
		return;
	blobmsg_add_u8(buf, "stp_kernel", 1);
	blobmsg_add_u32(buf, "priority", stp->priority);
	if (stp->max_age)
		blobmsg_add_u32(buf, "max_age", stp->max_age);
	if (stp->hello_time)
		blobmsg_add_u32(buf, "hello_time", stp->hello_time);
	if (stp->forward_delay)
		blobmsg_add_u32(buf, "forward_delay", stp->forward_delay);
}

/**
 * port_declare - a bridge port device with its bridge-port flags
 * @buf: the set
 * @port: the port
 *
 * A port carries no type: netifd cannot create a link of a kind it does
 * not know, such as gem. A type it does not know is dropped from procd
 * data without a word. Named alone, the entry adopts the device the caller
 * created.
 *
 * The MTU is named only when the OLT changed it: netifd cannot apply an
 * MTU live, so naming the default costs the port a down and up for
 * nothing.
 */
static void port_declare(struct blob_buf *buf, const struct ob_port *port)
{
	const struct ob_brport *flags = &port->flags;
	void *table = blobmsg_open_table(buf, port->name);

	blobmsg_add_u8(buf, "learning", flags->learning);
	blobmsg_add_u8(buf, "unicast_flood", flags->unicast_flood);
	blobmsg_add_u8(buf, "broadcast_flood", flags->bcast_flood);
	blobmsg_add_u8(buf, "multicast_flood", flags->mcast_flood);
	blobmsg_add_u8(buf, "isolate", flags->isolated);
	blobmsg_add_u32(buf, "multicast_router", flags->mcast_router);
	if (port->mtu && port->mtu != OB_MTU_DEFAULT)
		blobmsg_add_u32(buf, "mtu", port->mtu);
	if (!port->enabled)
		blobmsg_add_u8(buf, "enabled", 0);
	blobmsg_close_table(buf, table);
}

/**
 * bridge_declare - a bridge device with its ports
 * @buf: the set
 * @bridge: the bridge
 *
 * A bridge with a hardware address of its own names it; otherwise netifd
 * gives the bridge device the address of a port. netifd raises a bridge that
 * has no port only when the declaration allows it. The bridge does not snoop:
 * filters admit the groups at each port, and netifd builds a bridge again when
 * a multicast setting of it changes.
 */
static void bridge_declare(struct blob_buf *buf, const struct ob_bridge *bridge)
{
	void *table = blobmsg_open_table(buf, bridge->name);
	unsigned int i, n_ports = count_clamp(bridge->n_ports, OB_PORTS_MAX);
	const uint8_t *mac = bridge->mac;
	char text[18];
	void *list;

	blobmsg_add_string(buf, "type", "bridge");
	if (bridge->mac_set) {
		snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x",
			 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
		blobmsg_add_string(buf, "macaddr", text);
	}
	stp_declare(buf, &bridge->stp);
	if (bridge->portless) {
		blobmsg_add_u8(buf, "bridge_empty", 1);
		blobmsg_add_u8(buf, "ipv6", 0);
	}

	blobmsg_add_u8(buf, "vlan_filtering", 0);
	blobmsg_add_u32(buf, "ageing_time",
			bridge->ageing ? bridge->ageing : OB_AGEING_S);
	blobmsg_add_u8(buf, "igmp_snooping", 0);
	blobmsg_add_u8(buf, "multicast_querier", 0);
	list = blobmsg_open_array(buf, "ports");
	for (i = 0; i < n_ports; i++)
		blobmsg_add_string(buf, NULL, bridge->ports[i].name);
	blobmsg_close_array(buf, list);
	blobmsg_close_table(buf, table);
}

/**
 * l2_iface_declare - an interface without an address for a device
 * @buf: the set
 * @name: the device, which names the interface too
 *
 * netifd creates a bridge and enslaves its ports only once something
 * claims it, so every bridge needs an interface even where no address goes
 * on it. The same holds for a network device that no bridge takes.
 */
static void l2_iface_declare(struct blob_buf *buf, const char *name)
{
	void *table = blobmsg_open_table(buf, name);

	blobmsg_add_string(buf, "device", name);
	blobmsg_add_string(buf, "proto", "none");
	blobmsg_close_table(buf, table);
}

/**
 * wan_declare - the WAN interfaces of a device, by DHCP and DHCPv6
 * @buf: the set
 * @device: the device
 */
static void wan_declare(struct blob_buf *buf, const char *device)
{
	void *table;

	table = blobmsg_open_table(buf, OB_WAN_IFACE);
	blobmsg_add_string(buf, "device", device);
	blobmsg_add_string(buf, "proto", "dhcp");
	blobmsg_close_table(buf, table);

	table = blobmsg_open_table(buf, OB_WAN6_IFACE);
	blobmsg_add_string(buf, "device", device);
	blobmsg_add_string(buf, "proto", "dhcpv6");
	blobmsg_close_table(buf, table);
}

/**
 * ifaces_declare - the interfaces of one role
 * @buf: the set
 * @net: the network set of the caller
 * @role: the role
 */
static void ifaces_declare(struct blob_buf *buf, const struct ob_network *net,
			   uint8_t role)
{
	unsigned int i, n_ifaces = count_clamp(net->n_ifaces, OB_IFACES_MAX);

	for (i = 0; i < n_ifaces; i++) {
		const struct ob_iface *iface = &net->ifaces[i];

		if (iface->role != role)
			continue;
		if (role == OB_IFACE_WAN)
			wan_declare(buf, iface->device);
		else if (role == OB_IFACE_HOST)
			host_declare(buf, iface);
		else
			l2_iface_declare(buf, iface->device);
	}
}

/**
 * host_rule_add - a firewall rule that accepts a probe on a host interface
 * @buf: the set
 * @host: the interface
 * @proto: the protocol, icmp or udp
 * @match: the ICMP type for icmp, the destination ports for udp
 */
static void host_rule_add(struct blob_buf *buf, const struct ob_iface *host,
			  const char *proto, const char *match)
{
	void *rule = blobmsg_open_table(buf, NULL);

	blobmsg_add_string(buf, "type", "rule");
	blobmsg_add_string(buf, "src", OB_IPHOST_ZONE);
	blobmsg_add_string(buf, "device", host->device);
	blobmsg_add_string(buf, "family", "ipv4");
	blobmsg_add_string(buf, "proto", proto);
	if (!strcmp(proto, "icmp"))
		blobmsg_add_string(buf, "icmp_type", match);
	else
		blobmsg_add_string(buf, "dest_port", match);
	blobmsg_add_string(buf, "target", "ACCEPT");
	blobmsg_close_table(buf, rule);
}

/**
 * firewall_declare - the firewall rules of the host interfaces
 * @buf: the set
 * @net: the network set of the caller
 *
 * The iphost zone drops what no rule accepts. A host that answers pings
 * accepts ICMP echo requests; a host that answers traceroute accepts the
 * UDP ports of traceroute, which the stack then answers as unreachable.
 */
static void firewall_declare(struct blob_buf *buf,
			     const struct ob_network *net)
{
	unsigned int i, n_ifaces = count_clamp(net->n_ifaces, OB_IFACES_MAX);
	void *list = blobmsg_open_array(buf, OB_TYPE_FIREWALL);

	for (i = 0; i < n_ifaces; i++) {
		const struct ob_iface *iface = &net->ifaces[i];

		if (iface->role != OB_IFACE_HOST)
			continue;
		if (iface->ping)
			host_rule_add(buf, iface, "icmp", "echo-request");
		if (iface->traceroute)
			host_rule_add(buf, iface, "udp", OB_TRACEROUTE_PORTS);
	}
	blobmsg_close_array(buf, list);
}

/**
 * type_find - the table of one type in a set
 * @set: the set; its children are the tables of the types
 * @name: the type
 *
 * Return: the table, or NULL.
 */
static struct blob_attr *type_find(const struct blob_attr *set,
				   const char *name)
{
	struct blob_attr *cur;
	size_t rem = blobmsg_data_len(set);

	__blob_for_each_attr(cur, blobmsg_data(set), rem) {
		if (!strcmp(blobmsg_name(cur), name))
			return cur;
	}
	return NULL;
}

/**
 * ob_network_held - whether procd holds the set that went out
 * @held: what procd holds, one table per type in an order of its own
 * @sent: the set as ob_network_fill() wrote it
 *
 * Each type is compared on its own, so the order in which procd lists the
 * types does not matter.
 *
 * Return: true when @held holds the types of @sent with the same content
 * and no other.
 */
bool ob_network_held(const struct blob_attr *held, const struct blob_attr *sent)
{
	unsigned int n_sent = 0, n_held = 0;
	struct blob_attr *cur, *have;
	size_t rem = blobmsg_data_len(sent);

	__blob_for_each_attr(cur, blobmsg_data(sent), rem) {
		have = type_find(held, blobmsg_name(cur));
		if (!have || blob_raw_len(have) != blob_raw_len(cur) ||
		    memcmp(have, cur, blob_raw_len(cur)))
			return false;
		n_sent++;
	}
	rem = blobmsg_data_len(held);
	__blob_for_each_attr(cur, blobmsg_data(held), rem)
		n_held++;
	return n_held == n_sent;
}

/**
 * ob_network_valid - whether the counts of a set fit its arrays
 * @net: the set
 *
 * Return: true when no count exceeds OB_BRIDGES_MAX, OB_PORTS_MAX or
 * OB_IFACES_MAX.
 */
bool ob_network_valid(const struct ob_network *net)
{
	unsigned int i;

	if (net->n_bridges > OB_BRIDGES_MAX || net->n_ifaces > OB_IFACES_MAX)
		return false;
	for (i = 0; i < net->n_bridges; i++) {
		if (net->bridges[i].n_ports > OB_PORTS_MAX)
			return false;
	}
	return true;
}

/**
 * ob_network_fill - the procd data of a network set
 * @buf: the data, appended to
 * @net: the set; a count beyond its array is cut to the array
 *
 * The network devices come first: each bridge with its ports and its
 * multicast settings; each port with its bridge-port flags. Then the
 * interfaces: the WAN, one per bridge and one per network device that no
 * bridge takes, so that netifd claims and raises them. The hosts come
 * last. Then the firewall rules of the hosts, which fw4 reads from procd
 * data.
 */
void ob_network_fill(struct blob_buf *buf, const struct ob_network *net)
{
	unsigned int n_bridges = count_clamp(net->n_bridges, OB_BRIDGES_MAX);
	unsigned int i, j, n_ports;
	void *table;

	table = blobmsg_open_table(buf, OB_TYPE_DEVICE);
	for (i = 0; i < n_bridges; i++) {
		bridge_declare(buf, &net->bridges[i]);
		n_ports = count_clamp(net->bridges[i].n_ports, OB_PORTS_MAX);
		for (j = 0; j < n_ports; j++)
			port_declare(buf, &net->bridges[i].ports[j]);
	}
	blobmsg_close_table(buf, table);

	table = blobmsg_open_table(buf, OB_TYPE_INTERFACE);
	ifaces_declare(buf, net, OB_IFACE_WAN);
	for (i = 0; i < n_bridges; i++)
		l2_iface_declare(buf, net->bridges[i].name);
	ifaces_declare(buf, net, OB_IFACE_L2);
	ifaces_declare(buf, net, OB_IFACE_HOST);
	blobmsg_close_table(buf, table);

	firewall_declare(buf, net);
}
