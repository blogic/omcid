// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdio.h>
#include <string.h>

#include "internal.h"
#include "test.h"

#define BRPORT_ROUTER_DISABLED	0

static struct blob_buf pub;
static struct ob_network net;

/**
 * field - a field of a table of the procd data
 * @entry: the table, or NULL
 * @name: the field
 *
 * Return: the field, or NULL.
 */
static struct blob_attr *field(struct blob_attr *entry, const char *name)
{
	struct blob_attr *cur;
	size_t rem;

	if (!entry)
		return NULL;
	blobmsg_for_each_attr(cur, entry, rem) {
		if (!strcmp(blobmsg_name(cur), name))
			return cur;
	}
	return NULL;
}

/**
 * published - fill the procd data of the set and find one entry
 * @type: the type, OB_TYPE_DEVICE or OB_TYPE_INTERFACE
 * @name: the entry
 *
 * Return: the entry, or NULL.
 */
static struct blob_attr *published(const char *type, const char *name)
{
	struct blob_attr *types;
	size_t rem;

	blob_buf_init(&pub, 0);
	ob_network_fill(&pub, &net);
	rem = blobmsg_data_len(pub.head);
	__blob_for_each_attr(types, blobmsg_data(pub.head), rem) {
		if (!strcmp(blobmsg_name(types), type))
			return field(types, name);
	}
	return NULL;
}

/**
 * has_port - whether a bridge entry lists a port
 * @bridge: the bridge entry, or NULL
 * @name: the port
 *
 * Return: true when the port is listed.
 */
static bool has_port(struct blob_attr *bridge, const char *name)
{
	struct blob_attr *ports = field(bridge, "ports"), *cur;
	size_t rem;

	if (!ports)
		return false;
	blobmsg_for_each_attr(cur, ports, rem) {
		if (!strcmp(blobmsg_get_string(cur), name))
			return true;
	}
	return false;
}

/**
 * count - fill the procd data of the set and count the entries of a type
 * @type: the type, OB_TYPE_DEVICE or OB_TYPE_INTERFACE
 *
 * Return: the number of entries.
 */
static unsigned int count(const char *type)
{
	struct blob_attr *types, *cur;
	unsigned int n = 0;
	size_t rem, rem2;

	blob_buf_init(&pub, 0);
	ob_network_fill(&pub, &net);
	rem = blobmsg_data_len(pub.head);
	__blob_for_each_attr(types, blobmsg_data(pub.head), rem) {
		if (strcmp(blobmsg_name(types), type))
			continue;
		blobmsg_for_each_attr(cur, types, rem2)
			n++;
	}
	return n;
}

/**
 * port_add - add a port with the default flags to a bridge
 * @bridge: the bridge
 * @name: the network device
 *
 * Return: the port.
 */
static struct ob_port *port_add(struct ob_bridge *bridge, const char *name)
{
	struct ob_port *port = &bridge->ports[bridge->n_ports++];

	snprintf(port->name, sizeof(port->name), "%s", name);
	port->flags.learning = true;
	port->flags.unicast_flood = true;
	port->flags.mcast_flood = true;
	port->flags.bcast_flood = true;
	port->flags.mcast_router = 1;
	port->enabled = true;
	return port;
}

/**
 * bridge_add - add a bridge to the set
 * @name: the bridge device
 *
 * Return: the bridge.
 */
static struct ob_bridge *bridge_add(const char *name)
{
	struct ob_bridge *bridge = &net.bridges[net.n_bridges++];

	snprintf(bridge->name, sizeof(bridge->name), "%s", name);
	return bridge;
}

/**
 * iface_add - add an interface to the set
 * @name: the interface name
 * @device: the network device
 * @role: the enum ob_iface_role value
 *
 * Return: the interface.
 */
static struct ob_iface *iface_add(const char *name, const char *device,
				  uint8_t role)
{
	struct ob_iface *iface = &net.ifaces[net.n_ifaces++];

	snprintf(iface->name, sizeof(iface->name), "%s", name);
	snprintf(iface->device, sizeof(iface->device), "%s", device);
	iface->role = role;
	return iface;
}

/**
 * test_empty - an empty set declares nothing
 */
static void test_empty(void)
{
	memset(&net, 0, sizeof(net));
	CHECK(count(OB_TYPE_DEVICE) == 0);
	CHECK(count(OB_TYPE_INTERFACE) == 0);
	CHECK(!published(OB_TYPE_DEVICE, "br-sfu1"));
}

/**
 * test_bridge - a bridge declares its ports, settings and interface
 */
static void test_bridge(void)
{
	struct ob_bridge *bridge;
	struct blob_attr *entry;
	struct ob_port *port;

	memset(&net, 0, sizeof(net));
	bridge = bridge_add("br-sfu1");
	port_add(bridge, "lan1");
	port_add(bridge, "gem3000");
	port = port_add(bridge, "gem4000");
	port->flags.mcast_flood = false;
	port->flags.mcast_router = BRPORT_ROUTER_DISABLED;

	entry = published(OB_TYPE_DEVICE, "br-sfu1");
	CHECK(entry);
	CHECK(has_port(entry, "lan1"));
	CHECK(has_port(entry, "gem3000"));
	CHECK(!strcmp(blobmsg_get_string(field(entry, "type")), "bridge"));
	CHECK(blobmsg_get_u8(field(entry, "igmp_snooping")) == 0);
	CHECK(blobmsg_get_u32(field(entry, "ageing_time")) == OB_AGEING_S);
	CHECK(published(OB_TYPE_INTERFACE, "br-sfu1"));

	entry = published(OB_TYPE_DEVICE, "gem4000");
	CHECK(entry);
	CHECK(!field(entry, "type"));
	CHECK(blobmsg_get_u8(field(entry, "multicast_flood")) == 0);
	CHECK(blobmsg_get_u32(field(entry, "multicast_router")) ==
	      BRPORT_ROUTER_DISABLED);
	CHECK(!field(entry, "mtu"));
	CHECK(!field(entry, "enabled"));

	CHECK(!field(entry, "macaddr"));

	bridge->ageing = 120;
	entry = published(OB_TYPE_DEVICE, "br-sfu1");
	CHECK(!field(entry, "bridge_empty"));
	CHECK(!field(entry, "ipv6"));
	bridge->portless = true;
	entry = published(OB_TYPE_DEVICE, "br-sfu1");
	CHECK(blobmsg_get_u8(field(entry, "bridge_empty")) == 1);
	CHECK(blobmsg_get_u8(field(entry, "ipv6")) == 0);
	bridge->portless = false;
	bridge->mac_set = true;
	memcpy(bridge->mac, "\x02\x00\x00\x00\x0a\x0b", 6);
	entry = published(OB_TYPE_DEVICE, "br-sfu1");
	CHECK(blobmsg_get_u32(field(entry, "ageing_time")) == 120);
	CHECK(field(entry, "macaddr") &&
	      !strcmp(blobmsg_get_string(field(entry, "macaddr")),
		      "02:00:00:00:0a:0b"));
}

static void test_bridge_stp(void)
{
	struct ob_bridge *bridge;
	struct blob_attr *entry;

	memset(&net, 0, sizeof(net));
	bridge = bridge_add("br-sfu1");
	bridge->stp.priority = 0x1000;
	entry = published(OB_TYPE_DEVICE, "br-sfu1");
	CHECK(blobmsg_get_u8(field(entry, "stp")) == 0);
	CHECK(!field(entry, "stp_kernel"));
	CHECK(!field(entry, "priority"));

	bridge->stp.enabled = true;
	bridge->stp.hello_time = 2;
	bridge->stp.forward_delay = 15;
	entry = published(OB_TYPE_DEVICE, "br-sfu1");
	CHECK(blobmsg_get_u8(field(entry, "stp")) == 1);
	CHECK(blobmsg_get_u8(field(entry, "stp_kernel")) == 1);
	CHECK(blobmsg_get_u32(field(entry, "priority")) == 0x1000);
	CHECK(blobmsg_get_u32(field(entry, "hello_time")) == 2);
	CHECK(blobmsg_get_u32(field(entry, "forward_delay")) == 15);
	CHECK(!field(entry, "max_age"));
}

/**
 * test_port_options - a port names only an MTU the OLT changed
 */
static void test_port_options(void)
{
	struct ob_bridge *bridge;
	struct blob_attr *entry;
	struct ob_port *port;

	memset(&net, 0, sizeof(net));
	bridge = bridge_add("br-sfu1");
	port = port_add(bridge, "lan1");
	port->mtu = OB_MTU_DEFAULT;
	entry = published(OB_TYPE_DEVICE, "lan1");
	CHECK(!field(entry, "mtu"));

	port->mtu = 1900;
	port->enabled = false;
	entry = published(OB_TYPE_DEVICE, "lan1");
	CHECK(blobmsg_get_u32(field(entry, "mtu")) == 1900);
	CHECK(blobmsg_get_u8(field(entry, "enabled")) == 0);
}

/**
 * test_ifaces - the WAN, an L2 device and two hosts declare interfaces
 */
static void test_ifaces(void)
{
	struct blob_attr *entry;
	struct ob_iface *iface;

	memset(&net, 0, sizeof(net));
	iface_add("", "pon0", OB_IFACE_WAN);
	iface_add("gem2310", "gem2310", OB_IFACE_L2);
	iface = iface_add("iphost0", "iphost0", OB_IFACE_HOST);
	iface->dhcp = true;
	iface = iface_add("iphost1", "iphost1", OB_IFACE_HOST);
	iface->address = 0xc0a80702;
	iface->mask = 0xffffff00;
	iface->gateway = 0xc0a80701;
	iface->dns[1] = 0x08080808;

	CHECK(count(OB_TYPE_INTERFACE) == 5);
	entry = published(OB_TYPE_INTERFACE, OB_WAN_IFACE);
	CHECK(!strcmp(blobmsg_get_string(field(entry, "device")), "pon0"));
	CHECK(!strcmp(blobmsg_get_string(field(entry, "proto")), "dhcp"));
	entry = published(OB_TYPE_INTERFACE, OB_WAN6_IFACE);
	CHECK(!strcmp(blobmsg_get_string(field(entry, "proto")), "dhcpv6"));

	entry = published(OB_TYPE_INTERFACE, "gem2310");
	CHECK(entry);
	CHECK(!strcmp(blobmsg_get_string(field(entry, "proto")), "none"));

	entry = published(OB_TYPE_INTERFACE, "iphost0");
	CHECK(!strcmp(blobmsg_get_string(field(entry, "proto")), "dhcp"));
	CHECK(!strcmp(blobmsg_get_string(field(entry, "zone")),
		      OB_IPHOST_ZONE));
	CHECK(blobmsg_get_u8(field(entry, "defaultroute")) == 0);
	CHECK(blobmsg_get_u8(field(entry, "peerdns")) == 0);
	CHECK(!field(entry, "ipaddr"));

	entry = published(OB_TYPE_INTERFACE, "iphost1");
	CHECK(!strcmp(blobmsg_get_string(field(entry, "proto")), "static"));
	CHECK(!strcmp(blobmsg_get_string(field(entry, "netmask")),
		      "255.255.255.0"));
	CHECK(!strcmp(blobmsg_get_string(field(entry, "gateway")),
		      "192.168.7.1"));
	CHECK(field(entry, "ipaddr"));
	CHECK(field(entry, "dns"));
}

/**
 * host_rule - a firewall rule of the set for a device and a protocol
 * @device: the host device
 * @proto: the protocol
 *
 * Return: the rule, or NULL.
 */
static struct blob_attr *host_rule(const char *device, const char *proto)
{
	struct blob_attr *types, *rule;
	size_t rem, rem2;

	blob_buf_init(&pub, 0);
	ob_network_fill(&pub, &net);
	rem = blobmsg_data_len(pub.head);
	__blob_for_each_attr(types, blobmsg_data(pub.head), rem) {
		if (strcmp(blobmsg_name(types), OB_TYPE_FIREWALL))
			continue;
		blobmsg_for_each_attr(rule, types, rem2) {
			if (!strcmp(blobmsg_get_string(field(rule, "device")),
				    device) &&
			    !strcmp(blobmsg_get_string(field(rule, "proto")),
				    proto))
				return rule;
		}
	}
	return NULL;
}

/**
 * test_host_rules - the ping and traceroute bits of a host open its probes
 */
static void test_host_rules(void)
{
	struct blob_attr *rule;
	struct ob_iface *iface;

	memset(&net, 0, sizeof(net));
	iface = iface_add("iphost0", "iphost0", OB_IFACE_HOST);
	iface_add("gem2310", "gem2310", OB_IFACE_L2);
	CHECK(count(OB_TYPE_FIREWALL) == 0);

	iface->ping = true;
	rule = host_rule("iphost0", "icmp");
	CHECK(rule);
	CHECK(!strcmp(blobmsg_get_string(field(rule, "src")), OB_IPHOST_ZONE));
	CHECK(!strcmp(blobmsg_get_string(field(rule, "icmp_type")),
		      "echo-request"));
	CHECK(!strcmp(blobmsg_get_string(field(rule, "target")), "ACCEPT"));
	CHECK(!host_rule("iphost0", "udp"));

	iface->traceroute = true;
	rule = host_rule("iphost0", "udp");
	CHECK(rule);
	CHECK(!strcmp(blobmsg_get_string(field(rule, "dest_port")),
		      OB_TRACEROUTE_PORTS));
	CHECK(count(OB_TYPE_FIREWALL) == 2);
}

/**
 * test_over_count - counts beyond the arrays are refused and cut
 */
static void test_over_count(void)
{
	unsigned int i;

	memset(&net, 0, sizeof(net));
	for (i = 0; i < OB_BRIDGES_MAX; i++)
		bridge_add("br-sfu");
	CHECK(ob_network_valid(&net));
	net.n_bridges = OB_BRIDGES_MAX + 1;
	CHECK(!ob_network_valid(&net));
	CHECK(count(OB_TYPE_DEVICE) == OB_BRIDGES_MAX);

	memset(&net, 0, sizeof(net));
	bridge_add("br-sfu1");
	net.bridges[0].n_ports = OB_PORTS_MAX + 1;
	CHECK(!ob_network_valid(&net));
	CHECK(!has_port(published(OB_TYPE_DEVICE, "br-sfu1"), "x"));

	memset(&net, 0, sizeof(net));
	net.n_ifaces = OB_IFACES_MAX + 1;
	CHECK(!ob_network_valid(&net));
	CHECK(count(OB_TYPE_INTERFACE) == OB_IFACES_MAX);
}

/**
 * t_held - what procd would hold for a set, with its types in any order
 * @held: the buffer to fill
 * @sent: the set as ob_network_fill() wrote it
 * @reverse: list the types in the reverse order
 * @extra: add a type the set does not have
 */
static void t_held(struct blob_buf *held, struct blob_attr *sent, bool reverse,
		   bool extra)
{
	struct blob_attr *types[4], *cur;
	unsigned int n = 0, i;
	size_t rem = blobmsg_data_len(sent);

	__blob_for_each_attr(cur, blobmsg_data(sent), rem) {
		if (n < 4)
			types[n++] = cur;
	}
	blob_buf_init(held, 0);
	for (i = 0; i < n; i++) {
		cur = types[reverse ? n - 1 - i : i];
		blobmsg_add_field(held, blobmsg_type(cur), blobmsg_name(cur),
				  blobmsg_data(cur), blobmsg_data_len(cur));
	}
	if (extra)
		blobmsg_close_table(held, blobmsg_open_table(held, "other"));
}

/**
 * test_held - procd holds the set in its own order of the types
 */
static void test_held(void)
{
	static struct blob_buf held;

	memset(&net, 0, sizeof(net));
	port_add(bridge_add("br-sfu1"), "lan1");
	iface_add("", "pon0", OB_IFACE_WAN);
	blob_buf_init(&pub, 0);
	ob_network_fill(&pub, &net);

	t_held(&held, pub.head, false, false);
	CHECK(ob_network_held(held.head, pub.head));
	t_held(&held, pub.head, true, false);
	CHECK(ob_network_held(held.head, pub.head));
	t_held(&held, pub.head, false, true);
	CHECK(!ob_network_held(held.head, pub.head));

	net.bridges[0].ageing = 60;
	t_held(&held, pub.head, false, false);
	blob_buf_init(&pub, 0);
	ob_network_fill(&pub, &net);
	CHECK(!ob_network_held(held.head, pub.head));
	blob_buf_free(&held);
}

/**
 * main - run the cases
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	test_empty();
	test_bridge();
	test_bridge_stp();
	test_port_options();
	test_ifaces();
	test_host_rules();
	test_over_count();
	test_held();
	printf("test-network: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
