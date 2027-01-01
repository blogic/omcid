// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdio.h>
#include <string.h>

#include "apply/network.h"
#include "log.h"
#include "omcid.h"

static struct ob_network network_set;

/**
 * brport_copy - the bridge-port flags as the backend takes them
 * @out: the flags of the backend
 * @in: the flags of the model
 */
static void brport_copy(struct ob_brport *out, const struct oa_brport *in)
{
	out->learning = in->learning;
	out->unicast_flood = in->unicast_flood;
	out->mcast_flood = in->mcast_flood;
	out->bcast_flood = in->bcast_flood;
	out->isolated = in->isolated;
	out->mcast_router = in->mcast_router;
}

static void stp_copy(struct ob_bridge_stp *out, const struct model_stp *in)
{
	out->enabled = in->enabled;
	out->priority = in->priority;
	out->max_age = in->max_age;
	out->hello_time = in->hello_time;
	out->forward_delay = in->forward_delay;
}

/**
 * port_add - add a port to a bridge of the set
 * @bridge: the bridge
 * @name: the port device
 * @mp: the port of the model
 *
 * Return: 1 when the bridge has no room, else 0.
 */
static unsigned int port_add(struct ob_bridge *bridge, const char *name,
			     const struct model_bridge_port *mp)
{
	struct ob_port *port;

	if (bridge->n_ports >= OB_PORTS_MAX)
		return 1;
	port = &bridge->ports[bridge->n_ports++];
	snprintf(port->name, sizeof(port->name), "%s", name);
	brport_copy(&port->flags, &mp->brport);
	port->mtu = mp->mtu;
	port->enabled = !mp->locked;
	return 0;
}

/**
 * bridge_ports_add - the ports of one Linux bridge
 * @bridge: the bridge of the set
 * @des: the desired state
 * @mb: the bridge of the model
 *
 * The network device of each port joins the bridge.
 *
 * Return: the number of ports that did not fit.
 */
static unsigned int bridge_ports_add(struct ob_bridge *bridge,
				     const struct desired *des,
				     const struct model_bridge *mb)
{
	unsigned int j, dropped = 0;

	for (j = 0; j < mb->n_ports; j++) {
		const struct model_bridge_port *port = &mb->ports[j];
		const char *name = model_port_netdev(des, port);

		if (name)
			dropped += port_add(bridge, name, port);
	}
	return dropped;
}

/**
 * bridge_add - add a bridge with its ports to the set
 * @net: the set
 * @des: the desired state
 * @mb: the bridge of the model
 *
 * The bridge device takes the MAC address that the MAC bridge configuration
 * data reports (ITU-T G.988 clause 9.3.2), which is that of the IP host on
 * the bridge when there is one (clause 9.4.1).
 *
 * Return: the number of entries that did not fit.
 */
static unsigned int bridge_add(struct ob_network *net,
			       const struct desired *des,
			       const struct model_bridge *mb)
{
	struct ob_bridge *bridge;

	if (net->n_bridges >= OB_BRIDGES_MAX)
		return 1;
	bridge = &net->bridges[net->n_bridges++];
	snprintf(bridge->name, sizeof(bridge->name), "%s", mb->device);
	bridge->ageing = mb->ageing;
	bridge->mac_set = mb->mac_set;
	memcpy(bridge->mac, mb->mac, sizeof(bridge->mac));
	stp_copy(&bridge->stp, &mb->stp);
	return bridge_ports_add(bridge, des, mb);
}

static unsigned int report_device_add(struct ob_network *net)
{
	struct ob_bridge *bridge;

	if (net->n_bridges >= OB_BRIDGES_MAX)
		return 1;
	bridge = &net->bridges[net->n_bridges++];
	snprintf(bridge->name, sizeof(bridge->name), MCAST_REPORT_DEVICE);
	bridge->portless = true;
	return 0;
}

/**
 * iface_add - add an interface to the set
 * @net: the set
 * @name: the interface name, "" for the uplink of the VEIP service
 * @device: the network device
 * @role: OB_IFACE_WAN, OB_IFACE_L2 or OB_IFACE_HOST
 *
 * Return: the interface, or NULL when the set has no room.
 */
static struct ob_iface *iface_add(struct ob_network *net, const char *name,
				  const char *device, uint8_t role)
{
	struct ob_iface *iface;

	if (net->n_ifaces >= OB_IFACES_MAX)
		return NULL;
	iface = &net->ifaces[net->n_ifaces++];
	snprintf(iface->name, sizeof(iface->name), "%s", name);
	snprintf(iface->device, sizeof(iface->device), "%s", device);
	iface->role = role;
	return iface;
}

/**
 * host_add - add an IP host to the set
 * @net: the set
 * @host: the IP host
 *
 * Return: 1 when the set has no room, else 0.
 */
static unsigned int host_add(struct ob_network *net,
			     const struct network_iphost *host)
{
	struct ob_iface *iface =
		iface_add(net, host->iface, host->device, OB_IFACE_HOST);

	if (!iface)
		return 1;
	iface->dhcp = host->dhcp;
	iface->ping = host->ping;
	iface->traceroute = host->traceroute;
	iface->address = host->address;
	iface->mask = host->mask;
	iface->gateway = host->gateway;
	iface->dns[0] = host->dns[0];
	iface->dns[1] = host->dns[1];
	return 0;
}

/**
 * device_is_iphost - whether an IP host rides a network device
 * @hosts: the IP hosts
 * @n_hosts: the number of IP hosts
 * @ifname: the network device
 *
 * Return: true when one of @hosts names @ifname as its device.
 */
static bool device_is_iphost(const struct network_iphost *hosts,
			     unsigned int n_hosts, const char *ifname)
{
	unsigned int i;

	for (i = 0; i < n_hosts; i++) {
		if (!strcmp(hosts[i].device, ifname))
			return true;
	}
	return false;
}

/**
 * gem_is_bridged - whether a GEM network device is a Linux bridge port
 * @des: the desired state
 * @gem: the GEM port
 *
 * Return: true when a bridge takes the device as a port.
 */
static bool gem_is_bridged(const struct desired *des,
			   const struct model_gem *gem)
{
	unsigned int i, j, n;

	for (i = 0; i < des->n_bridges; i++) {
		const struct model_bridge *bridge = &des->bridges[i];

		if (!bridge->bridged)
			continue;
		for (j = 0; j < bridge->n_ports; j++) {
			const struct model_bridge_port *port =
				&bridge->ports[j];

			for (n = 0; n < port->n_gems; n++) {
				if (port->gem_ids[n] != gem->gem_id)
					continue;
				return model_port_gem_bridged(des, port,
							      gem->gem_id);
			}
		}
	}
	return false;
}

/**
 * network_fill - the whole network set, from the desired state alone
 * @des: the desired state of the last reconcile
 * @wan_device: the device the VEIP service rides, or NULL where there is none
 * @hosts: the IP hosts to declare
 * @n_hosts: how many of them
 * @net: the set, overwritten
 *
 * The set holds each SFU bridge with its ports; the multicast settings of
 * the multicast operations profile (ITU-T G.988 clause 9.3.27) and of the
 * multicast subscriber config info (clause 9.3.28), with the bridge-port
 * flags those MEs ask for; the device for the reports of the VEIP; the uplink
 * of the VEIP service with the GEM port that carries it; one interface per
 * GEM network device that no bridge takes, gem-mapper network device or UNI
 * of an 802.1p mapper of TP type 1 (clause 9.3.10), so that the distribution
 * raises it; the IP hosts. A GEM network device that an IP host rides is left
 * to that IP host, which declares it.
 *
 * Return: the number of entries that did not fit the set.
 */
unsigned int network_fill(const struct desired *des, const char *wan_device,
			  const struct network_iphost *hosts,
			  unsigned int n_hosts, struct ob_network *net)
{
	struct ob_iface *wan;
	unsigned int i, dropped = 0;

	memset(net, 0, sizeof(*net));
	for (i = 0; i < des->n_bridges; i++) {
		const struct model_bridge *bridge = &des->bridges[i];

		if (bridge->bridged)
			dropped += bridge_add(net, des, bridge);
		if (bridge->uni_mapper &&
		    !iface_add(net, bridge->ports[0].device,
			       bridge->ports[0].device, OB_IFACE_L2))
			dropped++;
	}

	if (des->mcast_report)
		dropped += report_device_add(net);
	if (wan_device) {
		wan = iface_add(net, "", wan_device, OB_IFACE_WAN);
		if (wan)
			wan->path = model_veip_path(des);
		else
			dropped++;
	}
	for (i = 0; i < des->n_gems; i++) {
		const struct model_gem *gem = &des->gems[i];

		if (!gem->netdev || gem->state != GEM_STATE_LIVE)
			continue;
		if (gem_is_bridged(des, gem))
			continue;
		if (device_is_iphost(hosts, n_hosts, gem->ifname))
			continue;
		if (!iface_add(net, gem->ifname, gem->ifname, OB_IFACE_L2))
			dropped++;
	}
	for (i = 0; i < des->n_mapdevs; i++) {
		const char *name = des->mapdevs[i].ifname;

		if (!iface_add(net, name, name, OB_IFACE_L2))
			dropped++;
	}
	for (i = 0; i < n_hosts; i++)
		dropped += host_add(net, &hosts[i]);
	return dropped;
}

/**
 * host_same - whether an IP host is declared as the MIB asks for it
 * @existing: the IP host as declared
 * @requested: the IP host as the MIB asks for it
 *
 * Return: true when every field but the member added agrees.
 */
static bool host_same(const struct network_iphost *existing,
		      const struct network_iphost *requested)
{
	return !strcmp(existing->iface, requested->iface) &&
	       !strcmp(existing->device, requested->device) &&
	       existing->me_id == requested->me_id &&
	       existing->dhcp == requested->dhcp &&
	       existing->address == requested->address &&
	       existing->mask == requested->mask &&
	       existing->gateway == requested->gateway &&
	       existing->dns[0] == requested->dns[0] &&
	       existing->dns[1] == requested->dns[1];
}

/**
 * host_removed_log - log an IP host that is no longer declared
 * @host: the IP host
 */
static void host_removed_log(const struct network_iphost *host)
{
	LOG_N("network: %s is no longer declared", host->iface);
}

/**
 * hosts_desired - the IP hosts the MIB asks for
 * @onu: the daemon, with the desired state of the last reconcile
 * @want: OMCID_IPHOST_MAX entries, set to the IP hosts
 *
 * Each SFU bridge with an enabled IP host on a network device gives one
 * entry, named iphost<n> after the ME id of its IP host config data. An
 * IP host without DHCP also carries its static address, mask, gateway
 * and DNS servers.
 *
 * Return: the number of IP hosts.
 */
static unsigned int hosts_desired(struct omcid *onu,
				  struct network_iphost *want)
{
	const struct desired *des = &onu->apply.desired;
	unsigned int i, n = 0;

	for (i = 0; i < des->n_bridges && n < OMCID_IPHOST_MAX; i++) {
		const struct model_bridge *br = &des->bridges[i];
		const struct model_iphost *iphost = &br->iphost;
		struct network_iphost *host;

		if (!br->sfu || !br->iphost_set || !iphost->enabled ||
		    !iphost->device[0])
			continue;
		host = &want[n++];
		memset(host, 0, sizeof(*host));
		snprintf(host->iface, sizeof(host->iface), "iphost%u",
			 (iphost->me_id - 1) & 0xff);
		snprintf(host->device, sizeof(host->device), "%s",
			 iphost->device);
		host->me_id = iphost->me_id;
		host->dhcp = iphost->dhcp;
		host->ping = iphost->ping;
		host->traceroute = iphost->traceroute;
		if (host->dhcp)
			continue;
		host->address = iphost->address;
		host->mask = iphost->mask;
		host->gateway = iphost->gateway;
		host->dns[0] = iphost->dns[0];
		host->dns[1] = iphost->dns[1];
	}
	return n;
}

/**
 * current_set - set one current value attribute of an IP host
 * @onu: the daemon
 * @inst: the IP host config data
 * @attr: the attribute number
 * @value: the value
 *
 * An attribute whose value changes sends an AVC.
 */
static void current_set(struct omcid *onu, struct mib_inst *inst,
			unsigned int attr, uint32_t value)
{
	if (mib_attr_uint(inst, attr) == value)
		return;
	mib_attr_uint_set(inst, attr, value);
	omci_avc(&onu->omci, inst, attr);
}

static const struct network_iphost *host_declared(const struct omcid *onu,
						  uint16_t me_id)
{
	const struct network_iphost *have = onu->iphosts.host;
	unsigned int i;

	for (i = 0; i < OMCID_IPHOST_MAX; i++) {
		if (have[i].iface[0] && have[i].me_id == me_id)
			return &have[i];
	}
	return NULL;
}

static void host_manual_get(struct mib_inst *inst,
			    struct ob_iface_status *cur)
{
	cur->address = mib_attr_uint(inst, IPHOST_ADDRESS);
	cur->mask = mib_attr_uint(inst, IPHOST_MASK);
	cur->gateway = mib_attr_uint(inst, IPHOST_GATEWAY);
	cur->dns[0] = mib_attr_uint(inst, IPHOST_DNS1);
	cur->dns[1] = mib_attr_uint(inst, IPHOST_DNS2);
}

/**
 * host_poll - bring the current values of one IP host up to date
 * @onu: the daemon
 * @inst: the IP host config data
 *
 * Without DHCP the current values are the manual settings. With DHCP they
 * are the interface state of the declared IP host, and 0 while the IP host
 * is not declared (ITU-T G.988 clause 9.4.1). An interface state the
 * distribution did not report leaves the attributes as they are.
 */
static void host_poll(struct omcid *onu, struct mib_inst *inst)
{
	const struct network_iphost *host = host_declared(onu, inst->instance);
	struct ob_iface_status cur = { 0 };

	if (!(mib_attr_uint(inst, IPHOST_OPTIONS) & IPHOST_OPTION_DHCP))
		host_manual_get(inst, &cur);
	else if (host && host->dhcp && ob_iface_status(host->iface, &cur))
		return;
	current_set(onu, inst, IPHOST_CURRENT_ADDRESS, cur.address);
	current_set(onu, inst, IPHOST_CURRENT_MASK, cur.mask);
	current_set(onu, inst, IPHOST_CURRENT_GATEWAY, cur.gateway);
	current_set(onu, inst, IPHOST_CURRENT_DNS1, cur.dns[0]);
	current_set(onu, inst, IPHOST_CURRENT_DNS2, cur.dns[1]);
}

static void hosts_poll(struct omcid *onu)
{
	struct mib_inst *inst;

	mib_for_each_inst(&onu->omci.mib, inst) {
		if (inst->class_id == ME_CLASS_IP_HOST)
			host_poll(onu, inst);
	}
}

/**
 * network_publish - declare everything the OLT's MIB asks for
 * @onu: the daemon, with the desired state of the last reconcile
 *
 * One publication carries the whole set. network_fill() decides the
 * content; this gathers what it needs from the daemon and records which
 * IP hosts are declared, so that one leaving is logged once. The current
 * values of each IP host then follow the new set.
 */
void network_publish(struct omcid *onu)
{
	struct network_iphost want[OMCID_IPHOST_MAX];
	struct network_iphost *have = onu->iphosts.host;
	const char *wan = NULL;
	unsigned int n, i, j, dropped;

	memset(want, 0, sizeof(want));
	n = hosts_desired(onu, want);

	for (i = 0; i < OMCID_IPHOST_MAX; i++) {
		bool kept = false;

		if (!have[i].added)
			continue;
		for (j = 0; j < n; j++)
			kept |= host_same(&have[i], &want[j]);
		if (!kept)
			host_removed_log(&have[i]);
	}

	if (onu->cfg.veip && onu->cfg.veip_device[0])
		wan = onu->cfg.veip_device;

	dropped = network_fill(&onu->apply.desired, wan, want, n,
			       &network_set);
	if (dropped)
		LOG_W(
		      "network: %u bridges, ports or interfaces do not fit the set",
		      dropped);
	ob_network_publish(&network_set);

	for (j = 0; j < n; j++)
		want[j].added = true;
	memcpy(have, want, sizeof(want));
	hosts_poll(onu);
}

/**
 * network_iphost_poll - refresh the current address of each IP host
 * @onu: the daemon
 *
 * Called once a second. Every NETWORK_POLL_TICKS calls, it repeats a
 * publication the distribution did not take. It then brings the address,
 * the mask, the default gateway and the DNS servers in attributes 9 to 13
 * of each IP host config data up to date (ITU-T G.988 clause 9.4.1), with
 * an AVC on each change.
 */
void network_iphost_poll(struct omcid *onu)
{
	if (++onu->iphosts.ticks < NETWORK_POLL_TICKS)
		return;
	onu->iphosts.ticks = 0;
	ob_network_retry();
	hosts_poll(onu);
}
