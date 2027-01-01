// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <netinet/in.h>
#include <linux/if_bridge.h>

#include "me/bridge_live.h"
#include "model/model.h"
#include "omcid.h"

#define MAC_RANK_IPHOST		0u
#define MAC_RANK_UNI		1u
#define MAC_RANK_NONE		UINT32_MAX

#define SYSFS_TICKS_PER_S	100
#define BRIDGE_ID_LEN		8
#define DESIGNATED_BRIDGE	0
#define DESIGNATED_ROOT		8
#define DESIGNATED_PORT		16
#define DESIGNATED_COST		20
#define DESIGNATED_LEN		24
#define TABLE_ATTR		1
#define TABLE_ROW_LEN		8
#define TABLE_INFO_DYNAMIC	0x0004
#define TABLE_INFO_AGE_SHIFT	4
#define TABLE_AGE_MIN		1
#define TABLE_AGE_MAX		4095
#define TABLE_CHUNK		256
#define TABLE_CHUNKS_MAX	64


static uint32_t number_read(const struct omcid *onu, const char *dev,
			    const char *name, uint32_t fallback)
{
	unsigned long value;
	char text[32], *end;

	if (omcid_netdev_attr_read(onu, dev, name, text, sizeof(text)))
		return fallback;
	value = strtoul(text, &end, 0);
	return end == text ? fallback : value;
}

static void bridge_id_read(const struct omcid *onu, const char *dev,
			   const char *name, uint8_t *id)
{
	unsigned int byte[BRIDGE_ID_LEN];
	unsigned int i;
	char text[32];

	if (omcid_netdev_attr_read(onu, dev, name, text, sizeof(text)) ||
	    sscanf(text, "%2x%2x.%2x%2x%2x%2x%2x%2x", &byte[0], &byte[1],
		   &byte[2], &byte[3], &byte[4], &byte[5], &byte[6],
		   &byte[7]) != BRIDGE_ID_LEN)
		return;
	for (i = 0; i < BRIDGE_ID_LEN; i++)
		id[i] = byte[i];
}

static const struct model_bridge *bridge_find(const struct omcid *onu,
					      uint16_t bridge_me)
{
	const struct desired *des = &onu->apply.desired;
	unsigned int i;

	for (i = 0; i < des->n_bridges; i++) {
		if (des->bridges[i].me_id == bridge_me &&
		    des->bridges[i].bridged)
			return &des->bridges[i];
	}
	return NULL;
}

static const struct model_bridge_port *
port_find(const struct omcid *onu, struct mib_inst *port,
	  const struct model_bridge **bridge)
{
	unsigned int i;

	*bridge = bridge_find(onu, mib_attr_uint(port, BRIDGE_PORT_BRIDGE_ID));
	for (i = 0; *bridge && i < (*bridge)->n_ports; i++) {
		if ((*bridge)->ports[i].me_id == port->instance)
			return &(*bridge)->ports[i];
	}
	return NULL;
}

static const char *tree_port_netdev(const struct omcid *onu,
				    struct mib_inst *inst)
{
	const struct model_bridge *bridge;
	const struct model_bridge_port *port = port_find(onu, inst, &bridge);

	if (!port || !bridge->stp.enabled)
		return NULL;
	return model_port_netdev(&onu->apply.desired, port);
}

static uint16_t root_port_read(struct omcid *onu,
			       const struct model_bridge *bridge)
{
	uint32_t number = number_read(onu, bridge->device, "bridge/root_port",
				      0);
	unsigned int i;

	for (i = 0; number && i < bridge->n_ports; i++) {
		const struct model_bridge_port *port = &bridge->ports[i];
		const char *dev = model_port_netdev(&onu->apply.desired, port);
		struct mib_inst *inst = mib_inst_find(&onu->omci.mib,
						      ME_CLASS_BRIDGE_PORT,
						      port->me_id);

		if (dev && inst &&
		    number_read(onu, dev, "brport/port_no", 0) == number)
			return mib_attr_uint(inst, BRIDGE_PORT_NUM);
	}
	return 0;
}

static uint16_t timer_read(const struct omcid *onu, const char *dev,
			   const char *name, uint16_t fallback)
{
	uint32_t ticks = number_read(onu, dev, name, 0);

	if (!ticks)
		return fallback;
	return (ticks * BRIDGE_STP_TICKS + SYSFS_TICKS_PER_S / 2) /
	       SYSFS_TICKS_PER_S;
}

/**
 * bridge_live_config_get - read the live status of a MAC bridge
 * @omci: the core
 * @cfg: the MAC bridge configuration data
 * @mask: the attributes to refresh
 *
 * Return: 0, or @mask when the MAC bridge does not exist.
 */
uint16_t bridge_live_config_get(struct omci *omci, struct mib_inst *cfg,
				uint16_t mask)
{
	struct omcid *onu = omci->priv;
	struct mib_inst *profile = mib_inst_find(&omci->mib, ME_CLASS_BRIDGE,
						 cfg->instance);
	const struct model_bridge *bridge = bridge_find(onu, cfg->instance);
	uint16_t hello, forward_delay, root_port = 0;
	uint8_t root[BRIDGE_ID_LEN];
	uint32_t root_cost = 0;

	if (!profile)
		return mask;
	omci_set_u16(root, mib_attr_uint(cfg, BRIDGE_CONFIG_PRIORITY));
	memcpy(root + 2, mib_attr_ptr(cfg, BRIDGE_CONFIG_MAC), 6);
	hello = mib_attr_uint(profile, BRIDGE_HELLO_TIME);
	forward_delay = mib_attr_uint(profile, BRIDGE_FORWARD_DELAY);
	if (bridge && bridge->stp.enabled) {
		bridge_id_read(onu, bridge->device, "bridge/root_id", root);
		root_cost = number_read(onu, bridge->device,
					"bridge/root_path_cost", 0);
		root_port = root_port_read(onu, bridge);
		hello = timer_read(onu, bridge->device, "bridge/hello_time",
				   hello);
		forward_delay = timer_read(onu, bridge->device,
					   "bridge/forward_delay",
					   forward_delay);
	}
	mib_attr_set(cfg, BRIDGE_CONFIG_ROOT, root);
	mib_attr_uint_set(cfg, BRIDGE_CONFIG_ROOT_COST, root_cost);
	mib_attr_uint_set(cfg, BRIDGE_CONFIG_ROOT_PORT, root_port);
	mib_attr_uint_set(cfg, BRIDGE_CONFIG_HELLO_TIME, hello);
	mib_attr_uint_set(cfg, BRIDGE_CONFIG_FORWARD_DELAY, forward_delay);
	return 0;
}

static void port_mac_get(struct omcid *onu, struct mib_inst *port,
			 uint8_t *mac)
{
	uint16_t target = mib_attr_uint(port, BRIDGE_PORT_TP_POINTER);
	struct mib_inst *host;
	const char *dev;

	switch (mib_attr_uint(port, BRIDGE_PORT_TP_TYPE)) {
	case BRIDGE_PORT_TP_PPTP_UNI:
		dev = model_uni_device(&onu->cfg, target);
		if (dev)
			omcid_netdev_mac_read(onu, dev, mac);
		return;
	case BRIDGE_PORT_TP_IPHOST:
		host = mib_inst_find(&onu->omci.mib, ME_CLASS_IP_HOST, target);
		if (host)
			memcpy(mac, mib_attr_ptr(host, IPHOST_MAC), 6);
		return;
	default:
		return;
	}
}

static uint32_t bridge_mac_rank(const struct omcid *onu, struct mib_inst *port)
{
	uint16_t target = mib_attr_uint(port, BRIDGE_PORT_TP_POINTER);
	const char *dev;

	switch (mib_attr_uint(port, BRIDGE_PORT_TP_TYPE)) {
	case BRIDGE_PORT_TP_IPHOST:
		return MAC_RANK_IPHOST;
	case BRIDGE_PORT_TP_PPTP_UNI:
		dev = model_uni_device(&onu->cfg, target);
		return dev && dev[0] ? MAC_RANK_UNI + target : MAC_RANK_NONE;
	default:
		return MAC_RANK_NONE;
	}
}

/**
 * bridge_live_mac_read - choose the MAC address of a MAC bridge
 * @onu: the daemon
 * @bridge_id: the MAC bridge service profile instance
 * @leaving: a bridge port that leaves the bridge, or NULL
 * @mac: the six bytes, zero when no address is known
 *
 * A Linux bridge has the address of the IP host on it, else that of its UNI
 * with the lowest instance. It never has the address of the PON network
 * device: a bridge takes the frames to its own address and does not forward
 * them. A bridge with a VEIP port and one without a UNI or an IP host are no
 * Linux bridges and report the address of the PON network device.
 */
void bridge_live_mac_read(struct omcid *onu, uint16_t bridge_id,
			  const struct mib_inst *leaving, uint8_t *mac)
{
	static const uint8_t none[6];
	uint32_t rank, best = MAC_RANK_NONE;
	bool linux_bridge = false, veip = false;
	struct mib_inst *port;
	uint8_t port_mac[6];

	memset(mac, 0, sizeof(none));
	mib_for_each_inst(&onu->omci.mib, port) {
		if (port->class_id != ME_CLASS_BRIDGE_PORT || port == leaving ||
		    mib_attr_uint(port, BRIDGE_PORT_BRIDGE_ID) != bridge_id)
			continue;
		veip |= mib_attr_uint(port, BRIDGE_PORT_TP_TYPE) ==
			BRIDGE_PORT_TP_VEIP;
		rank = bridge_mac_rank(onu, port);
		linux_bridge |= rank != MAC_RANK_NONE;
		if (rank >= best)
			continue;
		memset(port_mac, 0, sizeof(port_mac));
		port_mac_get(onu, port, port_mac);
		if (!memcmp(port_mac, none, sizeof(none)))
			continue;
		memcpy(mac, port_mac, sizeof(port_mac));
		best = rank;
	}
	if (linux_bridge && !veip)
		return;
	memset(mac, 0, sizeof(none));
	omcid_netdev_mac_read(onu, onu->pon.caps.ifname, mac);
}

/**
 * bridge_live_port_get - read the live attributes of a MAC bridge port
 * @omci: the core
 * @port: the MAC bridge port configuration data
 * @mask: the attributes to refresh
 *
 * Return: 0.
 */
uint16_t bridge_live_port_get(struct omci *omci, struct mib_inst *port,
			      uint16_t mask)
{
	uint8_t mac[6] = { 0 };

	if (!(mask & ME_ATTR_MASK(BRIDGE_PORT_MAC)))
		return 0;
	port_mac_get(omci->priv, port, mac);
	mib_attr_set(port, BRIDGE_PORT_MAC, mac);
	return 0;
}

static uint8_t uni_state(struct mib *mib, uint16_t uni_me)
{
	struct mib_inst *uni = mib_inst_find(mib, ME_CLASS_PPTP_ETH_UNI,
					     uni_me);

	if (model_onu_locked(mib) || model_uni_locked(mib, uni_me))
		return PORT_STATE_DISABLED;
	if (!uni || mib_attr_uint(uni, UNI_OP_STATE))
		return PORT_STATE_LINKDOWN;
	return PORT_STATE_STP_OFF;
}

static uint8_t veip_state(struct mib *mib, uint16_t veip_me)
{
	struct mib_inst *veip = mib_inst_find(mib, ME_CLASS_VEIP, veip_me);

	if (model_veip_locked(mib))
		return PORT_STATE_DISABLED;
	if (!veip || mib_attr_uint(veip, VEIP_OP_STATE))
		return PORT_STATE_LINKDOWN;
	return PORT_STATE_STP_OFF;
}

static uint8_t port_link_state(struct omcid *onu, struct mib_inst *port)
{
	uint16_t target = mib_attr_uint(port, BRIDGE_PORT_TP_POINTER);

	switch (mib_attr_uint(port, BRIDGE_PORT_TP_TYPE)) {
	case BRIDGE_PORT_TP_PPTP_UNI:
		return uni_state(&onu->omci.mib, target);
	case BRIDGE_PORT_TP_VEIP:
		return veip_state(&onu->omci.mib, target);
	default:
		return PORT_STATE_STP_OFF;
	}
}

static uint8_t port_state(struct omcid *onu, struct mib_inst *port)
{
	uint8_t state = port_link_state(onu, port);
	const char *dev = tree_port_netdev(onu, port);

	if (state != PORT_STATE_STP_OFF || !dev)
		return state;
	return number_read(onu, dev, "brport/state", PORT_STATE_DISABLED);
}

static void designated_read(struct omcid *onu, struct mib_inst *port,
			    uint8_t *value)
{
	const char *dev = tree_port_netdev(onu, port);

	if (!dev)
		return;
	bridge_id_read(onu, dev, "brport/designated_bridge",
		       value + DESIGNATED_BRIDGE);
	bridge_id_read(onu, dev, "brport/designated_root",
		       value + DESIGNATED_ROOT);
	omci_set_u32(value + DESIGNATED_PORT,
		     number_read(onu, dev, "brport/designated_port", 0));
	omci_set_u32(value + DESIGNATED_COST,
		     number_read(onu, dev, "brport/designated_cost", 0));
}

/**
 * bridge_live_designation_get - read the live status of a MAC bridge port
 * @omci: the core
 * @designation: the MAC bridge port designation data
 * @mask: the attributes to refresh
 *
 * Return: 0, or @mask when the bridge port does not exist.
 */
uint16_t bridge_live_designation_get(struct omci *omci,
				     struct mib_inst *designation,
				     uint16_t mask)
{
	struct mib_inst *port = mib_inst_find(&omci->mib, ME_CLASS_BRIDGE_PORT,
					      designation->instance);
	uint8_t designated[DESIGNATED_LEN] = { 0 };

	if (!port)
		return mask;
	if (mask & ME_ATTR_MASK(PORT_DESIGNATION_DESIGNATED)) {
		designated_read(omci->priv, port, designated);
		mib_attr_set(designation, PORT_DESIGNATION_DESIGNATED,
			     designated);
	}
	if (mask & ME_ATTR_MASK(PORT_DESIGNATION_STATE))
		mib_attr_uint_set(designation, PORT_DESIGNATION_STATE,
				  port_state(omci->priv, port));
	return 0;
}

static uint16_t table_info(uint32_t ticks)
{
	uint32_t age = ticks / SYSFS_TICKS_PER_S;

	if (age < TABLE_AGE_MIN)
		age = TABLE_AGE_MIN;
	if (age > TABLE_AGE_MAX)
		age = TABLE_AGE_MAX;
	return age << TABLE_INFO_AGE_SHIFT | TABLE_INFO_DYNAMIC;
}

static bool table_row_add(struct mib_inst *table, uint32_t port_no,
			  const struct __fdb_entry *entry)
{
	uint32_t entry_port = entry->port_hi << 8 | entry->port_no;
	uint8_t row[TABLE_ROW_LEN];

	if (entry->is_local || entry_port != port_no)
		return true;
	omci_set_u16(row, table_info(entry->ageing_timer_value));
	memcpy(row + 2, entry->mac_addr, sizeof(entry->mac_addr));
	return mib_row_add(table, TABLE_ATTR, row, sizeof(row));
}

static int table_read(const struct omcid *onu, const char *bridge,
		      uint32_t port_no, struct mib_inst *table)
{
	struct __fdb_entry entries[TABLE_CHUNK];
	unsigned int chunk, i;
	bool room = true;
	ssize_t len = 0;
	int fd = omcid_netdev_attr_open(onu, bridge, "brforward");

	if (fd < 0)
		return -1;
	for (chunk = 0; room && chunk < TABLE_CHUNKS_MAX; chunk++) {
		len = read(fd, entries, sizeof(entries));
		if (len <= 0)
			break;
		for (i = 0; room && i < len / sizeof(entries[0]); i++)
			room = table_row_add(table, port_no, &entries[i]);
	}
	close(fd);
	return len < 0 ? -1 : 0;
}

/**
 * bridge_live_table_get - read the addresses that a bridge knows behind a
 *			   MAC bridge port
 * @omci: the core
 * @table: the MAC bridge port bridge table data
 * @mask: the attributes to refresh
 *
 * Return: 0, or the attribute when the kernel does not answer.
 */
uint16_t bridge_live_table_get(struct omci *omci, struct mib_inst *table,
			       uint16_t mask)
{
	struct omcid *onu = omci->priv;
	struct mib_inst *inst = mib_inst_find(&omci->mib, ME_CLASS_BRIDGE_PORT,
					      table->instance);
	const struct model_bridge_port *port;
	const struct model_bridge *bridge;
	uint32_t port_no;
	const char *dev;

	if (!(mask & ME_ATTR_MASK(TABLE_ATTR)))
		return 0;
	mib_rows_clear(table, TABLE_ATTR);
	port = inst ? port_find(onu, inst, &bridge) : NULL;
	dev = port ? model_port_netdev(&onu->apply.desired, port) : NULL;
	port_no = dev ? number_read(onu, dev, "brport/port_no", 0) : 0;
	if (!port_no)
		return 0;
	if (table_read(onu, bridge->device, port_no, table))
		return ME_ATTR_MASK(TABLE_ATTR);
	return 0;
}

/**
 * bridge_live_poll - bring the alarms of the MAC bridge ports up to date
 * @onu: the daemon
 *
 * Context: the event loop.
 */
void bridge_live_poll(struct omcid *onu)
{
	struct mib_inst *port;

	mib_for_each_inst(&onu->omci.mib, port) {
		if (port->class_id == ME_CLASS_BRIDGE_PORT)
			omci_alarm_set(&onu->omci, port,
				       BRIDGE_PORT_ALARM_BLOCKING,
				       port_state(onu, port) ==
				       PORT_STATE_BLOCKING);
	}
}
