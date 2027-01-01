// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <libubox/utils.h>

#include <netinet/in.h>
#include <linux/if_bridge.h>

#include "me/bridge_live.h"
#include "model/model.h"
#include "omcid.h"
#include "seed.h"
#include "test.h"
#include "test/fake_backend.h"
#include "test/fake_kernel.h"
#include "test/fixtures.h"

#define T_PATH_MAX	256
#define T_OPEN_MAX	8
#define T_BRIDGE	1
#define T_PORT_UNI	0x0101
#define T_PORT_GEM	0x0102

static struct omcid onu;
static char sysfs_root[] = "sysfs-live-XXXXXX";

static const uint8_t lan1_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x01, 0x01 };
static const uint8_t no_mac[6];

uint64_t omcid_now(void)
{
	return 1000000;
}

int omcid_pon_dev_refresh(struct omcid_pon *pon)
{
	return 0;
}

int omcid_pon_gem_encrypted(struct omcid_pon *pon, uint32_t gem_id)
{
	return -1;
}

static void t_path_make(char *path)
{
	char *at = path + strlen(sysfs_root) + 1;

	while ((at = strchr(at, '/'))) {
		*at = 0;
		mkdir(path, 0755);
		*at++ = '/';
	}
}

static void t_netdev_attr(const char *dev, const char *name, const char *value)
{
	char path[T_PATH_MAX];
	FILE *file;

	snprintf(path, sizeof(path), "%s/%s/%s", sysfs_root, dev, name);
	t_path_make(path);
	file = fopen(path, "w");
	CHECK(file);
	if (!file)
		return;
	fprintf(file, "%s\n", value);
	fclose(file);
}

static int t_entry_remove(const char *path, const struct stat *st, int flag,
			  struct FTW *walk)
{
	return remove(path);
}

static void t_sysfs_clear(void)
{
	nftw(sysfs_root, t_entry_remove, T_OPEN_MAX, FTW_DEPTH | FTW_PHYS);
}

static uint64_t t_now_ms(struct omci *omci)
{
	return omcid_now();
}

static int t_tx(struct omci *omci, const uint8_t *pdu, size_t len, bool high)
{
	return 0;
}

static void t_seed(struct omci *omci)
{
}

static const struct omci_ops t_ops = {
	.now_ms = t_now_ms,
	.tx = t_tx,
	.seed = t_seed,
};

static void setup(void)
{
	t_sysfs_clear();
	mkdir(sysfs_root, 0755);
	fake_reset();
	fake_backend_reset();
	memset(&onu, 0, sizeof(onu));
	onu.cfg = fx_cfg;
	onu.sysfs_net = sysfs_root;
	snprintf(onu.pon.caps.ifname, sizeof(onu.pon.caps.ifname), "pon0");
	CHECK_EQ(omci_init(&onu.omci, &t_ops, &onu), 0);
	omcid_hooks_register(&onu);
	fx_mib = &onu.omci.mib;
}

static struct mib_inst *t_get(uint16_t class_id, uint16_t instance,
			      uint16_t mask, uint16_t failed)
{
	const struct me_ops *ops = omci_hooks_find(&onu.omci, class_id);
	struct mib_inst *me = mib_inst_find(fx_mib, class_id, instance);

	CHECK(me && ops && ops->get_live);
	if (me && ops && ops->get_live)
		CHECK_EQ(ops->get_live(&onu.omci, me, mask), failed);
	return me;
}

static struct mib_inst *t_create(uint16_t class_id, uint16_t instance)
{
	const struct me_ops *ops = omci_hooks_find(&onu.omci, class_id);
	struct mib_inst *me = inst(class_id, instance);
	uint16_t exec_mask = 0;

	CHECK_EQ(ops->create(&onu.omci, me, &exec_mask), OMCI_RESULT_OK);
	return me;
}

static void t_port_mac_check(uint16_t port, const uint8_t *want)
{
	struct mib_inst *me = t_get(ME_CLASS_BRIDGE_PORT, port,
				    ME_ATTR_MASK(BRIDGE_PORT_MAC), 0);

	if (me)
		CHECK_MEM(mib_attr_ptr(me, BRIDGE_PORT_MAC), want, 6);
}

static void test_port_mac(void)
{
	static const uint8_t host_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00,
					     0x03 };

	setup();
	sfu_fill();
	t_port_mac_check(T_PORT_UNI, no_mac);
	t_netdev_attr("lan1", "address", "02:00:00:00:01:01");
	t_port_mac_check(T_PORT_UNI, lan1_mac);
	t_port_mac_check(T_PORT_GEM, no_mac);
	omci_free(&onu.omci);

	setup();
	iphost_fill(false);
	t_port_mac_check(0x0201, host_mac);
	omci_free(&onu.omci);
}

static const uint8_t pon_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x02, 0x01 };

static void t_bridge_mac_check(const uint8_t *want)
{
	struct mib_inst *cfg = t_get(ME_CLASS_BRIDGE_CONFIG, T_BRIDGE,
				     ME_ATTR_MASK(BRIDGE_CONFIG_ROOT), 0);

	if (!cfg)
		return;
	CHECK_MEM(mib_attr_ptr(cfg, BRIDGE_CONFIG_MAC), want, 6);
	CHECK_MEM(mib_attr_ptr(cfg, BRIDGE_CONFIG_ROOT) + 2, want, 6);
}

static void t_bridge_port(uint16_t instance, uint8_t type, uint16_t target)
{
	const struct me_ops *ops = omci_hooks_find(&onu.omci,
						   ME_CLASS_BRIDGE_PORT);
	struct mib_inst *port = t_create(ME_CLASS_BRIDGE_PORT, instance);

	attr(port, BRIDGE_PORT_TP_TYPE, type);
	attr(port, BRIDGE_PORT_TP_POINTER, target);
	attr(port, BRIDGE_PORT_BRIDGE_ID, T_BRIDGE);
	ops->post_set(&onu.omci, port, ME_ATTR_MASK(BRIDGE_PORT_TP_TYPE));
}

static void t_bridge_port_delete(uint16_t instance)
{
	const struct me_ops *ops = omci_hooks_find(&onu.omci,
						   ME_CLASS_BRIDGE_PORT);
	struct mib_inst *port = mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      instance);

	CHECK_EQ(ops->destroy(&onu.omci, port), OMCI_RESULT_OK);
	mib_inst_delete(fx_mib, port);
}

static void t_linux_bridge_mac_check(const uint8_t *want)
{
	static struct desired des;

	model_build(fx_mib, &onu.cfg, OMCI_TC_LAYER_G987, &des);
	CHECK_EQ(des.n_bridges, 1);
	CHECK(des.bridges[0].bridged);
	CHECK(des.bridges[0].mac_set);
	CHECK_MEM(des.bridges[0].mac, want, 6);
	CHECK(memcmp(des.bridges[0].mac, pon_mac, 6));
}

static void test_bridge_mac(void)
{
	static const uint8_t lan2_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00,
					     0x02 };
	static const uint8_t host_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x02,
					     0x03 };

	setup();
	onu.cfg.n_uni = 2;
	strcpy(onu.cfg.uni[1].device, "lan2");
	t_netdev_attr("pon0", "address", "02:00:00:00:02:01");
	t_create(ME_CLASS_BRIDGE, T_BRIDGE);
	t_bridge_mac_check(pon_mac);
	t_bridge_port(T_PORT_GEM, BRIDGE_PORT_TP_GEM_IWTP, 2);
	t_bridge_mac_check(pon_mac);

	t_bridge_port(0x0103, BRIDGE_PORT_TP_PPTP_UNI, seed_uni_instance(1));
	t_bridge_mac_check(no_mac);
	t_bridge_port_delete(0x0103);
	t_netdev_attr("lan1", "address", "02:00:00:00:01:01");
	t_netdev_attr("lan2", "address", "02:00:00:00:00:02");
	t_bridge_port(0x0103, BRIDGE_PORT_TP_PPTP_UNI, seed_uni_instance(1));
	t_bridge_mac_check(lan2_mac);
	t_linux_bridge_mac_check(lan2_mac);
	t_bridge_port(0x0104, BRIDGE_PORT_TP_PPTP_UNI, seed_uni_instance(0));
	t_bridge_mac_check(lan1_mac);
	t_linux_bridge_mac_check(lan1_mac);

	mib_attr_set(inst(ME_CLASS_IP_HOST, 1), IPHOST_MAC, host_mac);
	t_bridge_port(0x0105, BRIDGE_PORT_TP_IPHOST, 1);
	t_bridge_mac_check(host_mac);
	t_linux_bridge_mac_check(host_mac);
	t_bridge_port_delete(0x0105);
	t_bridge_mac_check(lan1_mac);

	t_bridge_port(0x0106, BRIDGE_PORT_TP_VEIP, 1);
	t_bridge_mac_check(pon_mac);
	omci_free(&onu.omci);
}

static void t_port_state_check(uint16_t port, uint8_t want)
{
	struct mib_inst *me = t_get(ME_CLASS_PORT_DESIGNATION, port,
				    ME_ATTR_MASK(PORT_DESIGNATION_STATE), 0);

	if (me)
		CHECK_EQ(mib_attr_uint(me, PORT_DESIGNATION_STATE), want);
}

static void t_tree_build(void)
{
	struct mib_inst *me;

	sfu_fill();
	attr(inst(ME_CLASS_PPTP_ETH_UNI, T_PORT_UNI), UNI_OP_STATE, 0);
	inst(ME_CLASS_BRIDGE_CONFIG, T_BRIDGE);
	inst(ME_CLASS_PORT_DESIGNATION, T_PORT_UNI);
	inst(ME_CLASS_PORT_DESIGNATION, T_PORT_GEM);
	me = mib_inst_find(fx_mib, ME_CLASS_BRIDGE, T_BRIDGE);
	attr(me, BRIDGE_STP, 1);
	attr(me, BRIDGE_HELLO_TIME, 0x0100);
	attr(me, BRIDGE_FORWARD_DELAY, 0x0400);
	me = mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT, T_PORT_UNI);
	attr(me, BRIDGE_PORT_NUM, 7);
	attr(me, BRIDGE_PORT_STP, 1);
	model_build(fx_mib, &onu.cfg, OMCI_TC_LAYER_G987, &onu.apply.desired);
	t_netdev_attr("br-sfu1", "bridge/root_id", "1000.020000000a0b");
	t_netdev_attr("br-sfu1", "bridge/root_path_cost", "19");
	t_netdev_attr("br-sfu1", "bridge/root_port", "2");
	t_netdev_attr("br-sfu1", "bridge/hello_time", "200");
	t_netdev_attr("br-sfu1", "bridge/forward_delay", "1500");
	t_netdev_attr("lan1", "brport/port_no", "0x2");
	t_netdev_attr("lan1", "brport/state", "4");
	t_netdev_attr("lan1", "brport/designated_bridge", "2000.020000000c0d");
	t_netdev_attr("lan1", "brport/designated_root", "1000.020000000a0b");
	t_netdev_attr("lan1", "brport/designated_port", "32769");
	t_netdev_attr("lan1", "brport/designated_cost", "4");
	t_netdev_attr("gem3000", "brport/state", "3");
}

static void test_spanning_tree(void)
{
	static const uint8_t root[8] = { 0x10, 0x00, 0x02, 0x00, 0x00, 0x00,
					 0x0a, 0x0b };
	static const uint8_t designated[24] = {
		0x20, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0c, 0x0d,
		0x10, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0a, 0x0b,
		0x00, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00, 0x04,
	};
	static const uint8_t none[24];
	struct mib_inst *cfg, *port, *me;

	setup();
	t_tree_build();
	cfg = t_get(ME_CLASS_BRIDGE_CONFIG, T_BRIDGE, 0xffff, 0);
	CHECK_MEM(mib_attr_ptr(cfg, BRIDGE_CONFIG_ROOT), root, sizeof(root));
	CHECK_EQ(mib_attr_uint(cfg, BRIDGE_CONFIG_ROOT_COST), 19);
	CHECK_EQ(mib_attr_uint(cfg, BRIDGE_CONFIG_ROOT_PORT), 7);
	CHECK_EQ(mib_attr_uint(cfg, BRIDGE_CONFIG_HELLO_TIME), 0x0200);
	CHECK_EQ(mib_attr_uint(cfg, BRIDGE_CONFIG_FORWARD_DELAY), 0x0f00);

	t_port_state_check(T_PORT_UNI, PORT_STATE_BLOCKING);
	t_port_state_check(T_PORT_GEM, PORT_STATE_FORWARDING);
	me = t_get(ME_CLASS_PORT_DESIGNATION, T_PORT_UNI, 0xffff, 0);
	CHECK_MEM(mib_attr_ptr(me, PORT_DESIGNATION_DESIGNATED), designated,
		  sizeof(designated));

	port = mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT, T_PORT_UNI);
	bridge_live_poll(&onu);
	CHECK_EQ(port->alarms[0], 0x80);
	t_netdev_attr("lan1", "brport/state", "2");
	bridge_live_poll(&onu);
	CHECK_EQ(port->alarms[0], 0);
	t_port_state_check(T_PORT_UNI, PORT_STATE_LEARNING);

	attr(mib_inst_find(fx_mib, ME_CLASS_PPTP_ETH_UNI, T_PORT_UNI),
	     UNI_OP_STATE, 1);
	t_port_state_check(T_PORT_UNI, PORT_STATE_LINKDOWN);
	attr(mib_inst_find(fx_mib, ME_CLASS_PPTP_ETH_UNI, T_PORT_UNI),
	     UNI_ADMIN_STATE, 1);
	t_port_state_check(T_PORT_UNI, PORT_STATE_DISABLED);

	attr(mib_inst_find(fx_mib, ME_CLASS_BRIDGE, T_BRIDGE), BRIDGE_STP, 0);
	model_build(fx_mib, &onu.cfg, OMCI_TC_LAYER_G987, &onu.apply.desired);
	cfg = t_get(ME_CLASS_BRIDGE_CONFIG, T_BRIDGE, 0xffff, 0);
	CHECK_EQ(mib_attr_uint(cfg, BRIDGE_CONFIG_ROOT_COST), 0);
	CHECK_EQ(mib_attr_uint(cfg, BRIDGE_CONFIG_ROOT_PORT), 0);
	CHECK_EQ(mib_attr_uint(cfg, BRIDGE_CONFIG_HELLO_TIME), 0x0100);
	t_get(ME_CLASS_PORT_DESIGNATION, T_PORT_UNI, 0xffff, 0);
	CHECK_MEM(mib_attr_ptr(me, PORT_DESIGNATION_DESIGNATED), none,
		  sizeof(none));
	omci_free(&onu.omci);
}

static void t_fdb_write(const char *bridge, const struct __fdb_entry *entries,
			size_t count)
{
	char path[T_PATH_MAX];
	FILE *file;

	snprintf(path, sizeof(path), "%s/%s/brforward", sysfs_root, bridge);
	t_path_make(path);
	file = fopen(path, "w");
	CHECK(file);
	if (!file)
		return;
	CHECK_EQ(fwrite(entries, sizeof(*entries), count, file), count);
	fclose(file);
}

static void t_table_build(void)
{
	sfu_fill();
	inst(ME_CLASS_PORT_BRIDGE_TABLE, T_PORT_UNI);
	inst(ME_CLASS_PORT_BRIDGE_TABLE, T_PORT_GEM);
	model_build(fx_mib, &onu.cfg, OMCI_TC_LAYER_G987, &onu.apply.desired);
}

static void test_bridge_table(void)
{
	static const struct __fdb_entry entries[] = {
		{ { 2, 0, 0, 0, 0, 1 }, 2 },
		{ { 2, 0, 0, 0, 0, 2 }, 2, 0, 30000 },
		{ { 2, 0, 0, 0, 0, 9 }, 3, 0, 500 },
		{ { 2, 0, 0, 0, 0, 8 }, 2, 1 },
		{ { 2, 0, 0, 0, 0, 7 }, 2, 0, 0, 1 },
		{ { 2, 0, 0, 0, 0, 3 }, 2, 0, 900000 },
	};
	static const uint8_t rows[3][8] = {
		{ 0x00, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 },
		{ 0x12, 0xc4, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 },
		{ 0xff, 0xf4, 0x02, 0x00, 0x00, 0x00, 0x00, 0x03 },
	};
	const uint16_t mask = ME_ATTR_MASK(1);
	struct mib_inst *table;
	unsigned int i;

	t_sysfs_clear();
	setup();
	t_table_build();
	table = t_get(ME_CLASS_PORT_BRIDGE_TABLE, T_PORT_UNI, mask, 0);
	CHECK_EQ(mib_rows_size(table, 1), 0);
	t_netdev_attr("lan1", "brport/port_no", "0x2");
	t_netdev_attr("gem3000", "brport/port_no", "0x3");
	t_get(ME_CLASS_PORT_BRIDGE_TABLE, T_PORT_UNI, mask, mask);
	t_fdb_write("br-sfu1", entries, ARRAY_SIZE(entries));

	t_get(ME_CLASS_PORT_BRIDGE_TABLE, T_PORT_UNI, mask, 0);
	t_get(ME_CLASS_PORT_BRIDGE_TABLE, T_PORT_UNI, mask, 0);
	CHECK_EQ(mib_rows_size(table, 1), sizeof(rows));
	for (i = 0; i < ARRAY_SIZE(rows); i++)
		CHECK(mib_row_find(table, 1, rows[i], sizeof(rows[i])));
	table = t_get(ME_CLASS_PORT_BRIDGE_TABLE, T_PORT_GEM, mask, 0);
	CHECK_EQ(mib_rows_size(table, 1), 8);
	omci_free(&onu.omci);
}

static void test_bridge_table_bound(void)
{
	static struct __fdb_entry entries[256 * 65];
	struct mib_inst *table;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(entries); i++) {
		entries[i].port_no = i < 256 * 64 ? 2 : 3;
		entries[i].mac_addr[4] = i >> 8;
		entries[i].mac_addr[5] = i;
	}
	setup();
	t_table_build();
	t_netdev_attr("lan1", "brport/port_no", "0x2");
	t_netdev_attr("gem3000", "brport/port_no", "0x3");
	t_fdb_write("br-sfu1", entries, ARRAY_SIZE(entries));
	table = t_get(ME_CLASS_PORT_BRIDGE_TABLE, T_PORT_UNI, ME_ATTR_MASK(1),
		      0);
	CHECK_EQ(mib_rows_size(table, 1), MIB_ROW_MAX * 8);
	table = t_get(ME_CLASS_PORT_BRIDGE_TABLE, T_PORT_GEM, ME_ATTR_MASK(1),
		      0);
	CHECK_EQ(mib_rows_size(table, 1), 0);
	omci_free(&onu.omci);
}

int main(void)
{
	if (!mkdtemp(sysfs_root)) {
		perror("mkdtemp");
		return 1;
	}
	test_port_mac();
	test_bridge_mac();
	test_spanning_tree();
	test_bridge_table();
	test_bridge_table_bound();
	t_sysfs_clear();
	return test_report("test-bridge-live");
}
