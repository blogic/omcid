// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: Reconciler tests
 *
 * The reconciler against a fake kernel: the order of the creates; a
 * second run that changes nothing; the deletes a MIB reset arms and the
 * settle that holds them until the OLT provisions again; the runs that
 * wait while the OLT changes the MIB; what omcid declares to the
 * distribution for a bridge and its ports.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <libubox/utils.h>

#include "apply/network.h"
#include "omcid.h"
#include "test.h"
#include "test/fake_backend.h"
#include "test/fake_kernel.h"
#include "test/fixtures.h"
#include "seed.h"

#define FOREIGN_GEM_BASE	5000
#define DEVICE_GEM_BASE		3000
#define MISMATCHES_PER_DEVICE_LEFT_OUT	3
#define T_TCONT_BEYOND		40
#define T_BARE_MAPPER		0x4001

static struct omcid onu;
static struct ob_network pub;

/**
 * omcid_now - the time of the test
 *
 * Return: 0.
 */
uint64_t omcid_now(void)
{
	return 0;
}

/**
 * setup - start each case with a fresh daemon
 *
 * Frees the timers and the device plan of the case before, resets the fake
 * kernel, adds the PON data interface pon0 and the subscriber port lan1,
 * takes the fixture board configuration, points the fixture MIB at the MIB
 * of the daemon and brings the OMCI channel up.
 */
static void setup(void)
{
	mcast_free(&onu);
	apply_done(&onu);
	fake_reset();
	memset(&onu, 0, sizeof(onu));
	onu.pon.caps.ifindex = fake_link_add("pon0", "pon");
	fake_link_add("lan1", "");
	onu.cfg = fx_cfg;
	fx_mib = &onu.omci.mib;
	onu.pon.caps.max_tconts = FAKE_TCONTS;
	mcast_init(&onu);
	apply_init(&onu);
	onu.operational = true;
}

/**
 * before - whether the fake kernel logged one entry before another
 * @first: the entry expected first
 * @second: the entry expected second
 *
 * Return: true when both entries are in the log and @first comes first.
 */
static bool before(const char *first, const char *second)
{
	int first_at = fake_log_find(first, 0);
	int second_at = fake_log_find(second, 0);

	return first_at >= 0 && second_at >= 0 && first_at < second_at;
}

/**
 * published_bridge - a bridge of the network set that omcid declares
 * @name: the bridge device
 *
 * The network set is what network_publish() would declare, filled without
 * a backend in the way.
 *
 * Return: the bridge, or NULL when the set has no bridge of that name.
 */
static const struct ob_bridge *published_bridge(const char *name)
{
	unsigned int i;

	CHECK_EQ(network_fill(&onu.apply.desired, NULL, NULL, 0, &pub), 0);
	for (i = 0; i < pub.n_bridges; i++) {
		if (!strcmp(pub.bridges[i].name, name))
			return &pub.bridges[i];
	}
	return NULL;
}

/**
 * port_of - a port of a declared bridge
 * @bridge: the bridge, or NULL
 * @name: the port device
 *
 * Return: the port, or NULL when @bridge is NULL or has no such port.
 */
static const struct ob_port *port_of(const struct ob_bridge *bridge,
				     const char *name)
{
	unsigned int i;

	if (!bridge)
		return NULL;
	for (i = 0; i < bridge->n_ports; i++) {
		if (!strcmp(bridge->ports[i].name, name))
			return &bridge->ports[i];
	}
	return NULL;
}

/**
 * published_iface - an interface of the network set that omcid declares
 * @device: the device of the interface
 * @role: the role of the interface, an OB_IFACE_* value
 *
 * Return: the interface, or NULL when the set has none that matches.
 */
static const struct ob_iface *published_iface(const char *device, uint8_t role)
{
	unsigned int i;

	CHECK_EQ(network_fill(&onu.apply.desired, NULL, NULL, 0, &pub), 0);
	for (i = 0; i < pub.n_ifaces; i++) {
		if (pub.ifaces[i].role == role &&
		    !strcmp(pub.ifaces[i].device, device))
			return &pub.ifaces[i];
	}
	return NULL;
}

/**
 * test_create - the creates of an SFU bridge in dependency order
 *
 * A second run changes nothing and the audit finds nothing.
 */
static void test_create(void)
{
	unsigned int logged;

	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(onu.apply.last_error[0], 0);
	CHECK(before("tcont-set 1", "gem-new 3000"));
	CHECK(before("gem-new 3000", "gem-link-add gem3000"));
	CHECK_EQ(fake_log_count("bridge-add"), 0);
	CHECK_EQ(fake_log_count("master"), 0);
	CHECK_EQ(fake_log_count("brport"), 0);
	CHECK(port_of(published_bridge("br-sfu1"), "lan1"));
	CHECK(port_of(published_bridge("br-sfu1"), "gem3000"));
	CHECK(!published_iface("gem3000", OB_IFACE_L2));
	CHECK_EQ(fake_log_count("map-set"), 0);
	CHECK(fake_log_count("filter-add") > 0);

	logged = fake.n_log;
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.n_log, logged);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * deletes_logged - the deletes in the fake kernel log
 *
 * Return: the number of logged deletes of links, GEM ports, T-CONTs, maps,
 * filters and clsact qdiscs, plus the logged fq_codel replacements.
 */
static unsigned int deletes_logged(void)
{
	return fake_log_count("link-del") + fake_log_count("gem-del") +
	       fake_log_count("tcont-del") + fake_log_count("map-del") +
	       fake_log_count("filter-del") + fake_log_count("clsact-del") +
	       fake_log_count("fq_codel");
}

static void settle_cap(void)
{
	apply_activity(&onu, true);
	CHECK(fake_timer_armed(onu.apply.cap_timer));
	CHECK_EQ(fake_timer_ms(onu.apply.cap_timer), APPLY_SETTLE_MAX_MS);
	fake_timer_fire(onu.apply.cap_timer);
}

/**
 * test_mib_reset - a MIB reset deletes what the MIB no longer explains
 *
 * The deletes wait for the end of the settle, then go in dependency
 * order: the GEM network device, the GEM port, the T-CONT. The deleted
 * GEM network device is logged at the notice level, as a created one is.
 */
static void test_mib_reset(void)
{
	int link_del, gem_del, tcont_del;

	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	mib_clear(fx_mib);
	mib_init(fx_mib);
	apply_arm(&onu);
	fake.n_log = 0;
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(deletes_logged(), 0);
	CHECK(fake.n_gems > 0);
	CHECK(!fake_timer_armed(onu.apply.cap_timer));

	fake_backend.log_text[0] = '\0';
	settle_cap();
	CHECK(fake_log_has("<5>apply: gem3000 deleted"));
	CHECK(!onu.apply.settling);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(onu.apply.last_error[0], 0);
	CHECK_EQ(fake_log_count("link-del gem3000"), 1);
	CHECK_EQ(published_bridge("br-sfu1"), NULL);
	link_del = fake_log_find("link-del gem3000", 0);
	gem_del = fake_log_find("gem-del 3000", 0);
	tcont_del = fake_log_find("tcont-del 1", 0);
	CHECK(link_del >= 0 && gem_del > link_del && tcont_del > gem_del);
	CHECK_EQ(fake.n_gems, 0);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * test_mib_reset_settle - the OLT provisions the same MIB again
 *
 * After a MIB reset the deletes wait. Provisioning activity arms the quiet
 * timer; once the OLT wrote the same services again the quiet timer ends
 * the settle without a delete or a create.
 */
static void test_mib_reset_settle(void)
{
	unsigned int gems;

	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	gems = fake.n_gems;
	CHECK(gems > 0);

	mib_clear(fx_mib);
	mib_init(fx_mib);
	apply_arm(&onu);
	fake.n_log = 0;
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(deletes_logged(), 0);
	CHECK_EQ(fake.n_gems, gems);

	apply_activity(&onu, false);
	CHECK(!fake_timer_armed(onu.apply.quiet_timer));

	sfu_fill();
	apply_activity(&onu, true);
	CHECK(fake_timer_armed(onu.apply.quiet_timer));
	CHECK_EQ(fake_timer_ms(onu.apply.quiet_timer), APPLY_SETTLE_QUIET_MS);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.n_log, 0);

	fake_timer_fire(onu.apply.quiet_timer);
	CHECK(!onu.apply.settling);
	CHECK(!fake_timer_armed(onu.apply.cap_timer));
	CHECK_EQ(fake.n_log, 0);
	CHECK_EQ(fake.n_gems, gems);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * test_mib_reset_settle_cap - the settle ends at its cap
 *
 * An OLT that stays active keeps the quiet timer armed; the cap timer ends
 * the settle anyway. The deletes then go out; a PDU after the settle that
 * changes nothing arms no quiet timer.
 */
static void test_mib_reset_settle_cap(void)
{
	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);

	mib_clear(fx_mib);
	mib_init(fx_mib);
	apply_arm(&onu);
	CHECK(!fake_timer_armed(onu.apply.cap_timer));
	apply_activity(&onu, true);
	CHECK_EQ(fake_timer_ms(onu.apply.cap_timer), APPLY_SETTLE_MAX_MS);
	apply_activity(&onu, false);
	CHECK(fake_timer_armed(onu.apply.quiet_timer));

	fake_timer_fire(onu.apply.cap_timer);
	CHECK(!onu.apply.settling);
	CHECK(!fake_timer_armed(onu.apply.quiet_timer));
	CHECK_EQ(fake.n_gems, 0);

	apply_activity(&onu, false);
	CHECK(!fake_timer_armed(onu.apply.quiet_timer));
	mib_clear(fx_mib);
}

static void test_change_recreate(void)
{
	struct mib_inst *port;
	uint16_t port_id;
	uint64_t held;

	setup();
	sfu_fill();
	apply_arm(&onu);
	settle_cap();
	CHECK_EQ(fake.n_gems, 1);
	port = mib_inst_find(fx_mib, ME_CLASS_GEM_CTP,
			     onu.apply.desired.gems[0].me_id);
	port_id = mib_attr_uint(port, 1);
	fake.n_log = 0;
	held = onu.apply.stats.held;

	attr(port, 1, 0);
	apply_activity(&onu, true);
	CHECK_EQ(fake_timer_ms(onu.apply.quiet_timer), APPLY_SETTLE_QUIET_MS);
	CHECK_EQ(fake_timer_ms(onu.apply.cap_timer), APPLY_CHANGE_MAX_MS);
	apply_schedule(&onu);
	fake_timer_fire(onu.apply.run);
	CHECK_EQ(onu.apply.stats.held, held + 1);
	CHECK_EQ(fake.n_log, 0);

	attr(port, 1, port_id);
	apply_activity(&onu, true);
	fake_timer_fire(onu.apply.quiet_timer);
	CHECK(!fake_timer_armed(onu.apply.cap_timer));
	CHECK_EQ(fake.n_log, 0);
	CHECK_EQ(fake.n_gems, 1);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

static void test_change_delete(void)
{
	setup();
	sfu_fill();
	apply_arm(&onu);
	settle_cap();
	CHECK_EQ(fake.n_gems, 1);

	mib_clear(fx_mib);
	mib_init(fx_mib);
	apply_activity(&onu, true);
	apply_activity(&onu, false);
	CHECK_EQ(fake.n_gems, 1);
	fake_timer_fire(onu.apply.cap_timer);
	CHECK(!fake_timer_armed(onu.apply.quiet_timer));
	CHECK_EQ(fake.n_gems, 0);
	CHECK_EQ(apply_audit(&onu), 0);
}

static void test_change_audit(void)
{
	uint64_t audits, mismatches;

	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	audits = onu.apply.stats.audits;
	mismatches = onu.apply.stats.mismatches;

	apply_activity(&onu, true);
	fake.n_gems = 0;
	fake_timer_fire(onu.apply.audit);
	CHECK_EQ(onu.apply.stats.audits, audits);
	CHECK_EQ(onu.apply.stats.mismatches, mismatches);
	CHECK(!fake_timer_armed(onu.apply.run));
	CHECK(fake_timer_armed(onu.apply.audit));

	fake_timer_fire(onu.apply.quiet_timer);
	CHECK_EQ(fake.n_gems, 1);
	CHECK_EQ(onu.apply.last_mismatches, 0);
	mib_clear(fx_mib);
}

static void test_change_key_ring(void)
{
	struct mib_inst *port;

	setup();
	onu.omci.tc_layer = OMCI_TC_LAYER_G984;
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	port = mib_inst_find(fx_mib, ME_CLASS_GEM_CTP,
			     onu.apply.desired.gems[0].me_id);
	fake.n_log = 0;

	attr(port, 10, PON_GEM_KEY_RING_UNICAST_DOWNSTREAM);
	apply_activity(&onu, true);
	fake_timer_fire(onu.apply.quiet_timer);
	CHECK_EQ(fake.n_log, 0);

	onu.omci.tc_layer = OMCI_TC_LAYER_G987;
	apply_activity(&onu, true);
	fake_timer_fire(onu.apply.quiet_timer);
	CHECK_EQ(fake_log_count("gem-del"), 1);
	CHECK_EQ(fake_log_count("gem-new"), 1);
	CHECK_EQ(fake.gems[0].key_ring, PON_GEM_KEY_RING_UNICAST_DOWNSTREAM);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

static void test_change_limits(void)
{
	struct mib_inst *mapper;
	unsigned int warnings;

	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	warnings = fake_backend.logs[LOG_WARNING];

	mapper = inst(ME_CLASS_MAPPER, T_BARE_MAPPER);
	apply_activity(&onu, true);
	apply_run(&onu);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings);
	mib_inst_delete(fx_mib, mapper);
	apply_activity(&onu, true);
	fake_timer_fire(onu.apply.quiet_timer);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings);

	inst(ME_CLASS_MAPPER, T_BARE_MAPPER);
	apply_activity(&onu, true);
	fake_timer_fire(onu.apply.quiet_timer);
	CHECK_EQ(onu.apply.limits.bridges, 1);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);
	mib_clear(fx_mib);
}

/**
 * test_mcast - the network set of a multicast service
 *
 * The multicast GEM port neither floods multicast nor acts as a multicast
 * router port. netifd builds a bridge or a port again when a multicast setting
 * of it changes, so another profile leaves the set as it is.
 */
static void test_mcast(void)
{
	static const uint8_t attrs[] = {
		MCAST_OPS_IMMEDIATE_LEAVE, MCAST_OPS_ROBUSTNESS,
		MCAST_OPS_QUERY_INTERVAL, MCAST_OPS_QUERY_RESPONSE,
		MCAST_OPS_LAST_MEMBER,
	};
	static struct ob_network before;
	const struct ob_bridge *bridge;
	const struct ob_port *port;
	struct mib_inst *ops;
	unsigned int i;

	setup();
	mcast_fill();
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	bridge = published_bridge("br-sfu1");
	CHECK(bridge);
	port = port_of(bridge, "gem4000");
	CHECK(port);
	if (port) {
		CHECK_EQ(port->flags.mcast_flood, 0);
		CHECK_EQ(port->flags.mcast_router, BRPORT_ROUTER_DISABLED);
	}
	CHECK_EQ(apply_audit(&onu), 0);
	before = fake_backend.network;

	ops = mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 1);
	attr(ops, MCAST_OPS_VERSION, MCAST_IGMP_V2);
	for (i = 0; i < ARRAY_SIZE(attrs); i++)
		attr(ops, attrs[i], !mib_attr_uint(ops, attrs[i]) + 3);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(!memcmp(&before, &fake_backend.network, sizeof(before)));

	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_MCAST_SUBSCR_CFG,
					      0x0101));
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(!memcmp(&before, &fake_backend.network, sizeof(before)));
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * test_veip_flood - a flood GEM port of the VEIP bridge
 *
 * Only the flood GEM port gets a network device of its own. It joins no
 * bridge, carries no map and is declared as an interface of its own. The
 * mapper of the PON data interface sends every P-bit to GEM port 2306. omcid
 * adds its mq qdisc after the link but leaves raising it to the
 * distribution. A second run changes nothing.
 */
static void test_veip_flood(void)
{
	unsigned int logged;

	setup();
	veip_mcast_fill(1);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK(fake_log_find("gem-link-add gem2310", 0) >= 0);
	CHECK_EQ(fake_log_count("gem-link-add gem2306"), 0);
	CHECK_EQ(fake_log_count("master gem2310"), 0);
	CHECK_EQ(fake_log_count("map-set 2310"), 0);
	CHECK_EQ(fake_log_count("map-set 2306"), MODEL_PBITS);
	CHECK_EQ(fake.n_maps, MODEL_PBITS);
	CHECK(before("gem-link-add gem2310", "mq"));
	CHECK_EQ(fake_log_count("up gem2310"), 0);
	CHECK(published_iface("gem2310", OB_IFACE_L2));

	logged = fake.n_log;
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.n_log, logged);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * mapdev_redirects - whether a gem-mapper device hands its frames to a device
 * @name: the gem-mapper network device
 * @target: the device that takes what @name receives
 *
 * Return: true when an ingress filter of @name redirects to the ingress of
 * @target.
 */
static bool mapdev_redirects(const char *name, const char *target)
{
	const struct tc_plan *plan = &onu.apply.plan;
	unsigned int i, j;

	for (i = 0; i < plan->n; i++) {
		const struct tc_filters *filters = &plan->dev[i]->filters;

		if (strcmp(plan->dev[i]->name, name))
			continue;
		for (j = 0; j < filters->n; j++) {
			const struct oa_filter *tf = &filters->f[j];

			if (tf->dir == OA_INGRESS &&
			    tf->mirred == OA_MIRRED_INGRESS_REDIRECT &&
			    !strcmp(tf->mirred_dev, target))
				return true;
		}
	}
	return false;
}

/**
 * test_veip_mapdev - a gem-mapper network device for a second mapper port
 *
 * The device exists before its rules and hands what it receives to the VEIP
 * device. A second run changes nothing. A
 * P-bit that moves to another GEM port loses its old rule before it gets
 * the new one. When the port goes, the device goes and the kernel drops
 * its rules with it. The three GEM ports lose their offload mark then, so
 * each is deleted and created again; GEM port 2306 of the data interface
 * gets its rules back.
 */
static void test_veip_mapdev(void)
{
	unsigned int logged;

	setup();
	veip_mcast_fill(1);
	veip_mapper_port_add();
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(onu.apply.last_error[0], 0);
	CHECK(before("mapper-link-add gmap9", "map-set 2330 0"));
	CHECK_EQ(fake.n_maps, 2 * MODEL_PBITS);
	CHECK(published_iface("gmap9", OB_IFACE_L2));
	CHECK(mapdev_redirects("gmap9", onu.cfg.veip_device));
	logged = fake.n_log;
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.n_log, logged);
	CHECK_EQ(apply_audit(&onu), 0);

	fake.n_log = 0;
	attr(mib_inst_find(fx_mib, ME_CLASS_MAPPER, 9), 2, 7);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(before("map-del 2330 0", "map-set 2331 0"));
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(apply_audit(&onu), 0);

	fake.n_log = 0;
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      3000));
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake_log_count("link-del gmap9"), 1);
	CHECK_EQ(fake_log_count("map-del 2306"), MODEL_PBITS);
	CHECK_EQ(fake_log_count("map-del"), MODEL_PBITS);
	CHECK(before("gem-del 2306", "gem-new 2306"));
	CHECK(before("gem-new 2306", "map-set 2306"));
	CHECK_EQ(fake_log_count("gem-new"), 3);
	CHECK_EQ(fake.n_maps, MODEL_PBITS);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

static void t_flow_vid_expect(uint32_t gem_id, uint32_t vid)
{
	unsigned int i;

	for (i = 0; i < fake.n_gems; i++) {
		if (fake.gems[i].id == gem_id)
			break;
	}
	CHECK(i < fake.n_gems && !fake.gems[i].no_offload &&
	      fake.gems[i].flow_vid == vid);
}

/**
 * test_veip_flow_vid - the VID of a second service reaches its GEM ports
 *
 * Another VID recreates the GEM ports of the service and no other one.
 */
static void test_veip_flow_vid(void)
{
	uint8_t list[24] = { 0, 60 };
	struct mib_inst *vf;

	setup();
	veip_mcast_fill(1);
	veip_mapper_port_add();
	vf = inst(ME_CLASS_VLAN_FILTER, 3000);
	mib_attr_set(vf, 1, list);
	attr(vf, 2, 0x10);
	attr(vf, 3, 1);
	CHECK_EQ(apply_run(&onu), 0);
	t_flow_vid_expect(2306, 0);
	t_flow_vid_expect(2330, 60);
	t_flow_vid_expect(2331, 60);
	CHECK_EQ(apply_audit(&onu), 0);

	fake.n_log = 0;
	list[1] = 70;
	mib_attr_set(vf, 1, list);
	CHECK_EQ(apply_run(&onu), 0);
	t_flow_vid_expect(2306, 0);
	t_flow_vid_expect(2330, 70);
	t_flow_vid_expect(2331, 70);
	CHECK_EQ(fake_log_count("gem-new"), 2);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

static void t_wan_path_check(uint32_t gem_id)
{
	const struct ob_network *net = &fake_backend.network;
	unsigned int i;

	CHECK_EQ(apply_run(&onu), 0);
	for (i = 0; i < net->n_ifaces; i++) {
		if (net->ifaces[i].role == OB_IFACE_WAN)
			break;
	}
	CHECK(i < net->n_ifaces && net->ifaces[i].path == gem_id);
}

/**
 * test_wan_path - the WAN names the GEM port of the untagged frames
 *
 * A second service of a VID does not carry them. When the OLT deletes the
 * first GEM port, the one with the same filter takes them until the OLT
 * creates the first one again.
 */
static void test_wan_path(void)
{
	uint8_t list[24] = { 0, 60 };
	struct mib_inst *vf, *port;

	setup();
	onu.cfg.veip = true;
	veip_mcast_fill(1);
	veip_mapper_port_add();
	vf = inst(ME_CLASS_VLAN_FILTER, 3000);
	mib_attr_set(vf, 1, list);
	attr(vf, 2, 0x10);
	attr(vf, 3, 1);
	t_wan_path_check(2306);
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      2306));
	t_wan_path_check(2310);
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      2310));
	t_wan_path_check(0);
	port = inst(ME_CLASS_BRIDGE_PORT, 2306);
	attr(port, BRIDGE_PORT_BRIDGE_ID, 512);
	attr(port, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
	attr(port, BRIDGE_PORT_TP_POINTER, 1);
	t_wan_path_check(2306);
	mib_clear(fx_mib);
}

/**
 * links_add - add links that omcid did not create
 * @kind: the link kind, also the prefix of the name
 * @count: the number of links
 *
 * The links take the GEM port IDs from FOREIGN_GEM_BASE on.
 */
static void links_add(const char *kind, unsigned int count)
{
	char name[IFNAMSIZ];
	unsigned int i;

	for (i = 0; i < count; i++) {
		snprintf(name, sizeof(name), "%s%u", kind,
			 FOREIGN_GEM_BASE + i);
		fake_link_add(name, kind);
		fake.links[fake.n_links - 1].gem_id = FOREIGN_GEM_BASE + i;
	}
}

/**
 * test_links_of_others - a full link table of other kinds
 *
 * The links of other users fill the link table; the GEM network device of
 * omcid is still created and no link counts as dropped.
 */
static void test_links_of_others(void)
{
	setup();
	links_add("bridge", OA_LINKS_MAX);
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(fake_log_count("gem-link-add gem3000"), 1);
	CHECK_EQ(onu.apply.observed.links.dropped, 0);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * test_links_dropped - a GEM link beyond the link table
 *
 * The run counts the link that did not fit as dropped and logs one
 * warning. The audit counts it as one mismatch without a second warning.
 */
static void test_links_dropped(void)
{
	unsigned int warnings, mismatches;

	setup();
	links_add("gem", OA_LINKS_MAX);
	mib_init(fx_mib);
	warnings = fake_backend.logs[LOG_WARNING];
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.observed.links.dropped, 1);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);

	mismatches = apply_audit(&onu);
	CHECK_EQ(mismatches, 1);
	CHECK_EQ(onu.apply.last_mismatches, 1);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);
	mib_clear(fx_mib);
}

/**
 * test_gems_dropped - more GEM ports than the model holds
 *
 * The model keeps MODEL_GEM_MAX GEM ports and counts the rest as dropped.
 * The audit counts the drop as a mismatch that no run repairs, so it
 * schedules no run.
 */
static void test_gems_dropped(void)
{
	unsigned int i;

	setup();
	mib_init(fx_mib);
	for (i = 0; i <= MODEL_GEM_MAX; i++)
		attr(inst(ME_CLASS_GEM_CTP, 1 + i), 1, 1000 + i);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.desired.n_gems, MODEL_GEM_MAX);
	CHECK_EQ(onu.apply.desired.gems_dropped, 1);
	CHECK_EQ(apply_audit(&onu), 1);
	CHECK_EQ(onu.apply.last_repairable, 0);
	fake_timer_fire(onu.apply.audit);
	CHECK(!fake_timer_armed(onu.apply.run));
	mib_clear(fx_mib);
}

/**
 * test_gem_port_shared - two GEM port network CTPs name one GEM port
 *
 * ITU-T G.988 clause 9.2.3 allows it. The first CTP gives the kernel object
 * its settings, so the object stays in place from run to run.
 */
static void test_gem_port_shared(void)
{
	uint64_t deletes;
	unsigned int run;

	setup();
	sfu_fill();
	attr(inst(ME_CLASS_TCONT, 0x8002), 1, 1025);
	attr(inst(ME_CLASS_GEM_CTP, 3), 1, 3000);
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 3), 2, 0x8002);
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 3), 3, GEM_DIR_BIDIR);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.n_gems, 1);
	CHECK_EQ(fake.gems[0].tcont_index, 1);
	CHECK_EQ(onu.apply.limits.gem_settings, 1);

	deletes = onu.apply.stats.deletes;
	for (run = 0; run < 3; run++)
		CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.stats.deletes, deletes);
	CHECK_EQ(fake.gems[0].tcont_index, 1);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * t_gem_joined - two one-way CTPs with one Port-ID give one GEM port
 * @second_dir: the direction of the second CTP, on a T-CONT of its own
 * @tcont_index: the T-CONT of the upstream one
 */
static void t_gem_joined(uint8_t second_dir, int tcont_index)
{
	const struct ob_network *net = &fake_backend.network;
	struct mib_inst *second;
	uint64_t deletes;
	unsigned int run;

	setup();
	sfu_fill();
	attr(inst(ME_CLASS_TCONT, 0x8002), 1, 1025);
	gem_ctp_split(2, 3, second_dir);
	second = mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 3);
	attr(second, 2, 0x8002);
	gem_port_add(0x0103, 1, 3);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.n_gems, 1);
	CHECK_EQ(fake.gems[0].dir, PON_GEM_DIR_BIDIR);
	CHECK_EQ(fake.gems[0].tcont_index, tcont_index);
	CHECK_EQ(onu.apply.limits.gem_settings, 0);
	CHECK_EQ(net->n_bridges, 1);
	CHECK_EQ(net->bridges[0].n_ports, 2);

	deletes = onu.apply.stats.deletes;
	for (run = 0; run < 3; run++)
		CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.stats.deletes, deletes);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * test_gem_joined - the kernel gets one bidirectional GEM port
 *
 * ITU-T G.988 clause 9.2.3 lets an upstream and a downstream CTP share a
 * Port-ID, in either order.
 */
static void test_gem_joined(void)
{
	t_gem_joined(GEM_DIR_DOWNSTREAM, 1);
	t_gem_joined(GEM_DIR_UPSTREAM, 2);
}

/**
 * queue_add - add an upstream priority queue
 * @instance: the managed entity ID of the queue
 * @tcont: the managed entity ID of its T-CONT
 * @color: its drop precedence color marking, 0 for none
 */
static void queue_add(uint16_t instance, uint16_t tcont, uint8_t color)
{
	struct mib_inst *queue = inst(ME_CLASS_PRIORITY_QUEUE, instance);
	uint8_t related[4] = { 0 };

	omci_set_u16(related, tcont);
	mib_attr_set(queue, 6, related);
	attr(queue, 16, color);
}

/**
 * color_queue_add - add an upstream priority queue with a color marking
 * @instance: the managed entity ID of the queue
 *
 * The queue belongs to T-CONT 0x8001 of sfu_fill().
 */
static void color_queue_add(uint16_t instance)
{
	queue_add(instance, 0x8001, 2);
}

/**
 * test_limits_once - a count of what is left out goes to the log once
 *
 * A second run and a retry with the same count log no warning. A new count
 * logs one.
 */
static void test_limits_once(void)
{
	unsigned int warnings;

	setup();
	sfu_fill();
	color_queue_add(0x8010);
	warnings = fake_backend.logs[LOG_WARNING];
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.desired.colors_unsupported, 1);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);

	fake.fail_next[FAKE_OP_LINKS_DUMP] = -EIO;
	CHECK_EQ(apply_run(&onu), -1);
	warnings = fake_backend.logs[LOG_WARNING];
	fake_timer_fire(onu.apply.retry);
	CHECK_EQ(onu.apply.retry_ms, 0);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings);

	color_queue_add(0x8011);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.desired.colors_unsupported, 2);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);
	mib_clear(fx_mib);
}

static void test_limits_settle(void)
{
	unsigned int warnings;

	setup();
	apply_arm(&onu);
	sfu_fill();
	inst(ME_CLASS_MAPPER, T_BARE_MAPPER);
	warnings = fake_backend.logs[LOG_WARNING];
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.desired.bridges_unsupported, 1);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings);

	settle_cap();
	CHECK_EQ(onu.apply.limits.bridges, 1);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);
	mib_clear(fx_mib);
}

/**
 * test_tcont_beyond - a T-CONT at an index the reconciler cannot track
 *
 * The T-CONT at index T_TCONT_BEYOND, its scheduler and the GEM port on
 * it are left out; the T-CONT is logged once. The audit counts the T-CONT
 * as a mismatch no run repairs; a second run replaces no scheduler and
 * creates no GEM port.
 */
static void test_tcont_beyond(void)
{
	struct mib_inst *gem;
	unsigned int warnings;

	setup();
	sfu_fill();
	attr(inst(ME_CLASS_TCONT, 0x8000 | T_TCONT_BEYOND), 1, 1100);
	queue_add(0x8040, 0x8000 | T_TCONT_BEYOND, 0);
	gem = inst(ME_CLASS_GEM_CTP, 9);
	attr(gem, 1, 3009);
	attr(gem, 2, 0x8000 | T_TCONT_BEYOND);
	attr(gem, 3, GEM_DIR_BIDIR);
	warnings = fake_backend.logs[LOG_WARNING];
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.limits.tconts, 1);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);
	CHECK_EQ(fake_log_count("ets 40"), 0);
	CHECK_EQ(apply_audit(&onu), 1);
	CHECK_EQ(onu.apply.last_repairable, 0);

	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake_log_count("ets"), 0);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);
	CHECK(!fake_timer_armed(onu.apply.run));
	mib_clear(fx_mib);
}

/**
 * test_audit_repairs - a kernel object that went missing is run again
 */
static void test_audit_repairs(void)
{
	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	fake_timer_fire(onu.apply.audit);
	CHECK(!fake_timer_armed(onu.apply.run));

	fake.n_maps = 0;
	fake.tcont_set[1] = false;
	fake_timer_fire(onu.apply.audit);
	CHECK(onu.apply.last_repairable > 0);
	CHECK(fake_timer_armed(onu.apply.run));
	mib_clear(fx_mib);
}

/**
 * test_uni_absent - the filters of a missing subscriber port wait for it
 *
 * No run creates a subscriber port, so the audit schedules none for it.
 */
static void test_uni_absent(void)
{
	setup();
	snprintf(fake.links[1].name, sizeof(fake.links[1].name), "wan");
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(apply_audit(&onu) > 0);
	CHECK_EQ(onu.apply.last_repairable, 0);
	fake_timer_fire(onu.apply.audit);
	CHECK(!fake_timer_armed(onu.apply.run));
	mib_clear(fx_mib);
}

/**
 * test_retry_quiet - failures that repeat at the longest delay go quiet
 *
 * After APPLY_RETRY_LOUD runs with the same failures at the longest delay
 * they log at debug level. A new failure logs at warning level again.
 */
static void test_retry_quiet(void)
{
	unsigned int i, warnings;

	setup();
	sfu_fill();
	fake.fail_always[FAKE_OP_TCONT_SET] = -EIO;
	CHECK(apply_run(&onu) > 0);
	while (onu.apply.retry_ms < APPLY_RETRY_MAX_MS)
		fake_timer_fire(onu.apply.retry);
	CHECK(!onu.apply.quiet);
	for (i = 0; i < APPLY_RETRY_LOUD; i++)
		fake_timer_fire(onu.apply.retry);
	CHECK(onu.apply.quiet);
	warnings = fake_backend.logs[LOG_WARNING];
	for (i = 0; i < 4; i++)
		fake_timer_fire(onu.apply.retry);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings);

	fake.fail_always[FAKE_OP_TCONT_SET] = 0;
	fake.fail_always[FAKE_OP_LINK_ADD] = -EIO;
	fake_timer_fire(onu.apply.retry);
	CHECK(!onu.apply.quiet);
	fake_timer_fire(onu.apply.retry);
	CHECK(fake_backend.logs[LOG_WARNING] > warnings);

	fake.fail_always[FAKE_OP_LINK_ADD] = 0;
	fake_timer_fire(onu.apply.retry);
	CHECK_EQ(onu.apply.retry_ms, 0);
	CHECK(!onu.apply.quiet);
	mib_clear(fx_mib);
}

/**
 * devices_fill - a desired state with many GEM network devices
 * @des: the desired state, overwritten
 * @count: the number of GEM network devices
 *
 * One SFU bridge holds the devices, MODEL_PORT_GEMS_MAX to a bridge port.
 * The GEM port IDs start at DEVICE_GEM_BASE.
 */
static void devices_fill(struct desired *des, unsigned int count)
{
	struct model_bridge *bridge = &des->bridges[0];
	unsigned int i;

	memset(des, 0, sizeof(*des));
	des->n_bridges = 1;
	bridge->sfu = true;
	bridge->bridged = true;
	for (i = 0; i < count; i++) {
		struct model_bridge_port *port =
			&bridge->ports[i / MODEL_PORT_GEMS_MAX];
		struct model_gem *gem = &des->gems[des->n_gems++];

		gem->gem_id = DEVICE_GEM_BASE + i;
		gem->netdev = true;
		gem->state = GEM_STATE_LIVE;
		snprintf(gem->ifname, sizeof(gem->ifname), "gem%u",
			 gem->gem_id);
		port->kind = PORT_GEM;
		port->gem_ids[port->n_gems++] = gem->gem_id;
		bridge->n_ports = i / MODEL_PORT_GEMS_MAX + 1;
	}
}

/**
 * devices_audit - audit a fresh daemon against many GEM network devices
 * @count: the number of GEM network devices
 *
 * Return: the number of mismatches the audit found.
 */
static unsigned int devices_audit(unsigned int count)
{
	setup();
	devices_fill(&onu.apply.desired, count);
	return apply_audit(&onu);
}

/**
 * test_devices_dropped - more devices than the plan holds
 *
 * The plan keeps TC_DEVICE_MAX devices and counts the rest as dropped. Each
 * device left out adds MISMATCHES_PER_DEVICE_LEFT_OUT mismatches to the
 * audit.
 */
static void test_devices_dropped(void)
{
	unsigned int fit, over;

	fit = devices_audit(TC_DEVICE_MAX);
	CHECK_EQ(onu.apply.plan.n, TC_DEVICE_MAX);
	CHECK_EQ(onu.apply.plan.dropped, 0);

	over = devices_audit(TC_DEVICE_MAX + 2);
	CHECK_EQ(onu.apply.plan.n, TC_DEVICE_MAX);
	CHECK_EQ(onu.apply.plan.dropped, 2);
	CHECK_EQ(over - fit, 2 * MISMATCHES_PER_DEVICE_LEFT_OUT);
}

/**
 * test_sfu_mapper - the network set of an 802.1p mapper on an SFU bridge
 *
 * Only the GEM network device that stands for the mapper joins the bridge;
 * the other GEM network device of the mapper is declared on its own, so
 * that the distribution raises it.
 */
static void test_sfu_mapper(void)
{
	setup();
	sfu_mapper_fill();
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK(port_of(published_bridge("br-sfu1"), "gem3000"));
	CHECK(!port_of(published_bridge("br-sfu1"), "gem3001"));
	CHECK(published_iface("gem3001", OB_IFACE_L2));
	CHECK(!published_iface("gem3000", OB_IFACE_L2));
	mib_clear(fx_mib);
}

/**
 * test_retry_backoff - a refusal retries with a doubling delay
 *
 * The delay stops growing at APPLY_RETRY_MAX_MS. A run that succeeds ends
 * the retries.
 */
static void test_retry_backoff(void)
{
	static const unsigned int backoff[] = {
		100, 200, 400, 800, 1600, 3200, 5000, 5000
	};
	unsigned int i;

	setup();
	sfu_fill();
	fake.fail_always[FAKE_OP_TCONT_SET] = -EIO;
	CHECK(apply_run(&onu) > 0);
	CHECK(fake_timer_armed(onu.apply.retry));
	CHECK_EQ(fake_timer_ms(onu.apply.retry), backoff[0]);
	for (i = 1; i < ARRAY_SIZE(backoff); i++) {
		fake_timer_fire(onu.apply.retry);
		CHECK_EQ(fake_timer_ms(onu.apply.retry), backoff[i]);
	}
	fake.fail_always[FAKE_OP_TCONT_SET] = 0;
	fake_timer_fire(onu.apply.retry);
	CHECK_EQ(onu.apply.retry_ms, 0);
	CHECK(!fake_timer_armed(onu.apply.retry));
	CHECK_EQ(onu.apply.stats.retries, ARRAY_SIZE(backoff));
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * test_dump_fails - a failed dump counts once and keeps its own text
 */
static void test_dump_fails(void)
{
	uint64_t failures;

	setup();
	sfu_fill();
	failures = onu.apply.stats.failures;
	fake.fail_next[FAKE_OP_LINKS_DUMP] = -EIO;
	CHECK_EQ(apply_run(&onu), -1);
	CHECK_EQ(onu.apply.stats.failures, failures + 1);
	CHECK(!strncmp(onu.apply.last_error, "link dump: ", 11));

	fake.fail_next[FAKE_OP_GEM_DUMP] = -EIO;
	CHECK_EQ(apply_audit(&onu), -EIO);
	CHECK_EQ(onu.apply.stats.failures, failures + 2);
	CHECK(!strncmp(onu.apply.last_error, "gem dump: ", 10));
	mib_clear(fx_mib);
}

/**
 * test_filters_of_others - the filters other users put on a port stay
 *
 * A flower filter without the cookie of omcid stays on a port, also once
 * the MIB reset armed the deletes. A filter with the cookie that this
 * process did not install goes only once the MIB reset armed the deletes.
 * A port that leaves the plan keeps its clsact and its filters of other
 * kinds.
 */
static void test_filters_of_others(void)
{
	static const struct oa_filter_seen flower = {
		OA_INGRESS, 7, 0x7777, 0x12340001, true
	};
	static const struct oa_filter_seen bpf = {
		OA_INGRESS, 0, 0x7778, 1, false
	};
	static const struct oa_filter_seen earlier = {
		OA_INGRESS, 7, 0x7779, 0x12350001, true, TC_COOKIE_LEN,
		TC_COOKIE
	};
	unsigned int lan1;

	setup();
	lan1 = fake.links[1].ifindex;
	CHECK_EQ(fake_filter_add(lan1, &flower), 0);
	CHECK_EQ(fake_filter_add(lan1, &bpf), 0);
	CHECK_EQ(fake_filter_add(lan1, &earlier), 0);
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(fake_filter_count(lan1) > 2);
	CHECK(fake_filter_find(lan1, &flower));
	CHECK(fake_filter_find(lan1, &bpf));
	CHECK(fake_filter_find(lan1, &earlier));

	mib_clear(fx_mib);
	mib_init(fx_mib);
	apply_arm(&onu);
	CHECK_EQ(apply_run(&onu), 0);
	settle_cap();
	CHECK(!onu.apply.settling);
	CHECK_EQ(fake_log_count("clsact-del"), 0);
	CHECK(fake_clsact(lan1));
	CHECK(fake_filter_find(lan1, &bpf));
	CHECK(fake_filter_find(lan1, &flower));
	CHECK(!fake_filter_find(lan1, &earlier));
	CHECK_EQ(fake_filter_count(lan1), 1);
	mib_clear(fx_mib);
}

/**
 * t_tc - the tc state of a device of the fake kernel
 * @ifindex: the device
 *
 * Return: the state, or NULL.
 */
static struct fake_tc *t_tc(unsigned int ifindex)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(fake.tc); i++) {
		if (fake.tc[i].ifindex == ifindex)
			return &fake.tc[i];
	}
	return NULL;
}

/**
 * test_filter_cookie - a filter at a desired position without the cookie
 * of omcid is replaced
 *
 * The audit counts it as missing. The next run deletes it and installs the
 * desired filter with the cookie.
 */
static void test_filter_cookie(void)
{
	struct oa_filter_seen stale;
	struct fake_tc *tc;
	unsigned int deletes;

	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	tc = t_tc(fake.links[1].ifindex);
	CHECK(tc && tc->n_filters);
	if (!tc || !tc->n_filters) {
		mib_clear(fx_mib);
		return;
	}
	CHECK_EQ(tc->filters[0].cookie_len, TC_COOKIE_LEN);
	tc->filters[0].cookie_len = 0;
	stale = tc->filters[0];
	CHECK_EQ(apply_audit(&onu), 1);

	deletes = fake_log_count("filter-del");
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake_log_count("filter-del"), deletes + 1);
	CHECK(fake_filter_find(fake.links[1].ifindex, &stale));
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * test_iphost_probes - the ping and traceroute options reach the network set
 *
 * ITU-T G.988 clause 9.4.1: IP options 0x02 answers pings, 0x04 answers
 * traceroute messages.
 */
static void test_iphost_probes(void)
{
	const struct ob_network *net = &fake_backend.network;
	const struct ob_iface *iface = NULL;
	unsigned int i;

	setup();
	iphost_fill(false);
	CHECK_EQ(apply_run(&onu), 0);
	for (i = 0; i < net->n_ifaces; i++) {
		if (net->ifaces[i].role == OB_IFACE_HOST)
			iface = &net->ifaces[i];
	}
	CHECK(iface);
	if (iface) {
		CHECK(!iface->ping);
		CHECK(!iface->traceroute);
	}

	attr(mib_inst_find(fx_mib, ME_CLASS_IP_HOST, 1), IPHOST_OPTIONS,
	     IPHOST_OPTION_DHCP | IPHOST_OPTION_PING |
	     IPHOST_OPTION_TRACEROUTE);
	CHECK_EQ(apply_run(&onu), 0);
	iface = NULL;
	for (i = 0; i < net->n_ifaces; i++) {
		if (net->ifaces[i].role == OB_IFACE_HOST)
			iface = &net->ifaces[i];
	}
	CHECK(iface);
	if (iface) {
		CHECK(iface->ping);
		CHECK(iface->traceroute);
		CHECK(iface->dhcp);
	}
	mib_clear(fx_mib);
}

static unsigned int host_ifaces(void)
{
	const struct ob_network *net = &fake_backend.network;
	unsigned int i, n = 0;

	for (i = 0; i < net->n_ifaces; i++)
		n += net->ifaces[i].role == OB_IFACE_HOST;
	return n;
}

static void test_iphost_settle(void)
{
	setup();
	mib_init(fx_mib);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(host_ifaces(), 0);
	apply_arm(&onu);
	iphost_fill(false);
	apply_activity(&onu, true);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.n_gems, 1);
	CHECK_EQ(host_ifaces(), 0);
	fake_timer_fire(onu.apply.quiet_timer);
	CHECK(!onu.apply.settling);
	CHECK_EQ(host_ifaces(), 1);
	mib_clear(fx_mib);
}

#define T_LOCK_DELAY_MS	50

static struct oa_links t_links;

static bool t_link_any(const struct oa_link *link, void *priv)
{
	return true;
}

static unsigned int t_lock_filters(const char *name)
{
	const struct oa_link *link;
	struct oa_tc_observed seen;
	unsigned int i, drops = 0;

	CHECK_EQ(oa_links_dump(&onu.rtnl, t_link_any, NULL, &t_links), 0);
	link = rtnl_link_find(&t_links, name);
	if (!link)
		return 0;
	CHECK_EQ(oa_tc_observe(&onu.rtnl, link->ifindex, &seen), 0);
	for (i = 0; i < seen.n_filters; i++)
		drops += !seen.filters[i].chain &&
			 seen.filters[i].prio == TC_PRIO_LOCK &&
			 seen.filters[i].cookie_len;
	return drops;
}

static bool t_device_drops(const char *name)
{
	return t_lock_filters(name) == 2;
}

static void t_lock_set(uint16_t class_id, uint16_t instance, uint8_t attr_no)
{
	struct mib_inst *me = mib_inst_find(fx_mib, class_id, instance);

	if (!me)
		me = inst(class_id, instance);
	attr(me, attr_no, 1);
	onu.pon.caps.present = true;
	fake.n_log = 0;
	apply_activity(&onu, true);
	CHECK(fake_timer_armed(onu.apply.run));
	CHECK_EQ(fake_timer_ms(onu.apply.run), T_LOCK_DELAY_MS);
}

static void t_lock_sfu(const char *device, uint16_t class_id,
		       uint16_t instance, uint8_t attr_no, bool settle)
{
	unsigned int filters;

	CHECK_EQ(apply_run(&onu), 0);
	CHECK(!t_device_drops(device));
	if (settle)
		apply_arm(&onu);
	t_lock_set(class_id, instance, attr_no);
	fake_timer_fire(onu.apply.run);
	CHECK(t_device_drops("pon0"));
	CHECK(t_device_drops(device));
	CHECK(fake.offload_blocked);
	CHECK_EQ(fake_log_count("link-del"), 0);
	filters = fake_log_count("filter-add");
	CHECK_EQ(filters, 4);
	attr(mib_inst_find(fx_mib, class_id, instance), attr_no, 0);
	apply_activity(&onu, true);
	CHECK(t_device_drops(device));
	fake_timer_fire(settle ? onu.apply.cap_timer : onu.apply.quiet_timer);
	CHECK(!t_device_drops("pon0"));
	CHECK(!t_device_drops(device));
	CHECK(!fake.offload_blocked);
	CHECK_EQ(fake_log_count("link-"), 0);
	CHECK_EQ(apply_audit(&onu), 0);

	t_lock_set(class_id, instance, attr_no);
	fake_timer_fire(onu.apply.quiet_timer);
	CHECK(before("filter-add", "link-del"));
	CHECK_EQ(fake_log_count("link-del"), 1);
	CHECK(t_device_drops("pon0"));
	mib_clear(fx_mib);
}

static void test_lock_onu_devices(void)
{
	unsigned int settle;

	for (settle = 0; settle < 2; settle++) {
		setup();
		sfu_fill();
		t_lock_sfu("gem3000", ME_CLASS_ONU_G, 0, ONU_G_ADMIN_STATE,
			   settle);
		setup();
		sfu_fill();
		t_lock_sfu("gem3000", ME_CLASS_CIRCUIT_PACK,
			   0x0100 | SEED_SLOT_PON, CIRCUIT_PACK_ADMIN_STATE,
			   settle);
		setup();
		iphost_fill(false);
		t_lock_sfu("iphost0", ME_CLASS_ONU_G, 0, ONU_G_ADMIN_STATE,
			   settle);
	}
}

static void test_lock_onu_after_veip(void)
{
	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	t_lock_set(ME_CLASS_VEIP, 0x0201, VEIP_ADMIN_STATE);
	fake_timer_fire(onu.apply.run);
	CHECK(t_device_drops("pon0"));
	CHECK(!t_device_drops("gem3000"));
	CHECK(onu.apply.traffic_dropped);
	t_lock_set(ME_CLASS_ONU_G, 0, ONU_G_ADMIN_STATE);
	fake.fail_next[FAKE_OP_FILTER_REPLACE] = -EINVAL;
	fake_timer_fire(onu.apply.run);
	CHECK(!onu.apply.traffic_dropped);
	fake_timer_fire(onu.apply.retry);
	CHECK(t_device_drops("gem3000"));
	CHECK(onu.apply.traffic_dropped);
	mib_clear(fx_mib);
}

static void t_process_restart(void)
{
	uint32_t ifindex = onu.pon.caps.ifindex;

	mcast_free(&onu);
	apply_done(&onu);
	mib_clear(fx_mib);
	memset(&onu, 0, sizeof(onu));
	onu.pon.caps.ifindex = ifindex;
	onu.pon.caps.present = true;
	onu.cfg = fx_cfg;
	fx_mib = &onu.omci.mib;
	mcast_init(&onu);
	apply_init(&onu);
	onu.operational = true;
	CHECK(!onu.apply.armed);
}

#define T_NO_SET	UINT32_MAX

static uint32_t t_wan_path_take(void)
{
	struct ob_network *net = &fake_backend.network;
	uint32_t path = T_NO_SET;
	unsigned int i;

	for (i = 0; i < net->n_ifaces; i++) {
		if (net->ifaces[i].role == OB_IFACE_WAN)
			path = net->ifaces[i].path;
	}
	memset(net, 0, sizeof(*net));
	return path;
}

static void t_wan_provision(void)
{
	mib_clear(fx_mib);
	mib_init(fx_mib);
	apply_arm(&onu);
	fake_timer_fire(onu.apply.run);
	CHECK_EQ(t_wan_path_take(), T_NO_SET);
	veip_mcast_fill(1);
	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT,
					      2306));
	apply_activity(&onu, true);
	fake_timer_fire(onu.apply.run);
	CHECK_EQ(t_wan_path_take(), T_NO_SET);
	mib_clear(fx_mib);
	veip_mcast_fill(1);
	apply_activity(&onu, true);
	fake_timer_fire(onu.apply.run);
	CHECK_EQ(t_wan_path_take(), T_NO_SET);
	fake_timer_fire(onu.apply.quiet_timer);
	CHECK(!onu.apply.settling);
	CHECK_EQ(t_wan_path_take(), 2306);
}

static void t_wan_first_provision(void)
{
	onu.cfg.veip = true;
	onu.pon.caps.present = true;
	onu.operational = false;
	apply_close(&onu);
	CHECK_EQ(t_wan_path_take(), T_NO_SET);
	onu.operational = true;
	apply_resume(&onu);
	fake_timer_fire(onu.apply.run);
	CHECK_EQ(t_wan_path_take(), 0);
	t_wan_provision();
}

/**
 * test_wan_path_boot - the sets of a boot and of a restart of the daemon
 *
 * The first set goes out in O5 and names no path. The next one follows the
 * first provisioning. A GEM port that takes the untagged frames in the
 * middle of the provisioning is in no set.
 */
static void test_wan_path_boot(void)
{
	setup();
	mib_init(fx_mib);
	fake_backend_reset();
	t_wan_first_provision();
	t_process_restart();
	mib_init(fx_mib);
	t_wan_first_provision();
	mib_clear(fx_mib);
}

/**
 * test_wan_path_link - the sets after a loss of the link with a MIB reset
 */
static void test_wan_path_link(void)
{
	setup();
	mib_init(fx_mib);
	fake_backend_reset();
	t_wan_first_provision();
	onu.operational = false;
	apply_run(&onu);
	CHECK_EQ(t_wan_path_take(), T_NO_SET);
	onu.operational = true;
	apply_resume(&onu);
	fake_timer_fire(onu.apply.run);
	CHECK_EQ(t_wan_path_take(), 2306);
	t_wan_provision();
	mib_clear(fx_mib);
}

static void test_lock_onu_restart(bool provisioned)
{
	static const struct oa_filter_seen earlier[] = {
		{ OA_INGRESS, 7, TC_PRIO_LOCK, 0x12350001, true, TC_COOKIE_LEN,
		  TC_COOKIE },
		{ OA_INGRESS, 0, 0x7779, 0x12350002, true, TC_COOKIE_LEN,
		  TC_COOKIE },
	};
	static const struct oa_filter_seen multicast = {
		OA_INGRESS, 0, TC_PRIO_MCAST, 0x12350003, true, TC_COOKIE_LEN,
		TC_COOKIE
	};
	static const struct oa_filter_seen other = {
		OA_INGRESS, 0, 0x0001, 0x12340001, true
	};
	const struct oa_link *link;
	unsigned int lan1;

	setup();
	lan1 = fake.links[1].ifindex;
	CHECK_EQ(fake_filter_add(lan1, &multicast), 0);
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	t_lock_set(ME_CLASS_ONU_G, 0, ONU_G_ADMIN_STATE);
	fake_timer_fire(onu.apply.run);
	CHECK(t_device_drops("gem3000"));
	link = rtnl_link_find(&t_links, "gem3000");
	CHECK_EQ(fake_filter_add(link->ifindex, &earlier[0]), 0);
	CHECK_EQ(fake_filter_add(link->ifindex, &earlier[1]), 0);
	CHECK_EQ(fake_filter_add(link->ifindex, &other), 0);

	t_process_restart();
	if (provisioned)
		sfu_fill();
	else
		mib_init(fx_mib);
	fake.fail_next[FAKE_OP_FILTER_DEL] = -EINVAL;
	CHECK(apply_run(&onu) > 0);
	CHECK(fake_timer_armed(onu.apply.retry));
	fake_timer_fire(onu.apply.retry);
	CHECK(!fake_timer_armed(onu.apply.retry));
	CHECK_EQ(t_lock_filters("gem3000"), 0);
	CHECK(fake_filter_find(link->ifindex, &earlier[0]));
	CHECK(fake_filter_find(link->ifindex, &earlier[1]));
	CHECK(fake_filter_find(link->ifindex, &other));
	CHECK(fake_filter_find(lan1, &multicast));
	fake.n_log = 0;
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake_log_count("filter-"), 0);
	mib_clear(fx_mib);
}

static void t_open_by_write(void)
{
	apply_activity(&onu, true);
	CHECK(onu.apply.settling);
	fake_timer_fire(onu.apply.run);
	CHECK(t_device_drops("gem3000"));
	fake_timer_fire(onu.apply.cap_timer);
	CHECK(!onu.apply.closed);
	CHECK(!onu.apply.armed);
}

static void test_lock_onu_restart_closed(bool provisioned)
{
	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	t_lock_set(ME_CLASS_ONU_G, 0, ONU_G_ADMIN_STATE);
	fake_timer_fire(onu.apply.run);
	CHECK(t_device_drops("gem3000"));

	t_process_restart();
	mib_init(fx_mib);
	onu.operational = false;
	apply_close(&onu);
	onu.operational = true;
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(onu.apply.closed);
	CHECK(t_device_drops("pon0"));
	CHECK(t_device_drops("gem3000"));

	onu.session_kept = true;
	apply_activity(&onu, true);
	fake_timer_fire(onu.apply.quiet_timer);
	CHECK(onu.apply.closed);
	CHECK(t_device_drops("gem3000"));

	onu.session_kept = false;
	if (provisioned)
		sfu_fill();
	t_open_by_write();
	CHECK_EQ(t_lock_filters("pon0"), 0);
	CHECK_EQ(t_lock_filters("gem3000"), 0);
	mib_clear(fx_mib);
}

static struct tc_filters t_drops;

static void test_restart_vlan_filter(void)
{
	struct oa_filter_seen foreign = { .flower = true };
	uint8_t list[24] = { 0 };
	struct oa_tc_observed seen;
	const struct oa_link *link;
	struct mib_inst *me;
	unsigned int i, filters, rules = 0;

	setup();
	sfu_fill();
	me = inst(ME_CLASS_VLAN_FILTER, 0x0102);
	omci_set_u16(list, 100);
	mib_attr_set(me, 1, list);
	attr(me, 2, 0x10);
	attr(me, 3, 1);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(oa_links_dump(&onu.rtnl, t_link_any, NULL, &t_links), 0);
	link = rtnl_link_find(&t_links, "gem3000");
	CHECK_EQ(oa_tc_observe(&onu.rtnl, link->ifindex, &seen), 0);
	for (i = 0; i < seen.n_filters; i++)
		rules += seen.filters[i].dir == OA_EGRESS &&
			 !seen.filters[i].chain &&
			 seen.filters[i].prio == TC_PRIO_LOCK;
	CHECK_EQ(rules, 1);
	tcrules_lock_compile(&t_drops);
	foreign.dir = t_drops.f[1].dir;
	foreign.chain = t_drops.f[1].chain;
	foreign.prio = t_drops.f[1].prio;
	foreign.handle = t_drops.f[1].handle;
	CHECK_EQ(fake_filter_add(link->ifindex, &foreign), 0);
	filters = fake_filter_count(link->ifindex);

	t_process_restart();
	mib_init(fx_mib);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake_filter_count(link->ifindex), filters);
	for (i = 0; i < seen.n_filters; i++)
		CHECK(fake_filter_find(link->ifindex, &seen.filters[i]));
	CHECK(fake_filter_find(link->ifindex, &foreign));
	mib_clear(fx_mib);
}

static void test_lock_onu_unread(void)
{
	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	t_lock_set(ME_CLASS_VEIP, 0x0201, VEIP_ADMIN_STATE);
	fake_timer_fire(onu.apply.run);
	CHECK(onu.apply.traffic_dropped);
	t_lock_set(ME_CLASS_ONU_G, 0, ONU_G_ADMIN_STATE);
	fake.fail_next[FAKE_OP_LINKS_DUMP] = -EINVAL;
	fake_timer_fire(onu.apply.run);
	CHECK(!t_device_drops("gem3000"));
	CHECK(!onu.apply.traffic_dropped);
	fake_timer_fire(onu.apply.retry);
	CHECK(t_device_drops("gem3000"));
	CHECK(onu.apply.traffic_dropped);
	mib_clear(fx_mib);
}

static void test_lock_onu_unseen(void)
{
	setup();
	links_add("gem", OA_LINKS_MAX);
	mib_init(fx_mib);
	t_lock_set(ME_CLASS_ONU_G, 0, ONU_G_ADMIN_STATE);
	fake_timer_fire(onu.apply.run);
	CHECK_EQ(onu.apply.observed.links.dropped, 1);
	CHECK(t_device_drops("pon0"));
	CHECK(!onu.apply.traffic_dropped);
	mib_clear(fx_mib);
}

static void test_lock_onu_refused(void)
{
	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	t_lock_set(ME_CLASS_ONU_G, 0, ONU_G_ADMIN_STATE);
	fake.fail_skip[FAKE_OP_FILTER_REPLACE] = 3;
	fake.fail_next[FAKE_OP_FILTER_REPLACE] = -EINVAL;
	fake_timer_fire(onu.apply.run);
	CHECK(t_device_drops("pon0"));
	CHECK(!t_device_drops("gem3000"));
	CHECK(!onu.apply.traffic_dropped);
	CHECK(fake_timer_armed(onu.apply.retry));
	fake_timer_fire(onu.apply.retry);
	CHECK(t_device_drops("gem3000"));
	CHECK(onu.apply.traffic_dropped);
	mib_clear(fx_mib);
}

static void test_lock_onu_others(void)
{
	unsigned int ifindex;

	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	ifindex = fake_link_add("gem77", "gem");
	fake_link_add("gmap9", "gem-mapper");
	t_lock_set(ME_CLASS_ONU_G, 0, ONU_G_ADMIN_STATE);
	fake_timer_fire(onu.apply.quiet_timer);
	CHECK(t_device_drops("gem77"));
	CHECK(t_device_drops("gmap9"));
	fake.n_log = 0;
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake_log_count("filter-"), 0);
	attr(mib_inst_find(fx_mib, ME_CLASS_ONU_G, 0), ONU_G_ADMIN_STATE, 0);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake_filter_count(ifindex), 0);
	CHECK(!t_device_drops("gmap9"));
	mib_clear(fx_mib);
}

static void test_bridge_stp(void)
{
	const struct ob_bridge *bridge;
	struct mib_inst *me;

	setup();
	sfu_fill();
	me = mib_inst_find(fx_mib, ME_CLASS_BRIDGE, 1);
	attr(me, BRIDGE_PRIORITY, 0x1000);
	attr(me, BRIDGE_MAX_AGE, 0x2800);
	attr(me, BRIDGE_HELLO_TIME, 0x0280);
	CHECK_EQ(apply_run(&onu), 0);
	bridge = published_bridge("br-sfu1");
	CHECK(bridge && !bridge->stp.enabled);

	attr(me, BRIDGE_STP, 1);
	CHECK_EQ(apply_run(&onu), 0);
	bridge = published_bridge("br-sfu1");
	CHECK(bridge && bridge->stp.enabled);
	CHECK(bridge && bridge->stp.priority == 0x1000);
	CHECK(bridge && bridge->stp.max_age == 40);
	CHECK(bridge && bridge->stp.hello_time == 3);
	CHECK(bridge && bridge->stp.forward_delay == 0);
	mib_clear(fx_mib);
}

/**
 * test_iphost_bridge - an IP host on a Linux bridge gets its filters
 *
 * An IP host on a bridge with a UNI sits on the bridge device. The run
 * installs the filters of its extended VLAN tagging operation there and
 * the audit finds them; the bridge device takes the MAC address of the IP
 * host config data (ITU-T G.988 clause 9.4.1).
 */
static void test_iphost_bridge(void)
{
	static const uint8_t mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x03 };
	const struct ob_bridge *bridge;
	unsigned int ifindex;

	setup();
	ifindex = fake_link_add("br-sfu2", "bridge");
	iphost_fill(true);
	mib_attr_set(inst(ME_CLASS_BRIDGE_CONFIG, 2), BRIDGE_CONFIG_MAC, mac);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(fake_filter_count(ifindex) > 0);
	CHECK_EQ(apply_audit(&onu), 0);
	bridge = published_bridge("br-sfu2");
	CHECK(bridge && bridge->mac_set);
	CHECK(bridge && !memcmp(bridge->mac, mac, sizeof(mac)));
	mib_clear(fx_mib);
}

/**
 * test_mac_filters - the MAC filters of a bridge port reach the kernel
 *
 * A filtered pre-assigned group on the UNI port (ITU-T G.988 clause 9.3.7)
 * and a row of the MAC filter table on the GEM port (clause 9.3.6) are
 * installed and audited. Rows beyond the table size are counted in the
 * limits.
 */
static void test_mac_filters(void)
{
	uint8_t row[PORT_FILTER_ROW] = { 1, PORT_FILTER_ROW_FILTER, 2 };
	struct mib_inst *table;
	unsigned int i;

	setup();
	sfu_fill();
	attr(inst(ME_CLASS_PORT_FILTER_PREASSIGN, 0x0101), 10, 1);
	table = inst(ME_CLASS_PORT_FILTER_TABLE, 0x0102);
	mib_row_add(table, 1, row, sizeof(row));
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(apply_audit(&onu), 0);
	CHECK_EQ(onu.apply.limits.mac_filters, 0);

	for (i = 2; i <= MODEL_MAC_ENTRIES_MAX + 2; i++) {
		row[0] = i;
		row[7] = i;
		mib_row_add(table, 1, row, sizeof(row));
	}
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.limits.mac_filters, 2);
	mib_clear(fx_mib);
}

/**
 * test_rate_limit - the dot1 rate limiter reaches the kernel
 *
 * The broadcast and multicast rates (ITU-T G.988 clause 9.3.18) are
 * installed and audited; a rate that points to a traffic descriptor that
 * does not exist is counted in the limits. The traffic descriptors of a
 * MAC bridge port (clause 9.3.4) reach the kernel the same way.
 */
static void test_rate_limit(void)
{
	struct mib_inst *me;

	setup();
	sfu_fill();
	me = inst(ME_CLASS_DOT1_RATE_LIMITER, 1);
	attr(me, RATE_LIMITER_PARENT, 1);
	attr(me, RATE_LIMITER_TP_TYPE, RATE_LIMITER_TP_BRIDGE);
	attr(me, RATE_LIMITER_BROADCAST, 2);
	attr(me, RATE_LIMITER_MULTICAST, 2);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(apply_audit(&onu), 0);
	CHECK_EQ(onu.apply.limits.rates, 0);
	attr(me, RATE_LIMITER_MULTICAST, 77);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.limits.rates, 1);
	attr(me, RATE_LIMITER_MULTICAST, 0);
	me = mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT, 0x0101);
	attr(me, BRIDGE_PORT_OUTBOUND_TD, 2);
	attr(me, BRIDGE_PORT_INBOUND_TD, 2);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(apply_audit(&onu), 0);
	CHECK_EQ(onu.apply.limits.rates, 0);
	mib_clear(fx_mib);
}

/**
 * t_dscp_map_set - the DSCP to P-bit mapping of an extended VLAN tagging
 * operation, one P-bit per precedence
 * @evtocd: the operation
 * @pbit_of: the P-bit of each of the eight precedences
 *
 * The attribute holds 64 fields of 3 bits, ITU-T G.988 clause 9.3.13.
 */
static void t_dscp_map_set(struct mib_inst *evtocd, const uint8_t *pbit_of)
{
	uint8_t map[24] = { 0 };
	unsigned int dscp, bit;

	for (dscp = 0; dscp < 64; dscp++) {
		for (bit = 0; bit < 3; bit++) {
			unsigned int at = dscp * 3 + bit;

			if (pbit_of[dscp >> 3] >> (2 - bit) & 1)
				map[at / 8] |= 0x80 >> (at % 8);
		}
	}
	mib_attr_set(evtocd, 8, map);
}

static void t_block_check(unsigned int on, unsigned int calls)
{
	char line[FAKE_LOG_LEN];
	int at;

	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.offload_blocked, on);
	CHECK_EQ(onu.apply.offload_blocked, on);
	CHECK_EQ(fake_log_count("offload-block"), calls);
	if (!calls)
		return;
	snprintf(line, sizeof(line), "offload-block 7 %u", on);
	at = fake_log_find(line, 0);
	CHECK(at >= 0);
	CHECK(fake_log_find("filter-add", 0) >= 0);
	CHECK(fake_log_find("filter-del", 0) >= 0);
	CHECK(fake_log_find("filter-add", at) < 0);
	CHECK(fake_log_find("filter-del", at) < 0);
	fake.n_log = 0;
}

static void test_offload_block(void)
{
	struct mib_inst *veip, *onu_g;

	setup();
	onu.pon.caps.dev_id = 7;
	mib_fill(SCHED_POLICY_STRICT);
	veip = mib_inst_find(fx_mib, ME_CLASS_VEIP, 0x0201);
	onu_g = inst(ME_CLASS_ONU_G, 0);
	t_block_check(0, 0);
	fake.n_log = 0;

	attr(veip, VEIP_ADMIN_STATE, 1);
	onu.apply.settling = true;
	t_block_check(1, 1);
	attr(veip, VEIP_ADMIN_STATE, 0);
	t_block_check(1, 0);
	attr(veip, VEIP_ADMIN_STATE, 1);
	onu.apply.settling = false;
	t_block_check(1, 0);

	attr(onu_g, ONU_G_ADMIN_STATE, 1);
	t_block_check(1, 0);
	attr(veip, VEIP_ADMIN_STATE, 0);
	t_block_check(1, 0);
	fake.n_log = 0;
	attr(onu_g, ONU_G_ADMIN_STATE, 0);
	t_block_check(0, 1);
	t_block_check(0, 0);
	mib_clear(fx_mib);
}

static void test_offload_block_refused(void)
{
	struct mib_inst *veip;
	unsigned int warnings;

	setup();
	warnings = fake_backend.logs[LOG_WARNING];
	onu.pon.caps.dev_id = 7;
	mib_fill(SCHED_POLICY_STRICT);
	veip = mib_inst_find(fx_mib, ME_CLASS_VEIP, 0x0201);
	attr(veip, VEIP_ADMIN_STATE, 1);
	fake.fail_always[FAKE_OP_OFFLOAD_BLOCK] = -EOPNOTSUPP;
	t_block_check(0, 0);
	CHECK_EQ(onu.apply.stats.offload_block_failures, 1);
	CHECK_EQ(onu.apply.stats.failures, 0);
	CHECK_EQ(onu.apply.filters.n, 2);
	CHECK_EQ(onu.apply.retry_ms, 0);
	CHECK_EQ(apply_audit(&onu), 0);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);
	t_block_check(0, 0);
	CHECK_EQ(onu.apply.stats.offload_block_failures, 2);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);

	fake.fail_always[FAKE_OP_OFFLOAD_BLOCK] = 0;
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(fake.offload_blocked);
	CHECK_EQ(fake_log_count("offload-block 7 1"), 1);
	mib_clear(fx_mib);
}

static void test_offload_block_uni(void)
{
	struct mib_inst *port, *uni;

	setup();
	sfu_fill();
	port = mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT, 0x0101);
	uni = inst(ME_CLASS_PPTP_ETH_UNI,
		   mib_attr_uint(port, BRIDGE_PORT_TP_POINTER));
	attr(uni, UNI_ADMIN_STATE, 1);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(onu.apply.desired.bridges[0].ports[0].locked);
	CHECK(!fake.offload_blocked);
	CHECK_EQ(fake_log_count("offload-block"), 0);
	mib_clear(fx_mib);
}

/**
 * test_filter_siblings - a replace keeps the other filters of its priority
 *
 * A rule that takes its P-bit from the DSCP gives one filter per
 * precedence at one priority. A change of the P-bit of one precedence
 * replaces that filter only; the run leaves no mismatch for the audit.
 */
static void test_filter_siblings(void)
{
	uint8_t pbit_of[8] = { 0, 1, 2, 3, 4, 5, 6, 7 };
	struct mib_inst *evtocd;

	setup();
	mib_fill(SCHED_POLICY_STRICT);
	evtocd = mib_inst_find(fx_mib, ME_CLASS_EVTOCD, 0x0201);
	vlan_row(evtocd, 15, 4096, 15, 4096, 0, EVTOCD_ETHERTYPE_IPV4, 0, 15, 0,
		 0, EVTOCD_PRIO_FROM_DSCP, 50, EVTOCD_TPID_8100);
	t_dscp_map_set(evtocd, pbit_of);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(apply_audit(&onu), 0);

	pbit_of[1] = 5;
	t_dscp_map_set(evtocd, pbit_of);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * t_host_bridge - an SFU bridge of an IP host with GEM ports
 * @bridge_me: the MAC bridge service profile instance, below 0x100
 * @host_me: the IP host config data instance
 * @first: the first GEM port network CTP instance, below 0x100
 * @count: the number of GEM ports
 *
 * GEM port k is 3000 + @first + k on T-CONT 0x8001; with more than one
 * GEM port the IP host sits on the bridge device and each GEM port has a
 * network device.
 */
static void t_host_bridge(uint16_t bridge_me, uint16_t host_me,
			  uint16_t first, unsigned int count)
{
	struct mib_inst *me;
	unsigned int k;

	inst(ME_CLASS_BRIDGE, bridge_me);
	attr(inst(ME_CLASS_IP_HOST, host_me), IPHOST_OPTIONS,
	     IPHOST_OPTION_DHCP);
	me = inst(ME_CLASS_BRIDGE_PORT, bridge_me << 8);
	attr(me, BRIDGE_PORT_BRIDGE_ID, bridge_me);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_IPHOST);
	attr(me, BRIDGE_PORT_TP_POINTER, host_me);
	for (k = 0; k < count; k++) {
		uint16_t ctp = first + k;

		me = inst(ME_CLASS_GEM_CTP, ctp);
		attr(me, 1, 3000 + ctp);
		attr(me, 2, 0x8001);
		attr(me, 3, GEM_DIR_BIDIR);
		attr(inst(ME_CLASS_GEM_IWTP, ctp), 1, ctp);
		attr(mib_inst_find(fx_mib, ME_CLASS_GEM_IWTP, ctp), 2,
		     IWTP_OPTION_BRIDGE);
		me = inst(ME_CLASS_BRIDGE_PORT, bridge_me << 8 | (k + 1));
		attr(me, BRIDGE_PORT_BRIDGE_ID, bridge_me);
		attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
		attr(me, BRIDGE_PORT_TP_POINTER, ctp);
	}
}

/**
 * test_links_mine - the record of what this process made grows to the
 * limits and forgets a device that went
 *
 * Before the first MIB reset only what this process created goes. With 21
 * GEM network devices the one whose GEM port leaves the MIB is deleted;
 * the filters it carried leave the record.
 */
static void test_links_mine(void)
{
	const struct oa_link *link;
	unsigned int ifindex, i;
	bool kept = false;

	setup();
	mib_init(fx_mib);
	attr(inst(ME_CLASS_TCONT, 0x8001), 1, 1024);
	t_host_bridge(1, 1, 0x10, 7);
	t_host_bridge(2, 2, 0x20, 7);
	t_host_bridge(3, 3, 0x30, 7);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.n_links_mine, 21);
	link = rtnl_link_find(&onu.apply.observed.links, "gem3054");
	CHECK(link);
	ifindex = link ? link->ifindex : 0;
	for (i = 0; i < onu.apply.n_filter_mine; i++)
		kept |= onu.apply.filter_mine[i].ifindex == ifindex;
	CHECK(kept);

	mib_inst_delete(fx_mib, mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 0x36));
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(fake_log_find("link-del gem3054", 0) >= 0);
	CHECK_EQ(onu.apply.n_links_mine, 20);
	for (i = 0; i < onu.apply.n_filter_mine; i++)
		CHECK(onu.apply.filter_mine[i].ifindex != ifindex);
	mib_clear(fx_mib);
}

/**
 * test_limits_devices - what the network devices leave out is counted
 *
 * A tagging rule on a UNI that tc cannot carry (a DEI filter, ITU-T G.988
 * clause 9.3.13 filter TPID code 6) counts as a rule that is not
 * expressible, as on the VEIP path. So do the rules beyond the table of
 * the model. A multicast feature the model does not build (a querier address,
 * clause 9.3.27) counts as well.
 */
static void test_limits_devices(void)
{
	struct mib_inst *evtocd;
	unsigned int i;

	setup();
	mcast_fill();
	attr(mib_inst_find(fx_mib, ME_CLASS_MCAST_OPS, 1),
	     MCAST_OPS_QUERIER_IP, 0x0a000001);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.limits.rules, 0);
	CHECK_EQ(onu.apply.limits.mcast, 1);

	evtocd = mib_inst_find(fx_mib, ME_CLASS_EVTOCD, 0x0101);
	vlan_row(evtocd, 15, 4096, 8, 300, EVTOCD_TPID_FILTER_INPUT_DEI0, 0, 1,
		 15, 0, 0, 8, 301, EVTOCD_TPID_COPY_INNER);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.limits.rules, 1);

	for (i = 0; i < MODEL_VLAN_RULES_MAX; i++)
		vlan_row(evtocd, 15, 4096, 8, 1000 + i, 0, 0, 1, 15, 0, 0, 8,
			 2000 + i, EVTOCD_TPID_8100);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(onu.apply.limits.rules > 1);
	mib_clear(fx_mib);
}

static uint32_t t_mirror_handle(const char *name)
{
	const struct oa_filter_seen *seen;
	uint32_t handle = 0;
	unsigned int i, j;

	for (i = 0; i < onu.apply.filters.n; i++) {
		const struct oa_filter *filter = &onu.apply.filters.f[i];

		if (strcmp(filter->mirred_dev, name))
			continue;
		for (j = 0; j < fake.tc[0].n_filters; j++) {
			seen = &fake.tc[0].filters[j];
			if (seen->chain == filter->chain &&
			    seen->prio == filter->prio &&
			    seen->handle == filter->handle)
				handle = seen->handle;
		}
	}
	return handle;
}

static void test_device_again(void)
{
	uint32_t handle;
	unsigned int i;

	setup();
	veip_mcast_fill(1);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.tc[0].ifindex, onu.pon.caps.ifindex);
	CHECK_EQ(apply_audit(&onu), 0);
	handle = t_mirror_handle("gem2310");
	CHECK(handle);
	for (i = 0; i < fake.n_links; i++)
		if (!strcmp(fake.links[i].name, "gem2310"))
			fake.links[i].ifindex = fake.next_ifindex++;
	CHECK(apply_audit(&onu));
	CHECK_EQ(apply_run(&onu), 0);
	CHECK(t_mirror_handle("gem2310"));
	CHECK(t_mirror_handle("gem2310") != handle);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * test_sched_weighted - a weighted scheduler reads back as installed
 *
 * The queues of the weighted traffic scheduler take quanta of whole
 * frames. A second run finds the scheduler it installed and leaves it.
 */
static void test_sched_weighted(void)
{
	setup();
	mib_fill(SCHED_POLICY_WRR);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake_log_count("ets"), 1);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake_log_count("ets"), 1);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

static void test_sched_software(void)
{
	unsigned int notices;
	uint64_t commits;

	setup();
	mib_fill(SCHED_POLICY_WRR);
	CHECK_EQ(apply_run(&onu), 0);
	notices = fake_backend.logs[LOG_NOTICE];
	commits = onu.apply.stats.commits;
	fake_timer_fire(onu.apply.audit);
	CHECK_EQ(onu.apply.scheds_software, 0);
	CHECK_EQ(fake_backend.logs[LOG_NOTICE], notices);

	fake.ets_refused = true;
	fake_timer_fire(onu.apply.audit);
	CHECK_EQ(onu.apply.scheds_software, 1);
	CHECK_EQ(onu.apply.last_mismatches, 0);
	CHECK_EQ(fake_backend.logs[LOG_NOTICE], notices + 1);
	CHECK(!fake_timer_armed(onu.apply.run));
	CHECK(fake_timer_armed(onu.apply.audit));
	CHECK_EQ(fake_log_count("ets"), 1);

	fake_timer_fire(onu.apply.audit);
	CHECK_EQ(onu.apply.scheds_software, 1);
	CHECK_EQ(fake_backend.logs[LOG_NOTICE], notices + 1);
	CHECK_EQ(onu.apply.stats.commits, commits);

	fake.ets_refused = false;
	fake_timer_fire(onu.apply.audit);
	CHECK_EQ(onu.apply.scheds_software, 0);
	CHECK_EQ(fake_backend.logs[LOG_NOTICE], notices + 1);
	mib_clear(fx_mib);
}

static void test_sched_software_waits(void)
{
	unsigned int notices;

	setup();
	fake.ets_refused = true;
	mib_fill(SCHED_POLICY_STRICT);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(onu.apply.scheds_software, 0);

	onu.operational = false;
	notices = fake_backend.logs[LOG_NOTICE];
	CHECK_EQ(apply_audit(&onu), 0);
	apply_scheds_check(&onu);
	CHECK_EQ(onu.apply.scheds_software, 0);
	onu.operational = true;
	apply_activity(&onu, true);
	apply_scheds_check(&onu);
	CHECK_EQ(onu.apply.scheds_software, 0);
	CHECK_EQ(fake_backend.logs[LOG_NOTICE], notices);

	fake_timer_fire(onu.apply.quiet_timer);
	fake.fail_next[FAKE_OP_TC_OBSERVE] = -EIO;
	fake_timer_fire(onu.apply.audit);
	CHECK_EQ(onu.apply.scheds_software, 0);
	fake_timer_fire(onu.apply.audit);
	CHECK_EQ(onu.apply.scheds_software, 1);
	CHECK_EQ(fake_backend.logs[LOG_NOTICE], notices + 1);

	apply_arm(&onu);
	CHECK_EQ(onu.apply.scheds_software, 0);
	CHECK_EQ(apply_audit(&onu), 0);
	apply_scheds_check(&onu);
	CHECK_EQ(onu.apply.scheds_software, 0);
	settle_cap();
	notices = fake_backend.logs[LOG_NOTICE];
	fake_timer_fire(onu.apply.audit);
	CHECK_EQ(onu.apply.scheds_software, 1);
	CHECK_EQ(fake_backend.logs[LOG_NOTICE], notices + 1);
	mib_clear(fx_mib);
}

/**
 * test_uni_mapper - an 802.1p mapper on a UNI reaches the kernel
 *
 * ITU-T G.988 clause 9.3.10 TP type 1: both GEM network devices and the
 * filters of the UNI and of the GEM devices are installed and audited. No
 * bridge is declared; the UNI and the GEM devices are declared as
 * interfaces without an address, so that the distribution raises them.
 */
static void test_uni_mapper(void)
{
	setup();
	uni_mapper_fill();
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(apply_audit(&onu), 0);
	CHECK(fake_log_find("gem-link-add gem3000", 0) >= 0);
	CHECK(fake_log_find("gem-link-add gem3001", 0) >= 0);
	CHECK_EQ(fake_log_count("map-set"), 0);
	CHECK(!published_bridge("br-sfu7"));
	CHECK(published_iface("lan1", OB_IFACE_L2));
	CHECK(published_iface("gem3000", OB_IFACE_L2));
	mib_clear(fx_mib);
}

/**
 * test_alloc_swap - the OLT swaps the alloc-ids of two T-CONTs
 *
 * The kernel refuses an alloc-id that another T-CONT holds. Both instances
 * take the index that holds their alloc-id, so no T-CONT changes, and the
 * GEM port moves to the index of its T-CONT.
 */
static void test_alloc_swap(void)
{
	setup();
	sfu_fill();
	attr(inst(ME_CLASS_TCONT, 0x8002), 1, 1025);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.tcont_alloc[1], 1024);
	CHECK_EQ(fake.tcont_alloc[2], 1025);

	attr(mib_inst_find(fx_mib, ME_CLASS_TCONT, 0x8001), 1, 1025);
	attr(mib_inst_find(fx_mib, ME_CLASS_TCONT, 0x8002), 1, 1024);
	fake.n_log = 0;
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(fake_log_count("tcont-"), 0);
	CHECK_EQ(fake.gems[0].tcont_index, 2);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * test_alloc_swap_settle - a swap inside the settle window
 *
 * While the reconciler settles after a MIB reset it deletes nothing, so
 * the GEM port waits. No bind is refused, and the end of the settle moves
 * the GEM port to the index of its T-CONT.
 */
static void test_alloc_swap_settle(void)
{
	setup();
	sfu_fill();
	attr(inst(ME_CLASS_TCONT, 0x8002), 1, 1025);
	CHECK_EQ(apply_run(&onu), 0);

	apply_arm(&onu);
	attr(mib_inst_find(fx_mib, ME_CLASS_TCONT, 0x8001), 1, 1025);
	attr(mib_inst_find(fx_mib, ME_CLASS_TCONT, 0x8002), 1, 1024);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.gems[0].tcont_index, 1);
	settle_cap();
	CHECK(!onu.apply.settling);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(fake.tcont_alloc[1], 1024);
	CHECK_EQ(fake.tcont_alloc[2], 1025);
	CHECK_EQ(fake.gems[0].tcont_index, 2);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

static void t_tconts_fill(uint16_t first, uint16_t second)
{
	struct mib_inst *gem;

	sfu_fill();
	attr(mib_inst_find(fx_mib, ME_CLASS_TCONT, 0x8001), 1, first);
	attr(inst(ME_CLASS_TCONT, 0x8002), 1, second);
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 2), 2,
	     first == 1024 ? 0x8001 : 0x8002);
	gem = inst(ME_CLASS_GEM_CTP, 9);
	attr(gem, 1, 3009);
	attr(gem, 2, first == 1024 ? 0x8002 : 0x8001);
	attr(gem, 3, GEM_DIR_BIDIR);
}

static void test_alloc_order_restart(bool reset)
{
	setup();
	t_tconts_fill(1024, 1025);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.tcont_alloc[1], 1024);
	CHECK_EQ(fake.tcont_alloc[2], 1025);

	t_process_restart();
	onu.pon.caps.max_tconts = FAKE_TCONTS;
	mib_init(fx_mib);
	onu.apply.closed = true;
	fake.n_log = 0;
	if (reset)
		apply_arm(&onu);
	t_tconts_fill(1025, 1024);
	apply_activity(&onu, true);
	CHECK(onu.apply.settling);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.refusals, 0);
	settle_cap();
	CHECK(!onu.apply.settling);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(onu.apply.stats.failures, 0);
	CHECK_EQ(fake_log_count("tcont-"), 0);
	CHECK_EQ(fake_log_count("gem-del"), 0);
	CHECK_EQ(fake_log_count("gem-new"), 0);
	CHECK_EQ(fake.tcont_alloc[1], 1024);
	CHECK_EQ(fake.tcont_alloc[2], 1025);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

static void test_alloc_insert_settle(void)
{
	unsigned int fresh;

	setup();
	t_tconts_fill(1024, 1025);
	queue_add(0x8010, 0x8001, 0);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(apply_audit(&onu), 0);

	mib_clear(fx_mib);
	mib_init(fx_mib);
	apply_arm(&onu);
	fake.n_log = 0;
	attr(inst(ME_CLASS_TCONT, 0x8001), 1, 1030);
	apply_activity(&onu, true);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.tcont_alloc[1], 1024);
	CHECK_EQ(fake.tcont_alloc[2], 1025);

	mib_clear(fx_mib);
	t_tconts_fill(1024, 1025);
	attr(mib_inst_find(fx_mib, ME_CLASS_TCONT, 0x8001), 1, 1030);
	attr(mib_inst_find(fx_mib, ME_CLASS_TCONT, 0x8002), 1, 1024);
	attr(inst(ME_CLASS_TCONT, 0x8003), 1, 1025);
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 2), 2, 0x8002);
	attr(mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, 9), 2, 0x8003);
	queue_add(0x8010, 0x8002, 0);
	settle_cap();
	CHECK(!onu.apply.settling);
	CHECK_EQ(fake.refusals, 0);
	CHECK_EQ(fake_log_count("gem-del"), 0);
	CHECK_EQ(fake_log_count("tcont-set"), 1);
	CHECK_EQ(fake_log_count("tcont-del"), 0);
	for (fresh = 0; fresh < FAKE_TCONTS; fresh++) {
		if (fake.tcont_set[fresh] && fake.tcont_alloc[fresh] == 1030)
			break;
	}
	CHECK(fresh < FAKE_TCONTS);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * test_alloc_shared - two T-CONTs name one alloc-id
 *
 * The kernel binds an alloc-id to one T-CONT. The T-CONT that holds it and
 * still wants it keeps it with its GEM ports; the other one stays unset.
 */
static void test_alloc_shared(void)
{
	uint64_t deletes;
	unsigned int run;

	setup();
	sfu_fill();
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.tcont_alloc[1], 1024);

	attr(inst(ME_CLASS_TCONT, 0x8002), 1, 1024);
	deletes = onu.apply.stats.deletes;
	for (run = 0; run < 3; run++)
		CHECK(apply_run(&onu) > 0);
	CHECK_EQ(onu.apply.stats.deletes, deletes);
	CHECK_EQ(fake.tcont_alloc[1], 1024);
	CHECK_EQ(fake.n_gems, 1);

	attr(mib_inst_find(fx_mib, ME_CLASS_TCONT, 0x8001), 1, 1026);
	CHECK_EQ(apply_run(&onu), 0);
	CHECK_EQ(fake.tcont_alloc[1], 1024);
	CHECK_EQ(fake.tcont_alloc[fake.gems[0].tcont_index], 1026);
	CHECK_EQ(apply_audit(&onu), 0);
	mib_clear(fx_mib);
}

/**
 * main - run the cases
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	test_create();
	test_mib_reset();
	test_mib_reset_settle();
	test_mib_reset_settle_cap();
	test_change_recreate();
	test_change_delete();
	test_change_audit();
	test_change_key_ring();
	test_change_limits();
	test_mcast();
	test_veip_flood();
	test_veip_mapdev();
	test_veip_flow_vid();
	test_wan_path();
	test_wan_path_boot();
	test_wan_path_link();
	test_links_of_others();
	test_links_dropped();
	test_gems_dropped();
	test_gem_port_shared();
	test_gem_joined();
	test_limits_once();
	test_limits_settle();
	test_tcont_beyond();
	test_devices_dropped();
	test_sfu_mapper();
	test_retry_backoff();
	test_dump_fails();
	test_audit_repairs();
	test_uni_absent();
	test_retry_quiet();
	test_filters_of_others();
	test_filter_cookie();
	test_alloc_swap();
	test_alloc_swap_settle();
	test_alloc_insert_settle();
	test_alloc_order_restart(false);
	test_alloc_order_restart(true);
	test_alloc_shared();
	test_iphost_probes();
	test_iphost_settle();
	test_bridge_stp();
	test_iphost_bridge();
	test_lock_onu_devices();
	test_lock_onu_after_veip();
	test_lock_onu_restart(false);
	test_lock_onu_restart(true);
	test_lock_onu_restart_closed(false);
	test_lock_onu_restart_closed(true);
	test_restart_vlan_filter();
	test_lock_onu_unread();
	test_lock_onu_unseen();
	test_lock_onu_refused();
	test_lock_onu_others();
	test_mac_filters();
	test_rate_limit();
	test_filter_siblings();
	test_offload_block();
	test_offload_block_refused();
	test_offload_block_uni();
	test_links_mine();
	test_limits_devices();
	test_device_again();
	test_sched_weighted();
	test_sched_software();
	test_sched_software_waits();
	test_uni_mapper();
	return test_report("test-apply");
}
