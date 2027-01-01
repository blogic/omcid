// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <libubox/utils.h>

#include <linux/ethtool_netlink.h>

#include "omcid.h"
#include "seed.h"
#include "test.h"
#include "test/fake_kernel.h"

#define XGTC_PM			344
#define DS_MGMT_PM		345
#define US_MGMT_PM		346
#define THRESHOLD_DATA_1	273

#define XGTC_THRESHOLDS		1
#define DS_MGMT_THRESHOLDS	2
#define NULL_POINTER		0xffff

#define START_MS		1000000
#define DEV_ID			1
#define COUNTER_BASE		1000
#define WIDE_TOTAL		0x100000000ull
#define WIDE_STEP		0x200000000ull

#define ATTRS_3_TO_8		0x3f00
#define ATTRS_9_TO_12		0x00f0
#define ATTRS_13_TO_15		0x000e
#define ATTRS_9_TO_12_15_16	0x00f3
#define ATTRS_13_14		0x000c
#define ATTR_END_TIME		0x8000

#define PSBD_HEC_LIMIT		5
#define HEC_LOST_WORDS_LIMIT	9
#define PLOAM_MIC_LIMIT		5
#define OMCI_MIC_LIMIT		20

#define ETH_FRAME_EXT_PM	334
#define UNI_DEVICE		"uni-test"
#define VEIP_DEVICE		"veip-test"
#define UNI_INSTANCE		seed_uni_instance(0)
#define MAPPER_PORT		0x0201
#define MAPPER_INSTANCE		0x0301
#define IWTP_PORT		0x0202
#define IWTP_INSTANCE		0x0302
#define GEM_A			2308
#define GEM_B			2311
#define GEM_PLAIN		2312
#define ETH_PM_INSTANCE		1
#define ETH_PM_COUNTERS		0x3fff
#define ETH_RX_ABSENT		0x04ff
#define ETH_TX_ABSENT		0x067f
#define ETH_GEM_ABSENT		0x27ff
#define GEM_PM_COUNTERS		0x3e00
#define BRIDGE_INSTANCE		1
#define NO_PARENT		0x7777
#define SYSFS_PATH_MAX		256
#define SYSFS_OPEN_MAX		8

#define ALARM_1			0x40
#define ALARM_2			0x20
#define ALARM_4			0x08

/**
 * struct tc_attr - an attribute of a PM that a counter of the TC layer fills
 * @attr: the attribute number
 * @counter: the counter, FAKE_TC_KEY() of its group and its attribute
 *
 * The tables below map the XG-PON TC PM (ITU-T G.988 clause 9.2.15), the
 * XG-PON downstream management PM (clause 9.2.16) and the XG-PON upstream
 * management PM (clause 9.2.17).
 */
struct tc_attr {
	uint8_t attr;
	uint8_t counter;
};

static const struct tc_attr xgtc_attrs[] = {
	{ 3, FAKE_TC_XGTC(PSBD_HEC_ERRORS) },
	{ 4, FAKE_TC_XGTC(XGTC_HEC_ERRORS) },
	{ 5, FAKE_TC_XGTC(UNKNOWN_PROFILES) },
	{ 6, FAKE_TC_XGTC(TX_XGEM_FRAMES) },
	{ 7, FAKE_TC_XGTC(TX_XGEM_FRAGMENTS) },
	{ 8, FAKE_TC_XGTC(XGEM_HEC_LOST_WORDS) },
	{ 9, FAKE_TC_XGTC(XGEM_KEY_ERRORS) },
	{ 10, FAKE_TC_XGTC(XGEM_HEC_ERRORS) },
	{ 11, FAKE_TC_XGTC(TX_XGEM_BYTES) },
	{ 12, FAKE_TC_XGTC(RX_XGEM_BYTES) },
	{ 13, FAKE_TC_XGTC(LODS_EVENTS) },
	{ 14, FAKE_TC_XGTC(LODS_RESTORED) },
	{ 15, FAKE_TC_XGTC(LODS_REACTIVATIONS) },
};

static const struct tc_attr ds_mgmt_attrs[] = {
	{ 3, FAKE_TC_DS(PLOAM_MIC_ERRORS) },
	{ 4, FAKE_TC_DS(RX_PLOAM) },
	{ 5, FAKE_TC_DS(RX_BURST_PROFILE) },
	{ 6, FAKE_TC_DS(RX_RANGING_TIME) },
	{ 7, FAKE_TC_DS(RX_DEACTIVATE_ONU_ID) },
	{ 8, FAKE_TC_DS(RX_DISABLE_SERIAL_NUMBER) },
	{ 9, FAKE_TC_DS(RX_REQUEST_REGISTRATION) },
	{ 10, FAKE_TC_DS(RX_ASSIGN_ALLOC_ID) },
	{ 11, FAKE_TC_DS(RX_KEY_CONTROL) },
	{ 12, FAKE_TC_DS(RX_SLEEP_ALLOW) },
	{ 15, FAKE_TC_DS(RX_ASSIGN_ONU_ID) },
	{ 16, FAKE_TC_DS(OMCI_MIC_ERRORS) },
};

static const struct tc_attr us_mgmt_attrs[] = {
	{ 3, FAKE_TC_US(TX_PLOAM) },
	{ 4, FAKE_TC_US(TX_SERIAL_NUMBER_ONU) },
	{ 5, FAKE_TC_US(TX_REGISTRATION) },
	{ 6, FAKE_TC_US(TX_KEY_REPORT) },
	{ 7, FAKE_TC_US(TX_ACKNOWLEDGE) },
	{ 8, FAKE_TC_US(TX_SLEEP_REQUEST) },
};

/**
 * struct netdev_stat - one statistics file of a fake network device
 * @name: the file in the statistics directory
 * @value: the counter it holds
 */
struct netdev_stat {
	const char *name;
	uint64_t value;
};

static const struct netdev_stat netdev_stats[] = {
	{ "rx_packets", 100 },
	{ "rx_bytes", 6400 },
	{ "multicast", 7 },
	{ "rx_crc_errors", 2 },
	{ "rx_frame_errors", 5 },
	{ "rx_length_errors", 4 },
	{ "rx_dropped", 1 },
	{ "tx_packets", 200 },
	{ "tx_bytes", 12800 },
	{ "tx_dropped", 3 },
};

static char sysfs_root[] = "sysfs-XXXXXX";
static struct omcid onu;
static struct omcid_config cfg;
static uint8_t reply[OMCI_PDU_MAX];
static size_t reply_len;
static uint8_t alarm_pdu[OMCI_PDU_MAX];
static unsigned int alarms_sent;
static uint16_t tci;
static uint64_t now;

static const struct seed_caps caps = {
	.max_tconts = 8,
	.max_gems = 32,
	.mode = PON_MODE_XGS_PON,
	.omcc_version = OMCC_VERSION_BASELINE,
};

/**
 * test_now - the clock of the core under test
 * @omci: the core, unused
 *
 * Return: the time the test set, in milliseconds.
 */
static uint64_t test_now(struct omci *omci)
{
	return now;
}

/**
 * test_tx - keep the last alarm and the last reply the core sends
 * @omci: the core, unused
 * @pdu: the message
 * @len: its length
 * @high: its priority, unused
 *
 * Return: 0.
 */
static int test_tx(struct omci *omci, const uint8_t *pdu, size_t len,
		   bool high)
{
	if (pdu[2] == OMCI_MT_ALARM) {
		memcpy(alarm_pdu, pdu, len);
		alarms_sent++;
		return 0;
	}
	memcpy(reply, pdu, len);
	reply_len = len;
	return 0;
}

/**
 * test_seed - build the MIB of the core as omcid does
 * @omci: the core
 */
static void test_seed(struct omci *omci)
{
	seed_mib(omci, &cfg, &caps);
}

static const struct omci_ops ops = {
	.now_ms = test_now,
	.tx = test_tx,
	.seed = test_seed,
	.pm_read = omcid_pm_read,
	.pm_sample = omcid_pm_sample,
};

/**
 * inst_create - create an instance as the OLT does
 * @class_id: its class
 * @instance: its instance id
 *
 * Return: the instance, or NULL after a failed check.
 */
static struct mib_inst *inst_create(uint16_t class_id, uint16_t instance)
{
	struct mib_inst *inst = mib_inst_create(&onu.omci.mib,
						me_class_find(class_id),
						instance, ME_CREATED_BY_OLT);

	CHECK(inst);
	return inst;
}

/**
 * pm_create - create a PM on the ANI-G
 * @class_id: the class of the PM
 * @thresholds: the instance of its threshold data, NULL_POINTER for none
 */
static void pm_create(uint16_t class_id, uint16_t thresholds)
{
	struct mib_inst *pm = inst_create(class_id, SEED_ANI_G);

	if (pm)
		mib_attr_uint_set(pm, 2, thresholds);
}

/**
 * threshold_set - set a threshold of a threshold data 1 instance
 * @instance: the instance, created when missing
 * @number: the threshold, its attribute number
 * @limit: the value
 */
static void threshold_set(uint16_t instance, unsigned int number,
			  uint32_t limit)
{
	struct mib_inst *td = mib_inst_find(&onu.omci.mib, THRESHOLD_DATA_1,
					    instance);

	if (!td)
		td = inst_create(THRESHOLD_DATA_1, instance);
	if (td)
		mib_attr_uint_set(td, number, limit);
}

/**
 * counters_fill - give every counter of the TC layer a value
 *
 * Each counter holds COUNTER_BASE times its FAKE_TC_KEY(); the two byte counters
 * hold WIDE_TOTAL, which needs more than 32 bits.
 */
static void counters_fill(void)
{
	static const unsigned int max[PON_TC_GROUPS] = {
		[PON_TC_STATS_GROUP_XGTC] = PON_A_XGTC_STATS_MAX,
		[PON_TC_STATS_GROUP_PLOAM_DS] = PON_A_PLOAM_DS_STATS_MAX,
		[PON_TC_STATS_GROUP_PLOAM_US] = PON_A_PLOAM_US_STATS_MAX,
		[PON_TC_STATS_GROUP_GTC] = PON_A_GTC_STATS_MAX,
	};
	unsigned int group, attr, key;

	for (group = 0; group < PON_TC_GROUPS; group++) {
		for (attr = 1; attr <= max[group]; attr++) {
			key = FAKE_TC_KEY(group, attr);
			fake_tc_stat_set(key, COUNTER_BASE * key);
		}
	}
	fake_tc_stat_set(FAKE_TC_XGTC(TX_XGEM_BYTES), WIDE_TOTAL);
	fake_tc_stat_set(FAKE_TC_XGTC(RX_XGEM_BYTES), WIDE_TOTAL);
}

/**
 * bare_setup - a core with a fresh MIB and no PM, the counters filled
 */
static void bare_setup(void)
{
	if (onu.omci.ops)
		omci_free(&onu.omci);
	memset(&onu, 0, sizeof(onu));
	fake_reset();
	counters_fill();
	now = START_MS;
	reply_len = 0;
	alarms_sent = 0;
	memset(alarm_pdu, 0, sizeof(alarm_pdu));
	onu.pon.caps.dev_id = DEV_ID;
	onu.pon.caps.mode = caps.mode;
	CHECK_EQ(omci_init(&onu.omci, &ops, &onu), 0);
	omci_omcc_set(&onu.omci, true);
}

/**
 * sysfs_stat_write - write one statistics file of a fake network device
 * @dev: the device name
 * @name: the file in its statistics directory
 * @value: the counter
 */
static void sysfs_stat_write(const char *dev, const char *name, uint64_t value)
{
	char path[SYSFS_PATH_MAX];
	FILE *file;

	snprintf(path, sizeof(path), "%s/%s", sysfs_root, dev);
	mkdir(path, 0755);
	snprintf(path, sizeof(path), "%s/%s/statistics", sysfs_root, dev);
	mkdir(path, 0755);
	snprintf(path, sizeof(path), "%s/%s/statistics/%s", sysfs_root, dev,
		 name);
	file = fopen(path, "w");
	CHECK(file);
	if (!file)
		return;
	fprintf(file, "%llu\n", (unsigned long long)value);
	fclose(file);
}

/**
 * sysfs_entry_remove - nftw() callback that removes one entry
 * @path: the entry
 * @st: its status, unused
 * @flag: its type, unused
 * @walk: the walk state, unused
 *
 * Return: the result of remove().
 */
static int sysfs_entry_remove(const char *path, const struct stat *st, int flag,
			      struct FTW *walk)
{
	return remove(path);
}

/**
 * eth_setup - a core with one UNI and a VEIP whose devices have counters
 */
static void eth_setup(void)
{
	size_t i;

	bare_setup();
	onu.sysfs_net = sysfs_root;
	onu.cfg.n_uni = 1;
	snprintf(onu.cfg.uni[0].device, sizeof(onu.cfg.uni[0].device),
		 UNI_DEVICE);
	onu.cfg.veip = true;
	snprintf(onu.cfg.veip_device, sizeof(onu.cfg.veip_device),
		 VEIP_DEVICE);
	for (i = 0; i < ARRAY_SIZE(netdev_stats); i++) {
		sysfs_stat_write(UNI_DEVICE, netdev_stats[i].name,
				 netdev_stats[i].value);
		sysfs_stat_write(VEIP_DEVICE, netdev_stats[i].name,
				 netdev_stats[i].value + 1000);
	}
	inst_create(ME_CLASS_PPTP_ETH_UNI, UNI_INSTANCE);
	inst_create(ME_CLASS_VEIP, SEED_VEIP);
}

/**
 * gem_add - add a live GEM port to the desired state
 * @gem_id: the GEM port id
 * @netdev: whether it has its own network device, gem<id>
 *
 * A device gets the counters of netdev_stats plus @gem_id.
 */
static void gem_add(uint32_t gem_id, bool netdev)
{
	struct desired *desired = &onu.apply.desired;
	struct model_gem *gem = &desired->gems[desired->n_gems++];
	size_t i;

	gem->gem_id = gem_id;
	gem->state = GEM_STATE_LIVE;
	gem->netdev = netdev;
	snprintf(gem->ifname, sizeof(gem->ifname), "gem%u", gem_id);
	for (i = 0; netdev && i < ARRAY_SIZE(netdev_stats); i++)
		sysfs_stat_write(gem->ifname, netdev_stats[i].name,
				 netdev_stats[i].value + gem_id);
}

/**
 * ani_port_add - add an ANI-side port to the one bridge of the desired state
 * @me_id: the MAC bridge port instance
 * @kind: enum model_port_kind
 * @tp_type: the termination point type
 * @tp_pointer: the termination point instance
 * @gem_id: its GEM port
 *
 * Return: the port.
 */
static struct model_bridge_port *ani_port_add(uint16_t me_id, uint8_t kind,
					      uint8_t tp_type,
					      uint16_t tp_pointer,
					      uint32_t gem_id)
{
	struct model_bridge *bridge = &onu.apply.desired.bridges[0];
	struct model_bridge_port *port = &bridge->ports[bridge->n_ports++];

	onu.apply.desired.n_bridges = 1;
	port->me_id = me_id;
	port->kind = kind;
	port->tp_type = tp_type;
	port->tp_pointer = tp_pointer;
	port->gem_ids[port->n_gems++] = gem_id;
	return port;
}

/**
 * eth_pm_read - read the counters of an Ethernet frame extended PM
 * @parent_class: the parent class of its control block
 * @parent: the parent instance
 * @fields: the control fields
 * @counters: the totals, indexed by attribute number
 *
 * Return: what omcid_pm_read() returns.
 */
static int eth_pm_read(uint16_t parent_class, uint16_t parent, uint16_t fields,
		       uint64_t *counters)
{
	struct mib_inst *pm = mib_inst_find(&onu.omci.mib, ETH_FRAME_EXT_PM,
					    ETH_PM_INSTANCE);
	uint8_t *block;

	if (!pm)
		pm = inst_create(ETH_FRAME_EXT_PM, ETH_PM_INSTANCE);
	if (!pm)
		return -1;
	block = mib_attr_ptr(pm, 2);
	memset(block, 0, PM_CONTROL_BLOCK_LEN);
	omci_set_u16(block + PM_CONTROL_THRESHOLD, NULL_POINTER);
	omci_set_u16(block + PM_CONTROL_PARENT_CLASS, parent_class);
	omci_set_u16(block + PM_CONTROL_PARENT_INST, parent);
	omci_set_u16(block + PM_CONTROL_FIELDS, fields);
	memset(counters, 0, sizeof(uint64_t) * (ME_ATTR_MAX + 1));
	return omcid_pm_read(&onu.omci, pm, counters);
}

/**
 * setup - a core with the three XG-PON PMs on the ANI-G and their thresholds
 */
static void setup(void)
{
	bare_setup();
	threshold_set(XGTC_THRESHOLDS, 1, PSBD_HEC_LIMIT);
	threshold_set(XGTC_THRESHOLDS, 4, HEC_LOST_WORDS_LIMIT);
	threshold_set(DS_MGMT_THRESHOLDS, 1, PLOAM_MIC_LIMIT);
	threshold_set(DS_MGMT_THRESHOLDS, 2, OMCI_MIC_LIMIT);
	pm_create(XGTC_PM, XGTC_THRESHOLDS);
	pm_create(DS_MGMT_PM, DS_MGMT_THRESHOLDS);
	pm_create(US_MGMT_PM, NULL_POINTER);
}

/**
 * sample_run - advance the clock by one sample period and poll the core
 */
static void sample_run(void)
{
	now += PM_SAMPLE_MS;
	omci_poll(&onu.omci);
}

/**
 * interval_run - advance the clock to the end of the interval and poll the
 * core
 */
static void interval_run(void)
{
	now = onu.omci.pm.interval_start + PM_INTERVAL_MS;
	omci_poll(&onu.omci);
}

/**
 * counter_add - raise a counter of the TC layer
 * @counter: the counter, FAKE_TC_KEY() of its group and its attribute
 * @step: the increase
 */
static void counter_add(unsigned int counter, uint64_t step)
{
	fake_tc_stat_set(counter, fake_tc_stat_get(counter) + step);
}

/**
 * counter_of - the counter that fills an attribute
 * @attrs: the map of a PM
 * @count: the number of entries in @attrs
 * @attr: the attribute number
 *
 * Return: the counter, or 0 when no counter fills @attr.
 */
static unsigned int counter_of(const struct tc_attr *attrs, size_t count,
			       unsigned int attr)
{
	size_t i;

	for (i = 0; i < count; i++)
		if (attrs[i].attr == attr)
			return attrs[i].counter;
	return 0;
}

/**
 * attrs_advance - raise each counter that the kernel reports for a PM
 * @attrs: the map of the PM
 * @count: the number of entries in @attrs
 * @want: the expected attribute values, raised with the counters
 *
 * Each counter rises by the number of its attribute.
 */
static void attrs_advance(const struct tc_attr *attrs, size_t count,
			  uint64_t *want)
{
	size_t i;

	for (i = 0; i < count; i++) {
		if (!fake_tc_stat_has(attrs[i].counter))
			continue;
		counter_add(attrs[i].counter, attrs[i].attr);
		want[attrs[i].attr] += attrs[i].attr;
	}
}

/**
 * exchange - send a request to the core and take its reply
 * @extended: whether the request uses the extended message set
 * @mt: the message type
 * @class_id: the class
 * @instance: the instance id
 * @mask: the attribute mask
 *
 * Return: the contents of the reply, or zeros after a failed check when
 * the core did not reply.
 */
static const uint8_t *exchange(bool extended, uint8_t mt, uint16_t class_id,
			       uint16_t instance, uint16_t mask)
{
	static const uint8_t none[OMCI_PDU_MAX];
	struct omci_msg msg;

	omci_msg_init(&msg, extended, ++tci, mt | OMCI_MT_AR, class_id,
		      instance);
	omci_msg_put_u16(&msg, mask);
	omci_msg_finish(&msg);
	reply_len = 0;
	omci_rx(&onu.omci, msg.buf, msg.len);
	CHECK(reply_len != 0);
	if (!reply_len)
		return none;
	return reply + (extended ? OMCI_EXTENDED_HEADER : OMCI_BASELINE_HEADER);
}

/**
 * history_get - get attributes of a PM on the ANI-G
 * @class_id: the class of the PM
 * @mask: the attribute mask
 *
 * Return: the contents of the reply.
 */
static const uint8_t *history_get(uint16_t class_id, uint16_t mask)
{
	return exchange(false, OMCI_MT_GET, class_id, SEED_ANI_G, mask);
}

/**
 * current_get - get the current data of a PM on the ANI-G
 * @class_id: the class of the PM
 * @mask: the attribute mask
 *
 * Return: the contents of the reply.
 */
static const uint8_t *current_get(uint16_t class_id, uint16_t mask)
{
	return exchange(false, OMCI_MT_GET_CURRENT_DATA, class_id, SEED_ANI_G,
			mask);
}

/**
 * value_get - an attribute value of a reply
 * @field: the value
 * @size: its size in bytes
 *
 * Return: the value.
 */
static uint64_t value_get(const uint8_t *field, unsigned int size)
{
	switch (size) {
	case 1:
		return field[0];
	case 2:
		return omci_get_u16(field);
	case 4:
		return omci_get_u32(field);
	default:
		return omci_get_u64(field);
	}
}

/**
 * values_check - check the attribute values of a reply
 * @values: the first value
 * @class_id: the class
 * @carried: the attributes the reply carries
 * @want: the expected values, indexed by attribute number
 */
static void values_check(const uint8_t *values, uint16_t class_id,
			 uint16_t carried, const uint64_t *want)
{
	const struct me_class *cls = me_class_find(class_id);
	unsigned int n;

	for (n = 1; n <= cls->n_attrs; n++) {
		const struct me_attr *attr = me_class_attr(cls, n);

		if (!(carried & ME_ATTR_MASK(n)))
			continue;
		CHECK_EQ(value_get(values, attr->size), want[n]);
		values += attr->size;
	}
}

/**
 * answer_check - check a reply to a get
 * @content: the contents of the reply
 * @class_id: the class
 * @carried: the attributes the reply carries
 * @opt_mask: the expected mask of the unsupported attributes
 * @exec_mask: the expected mask of the failed attributes
 * @want: the expected values, indexed by attribute number
 */
static void answer_check(const uint8_t *content, uint16_t class_id,
			 uint16_t carried, uint16_t opt_mask,
			 uint16_t exec_mask, const uint64_t *want)
{
	CHECK_EQ(content[0], opt_mask || exec_mask ?
		 OMCI_RESULT_ATTRIBUTES_FAILED : OMCI_RESULT_OK);
	CHECK_EQ(omci_get_u16(content + GET_MASK), carried);
	CHECK_EQ(omci_get_u16(content + GET_OPT_MASK), opt_mask);
	CHECK_EQ(omci_get_u16(content + GET_EXEC_MASK), exec_mask);
	values_check(content + GET_VALUES, class_id, carried, want);
}

/**
 * alarm_check - check the last threshold crossing alert of a PM
 * @sent: the number of alerts sent so far
 * @class_id: the class of the PM
 * @bitmap: the first byte of its alarm bitmap
 */
static void alarm_check(unsigned int sent, uint16_t class_id, uint8_t bitmap)
{
	CHECK_EQ(alarms_sent, sent);
	CHECK_EQ(omci_get_u16(alarm_pdu + 4), class_id);
	CHECK_EQ(omci_get_u16(alarm_pdu + 6), SEED_ANI_G);
	CHECK_EQ(alarm_pdu[OMCI_BASELINE_HEADER], bitmap);
	CHECK_EQ(alarm_pdu[OMCI_BASELINE_HEADER + 1], 0);
}

/**
 * test_idle - without a PM the core reads no counter
 */
static void test_idle(void)
{
	bare_setup();
	sample_run();
	CHECK_EQ(fake.n_tc_stats_get, 0);
}

/**
 * test_xgtc - the XG-PON TC PM reports its current data and, after the
 * interval, its history; a counter at its threshold sends an alert that the end
 * of the interval clears
 */
static void test_xgtc(void)
{
	uint64_t want[ME_ATTR_MAX + 1] = { 0 };
	uint64_t zero[ME_ATTR_MAX + 1] = { 0 };

	setup();
	sample_run();
	CHECK_EQ(fake.n_tc_stats_get, 3);

	attrs_advance(xgtc_attrs, ARRAY_SIZE(xgtc_attrs), want);
	counter_add(FAKE_TC_XGTC(TX_XGEM_BYTES), WIDE_STEP);
	want[11] += WIDE_STEP;
	answer_check(current_get(XGTC_PM, ATTRS_3_TO_8), XGTC_PM, ATTRS_3_TO_8,
		     0, 0, want);
	answer_check(current_get(XGTC_PM, ATTRS_9_TO_12), XGTC_PM,
		     ATTRS_9_TO_12, 0, 0, want);
	answer_check(current_get(XGTC_PM, ATTRS_13_TO_15), XGTC_PM,
		     ATTRS_13_TO_15, 0, 0, want);
	CHECK_EQ(want[3], 3);
	CHECK_EQ(want[11], WIDE_STEP + 11);
	CHECK_EQ(want[15], 15);

	answer_check(history_get(XGTC_PM, ATTRS_3_TO_8), XGTC_PM, ATTRS_3_TO_8,
		     0, 0, zero);
	CHECK_EQ(history_get(XGTC_PM, ATTR_END_TIME)[GET_VALUES], 0);

	counter_add(FAKE_TC_XGTC(TX_XGEM_FRAMES), 1000);
	want[6] += 1000;
	sample_run();
	CHECK_EQ(alarms_sent, 0);

	counter_add(FAKE_TC_XGTC(PSBD_HEC_ERRORS), PSBD_HEC_LIMIT - 3);
	want[3] = PSBD_HEC_LIMIT;
	sample_run();
	alarm_check(1, XGTC_PM, ALARM_1);

	counter_add(FAKE_TC_XGTC(XGEM_HEC_LOST_WORDS),
		    HEC_LOST_WORDS_LIMIT - 8);
	want[8] = HEC_LOST_WORDS_LIMIT;
	sample_run();
	alarm_check(2, XGTC_PM, ALARM_1 | ALARM_4);

	interval_run();
	alarm_check(3, XGTC_PM, 0);
	answer_check(history_get(XGTC_PM, ATTRS_3_TO_8), XGTC_PM, ATTRS_3_TO_8,
		     0, 0, want);
	answer_check(history_get(XGTC_PM, ATTRS_9_TO_12), XGTC_PM,
		     ATTRS_9_TO_12, 0, 0, want);
	answer_check(history_get(XGTC_PM, ATTRS_13_TO_15), XGTC_PM,
		     ATTRS_13_TO_15, 0, 0, want);
	CHECK_EQ(history_get(XGTC_PM, ATTR_END_TIME)[GET_VALUES], 1);
	answer_check(current_get(XGTC_PM, ATTRS_3_TO_8), XGTC_PM, ATTRS_3_TO_8,
		     0, 0, zero);
}

/**
 * test_xgtc_absent - a counter the kernel does not report fails in the reply,
 * in the baseline and in the extended message set
 */
static void test_xgtc_absent(void)
{
	uint16_t fragments = ME_ATTR_MASK(7), key_errors = ME_ATTR_MASK(9);
	uint64_t want[ME_ATTR_MAX + 1] = { 0 };
	uint64_t zero[ME_ATTR_MAX + 1] = { 0 };
	const uint8_t *content;

	setup();
	fake_tc_stat_drop(FAKE_TC_XGTC(TX_XGEM_FRAGMENTS));
	fake_tc_stat_drop(FAKE_TC_XGTC(XGEM_KEY_ERRORS));

	answer_check(history_get(XGTC_PM, ATTRS_3_TO_8), XGTC_PM,
		     ATTRS_3_TO_8 & ~fragments, fragments, 0, zero);
	answer_check(history_get(XGTC_PM, ATTRS_9_TO_12), XGTC_PM,
		     ATTRS_9_TO_12 & ~key_errors, 0, key_errors, zero);

	attrs_advance(xgtc_attrs, ARRAY_SIZE(xgtc_attrs), want);
	CHECK_EQ(want[7], 0);
	CHECK_EQ(want[9], 0);
	answer_check(current_get(XGTC_PM, ATTRS_3_TO_8), XGTC_PM,
		     ATTRS_3_TO_8 & ~fragments, fragments, 0, want);
	answer_check(current_get(XGTC_PM, ATTRS_9_TO_12), XGTC_PM,
		     ATTRS_9_TO_12 & ~key_errors, 0, key_errors, want);
	answer_check(current_get(XGTC_PM, ATTRS_13_TO_15), XGTC_PM,
		     ATTRS_13_TO_15, 0, 0, want);

	interval_run();
	answer_check(history_get(XGTC_PM, ATTRS_3_TO_8), XGTC_PM,
		     ATTRS_3_TO_8 & ~fragments, fragments, 0, want);
	answer_check(history_get(XGTC_PM, ATTRS_9_TO_12), XGTC_PM,
		     ATTRS_9_TO_12 & ~key_errors, 0, key_errors, want);
	CHECK_EQ(alarms_sent, 0);

	content = exchange(true, OMCI_MT_GET, XGTC_PM, SEED_ANI_G,
			   ATTRS_3_TO_8 | ATTRS_9_TO_12);
	CHECK_EQ(content[0], OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(omci_get_u16(content + GET_MASK),
		 (ATTRS_3_TO_8 | ATTRS_9_TO_12) & ~fragments & ~key_errors);
	CHECK_EQ(omci_get_u16(content + GET_EXT_OPT_MASK), fragments);
	CHECK_EQ(omci_get_u16(content + GET_EXT_EXEC_MASK), key_errors);
	values_check(content + GET_EXT_VALUES, XGTC_PM,
		     (ATTRS_3_TO_8 | ATTRS_9_TO_12) & ~fragments & ~key_errors,
		     want);
}

/**
 * omci_messages_send - send gets of the ONU-G to the core
 * @extended: whether they use the extended message set
 * @count: how many
 */
static void omci_messages_send(bool extended, unsigned int count)
{
	while (count--)
		exchange(extended, OMCI_MT_GET, ME_CLASS_ONU_G, 0,
			 ME_ATTR_MASK(1));
}

/**
 * test_ds_mgmt - the XG-PON downstream management PM counts the OMCI messages
 * the core received, also across a reset of the OMCC; a counter at its
 * threshold sends an alert
 */
static void test_ds_mgmt(void)
{
	uint64_t want[ME_ATTR_MAX + 1] = { 0 };
	uint64_t zero[ME_ATTR_MAX + 1] = { 0 };

	setup();
	omci_messages_send(false, 7);
	sample_run();

	attrs_advance(ds_mgmt_attrs, ARRAY_SIZE(ds_mgmt_attrs), want);
	answer_check(current_get(DS_MGMT_PM, ATTRS_3_TO_8), DS_MGMT_PM,
		     ATTRS_3_TO_8, 0, 0, want);
	answer_check(current_get(DS_MGMT_PM, ATTRS_9_TO_12_15_16), DS_MGMT_PM,
		     ATTRS_9_TO_12_15_16, 0, 0, want);
	CHECK_EQ(want[16], 16);

	omci_messages_send(true, 2);
	omci_omcc_set(&onu.omci, false);
	omci_omcc_set(&onu.omci, true);
	omci_messages_send(false, 4);
	want[13] = 2 + 4 + 1;
	want[14] = 2;
	answer_check(current_get(DS_MGMT_PM, ATTRS_13_14), DS_MGMT_PM,
		     ATTRS_13_14, 0, 0, want);

	counter_add(FAKE_TC_DS(RX_PLOAM), 1000);
	want[4] += 1000;
	sample_run();
	CHECK_EQ(alarms_sent, 0);

	counter_add(FAKE_TC_DS(OMCI_MIC_ERRORS), OMCI_MIC_LIMIT - 16);
	want[16] = OMCI_MIC_LIMIT;
	sample_run();
	alarm_check(1, DS_MGMT_PM, ALARM_2);

	counter_add(FAKE_TC_DS(PLOAM_MIC_ERRORS), PLOAM_MIC_LIMIT - 3);
	want[3] = PLOAM_MIC_LIMIT;
	sample_run();
	alarm_check(2, DS_MGMT_PM, ALARM_1 | ALARM_2);

	interval_run();
	alarm_check(3, DS_MGMT_PM, 0);
	answer_check(history_get(DS_MGMT_PM, ATTRS_3_TO_8), DS_MGMT_PM,
		     ATTRS_3_TO_8, 0, 0, want);
	answer_check(history_get(DS_MGMT_PM, ATTRS_9_TO_12_15_16), DS_MGMT_PM,
		     ATTRS_9_TO_12_15_16, 0, 0, want);
	answer_check(history_get(DS_MGMT_PM, ATTRS_13_14), DS_MGMT_PM,
		     ATTRS_13_14, 0, 0, want);
	answer_check(current_get(DS_MGMT_PM, ATTRS_3_TO_8), DS_MGMT_PM,
		     ATTRS_3_TO_8, 0, 0, zero);
}

/**
 * test_us_mgmt - a counter of the XG-PON upstream management PM that the kernel
 * does not report fails; once reported again it counts from there
 */
static void test_us_mgmt(void)
{
	uint16_t sleep_request = ME_ATTR_MASK(8);
	uint64_t want[ME_ATTR_MAX + 1] = { 0 };

	setup();
	fake_tc_stat_drop(FAKE_TC_US(TX_SLEEP_REQUEST));
	sample_run();

	attrs_advance(us_mgmt_attrs, ARRAY_SIZE(us_mgmt_attrs), want);
	answer_check(current_get(US_MGMT_PM, ATTRS_3_TO_8), US_MGMT_PM,
		     ATTRS_3_TO_8 & ~sleep_request, sleep_request, 0, want);
	CHECK_EQ(want[3], 3);
	CHECK_EQ(want[7], 7);

	interval_run();
	answer_check(history_get(US_MGMT_PM, ATTRS_3_TO_8), US_MGMT_PM,
		     ATTRS_3_TO_8 & ~sleep_request, sleep_request, 0, want);
	CHECK_EQ(alarms_sent, 0);

	fake_tc_stat_set(FAKE_TC_US(TX_SLEEP_REQUEST), COUNTER_BASE);
	attrs_advance(us_mgmt_attrs, ARRAY_SIZE(us_mgmt_attrs), want);
	want[3] = 3;
	want[4] = 4;
	want[5] = 5;
	want[6] = 6;
	want[7] = 7;
	want[8] = 0;
	answer_check(current_get(US_MGMT_PM, ATTRS_3_TO_8), US_MGMT_PM,
		     ATTRS_3_TO_8, 0, 0, want);
}

/**
 * test_read_failed - a failed read keeps the values of the last good one; the
 * next good read catches up
 */
static void test_read_failed(void)
{
	uint64_t counters[ME_ATTR_MAX + 1] = { 0 };
	uint64_t want[ME_ATTR_MAX + 1] = { 0 };
	struct mib_inst *pm;

	setup();
	sample_run();
	attrs_advance(xgtc_attrs, ARRAY_SIZE(xgtc_attrs), want);
	answer_check(current_get(XGTC_PM, ATTRS_3_TO_8), XGTC_PM, ATTRS_3_TO_8,
		     0, 0, want);

	pm = mib_inst_find(&onu.omci.mib, XGTC_PM, SEED_ANI_G);
	fake.tc_stats_err = -EIO;
	counter_add(FAKE_TC_XGTC(PSBD_HEC_ERRORS), 100);
	CHECK_EQ(omcid_pm_read(&onu.omci, pm, counters), -1);
	sample_run();
	answer_check(current_get(XGTC_PM, ATTRS_3_TO_8), XGTC_PM, ATTRS_3_TO_8,
		     0, 0, want);

	fake.tc_stats_err = 0;
	want[3] += 100;
	answer_check(current_get(XGTC_PM, ATTRS_3_TO_8), XGTC_PM, ATTRS_3_TO_8,
		     0, 0, want);
}

/**
 * test_no_operation - without the counters of the TC layer every counter
 * attribute fails, except the OMCI message counts that the core keeps itself
 */
static void test_no_operation(void)
{
	uint16_t ranging_time = ME_ATTR_MASK(6);
	uint64_t want[ME_ATTR_MAX + 1] = { 0 };

	setup();
	fake.tc_stats_err = -EOPNOTSUPP;
	sample_run();

	answer_check(current_get(US_MGMT_PM, ATTRS_3_TO_8), US_MGMT_PM, 0,
		     ATTRS_3_TO_8, 0, want);
	answer_check(history_get(US_MGMT_PM, ATTRS_3_TO_8), US_MGMT_PM, 0,
		     ATTRS_3_TO_8, 0, want);
	answer_check(current_get(DS_MGMT_PM, ATTRS_3_TO_8), DS_MGMT_PM, 0,
		     ATTRS_3_TO_8 & ~ranging_time, ranging_time, want);

	omci_messages_send(false, 3);
	want[13] = 3 + 3 + 1;
	answer_check(current_get(DS_MGMT_PM, ATTRS_13_14), DS_MGMT_PM,
		     ATTRS_13_14, 0, 0, want);
	CHECK_EQ(alarms_sent, 0);
}

/**
 * test_mapping - each attribute of the three XG-PON PMs reads the counter its
 * map names
 */
static void test_mapping(void)
{
	static const uint16_t classes[] = { XGTC_PM, DS_MGMT_PM, US_MGMT_PM };
	static const struct tc_attr *attrs[] = {
		xgtc_attrs, ds_mgmt_attrs, us_mgmt_attrs
	};
	static const size_t counts[] = {
		ARRAY_SIZE(xgtc_attrs), ARRAY_SIZE(ds_mgmt_attrs),
		ARRAY_SIZE(us_mgmt_attrs)
	};
	static const unsigned int groups[] = {
		PON_TC_STATS_GROUP_XGTC, PON_TC_STATS_GROUP_PLOAM_DS,
		PON_TC_STATS_GROUP_PLOAM_US
	};
	uint64_t counters[ME_ATTR_MAX + 1];
	unsigned int i, n, counter;
	struct mib_inst *pm;

	setup();
	for (i = 0; i < ARRAY_SIZE(classes); i++) {
		pm = mib_inst_find(&onu.omci.mib, classes[i], SEED_ANI_G);
		memset(counters, 0, sizeof(counters));
		CHECK_EQ(omcid_pm_read(&onu.omci, pm, counters), 0);
		CHECK_EQ(fake.tc_stats_groups, 1u << groups[i]);
		for (n = PM_COUNTER_FIRST; n <= pm->cls->n_attrs; n++) {
			counter = counter_of(attrs[i], counts[i], n);
			if (counter)
				CHECK_EQ(counters[n], fake_tc_stat_get(counter));
		}
	}
}

/**
 * test_eth_uni - the counters of an extended PM on a UNI, both directions
 */
static void test_eth_uni(void)
{
	uint64_t counters[ME_ATTR_MAX + 1];

	eth_setup();
	CHECK_EQ(eth_pm_read(ME_CLASS_PPTP_ETH_UNI, UNI_INSTANCE, 0, counters),
		 ETH_RX_ABSENT);
	CHECK_EQ(counters[3], 1);
	CHECK_EQ(counters[4], 6400);
	CHECK_EQ(counters[5], 100);
	CHECK_EQ(counters[7], 7);
	CHECK_EQ(counters[8], 7);
	CHECK_EQ(counters[9], 0);

	CHECK_EQ(eth_pm_read(ME_CLASS_PPTP_ETH_UNI, UNI_INSTANCE,
			     PM_CONTROL_DOWNSTREAM, counters), ETH_TX_ABSENT);
	CHECK_EQ(counters[3], 3);
	CHECK_EQ(counters[4], 12800);
	CHECK_EQ(counters[5], 200);

	CHECK_EQ(eth_pm_read(ME_CLASS_PPTP_ETH_UNI, SEED_VEIP, 0, counters),
		 ETH_PM_COUNTERS);
}

/**
 * test_eth_veip - an upstream extended PM on the VEIP counts what the PON
 * data device transmits
 */
static void test_eth_veip(void)
{
	uint64_t counters[ME_ATTR_MAX + 1];

	eth_setup();
	CHECK_EQ(eth_pm_read(ME_CLASS_VEIP, SEED_VEIP, 0, counters),
		 ETH_TX_ABSENT);
	CHECK_EQ(counters[3], 1003);
	CHECK_EQ(counters[4], 13800);
	CHECK_EQ(counters[5], 1200);

	CHECK_EQ(eth_pm_read(ME_CLASS_VEIP, SEED_VEIP, PM_CONTROL_DOWNSTREAM,
			     counters), ETH_RX_ABSENT);
	CHECK_EQ(counters[3], 1001);
	CHECK_EQ(counters[4], 7400);
	CHECK_EQ(counters[5], 1100);
}

/**
 * test_eth_rx_errors - the receive error counters stay out of the
 * transmit direction
 */
static void test_eth_rx_errors(void)
{
	uint64_t counters[ME_ATTR_MAX + 1];

	eth_setup();
	fake_eth_stats_start();
	fake.eth_stats.mac[ETHTOOL_A_STATS_ETH_MAC_6_FCS_ERR] = 9;
	CHECK_EQ(eth_pm_read(ME_CLASS_PPTP_ETH_UNI, UNI_INSTANCE, 0, counters),
		 ETH_RX_ABSENT);
	CHECK_EQ(counters[8], 9 + 5);
	CHECK_EQ(eth_pm_read(ME_CLASS_PPTP_ETH_UNI, UNI_INSTANCE,
			     PM_CONTROL_DOWNSTREAM, counters), ETH_TX_ABSENT);
	CHECK_EQ(counters[8], 0);
	CHECK_EQ(counters[5], 200);
}

/**
 * test_eth_ani - an ANI-side PM counts what the GEM ports of its bridge port
 * carry
 *
 * A mapper port sums its GEM ports, with or without a VEIP. A GEM port
 * without a network device has the counters of the PON family.
 */
static void test_eth_ani(void)
{
	uint64_t counters[ME_ATTR_MAX + 1];
	struct model_bridge_port *port;

	eth_setup();
	onu.cfg.veip = false;
	gem_add(GEM_A, true);
	gem_add(GEM_B, true);
	gem_add(GEM_PLAIN, false);
	port = ani_port_add(MAPPER_PORT, PORT_MAPPER, BRIDGE_PORT_TP_MAPPER,
			    MAPPER_INSTANCE, GEM_A);
	port->gem_ids[port->n_gems++] = GEM_B;
	ani_port_add(IWTP_PORT, PORT_GEM, BRIDGE_PORT_TP_GEM_IWTP,
		     IWTP_INSTANCE, GEM_PLAIN);
	inst_create(ME_CLASS_BRIDGE_PORT, MAPPER_PORT);
	inst_create(ME_CLASS_MAPPER, MAPPER_INSTANCE);
	inst_create(ME_CLASS_GEM_IWTP, IWTP_INSTANCE);

	CHECK_EQ(eth_pm_read(ME_CLASS_BRIDGE_PORT, MAPPER_PORT, 0, counters),
		 ETH_TX_ABSENT);
	CHECK_EQ(counters[3], 2 * 3 + GEM_A + GEM_B);
	CHECK_EQ(counters[5], 2 * 200 + GEM_A + GEM_B);

	CHECK_EQ(eth_pm_read(ME_CLASS_MAPPER, MAPPER_INSTANCE,
			     PM_CONTROL_DOWNSTREAM, counters), ETH_RX_ABSENT);
	CHECK_EQ(counters[3], 2 * 1 + GEM_A + GEM_B);
	CHECK_EQ(counters[5], 2 * 100 + GEM_A + GEM_B);

	CHECK_EQ(eth_pm_read(ME_CLASS_GEM_IWTP, IWTP_INSTANCE, 0, counters),
		 ETH_PM_COUNTERS);
	onu.cfg.veip = true;
	CHECK_EQ(eth_pm_read(ME_CLASS_GEM_IWTP, IWTP_INSTANCE, 0, counters),
		 ETH_PM_COUNTERS);

	fake.gem_stats_set = true;
	fake.gem_stats.gem_id = GEM_PLAIN;
	fake.gem_stats.tx_frames = 11;
	fake.gem_stats.rx_frames = 22;
	fake.gem_stats.rx_bytes = 3333;
	fake.gem_stats.tx_bytes = 4444;
	CHECK_EQ(eth_pm_read(ME_CLASS_GEM_IWTP, IWTP_INSTANCE, 0, counters),
		 ETH_GEM_ABSENT);
	CHECK_EQ(counters[4], 4444);
	CHECK_EQ(counters[5], 11);
	CHECK_EQ(eth_pm_read(ME_CLASS_GEM_IWTP, IWTP_INSTANCE,
			     PM_CONTROL_DOWNSTREAM, counters), ETH_GEM_ABSENT);
	CHECK_EQ(counters[4], 3333);
	CHECK_EQ(counters[5], 22);

	port->gem_ids[port->n_gems++] = GEM_PLAIN;
	CHECK_EQ(eth_pm_read(ME_CLASS_MAPPER, MAPPER_INSTANCE, 0, counters),
		 ETH_GEM_ABSENT);
	CHECK_EQ(counters[5], 2 * 200 + GEM_A + GEM_B + 11);
}

static void test_eth_absent(void)
{
	uint16_t frames = ME_ATTR_MASK(5), broadcast = ME_ATTR_MASK(6);
	uint16_t bin_64 = ME_ATTR_MASK(11), bin_65 = ME_ATTR_MASK(12);
	uint64_t counters[ME_ATTR_MAX + 1];
	uint64_t want[ME_ATTR_MAX + 1] = { 0 };

	eth_setup();
	CHECK_EQ(eth_pm_read(ME_CLASS_PPTP_ETH_UNI, UNI_INSTANCE, 0, counters),
		 ETH_RX_ABSENT);
	answer_check(exchange(false, OMCI_MT_GET, ETH_FRAME_EXT_PM,
			      ETH_PM_INSTANCE, frames | broadcast | bin_64),
		     ETH_FRAME_EXT_PM, frames, 0, broadcast | bin_64, want);

	fake_eth_stats_start();
	fake.eth_stats.mac[ETHTOOL_A_STATS_ETH_MAC_22_RX_BCAST] = 4;
	fake.eth_stats.hist_rx_set = true;
	fake.eth_stats.n_hist_rx = 1;
	fake.eth_stats.hist_rx[0].low = 0;
	fake.eth_stats.hist_rx[0].high = 64;
	fake.eth_stats.hist_rx[0].value = 9;
	CHECK_EQ(eth_pm_read(ME_CLASS_PPTP_ETH_UNI, UNI_INSTANCE, 0, counters),
		 ETH_RX_ABSENT & ~(broadcast | bin_64));
	CHECK_EQ(counters[6], 4);
	CHECK_EQ(counters[11], 9);
	sample_run();
	answer_check(exchange(false, OMCI_MT_GET, ETH_FRAME_EXT_PM,
			      ETH_PM_INSTANCE,
			      frames | broadcast | bin_64 | bin_65),
		     ETH_FRAME_EXT_PM, frames | broadcast | bin_64, 0, bin_65,
		     want);
}

/**
 * test_gem - the counters of a GEM port network CTP PM from the pon family
 *
 * The encryption key errors are not supported, whether the port has counters
 * or not: a Get and a get current data say so beside the other counters.
 * While the pon family has no GEM port for the CTP, every counter fails.
 */
static void test_gem(void)
{
	uint16_t key_errors = ME_ATTR_MASK(7), frames = ME_ATTR_MASK(4);
	uint64_t counters[ME_ATTR_MAX + 1] = { 0 };
	uint64_t want[ME_ATTR_MAX + 1] = { 0 };
	struct mib_inst *ctp, *pm;

	bare_setup();
	ctp = inst_create(ME_CLASS_GEM_CTP, SEED_ANI_G);
	pm = inst_create(ME_CLASS_GEM_CTP_PM, SEED_ANI_G);
	if (!ctp || !pm)
		return;
	CHECK_EQ(omcid_pm_read(&onu.omci, pm, counters), GEM_PM_COUNTERS);
	answer_check(history_get(ME_CLASS_GEM_CTP_PM, frames | key_errors),
		     ME_CLASS_GEM_CTP_PM, 0, key_errors, frames, want);
	answer_check(current_get(ME_CLASS_GEM_CTP_PM, frames | key_errors),
		     ME_CLASS_GEM_CTP_PM, 0, key_errors, frames, want);

	mib_attr_uint_set(ctp, 1, 1025);
	fake.gem_stats_set = true;
	fake.gem_stats.gem_id = 1025;
	fake.gem_stats.tx_frames = 11;
	fake.gem_stats.rx_frames = 22;
	fake.gem_stats.rx_bytes = 3333;
	fake.gem_stats.tx_bytes = 4444;
	CHECK_EQ(omcid_pm_read(&onu.omci, pm, counters), 0);
	CHECK_EQ(counters[3], 11);
	CHECK_EQ(counters[4], 22);
	CHECK_EQ(counters[5], 3333);
	CHECK_EQ(counters[6], 4444);

	sample_run();
	answer_check(history_get(ME_CLASS_GEM_CTP_PM, frames | key_errors),
		     ME_CLASS_GEM_CTP_PM, frames, key_errors, 0, want);
	fake.gem_stats.rx_frames += 5;
	want[4] = 5;
	answer_check(current_get(ME_CLASS_GEM_CTP_PM, frames | key_errors),
		     ME_CLASS_GEM_CTP_PM, frames, key_errors, 0, want);

	fake.gem_stats.has &= ~PON_GEM_STATS_F_RX_FRAMES;
	CHECK_EQ(omcid_pm_read(&onu.omci, pm, counters), frames);
	answer_check(current_get(ME_CLASS_GEM_CTP_PM, frames | key_errors),
		     ME_CLASS_GEM_CTP_PM, 0, key_errors, frames, want);
}

static void test_no_source(void)
{
	static const uint16_t classes[] = { 51, 52, 89, 135, 276 };
	uint16_t discards = ME_ATTR_MASK(3), corrected = ME_ATTR_MASK(3);
	uint16_t seconds = ME_ATTR_MASK(7);
	uint64_t counters[ME_ATTR_MAX + 1] = { 0 };
	uint64_t want[ME_ATTR_MAX + 1] = { 0 };
	struct mib_inst *pm;
	unsigned int i;

	eth_setup();
	for (i = 0; i < ARRAY_SIZE(classes); i++) {
		pm = inst_create(classes[i], SEED_ANI_G);
		if (!pm)
			continue;
		CHECK(omcid_pm_read(&onu.omci, pm, counters) > 0);
		answer_check(history_get(classes[i], discards), classes[i], 0,
			     0, discards, want);
		answer_check(current_get(classes[i], discards), classes[i], 0,
			     0, discards, want);
	}

	inst_create(ME_CLASS_BRIDGE_CONFIG, BRIDGE_INSTANCE);
	CHECK_EQ(eth_pm_read(ME_CLASS_BRIDGE_CONFIG, BRIDGE_INSTANCE, 0,
			     counters), ETH_PM_COUNTERS);
	CHECK_EQ(eth_pm_read(ME_CLASS_VEIP, NO_PARENT, 0, counters),
		 ETH_PM_COUNTERS);
	answer_check(exchange(false, OMCI_MT_GET, ETH_FRAME_EXT_PM,
			      ETH_PM_INSTANCE, discards),
		     ETH_FRAME_EXT_PM, 0, 0, discards, want);

	fake.fec.corrected_bytes = 5;
	pm = inst_create(ME_CLASS_FEC_PM, NO_PARENT);
	if (!pm)
		return;
	answer_check(exchange(false, OMCI_MT_GET, ME_CLASS_FEC_PM, NO_PARENT,
			      corrected),
		     ME_CLASS_FEC_PM, 0, 0, corrected, want);
	pm_create(ME_CLASS_FEC_PM, NULL_POINTER);
	answer_check(history_get(ME_CLASS_FEC_PM, corrected), ME_CLASS_FEC_PM,
		     corrected, 0, 0, want);

	fake.fec.has &= ~PON_FEC_F_CORRECTED_BYTES;
	answer_check(current_get(ME_CLASS_FEC_PM, corrected | seconds),
		     ME_CLASS_FEC_PM, seconds, 0, corrected, want);
}

/**
 * main - run every case in a temporary sysfs directory
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	if (!mkdtemp(sysfs_root)) {
		perror("mkdtemp");
		return 1;
	}
	test_idle();
	test_mapping();
	test_xgtc();
	test_xgtc_absent();
	test_ds_mgmt();
	test_us_mgmt();
	test_read_failed();
	test_no_operation();
	test_eth_uni();
	test_eth_veip();
	test_eth_rx_errors();
	test_eth_ani();
	test_eth_absent();
	test_gem();
	test_no_source();
	omci_free(&onu.omci);
	nftw(sysfs_root, sysfs_entry_remove, SYSFS_OPEN_MAX,
	     FTW_DEPTH | FTW_PHYS);
	return test_report("test-pm-source");
}
