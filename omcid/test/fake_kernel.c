// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <sys/mman.h>
#include <sys/socket.h>

#include <errno.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libomci-apply/apply.h>

#include "apply/pon.h"
#include "omcid.h"
#include "test/fake_kernel.h"

struct fake_kernel fake;

/**
 * log_add - append a line to the log of the fake kernel
 * @fmt: the format of the line
 * @...: its arguments
 *
 * A line beyond FAKE_LOG is dropped; one beyond FAKE_LOG_LEN is cut.
 */
static void log_add(const char *fmt, ...)
{
	va_list ap;

	if (fake.n_log >= FAKE_LOG)
		return;
	va_start(ap, fmt);
	vsnprintf(fake.log[fake.n_log++], FAKE_LOG_LEN, fmt, ap);
	va_end(ap);
}

/**
 * injected - the failure a test planted for an operation
 * @op: the operation
 *
 * Return: 0, the error of fake.fail_always, or that of fake.fail_next after
 * fake.fail_skip calls, which is then cleared. A planted failure counts as a refusal.
 */
static int injected(enum fake_op op)
{
	int err = fake.fail_always[op];

	if (!err && fake.fail_skip[op]) {
		fake.fail_skip[op]--;
	} else if (!err) {
		err = fake.fail_next[op];
		fake.fail_next[op] = 0;
	}
	if (err)
		fake.refusals++;
	return err;
}

/**
 * fake_reset - empty the fake kernel
 */
void fake_reset(void)
{
	memset(&fake, 0, sizeof(fake));
	fake.next_ifindex = 1;
	fake.fec.has = FAKE_FEC_COUNTERS;
	fake.gem_stats.has = FAKE_GEM_COUNTERS;
}

/**
 * fake_link_add - add a network device
 * @name: its name
 * @kind: its link kind
 *
 * Return: its ifindex, or 0 when the table is full.
 */
unsigned int fake_link_add(const char *name, const char *kind)
{
	struct oa_link *entry;

	if (fake.n_links >= FAKE_LINKS)
		return 0;
	entry = &fake.links[fake.n_links++];
	memset(entry, 0, sizeof(*entry));
	snprintf(entry->name, sizeof(entry->name), "%s", name);
	snprintf(entry->kind, sizeof(entry->kind), "%s", kind);
	entry->ifindex = fake.next_ifindex++;
	entry->mtu = 1500;
	return entry->ifindex;
}

/**
 * fake_log_find - the first line of the log that starts with a prefix
 * @prefix: the start of the line
 * @from: the first line searched
 *
 * Return: the index of the line, or -1 when no line from @from matches.
 */
int fake_log_find(const char *prefix, unsigned int from)
{
	unsigned int i;

	for (i = from; i < fake.n_log; i++)
		if (!strncmp(fake.log[i], prefix, strlen(prefix)))
			return i;
	return -1;
}

/**
 * fake_log_count - the lines of the log that start with a prefix
 * @prefix: the start of the line
 *
 * Return: how many lines start with @prefix.
 */
unsigned int fake_log_count(const char *prefix)
{
	unsigned int i, n = 0;

	for (i = 0; i < fake.n_log; i++)
		n += !strncmp(fake.log[i], prefix, strlen(prefix));
	return n;
}

/**
 * link_by_index - the network device of an ifindex
 * @ifindex: the device
 *
 * Return: the device, or NULL when no device has @ifindex.
 */
static struct oa_link *link_by_index(unsigned int ifindex)
{
	unsigned int i;

	for (i = 0; i < fake.n_links; i++)
		if (fake.links[i].ifindex == ifindex)
			return &fake.links[i];
	return NULL;
}

/**
 * link_by_name - the network device of a name
 * @name: the device name
 *
 * Return: the device, or NULL when no device has @name.
 */
static struct oa_link *link_by_name(const char *name)
{
	unsigned int i;

	for (i = 0; i < fake.n_links; i++)
		if (!strcmp(fake.links[i].name, name))
			return &fake.links[i];
	return NULL;
}

static void tc_lock(void)
{
	while (__atomic_test_and_set(&fake.tc_busy, __ATOMIC_ACQUIRE))
		usleep(10);
}

static void tc_unlock(void)
{
	__atomic_clear(&fake.tc_busy, __ATOMIC_RELEASE);
}

/**
 * tc_of - the tc state of a network device
 * @ifindex: the device
 *
 * Takes a free entry for a device that has none yet.
 *
 * Return: the tc state, or NULL when the device does not exist or no
 * entry is free.
 */
static struct fake_tc *tc_of(unsigned int ifindex)
{
	unsigned int i;

	if (!link_by_index(ifindex))
		return NULL;
	for (i = 0; i < FAKE_LINKS; i++)
		if (fake.tc[i].ifindex == ifindex)
			return &fake.tc[i];
	for (i = 0; i < FAKE_LINKS; i++) {
		if (!fake.tc[i].ifindex) {
			fake.tc[i].ifindex = ifindex;
			return &fake.tc[i];
		}
	}
	return NULL;
}

/**
 * pon_error - the text of the last error of the pon client
 * @pon: the client, unused
 *
 * Return: a fixed text.
 */
const char *pon_error(const struct pon *pon)
{
	return "refused";
}

/**
 * pon_nl_error - the text of the last error of a netlink client
 * @nl: the client
 *
 * Return: the text of the error that the fake stored in @nl.
 */
const char *pon_nl_error(const struct pon_nl *nl)
{
	return strerror(-nl->err);
}

/**
 * regid_changed - whether a dev-set carries another registration id
 * @cfg: the request
 *
 * The kernel compares the ids zero padded to PON_REGID_MAX bytes.
 *
 * Return: true when the id of @cfg differs from the one held.
 */
static bool regid_changed(const struct pon_dev_config *cfg)
{
	uint8_t want[PON_REGID_MAX] = { 0 };
	uint8_t held[PON_REGID_MAX] = { 0 };

	memcpy(want, cfg->registration_id, cfg->registration_id_len);
	memcpy(held, fake.regid, fake.regid_len);
	return memcmp(want, held, sizeof(want)) != 0;
}

static void link_stop_notify(void)
{
	unsigned int i;

	for (i = 0; i < fake.n_stop_ploam; i++) {
		fake_ntf_add(PON_CMD_PLOAM_NTF, fake.stop_ploam[i]);
		if (fake.devs[0].has & PON_DEV_F_OMCC_READY)
			fake_ntf_add(PON_CMD_EVENT_NTF,
				     PON_EVENT_TYPE_OMCC_DOWN);
	}
}

/**
 * pon_dev_set - take a dev-set as the kernel does
 * @pon: the client
 * @cfg: the request
 *
 * A request with reboot-ack alone takes the pending Reboot_ONU request away
 * and counts in fake.reboot_acks only.
 * Refuses disabled on an enabled link and disabled 0, as the kernel does.
 * On an enabled link it also refuses a serial number or a mode that differs
 * from the one in use. Logs the device id of what it took.
 *
 * Return: 0, -EBUSY or -EINVAL.
 */
int pon_dev_set(struct pon *pon, const struct pon_dev_config *cfg)
{
	int err = injected(FAKE_OP_DEV_SET);

	if (err)
		return err;
	if (cfg->has == PON_DEV_F_REBOOT_ACK) {
		fake.devs[0].has &= ~PON_DEV_F_REBOOT_PENDING;
		fake.reboot_acks++;
		return 0;
	}
	if ((cfg->has & PON_DEV_F_DISABLED) && fake.link_enabled) {
		fake.refusals++;
		return -EBUSY;
	}
	if ((cfg->has & PON_DEV_F_DISABLED) && !cfg->disabled) {
		fake.refusals++;
		return -EINVAL;
	}
	if ((cfg->has & PON_DEV_F_SERIAL) && fake.link_enabled &&
	    (!fake.serial_set ||
	     memcmp(cfg->serial, fake.serial, PON_SERIAL_LEN))) {
		fake.refusals++;
		return -EBUSY;
	}
	if ((cfg->has & PON_DEV_F_MODE) && fake.link_enabled &&
	    cfg->mode != fake.mode) {
		fake.refusals++;
		return -EBUSY;
	}
	if ((cfg->has & PON_DEV_F_REGISTRATION_ID) && fake.link_enabled &&
	    regid_changed(cfg)) {
		fake.refusals++;
		return -EBUSY;
	}
	log_add("dev-set %u", cfg->dev_id);
	fake.dev_set = *cfg;
	fake.n_dev_set++;
	if (cfg->has & PON_DEV_F_SERIAL) {
		memcpy(fake.serial, cfg->serial, PON_SERIAL_LEN);
		fake.serial_set = true;
	}
	if (cfg->has & PON_DEV_F_MODE)
		fake.mode = cfg->mode;
	if (cfg->has & PON_DEV_F_REGISTRATION_ID) {
		memcpy(fake.regid, cfg->registration_id,
		       cfg->registration_id_len);
		fake.regid_len = cfg->registration_id_len;
	}
	if ((cfg->has & PON_DEV_F_ENABLE) && fake.link_enabled && !cfg->enable)
		link_stop_notify();
	if (cfg->has & PON_DEV_F_ENABLE)
		fake.link_enabled = cfg->enable;
	return 0;
}

/**
 * pon_dev_msk_set - take a master session key
 * @pon: the client, unused
 * @dev_id: the device
 * @msk: the PON_KEY_LEN bytes
 *
 * Return: @fake.keys_err.
 */
int pon_dev_msk_set(struct pon *pon, uint32_t dev_id, const uint8_t *msk)
{
	if (fake.keys_err)
		return fake.keys_err;
	log_add("msk-set %u", dev_id);
	memcpy(fake.msk, msk, PON_KEY_LEN);
	return 0;
}

/**
 * pon_bcast_key_set - take a broadcast key
 * @pon: the client, unused
 * @dev_id: the device
 * @index: the key index
 * @key: the PON_KEY_LEN bytes, unused
 *
 * Return: @fake.keys_err.
 */
int pon_bcast_key_set(struct pon *pon, uint32_t dev_id, uint32_t index,
		      const uint8_t *key)
{
	if (fake.keys_err)
		return fake.keys_err;
	log_add("bcast-key-set %u %u", dev_id, index);
	return 0;
}

/**
 * pon_bcast_key_del - clear a broadcast key
 * @pon: the client, unused
 * @dev_id: the device
 * @index: the key index
 *
 * Return: @fake.keys_err.
 */
int pon_bcast_key_del(struct pon *pon, uint32_t dev_id, uint32_t index)
{
	if (fake.keys_err)
		return fake.keys_err;
	log_add("bcast-key-del %u %u", dev_id, index);
	return 0;
}

/**
 * pon_fec_get - the FEC counters a test set
 * @pon: the client, unused
 * @dev_id: the device
 * @out: the counters
 *
 * Return: 0, or fake.fec_err while a test sets it.
 */
int pon_fec_get(struct pon *pon, uint32_t dev_id, struct pon_fec_stats *out)
{
	fake.n_fec_get++;
	if (fake.fec_err)
		return fake.fec_err;
	*out = fake.fec;
	out->dev_id = dev_id;
	return 0;
}

/**
 * pon_omci_stats_get - the counters of the OMCI channel a test set
 * @pon: the client, unused
 * @dev_id: the device
 * @out: the counters
 *
 * Return: 0, or fake.omci_stats_err while a test sets it.
 */
int pon_omci_stats_get(struct pon *pon, uint32_t dev_id,
		       struct pon_omci_stats *out)
{
	if (fake.omci_stats_err)
		return fake.omci_stats_err;
	*out = fake.omci_stats;
	out->dev_id = dev_id;
	return 0;
}

/**
 * optics_read - the diagnostics of the optical module a test set
 * @name: the module, unused
 * @out: the diagnostics, marked valid
 *
 * Return: 0, or fake.optics_err while a test sets it.
 */
int optics_read(const char *name, struct optics *out)
{
	fake.n_optics_read++;
	if (fake.optics_err)
		return fake.optics_err;
	*out = fake.optics;
	out->valid = true;
	return 0;
}

/**
 * fake_tc_stat_set - set a counter of the TC layer
 * @key: the counter, FAKE_TC_KEY() of its group and its attribute
 * @value: its value
 */
void fake_tc_stat_set(unsigned int key, uint64_t value)
{
	struct pon_tc_group *group = &fake.tc_stats.group[key / FAKE_TC_STRIDE];
	unsigned int counter = key % FAKE_TC_STRIDE;

	group->counter[counter] = value;
	group->has |= 1ull << counter;
}

/**
 * fake_tc_stat_drop - take a counter of the TC layer out of the reply
 * @key: the counter, FAKE_TC_KEY() of its group and its attribute
 */
void fake_tc_stat_drop(unsigned int key)
{
	struct pon_tc_group *group = &fake.tc_stats.group[key / FAKE_TC_STRIDE];
	unsigned int counter = key % FAKE_TC_STRIDE;

	group->counter[counter] = 0;
	group->has &= ~(1ull << counter);
}

/**
 * fake_tc_stat_get - the value a test set for a counter of the TC layer
 * @key: the counter, FAKE_TC_KEY() of its group and its attribute
 *
 * Return: the value, 0 for a counter the reply leaves out.
 */
uint64_t fake_tc_stat_get(unsigned int key)
{
	return fake.tc_stats.group[key / FAKE_TC_STRIDE]
		.counter[key % FAKE_TC_STRIDE];
}

/**
 * fake_tc_stat_has - whether the reply carries a counter of the TC layer
 * @key: the counter, FAKE_TC_KEY() of its group and its attribute
 *
 * Return: true when a test set the counter and did not drop it.
 */
bool fake_tc_stat_has(unsigned int key)
{
	return pon_tc_stats_has(&fake.tc_stats, key / FAKE_TC_STRIDE,
				key % FAKE_TC_STRIDE);
}

/**
 * pon_tc_stats_get - the counters of the TC layer a test set
 * @pon: the client, unused
 * @dev_id: the device
 * @groups: the groups to read, PON_TC_GROUPS_ALL for all of them
 * @out: the counters, zeroed on failure
 *
 * Only the groups in @groups are copied, as the kernel sends only those.
 *
 * Return: 0, or fake.tc_stats_err while a test sets it.
 */
int pon_tc_stats_get(struct pon *pon, uint32_t dev_id, uint32_t groups,
		     struct pon_tc_stats *out)
{
	unsigned int group;

	fake.n_tc_stats_get++;
	fake.tc_stats_groups = groups;
	memset(out, 0, sizeof(*out));
	if (fake.tc_stats_err)
		return fake.tc_stats_err;
	for (group = 0; group < PON_TC_GROUPS; group++)
		if (groups == PON_TC_GROUPS_ALL || groups & (1u << group))
			out->group[group] = fake.tc_stats.group[group];
	out->dev_id = dev_id;
	return 0;
}

/**
 * pon_stats_get - the counters of the one GEM port a test set
 * @pon: the pon client, unused
 * @dev_id: the PON device
 * @gem_id: the GEM port
 * @out: the counters
 *
 * Return: 0, or -ENOENT for another GEM port or before a test set one.
 */
int pon_stats_get(struct pon *pon, uint32_t dev_id, uint32_t gem_id,
		  struct pon_gem_stats *out)
{
	if (!fake.gem_stats_set || gem_id != fake.gem_stats.gem_id)
		return -ENOENT;
	*out = fake.gem_stats;
	out->dev_id = dev_id;
	return 0;
}

/**
 * fake_eth_stats_start - let the ethtool statistics answer, none of them set
 */
void fake_eth_stats_start(void)
{
	unsigned int i;

	memset(&fake.eth_stats, 0, sizeof(fake.eth_stats));
	for (i = 0; i < OA_MAC_STATS; i++)
		fake.eth_stats.mac[i] = OA_STAT_UNSET;
	for (i = 0; i < OA_RMON_STATS; i++)
		fake.eth_stats.rmon[i] = OA_STAT_UNSET;
	fake.eth_stats_set = true;
}

/**
 * oa_ethtool_stats_get - the ethtool statistics a test set
 * @ethtool: the ethtool client, unused
 * @dev: the device, unused
 * @out: the statistics
 *
 * Return: 0, or -EOPNOTSUPP before fake_eth_stats_start().
 */
int oa_ethtool_stats_get(struct oa_ethtool *ethtool, const char *dev,
			 struct oa_eth_stats *out)
{
	if (!fake.eth_stats_set)
		return -EOPNOTSUPP;
	*out = fake.eth_stats;
	return 0;
}

/**
 * pon_tcont_dump - report the T-CONTs that are set
 * @pon: the client
 * @dev_id: the device
 * @cb: called for each T-CONT
 * @arg: passed to @cb
 *
 * Return: 0, or a planted failure.
 */
int pon_tcont_dump(struct pon *pon, uint32_t dev_id, pon_tcont_cb cb,
		   void *arg)
{
	unsigned int i;
	int err = injected(FAKE_OP_TCONT_DUMP);

	if (err)
		return err;
	for (i = 0; i < FAKE_TCONTS; i++) {
		struct pon_tcont tcont = {
			.dev_id = dev_id,
			.index = i,
			.alloc_id = fake.tcont_alloc[i],
			.alloc_id_set = true,
		};

		if (fake.tcont_set[i])
			cb(arg, &tcont);
	}
	return 0;
}

static struct pon_gem gem_report(uint32_t dev_id, const struct fake_gem *entry)
{
	return (struct pon_gem){
		.dev_id = dev_id,
		.id = entry->id,
		.dir = entry->dir,
		.tcont_index = entry->tcont_index,
		.key_ring = entry->key_ring,
		.queue = entry->queue,
		.no_offload = entry->no_offload,
		.push_set = entry->push_set,
		.push_tpid = entry->push_tpid,
		.push_vid = entry->push_vid,
		.push_pbit = entry->push_pbit,
		.flow_vid = entry->flow_vid,
		.encrypted = fake.gem_encrypted_set ? fake.gem_encrypted : -1,
	};
}

/**
 * pon_gem_get - report one GEM port
 * @pon: the client
 * @dev_id: the device
 * @id: the GEM port
 * @out: the port, written when it is there
 *
 * Return: 0, or -ENOENT without such a port.
 */
int pon_gem_get(struct pon *pon, uint32_t dev_id, uint32_t id,
		struct pon_gem *out)
{
	unsigned int i;

	for (i = 0; i < fake.n_gems; i++) {
		if (fake.gems[i].id != id)
			continue;
		*out = gem_report(dev_id, &fake.gems[i]);
		return 0;
	}
	return -ENOENT;
}

/**
 * pon_gem_dump - report the GEM ports
 * @pon: the client
 * @dev_id: the device
 * @cb: called for each GEM port
 * @arg: passed to @cb
 *
 * Return: 0, or a planted failure.
 */
int pon_gem_dump(struct pon *pon, uint32_t dev_id, pon_gem_cb cb, void *arg)
{
	unsigned int i;
	int err = injected(FAKE_OP_GEM_DUMP);

	if (err)
		return err;
	for (i = 0; i < fake.n_gems; i++) {
		struct pon_gem gem = gem_report(dev_id, &fake.gems[i]);

		cb(arg, &gem);
	}
	return 0;
}

/**
 * pon_gem_map_dump - report the mapper rules
 * @pon: the client
 * @dev_id: the device
 * @cb: called for each rule
 * @arg: passed to @cb
 *
 * Return: 0, or a planted failure.
 */
int pon_gem_map_dump(struct pon *pon, uint32_t dev_id, pon_gem_map_cb cb,
		     void *arg)
{
	unsigned int i;
	int err = injected(FAKE_OP_MAP_DUMP);

	if (err)
		return err;
	for (i = 0; i < fake.n_maps; i++) {
		struct pon_gem_map map = fake.maps[i];

		map.dev_id = dev_id;
		cb(arg, &map);
	}
	return 0;
}

/**
 * alloc_taken - whether another T-CONT holds an alloc-id
 * @index: the T-CONT that asks for @alloc_id
 * @alloc_id: the alloc-id
 *
 * Return: true while a T-CONT other than @index holds @alloc_id, as
 * pon_tcont_alloc_taken() of the kernel answers.
 */
static bool alloc_taken(uint32_t index, uint32_t alloc_id)
{
	unsigned int i;

	for (i = 0; i < FAKE_TCONTS; i++) {
		if (i != index && fake.tcont_set[i] &&
		    fake.tcont_alloc[i] == alloc_id)
			return true;
	}
	return false;
}

/**
 * tcont_in_use - whether a GEM port names a T-CONT
 * @index: the T-CONT
 *
 * Return: true while a GEM port holds @index, as pon_tcont_in_use() of the
 * kernel answers.
 */
static bool tcont_in_use(uint32_t index)
{
	unsigned int i;

	for (i = 0; i < fake.n_gems; i++) {
		if (fake.gems[i].tcont_index == (int)index)
			return true;
	}
	return false;
}

/**
 * pon_tcont_set - set a T-CONT as pon_nl_tcont_set_doit() does
 * @pon: the client
 * @dev_id: the device
 * @index: the T-CONT
 * @alloc_id: its alloc-id
 *
 * Return: 0, -EINVAL for an index out of the table, -EEXIST while another
 * T-CONT holds @alloc_id, or a planted failure.
 */
int pon_tcont_set(struct pon *pon, uint32_t dev_id, uint32_t index,
		  uint32_t alloc_id)
{
	int err;

	if (index >= FAKE_TCONTS)
		return -EINVAL;
	err = injected(FAKE_OP_TCONT_SET);
	if (err)
		return err;
	if (alloc_taken(index, alloc_id)) {
		fake.refusals++;
		return -EEXIST;
	}
	log_add("tcont-set %u", index);
	fake.tcont_set[index] = true;
	fake.tcont_alloc[index] = alloc_id;
	return 0;
}

/**
 * pon_tcont_del - delete a T-CONT as pon_nl_tcont_del_doit() does
 * @pon: the client
 * @dev_id: the device
 * @index: the T-CONT
 *
 * Return: 0, -ENOENT when the T-CONT is not set, -EBUSY while a GEM port
 * names it, or a planted failure.
 */
int pon_tcont_del(struct pon *pon, uint32_t dev_id, uint32_t index)
{
	int err;

	if (index >= FAKE_TCONTS || !fake.tcont_set[index])
		return -ENOENT;
	err = injected(FAKE_OP_TCONT_DEL);
	if (err)
		return err;
	if (tcont_in_use(index)) {
		fake.refusals++;
		return -EBUSY;
	}
	log_add("tcont-del %u", index);
	fake.tcont_set[index] = false;
	return 0;
}

/**
 * gem_same - whether a GEM port has the attributes of a request
 * @existing: the GEM port
 * @requested: the request
 *
 * Return: true when every member pon_gem_cfg_same() of the kernel compares
 * is equal.
 */
static bool gem_same(const struct fake_gem *existing,
		     const struct pon_gem *requested)
{
	int tcont_index = requested->tcont_index < 0 ? -1 :
			  requested->tcont_index;
	uint32_t key_ring = requested->key_ring < 0 ? 0 : requested->key_ring;
	int queue = requested->queue < 0 ? 0 : requested->queue;

	return existing->dir == requested->dir &&
	       existing->tcont_index == tcont_index &&
	       existing->key_ring == key_ring && existing->queue == queue &&
	       existing->no_offload == (requested->no_offload > 0) &&
	       existing->push_set == requested->push_set &&
	       existing->push_tpid == requested->push_tpid &&
	       existing->push_vid == requested->push_vid &&
	       existing->push_pbit == requested->push_pbit &&
	       existing->flow_vid == requested->flow_vid;
}

/**
 * tcont_missing - whether a GEM port names a T-CONT that is not set
 * @index: the T-CONT index of the request, negative for none
 *
 * Return: true when the kernel answers "no such T-CONT".
 */
static bool tcont_missing(int index)
{
	return index >= 0 && (index >= FAKE_TCONTS || !fake.tcont_set[index]);
}

/**
 * pon_gem_new - create a GEM port as pon_nl_gem_new_doit() does
 * @pon: the client
 * @gem: the request
 *
 * Return: 0, also for a GEM port that exists with the same attributes;
 * -EINVAL for an upstream or bidirectional port without a T-CONT or a
 * downstream port with one; -EEXIST for one that exists with others;
 * -ENOENT when the T-CONT it names is not set; -ENOSPC when the table is
 * full; or a planted failure.
 */
int pon_gem_new(struct pon *pon, const struct pon_gem *gem)
{
	struct fake_gem *entry;
	unsigned int i;
	int err;

	err = injected(FAKE_OP_GEM_NEW);
	if (err)
		return err;
	if ((gem->dir == PON_GEM_DIR_DOWNSTREAM) != (gem->tcont_index < 0)) {
		fake.refusals++;
		return -EINVAL;
	}
	if (tcont_missing(gem->tcont_index)) {
		fake.refusals++;
		return -ENOENT;
	}
	for (i = 0; i < fake.n_gems; i++) {
		if (fake.gems[i].id != gem->id)
			continue;
		if (gem_same(&fake.gems[i], gem))
			return 0;
		fake.refusals++;
		return -EEXIST;
	}
	if (fake.n_gems >= FAKE_GEMS)
		return -ENOSPC;
	log_add("gem-new %u", gem->id);
	entry = &fake.gems[fake.n_gems++];
	entry->id = gem->id;
	entry->dir = gem->dir;
	entry->tcont_index = gem->tcont_index < 0 ? -1 : gem->tcont_index;
	entry->key_ring = gem->key_ring < 0 ? 0 : gem->key_ring;
	entry->queue = gem->queue < 0 ? 0 : gem->queue;
	entry->no_offload = gem->no_offload > 0;
	entry->push_set = gem->push_set;
	entry->push_tpid = gem->push_tpid;
	entry->push_vid = gem->push_vid;
	entry->push_pbit = gem->push_pbit;
	entry->flow_vid = gem->flow_vid;
	return 0;
}

/**
 * pon_gem_del - delete a GEM port as pon_nl_gem_del_doit() does
 * @pon: the client
 * @dev_id: the device
 * @id: the GEM port
 *
 * Return: 0, -EBUSY while a GEM network device is attached, -ENOENT when
 * the GEM port does not exist, or a planted failure.
 */
int pon_gem_del(struct pon *pon, uint32_t dev_id, uint32_t id)
{
	unsigned int i;
	int err;

	err = injected(FAKE_OP_GEM_DEL);
	if (err)
		return err;
	for (i = 0; i < fake.n_links; i++) {
		if (!strcmp(fake.links[i].kind, "gem") &&
		    fake.links[i].gem_id == id) {
			fake.refusals++;
			return -EBUSY;
		}
	}
	for (i = 0; i < fake.n_gems; i++) {
		if (fake.gems[i].id != id)
			continue;
		log_add("gem-del %u", id);
		fake.gems[i] = fake.gems[--fake.n_gems];
		return 0;
	}
	return -ENOENT;
}

/**
 * mapper_missing - whether a rule names a mapper the kernel does not hold
 * @ifindex: the ifindex of the rule, 0 for the PON data interface
 *
 * Return: true when @ifindex is not 0 and names no gem-mapper network
 * device.
 */
static bool mapper_missing(uint32_t ifindex)
{
	struct oa_link *link;

	if (!ifindex)
		return false;
	link = link_by_index(ifindex);
	return !link || strcmp(link->kind, "gem-mapper");
}

/**
 * gem_map_drop - delete one rule as pon_nl_gem_map_del_doit() does
 * @entry: the rule the kernel holds for the mapper and P-bit
 * @map: the request
 *
 * Return: 0, or -ENOENT when @entry maps the P-bit to another GEM port.
 */
static int gem_map_drop(struct pon_gem_map *entry,
			const struct pon_gem_map *map)
{
	if (entry->gem_id != map->gem_id)
		return -ENOENT;
	log_add("map-del %u %u %u", map->gem_id, map->pbit, map->ifindex);
	*entry = fake.maps[--fake.n_maps];
	return 0;
}

/**
 * gem_map - add or delete a mapper rule as the kernel does
 * @set: true to add the rule, false to delete it
 * @map: the rule
 *
 * A rule is one P-bit of one mapper. Adding a rule that exists succeeds
 * without a change.
 *
 * Return: 0; -EINVAL for a P-bit above 7; -ENODEV when the mapper does not
 * exist; -EEXIST when the P-bit maps to another GEM port; -EBUSY when another
 * mapper holds a rule for the GEM port; -ENOENT when a rule to delete does not
 * exist; -ENOSPC when the table is full.
 */
static int gem_map(bool set, const struct pon_gem_map *map)
{
	unsigned int i;

	if (map->pbit > 7)
		return -EINVAL;
	if (mapper_missing(map->ifindex)) {
		fake.refusals++;
		return -ENODEV;
	}
	for (i = 0; i < fake.n_maps; i++) {
		struct pon_gem_map *entry = &fake.maps[i];

		if (entry->ifindex != map->ifindex || entry->pbit != map->pbit)
			continue;
		if (!set)
			return gem_map_drop(entry, map);
		if (entry->gem_id == map->gem_id)
			return 0;
		fake.refusals++;
		return -EEXIST;
	}
	if (!set)
		return -ENOENT;
	for (i = 0; i < fake.n_maps; i++) {
		if (fake.maps[i].gem_id != map->gem_id ||
		    fake.maps[i].ifindex == map->ifindex)
			continue;
		fake.refusals++;
		return -EBUSY;
	}
	if (fake.n_maps >= FAKE_MAPS)
		return -ENOSPC;
	log_add("map-set %u %u %u", map->gem_id, map->pbit, map->ifindex);
	fake.maps[fake.n_maps++] = *map;
	return 0;
}

/**
 * pon_gem_map_new - add a mapper rule
 * @pon: the client
 * @map: the rule
 *
 * Return: what gem_map() returns, or a planted failure.
 */
int pon_gem_map_new(struct pon *pon, const struct pon_gem_map *map)
{
	int err = injected(FAKE_OP_MAP_NEW);

	if (err)
		return err;
	return gem_map(true, map);
}

/**
 * pon_gem_map_del - delete a mapper rule
 * @pon: the client
 * @map: the rule
 *
 * Return: what gem_map() returns.
 */
int pon_gem_map_del(struct pon *pon, const struct pon_gem_map *map)
{
	return gem_map(false, map);
}

/**
 * refuse - refuse a request of a netlink client
 * @nl: the client, which keeps @err
 * @err: the error
 *
 * Return: @err.
 */
static int refuse(struct pon_nl *nl, int err)
{
	nl->err = err;
	fake.refusals++;
	return err;
}

/**
 * oa_links_dump - report the network devices a caller keeps
 * @nl: the client
 * @keep: says whether the caller wants a device, or NULL
 * @priv: passed to @keep
 * @out: the devices, overwritten
 *
 * Return: 0, or a planted failure.
 */
int oa_links_dump(struct pon_nl *nl, oa_link_keep keep, void *priv,
		  struct oa_links *out)
{
	unsigned int i;
	int err;

	memset(out, 0, sizeof(*out));
	err = injected(FAKE_OP_LINKS_DUMP);
	if (err) {
		nl->err = err;
		return err;
	}
	for (i = 0; i < fake.n_links; i++) {
		if (keep && !keep(&fake.links[i], priv))
			continue;
		if (out->n >= OA_LINKS_MAX) {
			out->dropped++;
			continue;
		}
		out->l[out->n++] = fake.links[i];
	}
	return 0;
}

/**
 * pon_gem_link_add - create a GEM network device as the kernel does
 * @nl: the client
 * @name: the device name
 * @lower: the ifindex of the PON data interface
 * @gem_id: the GEM port
 * @mac: the hardware address, or NULL
 *
 * Return: 0; -ENODEV without the GEM port or the lower device; -EEXIST
 * for a name in use; -EBUSY when the GEM port has a network device
 * already; -ENOSPC when the table is full; or a planted failure.
 */
int pon_gem_link_add(struct pon_nl *nl, const char *name, unsigned int lower,
		     uint32_t gem_id, const uint8_t *mac)
{
	struct oa_link *entry;
	unsigned int i;
	bool found = false;
	int err;

	err = injected(FAKE_OP_LINK_ADD);
	if (err) {
		nl->err = err;
		return err;
	}
	for (i = 0; i < fake.n_gems; i++)
		found |= fake.gems[i].id == gem_id;
	if (!found || !link_by_index(lower))
		return refuse(nl, -ENODEV);
	for (i = 0; i < fake.n_links; i++) {
		if (!strcmp(fake.links[i].name, name))
			return refuse(nl, -EEXIST);
		if (!strcmp(fake.links[i].kind, "gem") &&
		    fake.links[i].gem_id == gem_id)
			return refuse(nl, -EBUSY);
	}
	entry = link_by_index(fake_link_add(name, "gem"));
	if (!entry)
		return refuse(nl, -ENOSPC);
	entry->gem_id = gem_id;
	if (mac) {
		memcpy(entry->addr, mac, sizeof(entry->addr));
		entry->addr_set = true;
	}
	log_add("gem-link-add %s", name);
	return 0;
}

/**
 * pon_mapper_link_add - create a gem-mapper network device as the kernel does
 * @nl: the client
 * @name: the device name
 * @lower: the ifindex of the PON data interface
 * @mac: the hardware address, or NULL
 *
 * The device starts with an empty mapper.
 *
 * Return: 0; -ENODEV without the lower device; -EEXIST for a name in use;
 * -ENOSPC when the table is full; or a planted failure.
 */
int pon_mapper_link_add(struct pon_nl *nl, const char *name,
			unsigned int lower, const uint8_t *mac)
{
	struct oa_link *entry;
	int err;

	err = injected(FAKE_OP_LINK_ADD);
	if (err) {
		nl->err = err;
		return err;
	}
	if (!link_by_index(lower))
		return refuse(nl, -ENODEV);
	if (link_by_name(name))
		return refuse(nl, -EEXIST);
	entry = link_by_index(fake_link_add(name, "gem-mapper"));
	if (!entry)
		return refuse(nl, -ENOSPC);
	if (mac) {
		memcpy(entry->addr, mac, sizeof(entry->addr));
		entry->addr_set = true;
	}
	log_add("mapper-link-add %s", name);
	return 0;
}

/**
 * pon_gem_link_del - delete a network device as the kernel does
 * @nl: the client
 * @ifindex: the device
 *
 * Detaches the ports of the device and drops its tc state and the rules
 * of its mapper.
 *
 * Return: 0, or -ENODEV when no device has @ifindex.
 */
int pon_gem_link_del(struct pon_nl *nl, unsigned int ifindex)
{
	struct oa_link *entry = link_by_index(ifindex);
	unsigned int i = 0;

	if (!entry)
		return refuse(nl, -ENODEV);
	log_add("link-del %s", entry->name);
	while (i < fake.n_maps) {
		if (fake.maps[i].ifindex == ifindex)
			fake.maps[i] = fake.maps[--fake.n_maps];
		else
			i++;
	}
	for (i = 0; i < fake.n_links; i++) {
		if (fake.links[i].master == ifindex) {
			fake.links[i].master = 0;
			fake.links[i].brport_set = false;
		}
	}
	for (i = 0; i < FAKE_LINKS; i++)
		if (fake.tc[i].ifindex == ifindex)
			memset(&fake.tc[i], 0, sizeof(fake.tc[i]));
	*entry = fake.links[--fake.n_links];
	return 0;
}

/**
 * filter_same - whether two filters are the same filter
 * @entry: the filter a device holds
 * @filter: the filter asked for
 *
 * Return: true when the direction, chain, priority and handle are equal.
 */
static bool filter_same(const struct oa_filter_seen *entry,
			const struct oa_filter_seen *filter)
{
	return entry->dir == filter->dir && entry->chain == filter->chain &&
	       entry->prio == filter->prio && entry->handle == filter->handle;
}

/**
 * fake_filter_add - install a filter as another user of tc would
 * @ifindex: the device, whose clsact is added with it
 * @filter: the filter
 *
 * Return: 0, or -ENOSPC when the device or its filters do not fit.
 */
int fake_filter_add(unsigned int ifindex, const struct oa_filter_seen *filter)
{
	struct fake_tc *tc = tc_of(ifindex);

	if (!tc || tc->n_filters >= OA_FILTER_SEEN_MAX)
		return -ENOSPC;
	tc->clsact = true;
	tc->filters[tc->n_filters++] = *filter;
	return 0;
}

/**
 * fake_filter_find - whether a device holds a filter
 * @ifindex: the device
 * @filter: the filter
 *
 * Return: true when the device holds it.
 */
bool fake_filter_find(unsigned int ifindex,
		      const struct oa_filter_seen *filter)
{
	struct fake_tc *tc = tc_of(ifindex);
	unsigned int i;

	for (i = 0; tc && i < tc->n_filters; i++) {
		if (filter_same(&tc->filters[i], filter))
			return true;
	}
	return false;
}

/**
 * fake_filter_count - the flower filters of a device
 * @ifindex: the device
 *
 * Return: how many flower filters it holds.
 */
unsigned int fake_filter_count(unsigned int ifindex)
{
	struct fake_tc *tc = tc_of(ifindex);
	unsigned int i, n = 0;

	for (i = 0; tc && i < tc->n_filters; i++)
		n += tc->filters[i].flower;
	return n;
}

/**
 * fake_clsact - whether a device has a clsact qdisc
 * @ifindex: the device
 *
 * Return: true when it has one.
 */
bool fake_clsact(unsigned int ifindex)
{
	struct fake_tc *tc = tc_of(ifindex);

	return tc && tc->clsact;
}

static int tc_observe(struct pon_nl *nl, unsigned int ifindex,
		      struct oa_tc_observed *observed)
{
	struct fake_tc *tc = tc_of(ifindex);
	unsigned int i;
	int err;

	memset(observed, 0, sizeof(*observed));
	err = injected(FAKE_OP_TC_OBSERVE);
	if (err) {
		nl->err = err;
		return err;
	}
	if (!tc)
		return 0;
	observed->mq_root = tc->mq_root;
	observed->clsact = tc->clsact;
	observed->n_filters = tc->n_filters;
	memcpy(observed->filters, tc->filters,
	       tc->n_filters * sizeof(tc->filters[0]));
	for (i = 0; i < tc->n_qdiscs; i++) {
		if (tc->qdiscs[i].tcont_index >= OA_QDISC_SEEN_MAX) {
			observed->qdiscs_dropped++;
			continue;
		}
		observed->qdiscs[observed->n_qdiscs] = tc->qdiscs[i];
		observed->qdiscs[observed->n_qdiscs++].offloaded =
			tc->qdiscs[i].ets && !fake.ets_refused;
	}
	return 0;
}

/**
 * oa_tc_observe - report the tc state of a device
 * @nl: the client
 * @ifindex: the device
 * @observed: the state, overwritten
 *
 * As the library does, a qdisc at a T-CONT index of OA_QDISC_SEEN_MAX or
 * above is counted in qdiscs_dropped, not reported. The hardware runs every
 * ets unless fake.ets_refused is set.
 *
 * Return: 0, or a planted failure.
 */
int oa_tc_observe(struct pon_nl *nl, unsigned int ifindex,
		  struct oa_tc_observed *observed)
{
	int err;

	tc_lock();
	err = tc_observe(nl, ifindex, observed);
	tc_unlock();
	return err;
}

/**
 * oa_tc_mq_root - make mq the root qdisc of a device
 * @nl: the client
 * @ifindex: the device
 *
 * Return: 0, or -ENODEV when the device does not exist.
 */
int oa_tc_mq_root(struct pon_nl *nl, unsigned int ifindex)
{
	struct fake_tc *tc = tc_of(ifindex);

	if (!tc)
		return refuse(nl, -ENODEV);
	log_add("mq %u", ifindex);
	tc->mq_root = true;
	return 0;
}

/**
 * oa_tc_clsact - add a clsact qdisc to a device
 * @nl: the client
 * @ifindex: the device
 *
 * Return: 0, or -ENODEV when the device does not exist.
 */
int oa_tc_clsact(struct pon_nl *nl, unsigned int ifindex)
{
	struct fake_tc *tc = tc_of(ifindex);

	if (!tc)
		return refuse(nl, -ENODEV);
	log_add("clsact %u", ifindex);
	tc->clsact = true;
	return 0;
}

/**
 * oa_tc_clsact_del - delete the clsact qdisc of a device with its filters
 * @nl: the client
 * @ifindex: the device
 *
 * Return: 0, or -ENOENT when the device has no clsact qdisc.
 */
int oa_tc_clsact_del(struct pon_nl *nl, unsigned int ifindex)
{
	struct fake_tc *tc = tc_of(ifindex);

	if (!tc || !tc->clsact)
		return -ENOENT;
	log_add("clsact-del %u", ifindex);
	tc->clsact = false;
	tc->n_filters = 0;
	return 0;
}

/**
 * qdisc_of - the qdisc of a T-CONT below the mq root
 * @tc: the tc state of the device
 * @tcont_index: the T-CONT
 *
 * Takes a free entry for a T-CONT that has none yet.
 *
 * Return: the qdisc, or NULL when no entry is free.
 */
static struct oa_qdisc_seen *qdisc_of(struct fake_tc *tc, uint32_t tcont_index)
{
	unsigned int i;

	for (i = 0; i < tc->n_qdiscs; i++)
		if (tc->qdiscs[i].tcont_index == tcont_index)
			return &tc->qdiscs[i];
	if (tc->n_qdiscs >= FAKE_QDISCS)
		return NULL;
	tc->qdiscs[tc->n_qdiscs].tcont_index = tcont_index;
	return &tc->qdiscs[tc->n_qdiscs++];
}

/**
 * oa_tc_ets_replace - set the ets qdisc of a T-CONT
 * @nl: the client
 * @ifindex: the device
 * @ets: the bands of the qdisc
 *
 * Return: 0, or -ENODEV when the device or the qdisc does not fit.
 */
int oa_tc_ets_replace(struct pon_nl *nl, unsigned int ifindex,
		      const struct oa_ets *ets)
{
	struct fake_tc *tc = tc_of(ifindex);
	struct oa_qdisc_seen *qdisc;

	if (!tc)
		return refuse(nl, -ENODEV);
	qdisc = qdisc_of(tc, ets->tcont_index);
	if (!qdisc)
		return refuse(nl, -ENODEV);
	log_add("ets %u", ets->tcont_index);
	qdisc->ets = true;
	qdisc->nbands = OA_BANDS;
	qdisc->nstrict = ets->nstrict;
	memcpy(qdisc->quanta, ets->quanta, sizeof(qdisc->quanta));
	memcpy(qdisc->priomap, ets->priomap, sizeof(qdisc->priomap));
	return 0;
}

/**
 * oa_tc_fq_codel_replace - set the fq_codel qdisc of a T-CONT
 * @nl: the client
 * @ifindex: the device
 * @tcont_index: the T-CONT
 *
 * Return: 0, or -ENODEV when the device or the qdisc does not fit.
 */
int oa_tc_fq_codel_replace(struct pon_nl *nl, unsigned int ifindex,
			   uint32_t tcont_index)
{
	struct fake_tc *tc = tc_of(ifindex);
	struct oa_qdisc_seen *qdisc;

	if (!tc)
		return refuse(nl, -ENODEV);
	qdisc = qdisc_of(tc, tcont_index);
	if (!qdisc)
		return refuse(nl, -ENODEV);
	log_add("fq_codel %u", tcont_index);
	qdisc->ets = false;
	return 0;
}

/**
 * filter_cookie_set - give a filter of a device the cookie of a request
 * @entry: the filter the device holds
 * @filter: the request
 *
 * Return: 0.
 */
static int filter_cookie_set(struct oa_filter_seen *entry,
			     const struct oa_filter *filter)
{
	entry->cookie_len = filter->cookie_len;
	memcpy(entry->cookie, filter->cookie, sizeof(entry->cookie));
	return 0;
}

/**
 * fake_share - let the processes that a test forks change this fake
 *
 * Return: false when the memory is not there.
 */
bool fake_share(void)
{
	struct fake_kernel *copy = aligned_alloc(FAKE_PAGE, sizeof(*copy));

	if (!copy)
		return false;
	*copy = fake;
	if (mmap(&fake, sizeof(fake), PROT_READ | PROT_WRITE,
		 MAP_SHARED | MAP_FIXED | MAP_ANONYMOUS, -1, 0) != &fake) {
		free(copy);
		return false;
	}
	fake = *copy;
	free(copy);
	return true;
}

/**
 * if_nametoindex - the index of a network device of the fake
 * @name: the device
 *
 * Return: the index, or 0 without the device.
 */
unsigned int if_nametoindex(const char *name)
{
	unsigned int i;

	for (i = 0; i < fake.n_links; i++)
		if (!strcmp(fake.links[i].name, name))
			return fake.links[i].ifindex;
	return 0;
}

/**
 * fake_tap_fd - the other end of a socket for IGMP and MLD frames
 * @ifindex: the device
 * @dir: the direction
 *
 * A frame that the test sends there arrives at the socket.
 *
 * Return: the descriptor, or -1 without such a socket.
 */
int fake_tap_fd(unsigned int ifindex, uint8_t dir)
{
	unsigned int i;

	for (i = 0; i < FAKE_TAPS; i++)
		if (fake.tap[i].used && fake.tap[i].ifindex == ifindex &&
		    fake.tap[i].dir == dir)
			return fake.tap[i].fd;
	return -1;
}

/**
 * oa_membership_open - open a socket that a test feeds
 * @ifindex: the device
 * @dir: the direction
 *
 * Return: the socket, or a negative errno.
 */
int oa_membership_open(unsigned int ifindex, uint8_t dir)
{
	unsigned int i;
	int fds[2];

	for (i = 0; i < FAKE_TAPS; i++)
		if (!fake.tap[i].used || (fake.tap[i].ifindex == ifindex &&
					  fake.tap[i].dir == dir))
			break;
	if (i == FAKE_TAPS)
		return -EMFILE;
	if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, fds))
		return -errno;
	if (fake.tap[i].used)
		close(fake.tap[i].fd);
	fake.tap[i] = (struct fake_tap) { true, ifindex, dir, fds[1] };
	return fds[0];
}

/**
 * oa_membership_mac - the address of the device of a socket
 * @fd: the socket
 * @mac: the address, written
 *
 * Return: 0.
 */
int oa_membership_mac(int fd, uint8_t *mac)
{
	static const uint8_t addr[] = { 2, 0, 0, 0, 0, 1 };

	memcpy(mac, addr, sizeof(addr));
	return 0;
}

/**
 * oa_membership_recv - take a frame that a test sent
 * @fd: the socket
 * @frame: OA_PACKET_MAX bytes, written
 *
 * Return: the length, or a negative errno.
 */
int oa_membership_recv(int fd, uint8_t *frame)
{
	ssize_t len = recv(fd, frame, OA_PACKET_MAX, 0);

	return len < 0 ? -errno : len;
}

/**
 * oa_membership_send - give a frame to the test
 * @fd: the socket
 * @frame: the frame
 * @len: its length
 *
 * Return: 0, or a negative errno.
 */
int oa_membership_send(int fd, const uint8_t *frame, size_t len)
{
	return send(fd, frame, len, MSG_NOSIGNAL) < 0 ? -errno : 0;
}

static int filter_replace(struct pon_nl *nl, unsigned int ifindex,
			  const struct oa_filter *filter)
{
	struct fake_tc *tc = tc_of(ifindex);
	int err = injected(FAKE_OP_FILTER_REPLACE);
	struct oa_filter_seen *entry;
	unsigned int i;

	if (err)
		return err;
	if (!tc || !tc->clsact)
		return refuse(nl, -ENODEV);
	for (i = 0; i < tc->n_filters; i++) {
		entry = &tc->filters[i];
		if (entry->dir == filter->dir &&
		    entry->chain == filter->chain &&
		    entry->prio == filter->prio &&
		    entry->handle == filter->handle)
			return filter_cookie_set(entry, filter);
	}
	if (tc->n_filters >= OA_FILTER_SEEN_MAX)
		return refuse(nl, -ENOSPC);
	log_add("filter-add %u", ifindex);
	entry = &tc->filters[tc->n_filters++];
	entry->dir = filter->dir;
	entry->chain = filter->chain;
	entry->prio = filter->prio;
	entry->handle = filter->handle;
	entry->flower = true;
	return filter_cookie_set(entry, filter);
}

/**
 * oa_tc_filter_replace - install a flower filter on the clsact of a device
 * @nl: the client
 * @ifindex: the device
 * @filter: the filter
 *
 * A filter with the same direction, chain, priority and handle stays and
 * takes the cookie of @filter.
 *
 * Return: 0, the injected error, -ENODEV without a clsact qdisc, or -ENOSPC
 * when the filters do not fit.
 */
int oa_tc_filter_replace(struct pon_nl *nl, unsigned int ifindex,
			 const struct oa_filter *filter)
{
	int err;

	while (filter->chain == TC_CHAIN_JOIN && fake.join_hangs)
		usleep(1000);
	if (filter->chain == TC_CHAIN_JOIN && fake.join_exits) {
		fake.join_exits--;
		_exit(1);
	}
	tc_lock();
	err = filter_replace(nl, ifindex, filter);
	tc_unlock();
	return err;
}

static int filter_del(struct pon_nl *nl, unsigned int ifindex,
		      const struct oa_filter_seen *filter)
{
	struct fake_tc *tc = tc_of(ifindex);
	int err = injected(FAKE_OP_FILTER_DEL);
	unsigned int i;

	if (err)
		return err;
	if (!tc)
		return refuse(nl, -ENODEV);
	for (i = 0; i < tc->n_filters; i++) {
		if (!filter_same(&tc->filters[i], filter))
			continue;
		log_add("filter-del %u", ifindex);
		tc->filters[i] = tc->filters[--tc->n_filters];
		return 0;
	}
	return -ENOENT;
}

/**
 * oa_tc_filter_del - delete a filter of a device
 * @nl: the client
 * @ifindex: the device
 * @filter: the filter
 *
 * Return: 0, the injected error, -ENODEV when the device does not exist, or
 * -ENOENT when it does not hold the filter.
 */
int oa_tc_filter_del(struct pon_nl *nl, unsigned int ifindex,
		     const struct oa_filter_seen *filter)
{
	int err;

	tc_lock();
	err = filter_del(nl, ifindex, filter);
	tc_unlock();
	return err;
}

/**
 * oa_ethtool_error - the text of the last error of the ethtool client
 * @ethtool: the client, unused
 *
 * Return: a fixed text.
 */
const char *oa_ethtool_error(const struct oa_ethtool *ethtool)
{
	return "refused";
}

/**
 * oa_ethtool_link_get - the link modes of a device
 * @ethtool: the client, unused
 * @dev: the device, unused
 * @out: the link modes: autonegotiation on, the first eight modes
 *	 supported and advertised
 *
 * Return: 0.
 */
int oa_ethtool_link_get(struct oa_ethtool *ethtool, const char *dev,
			struct oa_link_modes *out)
{
	memset(out, 0, sizeof(*out));
	out->autoneg = true;
	out->n_bits = 32;
	out->supported[0] = 0xff;
	out->advertising[0] = 0xff;
	return 0;
}

/**
 * oa_ethtool_link_set - take a change of the link modes
 * @ethtool: the client, unused
 * @dev: the device, unused
 * @want: the wanted modes, unused
 * @cur: the current modes, unused
 *
 * Return: 0.
 */
int oa_ethtool_link_set(struct oa_ethtool *ethtool, const char *dev,
			const struct oa_link_want *want,
			const struct oa_link_modes *cur)
{
	return 0;
}

/**
 * fake_dev_add - add a PON device the dumps report
 * @dev_id: the device id
 * @ploam: its activation state
 *
 * Return: the device, for the test to fill further, or NULL when the
 * table is full.
 */
struct pon_dev_info *fake_dev_add(uint32_t dev_id, uint32_t ploam)
{
	struct pon_dev_info *dev;

	if (fake.n_devs >= FAKE_DEVS)
		return NULL;
	dev = &fake.devs[fake.n_devs++];
	memset(dev, 0, sizeof(*dev));
	dev->dev_id = dev_id;
	dev->ploam = ploam;
	dev->mode = PON_MODE_XGS_PON;
	dev->max_tconts = FAKE_TCONTS;
	dev->max_gems = FAKE_GEMS;
	dev->has = PON_DEV_F_MODE | PON_DEV_F_MAX_TCONTS | PON_DEV_F_MAX_GEMS |
		   PON_DEV_F_PLOAM;
	return dev;
}

/**
 * fake_omci_rx_add - queue a PDU the OLT sent on the OMCI channel
 * @pdu: the message
 * @len: its length, at most PON_OMCI_PDU_MAX
 */
void fake_omci_rx_add(const uint8_t *pdu, size_t len)
{
	struct fake_omci_pdu *slot;

	if (fake.n_omci_rx >= FAKE_OMCI_RX || len > PON_OMCI_PDU_MAX)
		return;
	slot = &fake.omci_rx[(fake.omci_rx_head + fake.n_omci_rx) %
			     FAKE_OMCI_RX];
	memcpy(slot->data, pdu, len);
	slot->len = len;
	fake.n_omci_rx++;
}

/**
 * if_indextoname - the name of a device of the fake kernel
 * @ifindex: the device index
 * @ifname: the name, IF_NAMESIZE bytes
 *
 * Return: @ifname, or NULL when no device has @ifindex.
 */
char *if_indextoname(unsigned int ifindex, char ifname[IF_NAMESIZE])
{
	struct oa_link *entry = link_by_index(ifindex);

	if (!entry) {
		errno = ENXIO;
		return NULL;
	}
	snprintf(ifname, IF_NAMESIZE, "%s", entry->name);
	return ifname;
}

/**
 * nl_geterror - the text of a libnl error
 * @error: the error
 *
 * Return: a fixed text.
 */
const char *nl_geterror(int error)
{
	return "lost";
}

/**
 * pon_open - connect a client to the fake pon family
 * @pon: the client
 * @ops: the callbacks a test calls through fake.pon
 * @priv: the caller's context
 *
 * Return: 0.
 */
int pon_open(struct pon *pon, const struct pon_notify_ops *ops, void *priv)
{
	memset(pon, 0, sizeof(*pon));
	pon->ops = ops;
	pon->priv = priv;
	fake.pon = pon;
	return 0;
}

/**
 * pon_dev_offload_block_set - set or end the offload block
 * @pon: the client
 * @dev_id: the device
 * @on: true to set the block
 *
 * Return: 0, or a planted failure.
 */
int pon_dev_offload_block_set(struct pon *pon, uint32_t dev_id, bool on)
{
	int err = injected(FAKE_OP_OFFLOAD_BLOCK);

	if (err)
		return err;
	log_add("offload-block %u %u", dev_id, on);
	fake.offload_blocked = on;
	return 0;
}

/**
 * pon_close - disconnect the client
 * @pon: the client
 */
void pon_close(struct pon *pon)
{
	if (fake.pon == pon)
		fake.pon = NULL;
	fake.offload_blocked = false;
}

/**
 * pon_event_fd - the descriptor of the notifications
 * @pon: the client
 *
 * Return: a descriptor nobody reads.
 */
int pon_event_fd(const struct pon *pon)
{
	return -1;
}

/**
 * fake_ntf_add - change the state of the first device and notify it
 * @cmd: PON_CMD_PLOAM_NTF, PON_CMD_EVENT_NTF or PON_CMD_DEV_DEL_NTF
 * @value: the activation state or the event type, unused for the removal
 *
 * The notification waits for pon_event_process().
 */
void fake_ntf_add(uint8_t cmd, uint32_t value)
{
	struct pon_dev_info *dev = &fake.devs[0];

	if (fake.n_ntfs >= FAKE_NTFS)
		return;
	fake.ntfs[fake.n_ntfs++] = (struct fake_ntf){ cmd, value };
	if (cmd == PON_CMD_DEV_DEL_NTF)
		fake.n_devs = 0;
	else if (cmd == PON_CMD_PLOAM_NTF)
		dev->ploam = value;
	else if (value == PON_EVENT_TYPE_OMCC_UP)
		dev->has |= PON_DEV_F_OMCC_READY;
	else if (value == PON_EVENT_TYPE_OMCC_DOWN)
		dev->has &= ~PON_DEV_F_OMCC_READY;
}

static void ntf_deliver(struct pon *pon, const struct fake_ntf *ntf)
{
	struct pon_dev_info dev = {
		.dev_id = fake.devs[0].dev_id,
		.has = PON_DEV_F_PLOAM,
		.ploam = ntf->value,
	};
	struct pon_event ev = {
		.dev_id = fake.devs[0].dev_id,
		.type = ntf->value,
	};

	if (ntf->cmd == PON_CMD_DEV_DEL_NTF)
		pon->ops->dev(pon, ntf->cmd, &dev);
	else if (ntf->cmd == PON_CMD_PLOAM_NTF)
		pon->ops->ploam(pon, &dev);
	else
		pon->ops->event(pon, &ev);
}

/**
 * pon_event_process - read the notifications, or fail as an overrun does
 * @pon: the client
 *
 * An overrun loses the notifications that wait.
 *
 * Return: 0, or fake.event_err once.
 */
int pon_event_process(struct pon *pon)
{
	struct fake_ntf ntfs[FAKE_NTFS];
	unsigned int count = fake.event_err ? 0 : fake.n_ntfs;
	int err = fake.event_err;
	unsigned int i;

	memcpy(ntfs, fake.ntfs, sizeof(ntfs));
	fake.event_err = 0;
	fake.n_ntfs = 0;
	for (i = 0; i < count; i++)
		ntf_deliver(pon, &ntfs[i]);
	return err;
}

/**
 * pon_dev_dump - report every device of the fake kernel
 * @pon: the client
 * @cb: called for each device
 * @arg: passed to @cb
 *
 * Return: 0, or the injected error.
 */
int pon_dev_dump(struct pon *pon, pon_dev_cb cb, void *arg)
{
	int err = injected(FAKE_OP_DEV_DUMP);
	unsigned int i;

	if (err)
		return err;
	for (i = 0; i < fake.n_devs; i++)
		cb(arg, &fake.devs[i]);
	return 0;
}

/**
 * pon_alarm_get - the alarm bitmap of a device
 * @pon: the client
 * @dev_id: the device
 * @out: the bitmap
 *
 * Return: 0.
 */
int pon_alarm_get(struct pon *pon, uint32_t dev_id, struct pon_alarms *out)
{
	out->dev_id = dev_id;
	out->alarms = fake.alarms;
	return 0;
}

/**
 * pon_omci_open - own the OMCI channel of a device
 * @omci: the channel
 * @dev_id: the device
 *
 * Return: 0, or fake.omci_open_err once.
 */
int pon_omci_open(struct pon_omci *omci, uint32_t dev_id)
{
	int err = fake.omci_open_err;

	memset(omci, 0, sizeof(*omci));
	fake.omci_opens++;
	fake.omci_open_err = 0;
	if (err)
		return err;
	omci->dev_id = dev_id;
	fake.omci_dev_id = dev_id;
	fake.omci_open = true;
	return 0;
}

/**
 * pon_omci_close - give the channel up
 * @omci: the channel
 */
void pon_omci_close(struct pon_omci *omci)
{
	fake.omci_open = false;
}

/**
 * pon_omci_fd - the descriptor of the channel
 * @omci: the channel
 *
 * Return: a descriptor nobody reads.
 */
int pon_omci_fd(const struct pon_omci *omci)
{
	return -1;
}

/**
 * pon_omci_send - send a PDU to the OLT
 * @omci: the channel
 * @pdu: the message
 * @len: its length
 *
 * Return: 0, or fake.omci_send_err while a test sets it.
 */
int pon_omci_send(struct pon_omci *omci, const uint8_t *pdu, size_t len)
{
	if (fake.omci_send_err)
		return fake.omci_send_err;
	fake.omci_sent++;
	return 0;
}

/**
 * pon_omci_recv - the next PDU fake_omci_rx_add() queued
 * @omci: the channel
 * @buf: the message
 * @size: the room in @buf
 *
 * Return: the length, or -EAGAIN when none is queued.
 */
int pon_omci_recv(struct pon_omci *omci, uint8_t *buf, size_t size)
{
	struct fake_omci_pdu *slot;
	size_t len;

	if (!fake.n_omci_rx)
		return -EAGAIN;
	slot = &fake.omci_rx[fake.omci_rx_head];
	fake.omci_rx_head = (fake.omci_rx_head + 1) % FAKE_OMCI_RX;
	fake.n_omci_rx--;
	len = slot->len < size ? slot->len : size;
	memcpy(buf, slot->data, len);
	return len;
}

/**
 * pon_nl_open - open a netlink client that the fakes serve
 * @nl: the client
 * @protocol: unused
 *
 * Return: 0.
 */
int pon_nl_open(struct pon_nl *nl, int protocol)
{
	memset(nl, 0, sizeof(*nl));
	return 0;
}

/**
 * pon_nl_close - close the client
 * @nl: the client
 */
void pon_nl_close(struct pon_nl *nl)
{
}

/**
 * oa_ethtool_open - open the ethtool client that the fakes serve
 * @ethtool: the client
 *
 * Return: 0.
 */
int oa_ethtool_open(struct oa_ethtool *ethtool)
{
	memset(ethtool, 0, sizeof(*ethtool));
	return 0;
}

/**
 * oa_ethtool_close - close the client
 * @ethtool: the client
 */
void oa_ethtool_close(struct oa_ethtool *ethtool)
{
}

/**
 * oa_tc_init - nothing to prepare
 */
void oa_tc_init(void)
{
}
