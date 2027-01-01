/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OMCID_TEST_FAKE_KERNEL_H
#define OMCID_TEST_FAKE_KERNEL_H

#include <stdbool.h>
#include <stdint.h>

#include <libpon/pon.h>

#include "apply/observe.h"
#include "optics.h"

#define FAKE_TCONTS		32
#define FAKE_GEMS		32
#define FAKE_MAPS		MODEL_MAPPER_RULES_MAX
#define FAKE_STOP_PLOAM		2
#define FAKE_LINKS		160
#define FAKE_LOG		256
#define FAKE_LOG_LEN		48
#define FAKE_DEVS		4
#define FAKE_OMCI_RX		8
#define FAKE_TAPS		8
#define FAKE_PAGE		4096
#define FAKE_NTFS		8
#define FAKE_FEC_COUNTERS \
	(PON_FEC_F_CORRECTED | PON_FEC_F_UNCORRECTABLE | \
	 PON_FEC_F_CORRECTED_BYTES | PON_FEC_F_TOTAL_CODEWORDS | \
	 PON_FEC_F_SECONDS)
#define FAKE_GEM_COUNTERS \
	(PON_GEM_STATS_F_RX_FRAMES | PON_GEM_STATS_F_RX_BYTES | \
	 PON_GEM_STATS_F_TX_FRAMES | PON_GEM_STATS_F_TX_BYTES)
#define FAKE_QDISCS		64
#define FAKE_TC_STRIDE		(PON_TC_GROUP_COUNTERS + 1)
#define FAKE_TC_KEY(group, attr)	((group) * FAKE_TC_STRIDE + (attr))
#define FAKE_TC_XGTC(name)						\
	FAKE_TC_KEY(PON_TC_STATS_GROUP_XGTC, PON_A_XGTC_STATS_##name)
#define FAKE_TC_DS(name)						\
	FAKE_TC_KEY(PON_TC_STATS_GROUP_PLOAM_DS, PON_A_PLOAM_DS_STATS_##name)
#define FAKE_TC_US(name)						\
	FAKE_TC_KEY(PON_TC_STATS_GROUP_PLOAM_US, PON_A_PLOAM_US_STATS_##name)

/**
 * enum fake_op - an operation for which a test can plant a failure
 * @FAKE_OP_TCONT_DUMP: pon_tcont_dump()
 * @FAKE_OP_GEM_DUMP: pon_gem_dump()
 * @FAKE_OP_MAP_DUMP: pon_gem_map_dump()
 * @FAKE_OP_LINKS_DUMP: oa_links_dump()
 * @FAKE_OP_TC_OBSERVE: oa_tc_observe()
 * @FAKE_OP_FILTER_REPLACE: oa_tc_filter_replace()
 * @FAKE_OP_FILTER_DEL: oa_tc_filter_del()
 * @FAKE_OP_TCONT_SET: pon_tcont_set()
 * @FAKE_OP_TCONT_DEL: pon_tcont_del()
 * @FAKE_OP_GEM_NEW: pon_gem_new()
 * @FAKE_OP_GEM_DEL: pon_gem_del()
 * @FAKE_OP_MAP_NEW: pon_gem_map_new()
 * @FAKE_OP_LINK_ADD: pon_gem_link_add() and pon_mapper_link_add()
 * @FAKE_OP_OFFLOAD_BLOCK: pon_dev_offload_block_set()
 * @FAKE_OP_DEV_SET: pon_dev_set()
 * @FAKE_OP_DEV_DUMP: pon_dev_dump()
 * @FAKE_OP_COUNT: the number of operations
 */
enum fake_op {
	FAKE_OP_TCONT_DUMP,
	FAKE_OP_GEM_DUMP,
	FAKE_OP_MAP_DUMP,
	FAKE_OP_LINKS_DUMP,
	FAKE_OP_TC_OBSERVE,
	FAKE_OP_FILTER_REPLACE,
	FAKE_OP_FILTER_DEL,
	FAKE_OP_TCONT_SET,
	FAKE_OP_TCONT_DEL,
	FAKE_OP_GEM_NEW,
	FAKE_OP_GEM_DEL,
	FAKE_OP_MAP_NEW,
	FAKE_OP_LINK_ADD,
	FAKE_OP_OFFLOAD_BLOCK,
	FAKE_OP_DEV_SET,
	FAKE_OP_DEV_DUMP,
	FAKE_OP_COUNT,
};

/**
 * struct fake_omci_pdu - a PDU queued on the fake OMCI channel
 * @data: the message
 * @len: its length
 */
struct fake_omci_pdu {
	uint8_t data[PON_OMCI_PDU_MAX];
	size_t len;
};

struct fake_ntf {
	uint8_t cmd;
	uint32_t value;
};

/**
 * struct fake_tc - the tc state of one network device
 * @ifindex: the device, 0 for a free entry
 * @mq_root: whether the root qdisc is mq
 * @clsact: whether the device has a clsact qdisc
 * @n_filters: the number of entries in @filters
 * @filters: the filters of the device
 * @n_qdiscs: the number of entries in @qdiscs
 * @qdiscs: the qdiscs below the mq root, one for each T-CONT; the dump
 *	    reports those below OA_QDISC_SEEN_MAX
 */
struct fake_tc {
	unsigned int ifindex;
	bool mq_root;
	bool clsact;
	unsigned int n_filters;
	struct oa_filter_seen filters[OA_FILTER_SEEN_MAX];
	unsigned int n_qdiscs;
	struct oa_qdisc_seen qdiscs[FAKE_QDISCS];
};

/**
 * struct fake_gem - a GEM port of the fake kernel
 * @id: the GEM port id
 * @dir: its direction
 * @tcont_index: its T-CONT, -1 for none
 * @key_ring: its key ring
 * @queue: its queue
 * @no_offload: its no-offload flag
 * @push_set: whether it has a push
 * @push_tpid: the TPID of its push
 * @push_vid: the VID of its push
 * @push_pbit: the P-bit of its push
 * @flow_vid: the VID of its flows, 0 for none
 */
struct fake_gem {
	uint32_t id;
	uint32_t dir;
	int tcont_index;
	uint32_t key_ring;
	int queue;
	bool no_offload;
	bool push_set;
	uint32_t push_tpid;
	uint32_t push_vid;
	uint32_t push_pbit;
	uint32_t flow_vid;
};

/**
 * struct fake_tap - an open socket of oa_membership_open()
 * @used: whether it is open
 * @ifindex: its device
 * @dir: its direction
 * @fd: the end of the test
 */
struct fake_tap {
	bool used;
	unsigned int ifindex;
	uint8_t dir;
	int fd;
};

/**
 * struct fake_kernel - a kernel for the host tests
 * @tcont_set: whether each T-CONT is set
 * @tcont_alloc: the alloc-id of each T-CONT
 * @n_gems: the number of entries in @gems
 * @gems: the GEM ports
 * @gem_encrypted_set: the kernel reports the encryption state of a GEM port
 * @gem_encrypted: the encryption state of every GEM port
 * @n_maps: the number of entries in @maps
 * @maps: the rules of the 802.1p mappers
 * @n_links: the number of entries in @links
 * @links: the network devices
 * @next_ifindex: the ifindex of the next network device
 * @tc: the tc state of the network devices
 * @tc_busy: a process reads or changes the filters
 * @join_hangs: a filter of a join waits until this is false
 * @join_exits: how many times a filter of a join ends its process
 * @tap: the sockets for IGMP and MLD frames
 * @ets_refused: the hardware runs no ets; the kernel still accepts it
 * @n_log: the number of entries in @log
 * @log: one line for each call that changed the state
 * @refusals: how many requests the fake refused
 * @fail_next: the error each operation returns once, 0 for none
 * @fail_always: the error each operation returns on every call, 0 for none
 * @offload_blocked: the client holds the offload block
 * @link_enabled: whether the last dev-set enabled the link
 * @serial: the serial number the last dev-set with one carried
 * @serial_set: a dev-set carried @serial
 * @regid: the registration id the last dev-set with one carried
 * @regid_len: the length of @regid, 0 for none
 * @mode: the mode the last dev-set with one carried
 * @stop_ploam: the activation states a link reports when it stops
 * @n_stop_ploam: the number of entries of @stop_ploam
 * @n_ntfs: the number of entries in @ntfs
 * @ntfs: the notifications that wait for pon_event_process()
 * @n_dev_set: how many dev-set requests the fake took
 * @dev_set: the last dev-set request the fake took
 * @reboot_acks: how many dev-set requests took the pending Reboot_ONU
 *		 request away
 * @n_fec_get: how many times the FEC counters were read
 * @fec_err: the error of a read of the FEC counters, 0 for none
 * @fec: the FEC counters
 * @omci_stats_err: the error of a read of the OMCI counters, 0 for none
 * @omci_stats: the counters of the OMCI channel
 * @n_optics_read: how many times the optical module was read
 * @optics_err: the error of a read of the optical module, 0 for none
 * @optics: the diagnostics of the optical module
 * @n_tc_stats_get: how many times the counters of the TC layer were read
 * @tc_stats_err: the error of a read of those counters, 0 for none
 * @tc_stats: the counters of the TC layer
 * @tc_stats_groups: the groups the last read of those counters asked for
 * @eth_stats_set: whether the ethtool statistics answer
 * @eth_stats: the ethtool statistics
 * @gem_stats_set: whether @gem_stats answers
 * @gem_stats: the counters of one GEM port
 * @n_devs: the number of entries in @devs
 * @devs: the PON devices
 * @alarms: the alarm bitmap of every device
 * @pon: the client that pon_open() connected, or NULL
 * @event_err: the error of the next read of the notifications, 0 for none
 * @omci_opens: how many times the OMCI channel was opened
 * @omci_open_err: the error of the next open of the channel, 0 for none
 * @omci_dev_id: the device whose channel is open
 * @omci_open: whether the channel is open
 * @omci_send_err: the error of every send on the channel, 0 for none
 * @omci_sent: how many PDUs were sent on the channel
 * @omci_rx_head: the first queued PDU in @omci_rx
 * @n_omci_rx: the number of queued PDUs in @omci_rx
 * @omci_rx: the ring of PDUs that the OLT sent
 * @msk: the last master session key the fake took
 * @keys_err: the error of every key call, 0 for none
 *
 * The fake holds the PON devices with their notifications and their OMCI
 * channel; the pon objects; the link with the last dev-set it took; the FEC
 * counters; the counters of the TC layer; the diagnostics of the optical
 * module; the network devices with their tc state; a log of every call that
 * changes them. It refuses what the kernel refuses. A test makes an
 * operation fail once through @fail_next or on every call through
 * @fail_always.
 */
struct fake_kernel {
	bool tcont_set[FAKE_TCONTS];
	uint32_t tcont_alloc[FAKE_TCONTS];
	unsigned int n_gems;
	struct fake_gem gems[FAKE_GEMS];
	bool gem_encrypted_set;
	bool gem_encrypted;
	unsigned int n_maps;
	struct pon_gem_map maps[FAKE_MAPS];
	unsigned int n_links;
	struct oa_link links[FAKE_LINKS];
	unsigned int next_ifindex;
	struct fake_tc tc[FAKE_LINKS];
	bool tc_busy;
	volatile bool join_hangs;
	unsigned int join_exits;
	struct fake_tap tap[FAKE_TAPS];
	bool ets_refused;
	unsigned int n_log;
	char log[FAKE_LOG][FAKE_LOG_LEN];
	unsigned int refusals;
	unsigned int fail_skip[FAKE_OP_COUNT];
	int fail_next[FAKE_OP_COUNT];
	int fail_always[FAKE_OP_COUNT];
	bool offload_blocked;
	bool link_enabled;
	uint8_t serial[PON_SERIAL_LEN];
	bool serial_set;
	uint8_t regid[PON_REGID_MAX];
	size_t regid_len;
	uint32_t mode;
	uint32_t stop_ploam[FAKE_STOP_PLOAM];
	unsigned int n_stop_ploam;
	unsigned int n_ntfs;
	struct fake_ntf ntfs[FAKE_NTFS];
	unsigned int n_dev_set;
	struct pon_dev_config dev_set;
	unsigned int reboot_acks;
	unsigned int n_fec_get;
	int fec_err;
	struct pon_fec_stats fec;
	int omci_stats_err;
	struct pon_omci_stats omci_stats;
	unsigned int n_optics_read;
	int optics_err;
	struct optics optics;
	unsigned int n_tc_stats_get;
	int tc_stats_err;
	struct pon_tc_stats tc_stats;
	uint32_t tc_stats_groups;
	bool eth_stats_set;
	struct oa_eth_stats eth_stats;
	bool gem_stats_set;
	struct pon_gem_stats gem_stats;
	unsigned int n_devs;
	struct pon_dev_info devs[FAKE_DEVS];
	uint32_t alarms;
	struct pon *pon;
	int event_err;
	unsigned int omci_opens;
	int omci_open_err;
	uint32_t omci_dev_id;
	bool omci_open;
	int omci_send_err;
	unsigned int omci_sent;
	unsigned int omci_rx_head;
	unsigned int n_omci_rx;
	struct fake_omci_pdu omci_rx[FAKE_OMCI_RX];
	uint8_t msk[PON_KEY_LEN];
	int keys_err;
} __attribute__((aligned(FAKE_PAGE)));

extern struct fake_kernel fake;

void fake_reset(void);
bool fake_share(void);
int fake_tap_fd(unsigned int ifindex, uint8_t dir);
struct pon_dev_info *fake_dev_add(uint32_t dev_id, uint32_t ploam);
void fake_ntf_add(uint8_t cmd, uint32_t value);
void fake_omci_rx_add(const uint8_t *pdu, size_t len);
void fake_tc_stat_set(unsigned int key, uint64_t value);
void fake_tc_stat_drop(unsigned int key);
uint64_t fake_tc_stat_get(unsigned int key);
bool fake_tc_stat_has(unsigned int key);
void fake_eth_stats_start(void);
unsigned int fake_link_add(const char *name, const char *kind);
int fake_filter_add(unsigned int ifindex, const struct oa_filter_seen *filter);
bool fake_filter_find(unsigned int ifindex,
		      const struct oa_filter_seen *filter);
unsigned int fake_filter_count(unsigned int ifindex);
bool fake_clsact(unsigned int ifindex);
int fake_log_find(const char *prefix, unsigned int from);
unsigned int fake_log_count(const char *prefix);

#endif
