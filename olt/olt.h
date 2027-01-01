/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OLT_H
#define OLT_H

#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <libubox/list.h>
#include <libubox/ulog.h>
#include <libubox/uloop.h>

#include "ploam.h"

#define OLT_LOG(prio, fmt, ...)	ulog(prio, fmt "\n", ##__VA_ARGS__)
#define OLT_ERR(fmt, ...)	OLT_LOG(LOG_ERR, fmt, ##__VA_ARGS__)
#define OLT_WARN(fmt, ...)	OLT_LOG(LOG_WARNING, fmt, ##__VA_ARGS__)
#define OLT_INFO(fmt, ...)	OLT_LOG(LOG_INFO, fmt, ##__VA_ARGS__)
#define OLT_DEBUG(fmt, ...)	OLT_LOG(LOG_DEBUG, fmt, ##__VA_ARGS__)

#define OLT_ETH_ALEN		6
#define OLT_ETH_HLEN		14
#define OLT_ETH_P		0x88b5
#define OLT_HDR_LEN		4
#define OLT_WIRE_HDR_LEN	(OLT_ETH_HLEN + OLT_HDR_LEN)
#define OLT_FRAME_MAX		(OLT_WIRE_HDR_LEN + 9216)
#define OLT_OMCI_PDU_MAX	2048

#define OLT_KIND_PLOAM		0
#define OLT_KIND_SN_GRANT	1
#define OLT_KIND_OMCI		2
#define OLT_KIND_GEM		3

#define OLT_ONUS_MAX		64
#define OLT_GEMS_MAX		8
#define OLT_FDB_MAX		1024
#define OLT_ALLOCS_MAX		16
#define OLT_SOCK_DEFAULT	"/tmp/pon-olt.sock"
#define OLT_PERIOD_MS_DEFAULT	100
#define OLT_ALLOC_BASE_DEFAULT	1024
#define OLT_ALLOCS_DEFAULT	7
#define OLT_EQD			1000

enum olt_onu_step {
	OLT_ONU_NONE,
	OLT_ONU_RANGING,
	OLT_ONU_REGISTRATION,
	OLT_ONU_OPERATING,
	OLT_ONU_KEYED,
};

enum olt_key_step {
	OLT_KEY_IDLE,
	OLT_KEY_GENERATE,
	OLT_KEY_CONFIRM,
};

struct olt_wire {
	struct list_head list;
	struct uloop_fd ufd;
	char name[IFNAMSIZ];
	int ifindex;
	uint8_t addr[OLT_ETH_ALEN];
};

struct olt_onu {
	uint8_t sn[PLOAM_SN_LEN];
	uint8_t addr[OLT_ETH_ALEN];
	struct olt_wire *wire;
	uint16_t onu_id;
	uint8_t seq;
	enum olt_onu_step step;
	enum olt_key_step key_step;
	uint8_t key_index;
	uint8_t reg_id[PLOAM_REG_ID_LEN];
	uint8_t key[PLOAM_KEY_FRAGMENT_LEN];
	uint16_t gems[OLT_GEMS_MAX];
	unsigned int gem_count;
	unsigned int acks;
	unsigned int ack_errors;
	unsigned int activations;
};

struct olt_fdb_entry {
	uint8_t addr[OLT_ETH_ALEN];
	uint16_t onu;
	uint16_t gem_id;
	bool used;
};

struct olt {
	struct list_head wires;
	struct olt_onu onus[OLT_ONUS_MAX];
	struct olt_fdb_entry fdb[OLT_FDB_MAX];
	struct uloop_timeout period;
	unsigned int period_ms;
	bool grant;
	bool keys;
	uint16_t alloc_base;
	unsigned int allocs;
	uint8_t bcast_seq;
	struct uloop_fd tap;
	char tap_name[IFNAMSIZ];
	const char *sock_path;
	struct uloop_fd server;
	struct list_head clients;
	unsigned int omci_up;
	unsigned int omci_down;
	unsigned int gem_up;
	unsigned int gem_down;
	unsigned int dropped;
};

extern struct olt olt;

static inline void olt_put_be16(uint8_t *p, uint16_t v)
{
	p[0] = v >> 8;
	p[1] = v;
}

static inline uint16_t olt_get_be16(const uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | p[1];
}

int olt_wire_open(const char *name);
int olt_wire_send(struct olt_wire *wire, const uint8_t *dst, uint8_t kind,
		  uint16_t gem_id, const void *payload, size_t len);
void olt_wire_broadcast(uint8_t kind, const void *payload, size_t len);
void olt_wire_close_all(void);

void olt_onu_init(void);
void olt_onu_rx_ploam(struct olt_wire *wire, const uint8_t *src,
		      const uint8_t *body, size_t len);
struct olt_onu *olt_onu_by_sn(const uint8_t *sn);
struct olt_onu *olt_onu_by_addr(const uint8_t *addr);
const char *olt_onu_step_name(enum olt_onu_step step);
void olt_onu_grant_set(bool on);
int olt_onu_deactivate(struct olt_onu *onu);
int olt_onu_disable(struct olt_onu *onu, bool deny);
int olt_onu_reboot(struct olt_onu *onu, uint8_t depth, uint8_t image);
int olt_onu_key(struct olt_onu *onu);
int olt_onu_alloc(struct olt_onu *onu, uint16_t alloc_id, bool assign);
int olt_onu_omci(struct olt_onu *onu, const uint8_t *pdu, size_t len);

int olt_relay_open(const char *name);
void olt_relay_up(struct olt_onu *onu, uint16_t gem_id, const uint8_t *frame,
		  size_t len);
void olt_relay_forget(struct olt_onu *onu);

int olt_control_open(const char *path);
void olt_control_close(void);
void olt_control_event(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));
void olt_control_omci_up(struct olt_onu *onu, const uint8_t *pdu, size_t len);
void olt_serial_format(const uint8_t *sn, char *text, size_t size);
int olt_serial_parse(const char *text, uint8_t *sn);

#endif
