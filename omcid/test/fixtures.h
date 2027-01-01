/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: Test fixtures
 *
 * MIBs built by hand for the host tests: the HGU VEIP service, an SFU
 * bridge, an IP host and a multicast service. Every builder starts from
 * an empty fx_mib.
 */
#ifndef OMCID_TEST_FIXTURES_H
#define OMCID_TEST_FIXTURES_H

#include <stdbool.h>
#include <stdint.h>

#include "config.h"
#include "omci/mib.h"

extern struct mib *fx_mib;
extern struct omcid_config fx_cfg;

struct mib_inst *inst(uint16_t class_id, uint16_t instance);
void attr(struct mib_inst *me, unsigned int number, uint64_t value);
void vlan_row(struct mib_inst *evtocd, uint8_t f_outer_prio,
	      uint16_t f_outer_vid, uint8_t f_inner_prio, uint16_t f_inner_vid,
	      uint8_t f_tpid, uint8_t f_eth, uint8_t remove,
	      uint8_t t_outer_prio, uint16_t t_outer_vid, uint8_t t_outer_tpid,
	      uint8_t t_inner_prio, uint16_t t_inner_vid, uint8_t t_inner_tpid);
void mib_fill(uint8_t sched_policy);
void sfu_fill(void);
void gem_ctp_split(uint16_t first, uint16_t second, uint8_t second_dir);
void gem_port_add(uint16_t port, uint16_t bridge, uint16_t ctp);
void sfu_mapper_fill(void);
void uni_mapper_fill(void);
void iphost_fill(bool with_uni);
void mcast_fill(void);
void veip_mcast_fill(uint8_t igmp_forward_op);
void mcast_both_fill(bool shared);
void veip_mapper_port_add(void);

#endif
