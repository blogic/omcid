/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OMCID_SEED_H
#define OMCID_SEED_H

#include <stdint.h>

#include "config.h"
#include "omci/omci.h"

#define SEED_SLOT_ETH		0x01
#define SEED_SLOT_VEIP		0x02
#define SEED_SLOT_PON		0x80
#define SEED_CARDHOLDER(slot)	(0x0100 | (slot))
#define SEED_ANI_G		((SEED_SLOT_PON << 8) | 1)
#define SEED_TCONT(i)		((SEED_SLOT_PON << 8) | (i))
#define SEED_SCHEDULER(i)	((SEED_SLOT_PON << 8) | (i))
#define SEED_UNI_PORT_MASK	0xff
#define SEED_VEIP		((SEED_SLOT_VEIP << 8) | 1)
#define SEED_QUEUES_PER_PORT	8
#define SEED_QUEUE_US(tcont, queue) \
	(0x8000 | ((tcont) * SEED_QUEUES_PER_PORT + (queue)))
#define SEED_QUEUE_DS(port, queue) \
	((port) * SEED_QUEUES_PER_PORT + (queue))

#define OMCC_VERSION_BASELINE	0xa4
#define OMCC_VERSION_EXTENDED	0xb4

#define CIRCUIT_PACK_TYPE_10_100_1000	47
#define CIRCUIT_PACK_TYPE_VEIP		48
#define CIRCUIT_PACK_TYPE_MULTI_PON	230
#define CIRCUIT_PACK_TYPE_TWDM10G10	235
#define CIRCUIT_PACK_TYPE_XG_PON	237
#define CIRCUIT_PACK_TYPE_XGS_PON	238
#define CIRCUIT_PACK_TYPE_GPON		248

/**
 * struct seed_caps - what the PON device reported, as the seed needs it
 * @max_tconts: the number of T-CONTs
 * @max_gems: the number of GEM ports
 * @mode: the PON mode, for the circuit pack type and the TC layer
 * @omcc_version: the OMCC version the ONU2-G reports
 */
struct seed_caps {
	uint32_t max_tconts;
	uint32_t max_gems;
	uint32_t mode;
	uint8_t omcc_version;
};

void seed_mib(struct omci *omci, const struct omcid_config *cfg,
	      const struct seed_caps *caps);

/**
 * seed_uni_instance - the instance number of a PPTP Ethernet UNI
 * @index: the index of the subscriber port in the board profile, from 0
 *
 * ITU-T G.988 clause 9.5.1 numbers a PPTP Ethernet UNI slot << 8 | port.
 *
 * Return: the managed entity instance.
 */
static inline uint16_t seed_uni_instance(unsigned int index)
{
	return (SEED_SLOT_ETH << 8) | (index + 1);
}

/**
 * seed_uni_port - the subscriber port a PPTP Ethernet UNI instance names
 * @instance: the managed entity instance
 *
 * Return: the port number from 1, or 0 when the instance is not in the
 * numbering this build seeds.
 */
static inline unsigned int seed_uni_port(uint16_t instance)
{
	if ((instance >> 8) != SEED_SLOT_ETH)
		return 0;

	return instance & SEED_UNI_PORT_MASK;
}

#endif
