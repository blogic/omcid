/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OMCID_BRIDGE_LIVE_H
#define OMCID_BRIDGE_LIVE_H

#include <stdint.h>

#include "omci/omci.h"

struct omcid;

void bridge_live_mac_read(struct omcid *onu, uint16_t bridge_id,
			  const struct mib_inst *leaving, uint8_t *mac);
uint16_t bridge_live_config_get(struct omci *omci, struct mib_inst *cfg,
				uint16_t mask);
uint16_t bridge_live_port_get(struct omci *omci, struct mib_inst *port,
			      uint16_t mask);
uint16_t bridge_live_designation_get(struct omci *omci,
				     struct mib_inst *designation,
				     uint16_t mask);
uint16_t bridge_live_table_get(struct omci *omci, struct mib_inst *table,
			       uint16_t mask);
void bridge_live_poll(struct omcid *onu);

#endif
