/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OMCID_OPTICS_ALARM_H
#define OMCID_OPTICS_ALARM_H

#define ANI_G_RX_THRESHOLD_LOW	11
#define ANI_G_RX_THRESHOLD_HIGH	12
#define ANI_G_TX_THRESHOLD_LOW	15
#define ANI_G_TX_THRESHOLD_HIGH	16
#define ANI_G_RX_POLICY		0xff
#define ANI_G_TX_POLICY		0x81
#define ANI_G_ALARM_RX_LOW	0
#define ANI_G_ALARM_RX_HIGH	1
#define ANI_G_ALARM_TX_LOW	4
#define ANI_G_ALARM_TX_HIGH	5
#define ANI_G_ALARM_BIAS	6

struct omcid;
struct optics;

void omcid_optics_alarms_update(struct omcid *onu,
				const struct optics *optics);
void omcid_optics_alarms_sample(struct omcid *onu);

#endif
