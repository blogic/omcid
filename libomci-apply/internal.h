/* SPDX-License-Identifier: LGPL-2.1-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef LIBOMCI_APPLY_INTERNAL_H
#define LIBOMCI_APPLY_INTERNAL_H

#include <netlink/attr.h>

#include "libomci-apply/apply.h"

#define LA_POLICY_U8		{ .type = NLA_U8, .maxlen = sizeof(uint8_t) }
#define LA_POLICY_U32		{ .type = NLA_U32, .maxlen = sizeof(uint32_t) }
#define LA_POLICY_U64		{ .type = NLA_U64, .maxlen = sizeof(uint64_t) }
#define LA_POLICY_STRING	{ .type = NLA_STRING }
#define LA_POLICY_NESTED	{ .type = NLA_NESTED }

int la_refuse(struct pon_nl *nl, int err, const char *why);
int la_msg_full(struct pon_nl *nl, struct nl_msg *msg);

#endif
