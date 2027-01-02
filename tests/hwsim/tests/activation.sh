#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# omcid delivers the identity, the ONU activates to O5 and omcid sees the
# OMCC, the alloc-ids and the key exchange.
. "${0%/*}/../lib.sh"

stack_start

check "omcid status: ploam O5" omci_is ploam O5
check "omcid took the identity and started the link" \
	file_has "$OUT/omcid.log" 'identity set, activation started'
check "omcid saw the alloc-ids" \
	wait_for 5 file_has "$OUT/omcid.log" 'alloc-id 1030 assigned'
check "no acknowledgement error" \
	olt_status_has "^status onu $SERIAL0 .* errors 0 "
check "the OLT received the notifications of omcid" \
	wait_for 5 olt_status_has 'omci-up [1-9]'
check "no tc action module missing" \
	not file_has "$OUT/omcid.log" 'Failed to load TC action module'
