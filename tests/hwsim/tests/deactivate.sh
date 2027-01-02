#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# Deactivate_ONU-ID takes the ONU to O1. It is enabled and lit, so it
# activates again.
. "${0%/*}/../lib.sh"

stack_start

script_run "$SCENARIOS/deactivate.olt" -r
check "deactivate: O5 at the end" wait_state "$DEV0" O5 10
check "deactivate: omcid sees the OMCC up" wait_for 5 omci_is omcc_up true
check "deactivate: the same ONU-ID, activated twice" \
	olt_status_has "^status onu $SERIAL0 keyed 0 .* activations 2 "
