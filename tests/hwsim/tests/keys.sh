#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# One more key exchange in O5: Key_Control generate and confirm.
. "${0%/*}/../lib.sh"

stack_start

check "keys: one exchange at the activation" \
	test "$(key_exchanges "$SERIAL0")" = 1
script_run "$SCENARIOS/keys.olt" -r
check "keys: the second exchange is complete" \
	wait_for 5 key_exchanges_reach "$SERIAL0" 2
check "keys: the ONU is keyed" olt_status_has "^status onu $SERIAL0 keyed "
check "keys: no acknowledgement error" \
	olt_status_has "^status onu $SERIAL0 .* errors 0 "
