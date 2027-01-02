#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# Disable_Serial_Number takes the ONU to O7 and omcid stores that state. The
# enable option of the message takes the ONU back to O5.
. "${0%/*}/../lib.sh"

stored_is() {
	[ "$(cat /etc/omci/onu-disabled)" = "$1" ]
}

stack_start

script_run "$SCENARIOS/disable.olt" -r
check "disable: O7" wait_state "$DEV0" O7 3
check "disable: omcid stored the disabled state" wait_for 5 stored_is 1
check "disable: omcid sees the OMCC down" wait_for 5 omci_is omcc_up false
pause_ms 500
check "disable: O7 stays over further grants" state_is "$DEV0" O7

script_run "$SCENARIOS/enable.olt"
check "enable: O5" wait_state "$DEV0" O5 10
check "enable: omcid cleared the disabled state" wait_for 5 stored_is 0
check "enable: omcid sees the OMCC up" wait_for 5 omci_is omcc_up true
