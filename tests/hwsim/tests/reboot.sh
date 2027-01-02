#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# Reboot_ONU with depth 0 resets the MIB. With depth 1 omcid runs the reboot
# helper of the platform; lib.sh installs one that only records its arguments.
. "${0%/*}/../lib.sh"

stack_start

script_run "$SCENARIOS/reboot-mib-reset.olt" -r
check "reboot depth 0: omcid logged the request" wait_for 5 \
	file_has "$OUT/omcid.log" 'the OLT requested a MIB reset over PLOAM'
check "reboot depth 0: omcid reset the MIB" omci_is mib_data_sync 0
check "reboot depth 0: no reboot" test ! -e "$OUT/reboot-onu.log"

script_run "$SCENARIOS/reboot-depth1.olt" -r
check "reboot depth 1: omcid logged the request" wait_for 5 \
	file_has "$OUT/omcid.log" \
	'the OLT requested a reboot over PLOAM, depth 1 image 0'
check "reboot depth 1: omcid ran the helper with depth 1 and image 0" \
	wait_for 5 file_has "$OUT/reboot-onu.log" '^1 0$'
check "reboot depth 1: O5 stays" state_is "$DEV0" O5
