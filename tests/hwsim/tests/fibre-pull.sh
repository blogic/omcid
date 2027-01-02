#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# A dark fibre takes the ONU to O1. The light brings it back to O5 under the
# same ONU-ID, and the service works again without new OMCI messages.
. "${0%/*}/../lib.sh"

stack_start
service_start
uplink_start
check "ping from the ONU to the OLT" ping_olt

light_off 0
check "dark fibre: O1" wait_state "$DEV0" O1 3
check "dark fibre: the lods alarm" wait_for 2 alarm_raised "$DEV0" lods
check "dark fibre: omcid sees the OMCC down" wait_for 5 omci_is omcc_up false
check "dark fibre: the carrier is down" wait_for 2 carrier_down pon0

light_on 0
check "light: O5 again" wait_state "$DEV0" O5 10
check "light: omcid sees the OMCC up" wait_for 5 omci_is omcc_up true
check "light: the lods alarm is gone" wait_for 2 alarm_clear "$DEV0" lods
check "light: the same ONU-ID, activated twice" wait_for 5 \
	olt_status_has "^status onu $SERIAL0 keyed 0 .* activations 2 "
check "light: the carrier is up" wait_for 5 carrier_up pon0
check "light: the objects outlived the link, ping works" ping_olt
