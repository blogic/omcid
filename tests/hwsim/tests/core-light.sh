#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# The PON core without an OLT: the light on the fibre, the states O1 and
# O2-3 and the LODS alarm.
. "${0%/*}/../lib.sh"

module_load
for i in 0 1; do
	check "pon$i takes an identity" onu_identity $i
	light_on $i
done

pause_ms 200
for i in 0 1; do
	dev=$(onu_dev $i)
	check "pon$i disabled stays in O1" state_is "$dev" O1
	check "pon$i no LODS while disabled" alarm_clear "$dev" lods
done

for i in 0 1; do
	dev=$(onu_dev $i)
	check "pon$i takes enable" onu_link $i 1
	check "pon$i reaches O2-3" wait_state "$dev" O2-3 2
	check "pon$i no LODS lit" alarm_clear "$dev" lods
	check "pon$i carrier off in O2-3" carrier_down "pon$i"
done

light_off 0
check "pon0 dark: O1" wait_state "$DEV0" O1 2
check "pon0 LODS when dark" alarm_raised "$DEV0" lods
check "the other ONU stays in O2-3" state_is "$DEV1" O2-3

light_on 0
check "pon0 lit: O2-3" wait_state "$DEV0" O2-3 2
check "pon0 LODS cleared" alarm_clear "$DEV0" lods
