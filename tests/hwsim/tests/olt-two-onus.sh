#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# pon-olt against two ONUs, without omcid: activation, a dark fibre,
# deactivate, disable, enable, reboot and a key exchange.
. "${0%/*}/../lib.sh"

ALLOCS=7

olt_ack() {
	[ "$(olt "$@")" = ok ]
}

onu_id() {
	olt status | awk -v sn="$1" '$2 == "onu" && $3 == sn { print $5 }'
}

id_in_range() {
	[ "$1" = 0 ] || [ "$1" = 1 ]
}

module_load
for i in 0 1; do
	light_on $i
	check "pon$i takes an identity" onu_identity $i
	check "pon$i takes enable" onu_link $i 1
done
for i in 0 1; do
	check "pon$i waits in O2-3" wait_state "$(onu_dev $i)" O2-3 2
done

olt_start -v
for i in 0 1; do
	check "pon$i reaches O5" wait_state "$(onu_dev $i)" O5 5
done
for i in 0 1; do
	sn=$(onu_serial $i)
	check "$sn known to the OLT" wait_for 5 olt_status_has "^status onu $sn "
	check "$sn keyed" wait_for 5 olt_status_has "^status onu $sn keyed "
	check "$sn one acknowledgement for the delay and each alloc-id" \
		olt_status_has "^status onu $sn .* acks $((1 + ALLOCS)) "
	check "$sn no acknowledgement error" \
		olt_status_has "^status onu $sn .* errors 0 "
done
id0=$(onu_id "$SERIAL0")
id1=$(onu_id "$SERIAL1")
check "$SERIAL0 ONU-ID 0 or 1" id_in_range "$id0"
check "$SERIAL1 ONU-ID 0 or 1" id_in_range "$id1"
check "the ONU-IDs differ" test "$id0" != "$id1"

pause_ms 1000
for i in 0 1; do
	check "$(onu_serial $i) activated once" \
		olt_status_has "^status onu $(onu_serial $i) .* activations 1 "
	check "pon$i still O5 after further grants" state_is "$(onu_dev $i)" O5
done

light_off 0
check "pon0 dark: O1" wait_state "$DEV0" O1 3
light_on 0
check "pon0 lit: O5 again" wait_state "$DEV0" O5 5
check "$SERIAL0 activated twice, keyed, with the same ONU-ID" wait_for 5 \
	olt_status_has "^status onu $SERIAL0 keyed $id0 .* activations 2 "
check "pon1 unaffected" state_is "$DEV1" O5

check "deactivate accepted" olt_ack deactivate "$SERIAL0"
check "pon0 deactivated and back" wait_for 5 \
	olt_status_has "^status onu $SERIAL0 keyed $id0 .* activations 3 "
check "pon0 O5 after deactivate" wait_state "$DEV0" O5 5

check "disable accepted" olt_ack disable "$SERIAL0"
check "pon0 O7" wait_state "$DEV0" O7 3
check "enable accepted" olt_ack enable "$SERIAL0"
check "pon0 O5 after enable" wait_state "$DEV0" O5 5
check "$SERIAL0 keyed after enable" wait_for 5 \
	olt_status_has "^status onu $SERIAL0 keyed $id0 .* activations 4 "

keyed=$(key_exchanges "$SERIAL0")
check "reboot depth 0 accepted" olt_ack reboot "$SERIAL0" 0 0
check "key exchange accepted" olt_ack key "$SERIAL0"
check "$SERIAL0 keyed again" \
	wait_for 5 key_exchanges_reach "$SERIAL0" $((keyed + 1))
check "pon0 O5 at the end" state_is "$DEV0" O5

for i in 0 1; do
	check "pon$i takes disable" onu_link $i 0
done
