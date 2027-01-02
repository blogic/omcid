#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# The PON core without an OLT: T-CONT, GEM port, mapper rules and counters of
# each device, and their removal.
. "${0%/*}/../lib.sh"

TCONT=1
ALLOC_ID=1025
GEM_ID=2306
PBITS="0 1 2 3 4 5 6 7"

objects_add() {
	local dev=$1 pbit

	pon tcont set "$dev" $TCONT $ALLOC_ID || return 1
	pon gem new "$dev" $GEM_ID bidir tcont $TCONT key-ring none || return 1
	for pbit in $PBITS; do
		pon gem map add "$dev" $GEM_ID "$pbit" || return 1
	done
}

objects_del() {
	local dev=$1 pbit

	for pbit in $PBITS; do
		pon gem map del "$dev" $GEM_ID "$pbit" || return 1
	done
	pon gem del "$dev" $GEM_ID || return 1
	pon tcont del "$dev" $TCONT
}

ids_are() {
	local list=$1 key=$2 dev=$3 field=$4 want=$5

	pon -j "$list" | json_test "sprintf('%J', sort(map(filter(d.$key,
		obj => obj.dev_id == $dev), obj => obj.$field))) ==
		sprintf('%J', $want)"
}

gem_stats_are() {
	pon -j stats "$1" $GEM_ID | json_test "((s) => $2)(d.gem_stats[0])"
}

tc_stats_are() {
	pon -j tc-stats "$1" ploam-us | json_test "((s) => $2)(d.tc_stats[0])"
}

fec_shown() {
	ethtool --show-fec "$1" > "$OUT/fec-$1.txt" || return 1
	file_has "$OUT/fec-$1.txt" FEC
}

module_load
for i in 0 1; do
	check "pon$i takes an identity" onu_identity $i
	light_on $i
	check "pon$i takes enable" onu_link $i 1
	check "pon$i reaches O2-3" wait_state "$(onu_dev $i)" O2-3 2
done

for i in 0 1; do
	dev=$(onu_dev $i)
	check "pon$i takes the objects" objects_add "$dev"
	check "pon$i goes up" ip link set "pon$i" up
	check "pon$i T-CONTs" ids_are tconts tcont "$dev" index "[ $TCONT ]"
	check "pon$i gems" ids_are gems gem "$dev" id "[ $GEM_ID ]"
	check "pon$i mapper rules" ids_are maps gem_map "$dev" pbit \
		'[ 0, 1, 2, 3, 4, 5, 6, 7 ]'
	check "pon$i carrier off without O5" carrier_down "pon$i"
	check "pon$i gem stats id" gem_stats_are "$dev" "s.gem_id == $GEM_ID"
	check "pon$i tx-frames" gem_stats_are "$dev" '!s.tx_frames'
	check "pon$i rx-frames" gem_stats_are "$dev" '!s.rx_frames'
	check "pon$i tc stats" tc_stats_are "$dev" "s.dev_id == $dev"
	check "pon$i tx-ploam" tc_stats_are "$dev" '!s.ploam_us?.tx_ploam'
	check "pon$i ethtool show-fec answers" fec_shown "pon$i"
done

for i in 0 1; do
	dev=$(onu_dev $i)
	check "pon$i drops the objects" objects_del "$dev"
	check "pon$i mapper rules gone" ids_are maps gem_map "$dev" pbit '[]'
	check "pon$i gems gone" ids_are gems gem "$dev" id '[]'
	check "pon$i T-CONTs gone" ids_are tconts tcont "$dev" index '[]'
done
