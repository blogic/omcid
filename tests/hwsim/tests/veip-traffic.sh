#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# A VEIP service over OMCI, then traffic in both directions between the PON
# data interface and the uplink of the OLT.
. "${0%/*}/../lib.sh"

pbits_mapped() {
	pon -j maps | json_test "length(filter(d.gem_map, rule =>
		rule.dev_id == $DEV0 && rule.gem_id == $1)) == 8"
}

gem_counts() {
	pon -j stats "$DEV0" "$1" | json_test \
		'd.gem_stats[0].tx_frames > 0 && d.gem_stats[0].rx_frames > 0'
}

stack_start
service_start

check "the kernel holds the T-CONT with alloc-id 1024" \
	wait_for 5 pon_has tconts 'alloc-id 1024( |$)'
check "the mapper sends every P-bit to 2308" wait_for 5 pbits_mapped 2308
uplink_start
check "ping from the ONU to the OLT" ping_olt
check "ping from the OLT to the ONU" ping_onu
check "the GEM port counts the frames" gem_counts 2308
check "the OLT learned GEM port 2308" \
	olt_status_has "^status onu $SERIAL0 .* gems( [0-9]+)* 2308( |$)"
check "no tc action module missing" \
	not file_has "$OUT/omcid.log" 'Failed to load TC action module'
