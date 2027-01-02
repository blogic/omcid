#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# The PON core without an OLT and without omcid: what a new PON device
# reports, and the identity.
. "${0%/*}/../lib.sh"

module_load

check "two PON devices" eval "pon -j dev | json_test 'length(d.dev) == 2'"
for i in 0 1; do
	dev=$(onu_dev $i)
	check "pon$i mode xgs-pon" dev_test "$dev" 'dev.mode == "xgs-pon"'
	check "pon$i state O1" state_is "$dev" O1
	check "pon$i response time 35000 ns" \
		dev_test "$dev" 'dev.response_time == 35000'
	check "pon$i has no serial" dev_test "$dev" '!("serial" in dev)'
	check "pon$i carrier off" carrier_down "pon$i"
done

for i in 0 1; do
	check "pon$i takes an identity" onu_identity $i
	check "pon$i serial" dev_test "$(onu_dev $i)" \
		"dev.serial == '$(onu_serial $i)'"
done
