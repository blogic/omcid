#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# Runs nft_flowtable_bridge_port.sh of the kernel selftests. The functions
# sleep and readlink stand in for the BusyBox applets, which take no fraction
# of a second and no -e. Each pause of a second or more follows TIME_SCALE.
. "${0%/*}/../lib.sh"

SELFTESTS=$HERE/selftests/netfilter
SELFTEST=nft_flowtable_bridge_port.sh
CASES=5
FIFO=$(mktemp -u)

selftest_run() {
	(cd "$SELFTESTS" && FIFO=$FIFO SELFTEST=$SELFTEST bash -c '
		exec 9<> "$FIFO"
		sleep() {
			local i n=$TIME_SCALE

			case $1 in
			0.*) n=1 ;;
			esac
			for ((i = 0; i < n; i++)); do
				read -r -t "$1" -u 9
			done
			return 0
		}
		readlink() {
			command readlink -f "${@: -1}"
		}
		export -f sleep readlink
		exec bash "$SELFTEST"
	') > "$OUT/selftest.log" 2>&1
}

mkfifo "$FIFO"
check "$SELFTEST exits with 0" selftest_run
rm -f "$FIFO"

grep -E '^(PASS|FAIL): ' "$OUT/selftest.log" > "$OUT/selftest-cases.txt"
while IFS= read -r line; do
	name=${line#*: }
	check "${name%: *}" test "${line%%:*}" = PASS
done < "$OUT/selftest-cases.txt"
check "$CASES cases ran" \
	test "$(wc -l < "$OUT/selftest-cases.txt")" -eq "$CASES"
