#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# usage: vm-run.sh [-l] [-t TARGET] [-j N] [TEST...]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
TOP=$(cd "$HERE/../.." && pwd)
B=$TOP/builds
only=
jobs=1

die() {
	echo "vm-run.sh: $*" >&2
	exit 2
}

tests_list() {
	basename -s .sh -a "$HERE"/tests/*.sh
}

. "$HERE/config.example"
[ ! -e "$HERE/config" ] || . "$HERE/config"

while getopts lt:j: opt; do
	case $opt in
	l) tests_list; exit 0 ;;
	t) only=$OPTARG ;;
	j) jobs=$OPTARG ;;
	*) die "usage: vm-run.sh [-l] [-t TARGET] [-j N] [TEST...]" ;;
	esac
done
shift $((OPTIND - 1))
TARGETS=${only:-$TARGETS}
TESTS=${*:-$(tests_list)}
for name in $TESTS; do
	[ -e "$HERE/tests/$name.sh" ] || die "no test $name, see vm-run.sh -l"
done
STAMP=$(date +%Y%m%d-%H%M%S)

vm_boot() {
	local logs=$1 names=$2 accel=

	mkdir -p "$logs"
	[ "$TARGET" != x86_64 ] || [ ! -w /dev/kvm ] || accel="-accel kvm"
	timeout "$VM_TIMEOUT" $QEMU $accel -smp "${SMP:-1}" -m "$MEMORY" -nographic -no-reboot \
		-net none -kernel "$B/$TARGET/kernel" -initrd "$B/$TARGET/initramfs.gz" \
		-virtfs "local,path=$logs,mount_tag=logs,security_model=mapped-xattr" \
		-append "console=$CONSOLE rdinit=/opt/hwsim/hwsim/guest.sh panic=-1 quiet hwsim.scale=$SCALE hwsim.tests=${names// /,}" \
		< /dev/null > "$logs/console.log" 2>&1
	echo $? > "$logs/qemu.rc"
}

target_run() {
	local base n i=0 name rc secs total=0 failed=0
	local -a group

	TARGET=$1
	. "$HERE/targets/$TARGET.conf"
	[ -s "$B/$TARGET/kernel" ] && [ -s "$B/$TARGET/initramfs.gz" ] ||
		die "$TARGET is not built, run build.sh -t $TARGET"
	base=$B/logs/$STAMP/$TARGET
	for name in $TESTS; do
		n=$((i % jobs))
		group[n]="${group[n]:-}${group[n]:+ }$name"
		i=$((i + 1))
	done
	echo "== $TARGET, logs in $base"
	for n in "${!group[@]}"; do
		vm_boot "$base/vm$n" "${group[n]}" &
	done
	wait
	for n in "${!group[@]}"; do
		for name in ${group[n]}; do
			total=$((total + 1))
			rc=$(sed -n "s/^$name \([0-9]*\) .*/\1/p" "$base/vm$n/results" 2>/dev/null)
			secs=$(sed -n "s/^$name [0-9]* //p" "$base/vm$n/results" 2>/dev/null)
			case $rc in
			0) echo "ok   $name (${secs} s)"; continue ;;
			99) echo "FAIL $name (kernel log, $base/vm$n/$name/dmesg-bad.log)" ;;
			"") echo "FAIL $name (the VM did not finish it, $base/vm$n/console.log)" ;;
			*) echo "FAIL $name ($base/vm$n/$name/test.log)"
			   grep -h '^FAIL' "$base/vm$n/$name/test.log" | sed 's/^/     /' ;;
			esac
			failed=$((failed + 1))
		done
	done
	echo "== $TARGET: $total tests, $failed failed"
	[ "$failed" = 0 ]
}

result=0
for t in $TARGETS; do
	(target_run "$t") || result=1
done
exit $result
