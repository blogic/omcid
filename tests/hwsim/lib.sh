#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# The helpers of the pon_hwsim tests. A test in tests/ sources this file as
# its first step. The exit handler stops what the test started, prints the
# number of checks and failures and sets the exit code: 0 only if at least
# one check ran and every check passed.
#
# environment:
#   OUT         the log directory (/tmp/hwsim/NAME)
#   TIME_SCALE  an integer that multiplies every deadline and pause (1)
NAME=$(basename "$0" .sh)
HERE=$(cd "$(dirname "$0")/.." && pwd)
PREFIX=$(cd "$HERE/.." && pwd)
SCRIPTS=$HERE/scripts
SCENARIOS=$HERE/scenarios
OUT=${OUT:-/tmp/hwsim/$NAME}
TIME_SCALE=${TIME_SCALE:-1}
SOCK=/tmp/pon-olt.sock
SERIAL0=HSIM00000001
SERIAL1=HSIM00000002
REGISTRATION_ID=0102030405060708
ONUS=2
OLT_ADDR=192.0.2.254
ONU_ADDR=192.0.2.1
DEV0=
DEV1=
DAEMONS=
checks=0
fail=0
export PATH="$PREFIX/sbin:$PREFIX/bin:$PATH" TIME_SCALE
mkdir -p "$OUT" /var/run

pause_ms() {
	ucode -e "sleep($1 * $TIME_SCALE)"
}

uptime_s() {
	local up

	read -r up _ < /proc/uptime
	echo "${up%%.*}"
}

wait_for() {
	local end=$(($(uptime_s) + $1 * TIME_SCALE + 1))

	shift
	until "$@"; do
		[ "$(uptime_s)" -lt "$end" ] || return 1
		ucode -e 'sleep(100)'
	done
}

check() {
	local name=$1

	shift
	checks=$((checks + 1))
	echo "# $name" >> "$OUT/checks.log"
	if "$@" >> "$OUT/checks.log" 2>&1; then
		echo "ok   $name"
		return 0
	fi
	echo "FAIL $name"
	fail=$((fail + 1))
	return 1
}

not() {
	! "$@"
}

json_get() {
	ucode -e "let d = json(require('fs').stdin); print(($1) ?? '', '\n');"
}

json_test() {
	ucode -e "let d = json(require('fs').stdin); exit(($1) ? 0 : 1);"
}

file_has() {
	grep -qE "$2" "$1"
}

pon_has() {
	pon "$1" > "$OUT/pon-$1.txt" || return 1
	file_has "$OUT/pon-$1.txt" "$2"
}

dev_id() {
	local ifindex

	ifindex=$(cat "/sys/class/net/$1/ifindex") || return 1
	pon -j dev | json_get "filter(d.dev, dev => dev.ifindex == $ifindex)[0].id"
}

onu_dev() {
	case $1 in
	0) echo "$DEV0" ;;
	1) echo "$DEV1" ;;
	esac
}

onu_serial() {
	case $1 in
	0) echo "$SERIAL0" ;;
	1) echo "$SERIAL1" ;;
	esac
}

dev_test() {
	pon -j dev "$1" | json_test "((dev) => $2)(d.dev[0])"
}

ploam_state() {
	pon -j dev "$1" | json_get 'd.dev[0].ploam_state'
}

state_is() {
	[ "$(ploam_state "$1")" = "$2" ]
}

wait_state() {
	wait_for "$3" state_is "$1" "$2"
}

alarm_raised() {
	pon -j alarms "$1" | json_test "index(d.alarm[0].alarms, '$2') >= 0"
}

alarm_clear() {
	pon -j alarms "$1" | json_test "index(d.alarm[0].alarms, '$2') < 0"
}

carrier_up() {
	[ "$(cat "/sys/class/net/$1/carrier" 2> /dev/null)" = 1 ]
}

carrier_down() {
	[ -d "/sys/class/net/$1" ] && ! carrier_up "$1"
}

light_on() {
	ip link set "ponwire$1" up
}

light_off() {
	ip link set "ponwire$1" down
}

onu_identity() {
	pon dev set "$(onu_dev "$1")" serial "$(onu_serial "$1")" \
		regid "$REGISTRATION_ID"
}

onu_link() {
	pon dev set "$(onu_dev "$1")" enable "$2"
}

olt() {
	ucode "$HERE/olt.uc" "$SOCK" "$@"
}

olt_status_has() {
	olt status > "$OUT/olt-status.txt" || return 1
	file_has "$OUT/olt-status.txt" "$1"
}

key_exchanges() {
	grep -cE "ONU $1 id [0-9]+: keyed" "$OUT/pon-olt.log"
}

key_exchanges_reach() {
	[ "$(key_exchanges "$1")" -ge "$2" ]
}

omci_status() {
	ubus call omci status | json_get "d.$1"
}

omci_is() {
	[ "$(omci_status "$1")" = "$2" ]
}

script_play() {
	local script=$1 log=$2

	shift 2
	olt-sim -S "$SOCK" -u "$SERIAL0" -T $((3000 * TIME_SCALE)) "$@" \
		"$script" > "$log" 2>&1
}

script_run() {
	local file=$1 name rc

	shift
	name=$(basename "$file" .olt)
	awk -v scale="$TIME_SCALE" '$1 == "wait" { $2 *= scale } { print }' \
		"$file" > "$OUT/$name.olt"
	check "script $name" script_play "$OUT/$name.olt" \
		"$OUT/olt-sim-$name.log" "$@"
	rc=$?
	tail -n 1 "$OUT/olt-sim-$name.log" | sed 's/^/     /'
	return $rc
}

proc_running() {
	local state

	state=$(awk '$1 == "State:" { print $2 }' "/proc/$1/status" 2> /dev/null)
	[ -n "$state" ] && [ "$state" != Z ]
}

daemon_start() {
	local name=$1

	shift
	"$@" > "$OUT/$name.log" 2>&1 &
	DAEMONS="$name:$! $DAEMONS"
}

daemon_stop() {
	kill "$1" 2> /dev/null
	wait_for 10 not proc_running "$1" || kill -9 "$1"
	wait "$1" 2> /dev/null
}

module_loaded() {
	[ -d /sys/module/pon_hwsim ]
}

module_remove() {
	rmmod pon_hwsim
	wait_for 10 not module_loaded
}

leftovers_remove() {
	killall -9 omcid pon-olt ubusd
	ip netns del olt
	module_remove
}

module_insert() {
	local file

	if module_loaded; then
		leftovers_remove
	fi
	file=$(find "/lib/modules/$(uname -r)" -name pon_hwsim.ko)
	insmod "$file" "onus=$ONUS"
}

module_load() {
	check "the module loads" module_insert || exit 1
	DEV0=$(dev_id pon0)
	DEV1=$(dev_id pon1)
	check "pon0 is a PON device" test -n "$DEV0" || exit 1
	check "pon1 is a PON device" test -n "$DEV1" || exit 1
}

module_unload() {
	module_loaded || return 0
	check "the module unloaded" module_remove
}

omci_configure() {
	mkdir -p /var/run/ubus /etc/config /etc/omci /usr/libexec/omci
	rm -f /etc/omci/onu-disabled
	cp "$PREFIX"/libexec/omci/* /usr/libexec/omci/
	cat > /usr/libexec/omci/reboot-onu <<-END
		#!/bin/sh
		echo "\$1 \$2" >> "$OUT/reboot-onu.log"
	END
	chmod 0755 /usr/libexec/omci/reboot-onu
	cat > /etc/config/omci <<-END
		config onu 'onu'
			option serial '$SERIAL0'
			option registration_id_hex '$REGISTRATION_ID'
			option version 'OpenWrt'
			option manufacturer 'OpenWrt'

		config veip 'veip'
			option device 'pon0'

		config uni 'lan1'
			option device 'lan1'

		config iphost 'iphost0'
	END
}

olt_start() {
	rm -f "$SOCK"
	daemon_start pon-olt pon-olt -s "$SOCK" "$@" ponwire0 ponwire1
	check "pon-olt opens its control socket" wait_for 5 test -S "$SOCK" ||
		exit 1
}

stack_start() {
	module_load
	light_on 0
	light_on 1
	omci_configure
	daemon_start ubusd ubusd
	check "ubusd answers" wait_for 5 ubus list || exit 1
	olt_start -t ponolt0 -v
	daemon_start omcid omcid -d -s
	check "pon0 reaches O5 under omcid" wait_state "$DEV0" O5 10 || exit 1
	check "pon-olt keyed the ONU" \
		wait_for 5 olt_status_has "^status onu $SERIAL0 keyed 0 " || exit 1
	check "omcid status: OMCC up" wait_for 5 omci_is omcc_up true || exit 1
}

stack_stop() {
	local entry

	for entry in $DAEMONS; do
		check "${entry%%:*} ran to the end" proc_running "${entry##*:}"
	done
	for entry in $DAEMONS; do
		daemon_stop "${entry##*:}"
	done
	DAEMONS=
	[ ! -e /var/run/netns/olt ] || ip netns del olt
	module_unload
}

service_start() {
	script_run "$SCRIPTS/veip-service.olt" -r || exit 1
	check "the kernel holds GEM port 2308" \
		wait_for 5 pon_has gems '(^| )gem 2308( |$)' || exit 1
}

uplink_up() {
	ip netns add olt &&
		ip link set ponolt0 netns olt &&
		ip -n olt addr add "$OLT_ADDR/24" dev ponolt0 &&
		ip -n olt link set ponolt0 up &&
		ip addr add "$ONU_ADDR/24" dev pon0 &&
		ip link set pon0 up
}

uplink_start() {
	check "the addresses of pon0 and of the uplink are set" uplink_up || exit 1
	check "carrier up on pon0" wait_for 5 carrier_up pon0
}

ping_olt() {
	ping -c 3 -W "$TIME_SCALE" "$OLT_ADDR"
}

ping_onu() {
	ip netns exec olt ping -c 3 -W "$TIME_SCALE" "$ONU_ADDR"
}

test_end() {
	local rc=$?

	trap - EXIT
	stack_stop
	[ "$checks" -gt 0 ] && [ "$fail" -eq 0 ] || rc=1
	echo "=== $NAME: $checks checks, $fail failures"
	exit "$rc"
}

trap test_end EXIT
trap 'exit 1' HUP INT TERM
echo "=== $NAME on $(uname -rm)"
