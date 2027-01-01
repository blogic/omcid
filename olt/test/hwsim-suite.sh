#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# The pon_hwsim suite: the simulated ONUs of the kernel, pon-olt on their
# wires, ubusd and the real omcid, then the OMCI scripts over the wire, a
# VEIP service with traffic through the GEM relay, and the PLOAM scenarios.
# Runs as root on the kernel that holds pon_hwsim, for example inside a
# virtme-ng guest. Every check prints ok or FAIL; the exit code is the
# number of failures.
#
# usage: hwsim-suite.sh PREFIX OUT OLT_SIM
#   PREFIX   where pon-olt, omcid, ubusd, pon, ubus and uci are installed
#            (PREFIX/sbin, PREFIX/bin, PREFIX/libexec/omci)
#   OUT      a writable directory for the logs
#   OLT_SIM  the olt-sim binary of a host build of omcid
P=$1
OUT=$2
OLTSIM=$3
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPTS=$HERE/../../omcid/test/scripts
SCENARIOS=$HERE/scenarios
SOCK=/tmp/pon-olt.sock
SERIAL=ADTN00000001
WIRE_SCRIPTS="mib-reset-upload admin-state ani-g-thresholds bridge-port-count
	bridge-root circuit-pack-create evtocd-enhanced gem-encryption-state
	mac-filter-table mapper-tp-type me-attrs qos-flexibility sfu-service
	tc-pm"
export PATH=$P/sbin:$P/bin:$PATH
fail=0

check() {
	if eval "$2" > /dev/null 2>&1; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		fail=$((fail + 1))
	fi
}

olt() {
	python3 - "$SOCK" "$1" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall((sys.argv[2] + "\n").encode())
s.settimeout(2)
data = b""
while not (data.endswith(b"ok\n") or b"\nerr " in b"\n" + data):
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
sys.stdout.write(data.decode())
PY
}

ploam_state() {
	pon -j dev 2>/dev/null | python3 -c '
import json, sys
for dev in json.load(sys.stdin)["dev"]:
    if dev["id"] == int(sys.argv[1]):
        print(dev["ploam_state"])' "$1"
}

wait_state() {
	for i in $(seq 1 "$3"); do
		test "$(ploam_state "$1")" = "$2" && return 0
		sleep 0.1
	done
	test "$(ploam_state "$1")" = "$2"
}

omci_status() {
	ubus call omci status 2>/dev/null | python3 -c '
import json, sys
print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

script_run() {
	$OLTSIM -S $SOCK -u $SERIAL -T 3000 -r "$1" > "$OUT/olt-sim-$2.log" 2>&1
	rc=$?
	check "$2: $(tail -n 1 "$OUT/olt-sim-$2.log" | sed 's/^olt-sim: //')" \
		"test $rc -eq 0"
}

echo "=== pon_hwsim suite on $(uname -r), user $(id -un)"
modprobe pon_hwsim onus=2 || exit 1
ip link set ponwire0 up
ip link set ponwire1 up
mkdir -p /var/run/ubus /etc/config /etc/omci /usr/libexec/omci
cp $P/libexec/omci/* /usr/libexec/omci/
cat > /etc/config/omci <<EOF
config onu 'onu'
	option serial '$SERIAL'
	option registration_id_hex '0102030405060708'
	option version 'OpenWrt'
	option manufacturer 'OpenWrt'

config veip 'veip'
	option device 'pon0'

config uni 'lan1'
	option device 'lan1'

config iphost 'iphost0'
EOF

ubusd > $OUT/ubusd.log 2>&1 &
UBUSD=$!
sleep 0.3
check "ubusd answers" "ubus list"
pon-olt -s $SOCK -t ponolt0 -v ponwire0 ponwire1 > $OUT/pon-olt.log 2>&1 &
OLT=$!
sleep 0.3
omcid -d -s > $OUT/omcid.log 2>&1 &
OMCID=$!

check "pon0 reaches O5 under omcid" "wait_state 1 O5 100"
sleep 1.5
check "omcid status: ploam O5" "test \"\$(omci_status ploam)\" = O5"
check "omcid status: OMCC up" "test \"\$(omci_status omcc_up)\" = True"
olt status > $OUT/olt-status.txt
check "pon-olt keyed the ONU" "grep -q 'status onu $SERIAL keyed 0' $OUT/olt-status.txt"
check "omcid took the identity and started the link" "grep -q 'identity set, activation started' $OUT/omcid.log"
check "omcid saw the alloc-ids" "grep -q 'alloc-id 1030 assigned' $OUT/omcid.log"
check "no tc action module missing" "! grep -q 'Failed to load TC action module' $OUT/omcid.log"
check "the OLT received the notifications of omcid" "grep -q -E 'omci-up [1-9]' $OUT/olt-status.txt"

echo "=== the OMCI scripts over the wire"
for s in $WIRE_SCRIPTS; do
	script_run $SCRIPTS/$s.olt $s
done

echo "=== a VEIP service and traffic"
script_run $SCRIPTS/veip-service.olt veip-service
sleep 2
pon tconts > $OUT/pon-tconts.txt 2>&1
pon gems > $OUT/pon-gems.txt 2>&1
pon maps > $OUT/pon-maps.txt 2>&1
check "the kernel holds the T-CONT with alloc-id 1024" "grep -q 'alloc-id 1024' $OUT/pon-tconts.txt"
check "the kernel holds GEM port 2308" "grep -q -E '(^| )2308( |$)' $OUT/pon-gems.txt"
check "the mapper sends every P-bit to 2308" "test \$(grep -c 2308 $OUT/pon-maps.txt) -ge 8"
ip netns add olt
ip link set ponolt0 netns olt
ip -n olt addr add 192.0.2.254/24 dev ponolt0
ip -n olt link set ponolt0 up
ip addr add 192.0.2.1/24 dev pon0
ip link set pon0 up
for i in $(seq 1 50); do
	ip -j link show pon0 | grep -q LOWER_UP && break
	sleep 0.1
done
check "carrier up on pon0" "ip -j link show pon0 | grep -q LOWER_UP"
check "ping from the ONU to the OLT" "ping -c 3 -W 1 192.0.2.254"
check "ping from the OLT to the ONU" "ip netns exec olt ping -c 3 -W 1 192.0.2.1"
pon stats 1 2308 > $OUT/pon-stats.txt 2>&1
check "the GEM port counts the frames" "grep -q -E 'tx-frames [1-9]' $OUT/pon-stats.txt && grep -q -E 'rx-frames [1-9]' $OUT/pon-stats.txt"
olt status > $OUT/olt-status-traffic.txt
check "the OLT learned GEM port 2308" "grep -q 'gems 2308' $OUT/olt-status-traffic.txt"

echo "=== the PLOAM scenarios"
ip link set ponwire0 down
check "dark fibre: O1" "wait_state 1 O1 30"
check "dark fibre: the lods alarm" "pon alarms 1 | grep -q lods"
sleep 0.5
check "dark fibre: omcid sees the OMCC down" "test \"\$(omci_status omcc_up)\" = False"
check "dark fibre: the carrier is down" "! ip -j link show pon0 | grep -q LOWER_UP"
ip link set ponwire0 up
check "light: O5 again" "wait_state 1 O5 100"
sleep 1.5
check "light: omcid sees the OMCC up" "test \"\$(omci_status omcc_up)\" = True"
check "light: the lods alarm is gone" "! pon alarms 1 | grep -q lods"
olt status > $OUT/olt-status-light.txt
check "light: the same ONU-ID, activated twice" "grep -q 'status onu $SERIAL keyed 0 .* activations 2' $OUT/olt-status-light.txt"
check "light: the objects outlived the link, ping works" "ping -c 3 -W 1 192.0.2.254"

script_run $SCENARIOS/deactivate.olt deactivate
check "deactivate: O5 at the end" "test \"\$(ploam_state 1)\" = O5"
check "deactivate: omcid sees the OMCC up" "test \"\$(omci_status omcc_up)\" = True"

script_run $SCENARIOS/disable.olt disable
check "disable: O7" "wait_state 1 O7 30"
check "disable: omcid stored the disabled state" "sleep 0.5; test \"\$(cat /etc/omci/onu-disabled)\" = 1"
check "disable: omcid sees the OMCC down" "test \"\$(omci_status omcc_up)\" = False"
script_run $SCENARIOS/enable.olt enable
check "enable: O5" "wait_state 1 O5 100"
check "enable: omcid cleared the disabled state" "sleep 0.5; test \"\$(cat /etc/omci/onu-disabled)\" = 0"

script_run $SCENARIOS/reboot-mib-reset.olt reboot-mib-reset
check "reboot depth 0: omcid reset the MIB" "test \"\$(omci_status mib_data_sync)\" = 0"
script_run $SCENARIOS/reboot-depth1.olt reboot-depth1
check "reboot depth 1: omcid logged the request" "grep -q -i 'reboot' $OUT/omcid.log"
check "reboot depth 1: O5 stays" "test \"\$(ploam_state 1)\" = O5"
script_run $SCENARIOS/keys.olt keys
olt status > $OUT/olt-status-end.txt
check "keys: the ONU is keyed" "grep -q 'status onu $SERIAL keyed' $OUT/olt-status-end.txt"
check "keys: no acknowledgement error" "grep -q 'errors 0' $OUT/olt-status-end.txt"

echo "=== teardown"
kill $OMCID
wait $OMCID 2>/dev/null
kill $OLT
wait $OLT 2>/dev/null
kill $UBUSD
ip netns del olt
rmmod pon_hwsim
check "the module unloaded" "! test -d /sys/module/pon_hwsim"
dmesg | grep -E 'WARNING: |BUG: |INFO: (possible|task|rcu)|refcount_t|leaked|Call Trace|lockdep is turned off|unreferenced object' > $OUT/dmesg-bad.txt
check "the kernel log is clean" "! test -s $OUT/dmesg-bad.txt"
dmesg | grep -E -i 'pon' | tail -n 40 > $OUT/dmesg-pon.txt
echo "=== failures $fail"
exit $fail
