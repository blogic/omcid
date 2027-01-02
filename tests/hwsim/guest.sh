#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# The init of the guest: runs the tests named on the kernel command line.

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
exec < /dev/console > /dev/console 2>&1
mkdir -p /dev/pts /run /tmp /var/run /var/lock /logs
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /tmp
mount -t 9p -o trans=virtio,version=9p2000.L logs /logs || {
	echo "hwsim: no log share"
	poweroff -f
}

arg() {
	sed -n "s/.*hwsim\.$1=\([^ ]*\).*/\1/p" /proc/cmdline
}

HWSIM=/opt/hwsim/hwsim
BAD='WARNING: |BUG: |INFO: (possible|task|rcu)|refcount_t|leaked|Call Trace|lockdep is turned off|unreferenced object|Oops|Unable to handle'
export PATH=/opt/hwsim/sbin:/opt/hwsim/bin:/usr/sbin:/usr/bin:/sbin:/bin
TIME_SCALE=$(arg scale)
export TIME_SCALE
ip link set lo up
: > /logs/results

for name in $(arg tests | tr , ' '); do
	export OUT=/logs/$name
	mkdir -p "$OUT"
	dmesg -c > /dev/null
	start=$(cut -d. -f1 /proc/uptime)
	sh "$HWSIM/tests/$name.sh" > "$OUT/test.log" 2>&1
	rc=$?
	dmesg > "$OUT/dmesg.log"
	grep -E "$BAD" "$OUT/dmesg.log" > "$OUT/dmesg-bad.log" && rc=99
	echo "$name $rc $(($(cut -d. -f1 /proc/uptime) - start))" >> /logs/results
done
echo done >> /logs/results
sync
umount /logs
poweroff -f
