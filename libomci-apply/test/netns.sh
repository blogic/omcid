#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
T_SKIP=77

if [ "$1" != "--inside" ]; then
	unshare -rn true 2>/dev/null || exit $T_SKIP
	command -v ip >/dev/null || exit $T_SKIP
	command -v tc >/dev/null || exit $T_SKIP
	exec unshare -rn sh "$0" --inside "$@"
fi
shift
set -e
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || true
echo 1 >/proc/sys/net/ipv6/conf/default/disable_ipv6 2>/dev/null || true
ip link set lo up
ip link add d0 numtxqueues 40 type dummy
ip link set d0 up
ip link add d1 numtxqueues 8 type dummy
ip link set d1 up
tc qdisc add dev d1 clsact
tc filter add dev d1 egress prio 20 matchall action pass
ip link add br0 type bridge
ip link set br0 up
ip link add d2 type dummy
ip link set d2 master br0
ip link set d2 up
ip link add v0 mtu 9000 type veth peer name v1 mtu 9000
ip addr add 10.9.0.1/24 dev v0
ip link set v0 up
ip link set v1 master br0
ip link set v1 up
ip neigh add 10.9.0.3 lladdr 02:00:00:00:00:03 dev v0 nud permanent
exec "$@"
