#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# The module unloads after a service with traffic and loads again with clean
# devices.
. "${0%/*}/../lib.sh"

list_empty() {
	pon -j "$1" | json_test "length(d.$2) == 0"
}

stack_start
service_start
uplink_start
check "ping from the ONU to the OLT" ping_olt

stack_stop
check "pon0 is gone" test ! -e /sys/class/net/pon0
check "ponwire0 is gone" test ! -e /sys/class/net/ponwire0

module_load
check "after the reload: O1" state_is "$DEV0" O1
check "after the reload: no T-CONT" list_empty tconts tcont
check "after the reload: no GEM port" list_empty gems gem
check "after the reload: no mapper rule" list_empty maps gem_map
