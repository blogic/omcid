#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# The OMCI scripts of omcid/test/scripts that need no fake of the host
# build, each after a MIB reset, over the wire against the real daemon.
. "${0%/*}/../lib.sh"

WIRE_SCRIPTS="mib-reset-upload admin-state ani-g-thresholds bridge-port-count
	bridge-root circuit-pack-create evtocd-enhanced gem-encryption-state
	mac-filter-table mapper-tp-type me-attrs qos-flexibility sfu-service
	tc-pm"

stack_start

for script in $WIRE_SCRIPTS; do
	script_run "$SCRIPTS/$script.olt" -r
done

check "O5 at the end" state_is "$DEV0" O5
