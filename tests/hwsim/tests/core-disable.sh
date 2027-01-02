#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>
#
# The PON core without an OLT: userspace stops and starts the upstream link of
# a lit ONU.
. "${0%/*}/../lib.sh"

module_load
check "pon1 takes an identity" onu_identity 1
light_on 1
check "pon1 takes enable" onu_link 1 1
check "pon1 reaches O2-3" wait_state "$DEV1" O2-3 2

check "pon1 takes disable" onu_link 1 0
check "pon1 disabled: O1" wait_state "$DEV1" O1 2
check "pon1 no LODS disabled" alarm_clear "$DEV1" lods
check "pon1 takes enable again" onu_link 1 1
check "pon1 enabled: O2-3" wait_state "$DEV1" O2-3 2
