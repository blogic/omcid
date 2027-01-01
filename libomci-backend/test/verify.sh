#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-only
# The image check of the host tests: an image that starts with "hang"
# never ends, one that starts with "good" passes and prints the version
# "r1-good", one that starts with "bare" passes and prints nothing, any
# other fails.

case "$(head -c 4 "$1")" in
hang) exec sleep 600 ;;
good) echo r1-good; exit 0 ;;
bare) exit 0 ;;
esac
exit 1
