#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$HERE/build.py" "${1:-build}"
