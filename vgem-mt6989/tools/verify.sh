#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
: "${TARGET_SYMVERS:?Set TARGET_SYMVERS to the exact target Module.symvers}"
: "${TOOLCHAIN_BIN:?Set TOOLCHAIN_BIN to the matching LLVM toolchain bin directory}"

KO=${1:-"$HERE/vgem.ko"}
test -s "$KO" || { echo "Missing module: $KO" >&2; exit 1; }
exec python3 "$HERE/tools/verify_ko.py" "$KO" "$TARGET_SYMVERS" \
    --llvm-bin "$TOOLCHAIN_BIN"
