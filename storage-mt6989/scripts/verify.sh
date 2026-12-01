#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
NFT="$HERE/../../nftables-mt6989"
exec python3 "$HERE/verify.py" \
    --module-dir "$HERE/../output" \
    --image "$NFT/inputs/boot-image/Image" \
    --host-config "$NFT/inputs/target.config" \
    --target-symvers "$NFT/inputs/Module.symvers" \
    --module-exports "$HERE/../reports/storage-module-exports.symvers" \
    --llvm-bin "$NFT/work/toolchain/bin" "$@"
