#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
(
    cd "$HERE"
    sha256sum -c SOURCES.sha256
)

: "${KDIR:?Set KDIR to the exact prepared build output for the running kernel}"
: "${TOOLCHAIN_BIN:?Set TOOLCHAIN_BIN to the matching LLVM toolchain bin directory}"

export PATH="$TOOLCHAIN_BIN:$PATH"
if [ -n "${HOST_TOOLS:-}" ]; then
    export PATH="$HOST_TOOLS/usr/bin:$PATH"
    export LD_LIBRARY_PATH="$HOST_TOOLS/usr/lib64:${LD_LIBRARY_PATH:-}"
fi

JOBS=${JOBS:-2}
case "$JOBS" in
    1|2) ;;
    *) echo 'JOBS must be 1 or 2' >&2; exit 1 ;;
esac

for input in .config include/generated/autoconf.h include/generated/utsrelease.h Module.symvers; do
    test -s "$KDIR/$input" || { echo "Missing $KDIR/$input" >&2; exit 1; }
done

for option in CONFIG_ARM64 CONFIG_DRM CONFIG_DRM_GEM_SHMEM_HELPER CONFIG_MODULES CONFIG_MODVERSIONS CONFIG_CFI_CLANG CONFIG_LTO_NONE; do
    grep -qx "$option=y" "$KDIR/.config" || { echo "$option=y required" >&2; exit 1; }
done

if grep -Eq '^CONFIG_DRM_VGEM=(y|m)$' "$KDIR/.config"; then
    echo 'CONFIG_DRM_VGEM is already enabled; refusing a duplicate external provider' >&2
    exit 1
fi

printf 'Building with kernel release: '
cat "$KDIR/include/config/kernel.release"
exec make -C "$KDIR" M="$HERE" ARCH=arm64 LLVM=1 LLVM_IAS=1 \
    LOCALVERSION= -j"$JOBS" modules "$@"
