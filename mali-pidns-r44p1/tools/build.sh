#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
: "${KDIR:?Set KDIR to the exact prepared build output for the running kernel}"
: "${TOOLCHAIN_BIN:?Set TOOLCHAIN_BIN to the matching LLVM toolchain bin directory}"
export PATH="$TOOLCHAIN_BIN:$PATH"
if [ -n "${HOST_TOOLS:-}" ]; then
    export PATH="$HOST_TOOLS/usr/bin:$PATH"
    export LD_LIBRARY_PATH="$HOST_TOOLS/usr/lib64:${LD_LIBRARY_PATH:-}"
fi
JOBS=${JOBS:-2}
case "$JOBS" in 1|2) ;; *) echo 'JOBS must be 1 or 2' >&2; exit 1 ;; esac
for input in .config include/generated/autoconf.h include/generated/utsrelease.h Module.symvers; do
    test -s "$KDIR/$input" || { echo "Missing $KDIR/$input" >&2; exit 1; }
done
for option in CONFIG_ARM64 CONFIG_KPROBES CONFIG_KALLSYMS CONFIG_MODULES; do
    grep -qx "$option=y" "$KDIR/.config" || { echo "$option=y required" >&2; exit 1; }
done
if ! grep -qx 'CONFIG_PID_NS=y' "$KDIR/.config"; then
    if [ "${ALLOW_NO_PID_NS_BUILD_TEST:-0}" != 1 ]; then
        echo 'PID_NS is disabled. This cannot be the matching namespace-enabled device config.' >&2
        echo 'For an explicitly non-deployable build check only: ALLOW_NO_PID_NS_BUILD_TEST=1' >&2
        exit 1
    fi
    echo 'WARNING: compilation check only; PID_NS=n configuration is NOT the reproduction kernel.' >&2
fi
printf 'Building with kernel release: '
cat "$KDIR/include/config/kernel.release"
exec make -C "$KDIR" M="$HERE" ARCH=arm64 LLVM=1 LLVM_IAS=1 \
    LOCALVERSION= -j"$JOBS" modules "$@"
