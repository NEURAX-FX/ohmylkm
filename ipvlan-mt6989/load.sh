#!/system/bin/sh
# Manual one-shot loader for MT6989 6.1.115 tap / ipvlan (L2/L3/L3S) / ipvtap modules.
# Usage:
#   sh load.sh [module_dir]           # load tap -> ipvlan -> ipvtap
#   sh load.sh --unload               # unload ipvtap -> ipvlan -> tap
set -eu

if [ "${1:-}" = "--unload" ]; then
    for mod in ipvtap ipvlan tap; do
        if grep -q "^${mod} " /proc/modules 2>/dev/null; then
            rmmod "$mod"
            echo "unloaded $mod"
        fi
    done
    exit 0
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
MOD_DIR="${1:-$SCRIPT_DIR/output}"
if [ ! -f "$MOD_DIR/ipvlan.ko" ] && [ -f "$SCRIPT_DIR/ipvlan.ko" ]; then
    MOD_DIR="$SCRIPT_DIR"
fi

for mod in tap ipvlan ipvtap; do
    if grep -q "^${mod} " /proc/modules 2>/dev/null; then
        echo "already loaded: $mod"
        continue
    fi
    ko="$MOD_DIR/${mod}.ko"
    if [ ! -f "$ko" ]; then
        echo "missing module: $ko" >&2
        exit 1
    fi
    insmod "$ko"
    echo "loaded $mod"
done
