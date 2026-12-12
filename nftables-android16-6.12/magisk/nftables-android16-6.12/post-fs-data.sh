#!/system/bin/sh
# Loads the 21 adapted android16-6.12 nftables modules in topological dependency
# order at post-fs-data (before system_server / netd).

MODDIR=${0%/*}
MODID=nftables-android16-6.12
LOG=/data/local/tmp/$MODID.log
MARK=/data/adb/$MODID/.loaded

mkdir -p /data/adb/$MODID 2>/dev/null
[ -n "${MODDIR:-}" ] || MODDIR=/data/adb/modules/$MODID

log() { echo "[$(date '+%H:%M:%S')] $*" >> "$LOG" 2>/dev/null; }

# Idempotent per boot.
if [ -f "$MARK" ] && [ "$(cat "$MARK" 2>/dev/null)" = "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" ]; then
  log "already loaded this boot"
  exit 0
fi

: > "$LOG"
log "post-fs-data start, running release: $(uname -r)"

if [ "$(cat /proc/sys/kernel/modules_disabled 2>/dev/null || echo 0)" = "1" ]; then
  log "ERROR: modules_disabled=1, cannot load"
  exit 0
fi

if [ -d "$MODDIR/modules" ]; then
  KODIR="$MODDIR/modules"
elif [ -d "/data/local/tmp/$MODID/modules" ]; then
  KODIR="/data/local/tmp/$MODID/modules"
else
  log "ERROR: no modules directory in $MODDIR/modules or /data/local/tmp/$MODID/modules"
  exit 0
fi

# Topological dependency order verified against output/modules.dep:
# shim (nft_gki_shim) -> core (nf_tables, nf_flow_table) -> common -> leaves.
ORDER="nft_gki_shim nf_tables nfnetlink_osf nf_dup_netdev nf_flow_table nft_ct nft_nat nft_chain_nat nft_masq nft_limit nft_redir nft_log nft_fib nft_reject nft_compat nft_connlimit nft_numgen nft_queue nft_quota nft_tunnel nft_hash nft_osf nft_xfrm nft_tproxy nft_socket nft_dup_netdev nft_fwd_netdev nft_fib_ipv4 nft_reject_ipv4 nft_dup_ipv4 nft_fib_ipv6 nft_reject_ipv6 nft_dup_ipv6 nft_fib_inet nft_reject_inet nft_fib_netdev nft_reject_netdev nf_flow_table_inet nft_flow_offload"

DEPFILE="$KODIR/modules.dep"

deps_loaded() {
  _m="$1"
  [ -f "$DEPFILE" ] || return 0
  _line=$(grep "^${_m}\.ko:" "$DEPFILE" 2>/dev/null || true)
  _deps=${_line#*:}
  for _d in $_deps; do
    _dn=${_d%.ko}
    [ -d "/sys/module/$_dn" ] || return 1
  done
  return 0
}

fail=0
for m in $ORDER; do
  ko="$KODIR/$m.ko"
  if [ ! -f "$ko" ]; then
    log "ERROR: missing $ko"
    fail=1
    continue
  fi
  if [ -d "/sys/module/$m" ]; then
    log "skip $m (already loaded)"
    continue
  fi
  if ! deps_loaded "$m"; then
    log "SKIP: $m dependency not loaded"
    fail=1
    continue
  fi
  if insmod "$ko" 2>>"$LOG"; then
    log "loaded $m"
  else
    log "ERROR: insmod $m failed (see dmesg; not force-loaded)"
    fail=1
  fi
done

if [ "$fail" = 0 ]; then
  cat /proc/sys/kernel/random/boot_id > "$MARK" 2>/dev/null
  log "all 39 modules loaded from $KODIR"
else
  log "one or more modules failed; check dmesg and $LOG"
fi

# Never block boot on Magisk/KSU post-fs-data timeout.
exit 0
