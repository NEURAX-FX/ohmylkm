#!/system/bin/sh
# Magisk / KernelSU / APatch installer script (hot-load edition).
# Uses SKIPUNZIP=1: no /system overlay. Extracts .ko files directly to
# /data/local/tmp/nftables-android16-6.12/modules and loads all 21 modules
# in-place in topological dependency order immediately upon flash.
# NOTE: customize.sh is sourced by the installer; never call `exit` here.

SKIPUNZIP=1

_nft_hotload_main() {
  MODID=nftables-android16-6.12
  LOG=/data/local/tmp/$MODID.log
  MARK=/data/adb/$MODID/.loaded
  TMPBASE=/data/local/tmp/$MODID
  KODIR="$TMPBASE/modules"
  DEPFILE="$KODIR/modules.dep"

  ui_print "- Installing metadata to $MODPATH (no /system mount)"
  unzip -oq "$ZIPFILE" module.prop post-fs-data.sh -d "$MODPATH"
  chmod 0755 "$MODPATH/post-fs-data.sh" 2>/dev/null || true
  ui_print "- Extracting 39 modules to $KODIR"
  rm -rf "$TMPBASE"
  mkdir -p "$TMPBASE"
  unzip -oq "$ZIPFILE" 'modules/*' -d "$TMPBASE"

  if [ "${BOOTMODE:-false}" != "true" ]; then
    ui_print "- Recovery mode detected; skipping hot-load (will load at post-fs-data on boot)"
    return 0
  fi

  LIVE_REL=$(uname -r)
  ui_print "- Hot-load: running kernel $LIVE_REL"
  case "$LIVE_REL" in
    6.12.*) ;;
    *)
      ui_print "! Warning: expected 6.12.* kernel; skipping hot-load (files kept in $KODIR)"
      return 0
      ;;
  esac

  if [ "$(cat /proc/sys/kernel/modules_disabled 2>/dev/null || echo 0)" = "1" ]; then
    ui_print "! modules_disabled=1; skipping hot-load"
    return 0
  fi
  ORDER="nft_gki_shim nf_tables nfnetlink_osf nf_dup_netdev nf_flow_table nft_ct nft_nat nft_chain_nat nft_masq nft_limit nft_redir nft_log nft_fib nft_reject nft_compat nft_connlimit nft_numgen nft_queue nft_quota nft_tunnel nft_hash nft_osf nft_xfrm nft_tproxy nft_socket nft_dup_netdev nft_fwd_netdev nft_fib_ipv4 nft_reject_ipv4 nft_dup_ipv4 nft_fib_ipv6 nft_reject_ipv6 nft_dup_ipv6 nft_fib_inet nft_reject_inet nft_fib_netdev nft_reject_netdev nf_flow_table_inet nft_flow_offload"

  mkdir -p /data/adb/$MODID 2>/dev/null
  : > "$LOG"
  echo "[$(date '+%H:%M:%S')] hot-load start (customize.sh), release: $LIVE_REL, dir: $KODIR" >> "$LOG" 2>/dev/null

  _loaded=0
  _skipped=0
  _failed=0

  for m in $ORDER; do
    ko="$KODIR/$m.ko"
    if [ ! -f "$ko" ]; then
      ui_print "  [miss] $m.ko"
      echo "ERROR: missing $ko" >> "$LOG" 2>/dev/null
      _failed=$((_failed + 1))
      continue
    fi
    if [ -d "/sys/module/$m" ]; then
      ui_print "  [skip] $m (already loaded)"
      echo "skip $m (already loaded)" >> "$LOG" 2>/dev/null
      _skipped=$((_skipped + 1))
      continue
    fi

    _dep_miss=""
    if [ -f "$DEPFILE" ]; then
      _line=$(grep "^${m}\.ko:" "$DEPFILE" 2>/dev/null || true)
      _deps=${_line#*:}
      for _d in $_deps; do
        _dn=${_d%.ko}
        if [ ! -d "/sys/module/$_dn" ]; then
          _dep_miss="$_dep_miss $_dn"
        fi
      done
    fi
    if [ -n "$_dep_miss" ]; then
      ui_print "  [dep!] $m (missing:$_dep_miss)"
      echo "ERROR: $m dependency not loaded:$_dep_miss" >> "$LOG" 2>/dev/null
      _failed=$((_failed + 1))
      continue
    fi

    if _err=$(insmod "$ko" 2>&1); then
      ui_print "  [ok]   $m"
      echo "loaded $m" >> "$LOG" 2>/dev/null
      _loaded=$((_loaded + 1))
    else
      ui_print "  [fail] $m: ${_err:-insmod failed}"
      echo "ERROR: insmod $m failed: $_err" >> "$LOG" 2>/dev/null
      _failed=$((_failed + 1))
    fi
  done

  if [ "$_failed" -eq 0 ]; then
    cat /proc/sys/kernel/random/boot_id > "$MARK" 2>/dev/null
    ui_print "- Hot-load complete: $_loaded loaded, $_skipped already loaded (0 failed)"
    ui_print "- Ready to use now without reboot; also persists via post-fs-data.sh"
  else
    ui_print "! Hot-load finished with errors: $_loaded loaded, $_skipped skipped, $_failed failed"
    ui_print "! Check dmesg and $LOG (do not force-load)"
  fi
  return 0
}

_nft_hotload_main
unset -f _nft_hotload_main
