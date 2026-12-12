#!/system/bin/sh
# android16-6.12 nftables LKM loader. Run manually on the device via adb/root shell.
# Usage: sh load.sh [--dry-run]
# Default: show live release and wait for explicit "y" before loading.

set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
DRY=0
[ "${1:-}" = "--dry-run" ] && DRY=1

fail() { echo "ERROR: $*" >&2; exit 1; }

[ -e /proc/sys/kernel/modprobe ] || fail "not Linux"
[ "$(id -u)" = 0 ] || fail "must run as root"

LIVE_RELEASE=$(uname -r)
case "$LIVE_RELEASE" in
  6.12.*) ;;
  *) fail "unexpected running release (expected 6.12.*): $LIVE_RELEASE" ;;
esac

if [ "$(cat /proc/sys/kernel/modules_disabled 2>/dev/null || echo 0)" = "1" ]; then
  fail "module loading globally disabled (modules_disabled=1)"
fi

ORDER="nft_gki_shim nf_tables nfnetlink_osf nf_dup_netdev nf_flow_table nft_ct nft_nat nft_chain_nat nft_masq nft_limit nft_redir nft_log nft_fib nft_reject nft_compat nft_connlimit nft_numgen nft_queue nft_quota nft_tunnel nft_hash nft_osf nft_xfrm nft_tproxy nft_socket nft_dup_netdev nft_fwd_netdev nft_fib_ipv4 nft_reject_ipv4 nft_dup_ipv4 nft_fib_ipv6 nft_reject_ipv6 nft_dup_ipv6 nft_fib_inet nft_reject_inet nft_fib_netdev nft_reject_netdev nf_flow_table_inet nft_flow_offload"

echo "live release : $LIVE_RELEASE"
echo "modules.dep  :"
cat "$HERE/modules.dep" 2>/dev/null || fail "modules.dep missing next to load.sh"

for m in $ORDER; do
  [ -f "$HERE/$m.ko" ] || fail "missing $HERE/$m.ko"
done

[ "$DRY" = 1 ] && { echo "dry run ok, no module loaded"; exit 0; }

echo
echo "This will load 39 kernel modules on the running device."
printf 'Type y to continue: '
read ans
[ "$ans" = "y" ] || { echo "aborted"; exit 1; }

for m in $ORDER; do
  if [ -d "/sys/module/$m" ]; then
    echo "skip $m (already loaded)"
    continue
  fi
  echo "insmod $HERE/$m.ko"
  insmod "$HERE/$m.ko" || fail "insmod $m.ko failed (see dmesg; do not force-load)"
done

echo
echo "Loaded modules:"
cat /proc/modules | grep -E '^(nf_tables|nf_flow_table|nft_)' || true
echo "Done. No ruleset was installed and no network configuration was changed."
