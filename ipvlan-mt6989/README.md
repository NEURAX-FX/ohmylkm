# ipvlan-mt6989

Out-of-tree `tap.ko`, `ipvlan.ko` (L2/L3 and experimental L3S), and `ipvtap.ko` for MediaTek MT6989 (OnePlus Ace 5 Racing, `6.1.115-android14-oki-xiaoxiaow`).

## L3S on a host without L3 master support

The host kernel was compiled with `CONFIG_IPVLAN=n`, `CONFIG_TAP=n`, and `CONFIG_NET_L3_MASTER_DEV=n`. Upstream Kconfig makes `CONFIG_IPVLAN_L3S` default `y` and `select NET_L3_MASTER_DEV`, which adds `l3mdev_ops` to `struct net_device` and alters `struct net`, `struct inet_sock`, `struct ipv6_pinfo`, and `struct fib_rule`.

The build defines `CONFIG_IPVLAN_L3S` only for the external build. It applies `patches/0001-ipvlan-l3s-prerouting.patch` to the staged `work/src/ipvlan_l3s.c`, without changing host headers, config, or the upstream source tree.

In L3S mode, incoming packets stay on the lower device through normal IPv4/IPv6 `PRE_ROUTING` processing. An `INT_MAX` hook looks up the destination on that IPVLAN port and routes matching packets using the child device. The upstream `LOCAL_IN` hook sets the receiving device and counts RX. All four hooks share the upstream per-network-namespace registration and reference count. L2 and L3 keep their normal receive paths.

Unlike the native `l3mdev_ops` callback, this hook runs *inside* `PRE_ROUTING`. Ordering relative to other hooks at `INT_MAX` is not guaranteed. Static checks do not prove bidirectional traffic or connection tracking on the device. Mode is shared across all children of a lower device, including IPVTAP.

## Modules (load order)

| Order | Module | Depends | RTNL alias | Role |
|---|---|---|---|---|
| 1 | `tap.ko` | — | — | Generic TAP chardev/queue core (`EXPORT_SYMBOL_GPL` for `ipvtap`) |
| 2 | `ipvlan.ko` | — | `rtnl-link-ipvlan` | IPVLAN L2/L3/L3S virtual NIC driver |
| 3 | `ipvtap.ko` | `tap`, `ipvlan` | `rtnl-link-ipvtap` | IPVLAN-backed TAP chardev interface |

All three modules carry split `.BTF` encoded against `nftables-mt6989/inputs/boot-image/target.btf` (no `.BTF.base`).

## Build & verify

Requires the prepared `nftables-mt6989` workspace (`work/kernel`, `work/build-baseline`, `work/toolchain`, `work/host`, and `inputs/boot-image/`).

```sh
JOBS=8 ./ipvlan-mt6989/scripts/build.sh
./ipvlan-mt6989/scripts/verify.sh
```

Outputs are written to `ipvlan-mt6989/output/{tap,ipvlan,ipvtap}.ko`.

## Device load & smoke test

Push `output/*.ko` and `load.sh` to `/data/local/tmp/ipvlan/` on a rooted device:

```sh
su -c 'sh /data/local/tmp/ipvlan/load.sh /data/local/tmp/ipvlan'
# Use an idle Ethernet-like lower device with no other IPVLAN/IPVTAP children.
su -c 'ip link add link wlan0 name ipvlan0 type ipvlan mode l2 && ip -d link show ipvlan0 && ip link del ipvlan0'
su -c 'ip link add link wlan0 name ipvtap0 type ipvtap mode l2 && ls -l /dev/tap* && ip link del ipvtap0'
su -c 'ip link add link wlan0 name ipvl3s0 type ipvlan mode l3s && ip -d link show ipvl3s0 && ip link del ipvl3s0'
# Unload:
su -c 'sh /data/local/tmp/ipvlan/load.sh --unload'
```

Use a full iproute2 `ip` with `mode l3s` support. For a traffic test, keep the L3S link up, assign test addresses and route them via the lower device from a separate peer. Check IPv4 and IPv6 replies, child RX counters and conntrack in the lower device's namespace before deleting the link. Local sibling traffic alone does not exercise the external receive path.
