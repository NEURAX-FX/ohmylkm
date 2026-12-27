# ohmylkm

Workspace for building and packaging Android kernel modules for MediaTek
MT6989 (OnePlus Ace 5 Racing), based on the public OnePlus Linux 6.1 source.

The current project is **`nftables-mt6989`**: native `nf_tables`/`nft_*`
kernel modules for a target kernel built with `CONFIG_NF_TABLES=n`, including
inet NAT, software flow offloading, bridge rules, and TPROXY/socket, plus
Magisk packaging and loader scripts.

## Contents

| Path | Purpose |
|---|---|
| `nftables-mt6989/` | Source-compatible nftables LKM project (42 modules, full ABI-compatible nft subsystem) |
| `nftables-mt6989/patches/` | Three required source patches (generation state, inet NAT, private software-flow state) |
| `nftables-mt6989/configs/` | Kbuild configuration fragment |
| `nftables-mt6989/scripts/` | Pinned build, probe and verification tooling |
| `nftables-mt6989/tests/` | Regression tests for scripts and generated ELF metadata |
| `nftables-mt6989/magisk/` | Magisk module source; `post-fs-data.sh` loads the modules |
| `nftables-mt6989/load.sh` | Manual one-shot loader for adb/root shell |
| `nftables-android16-6.12/` | Out-of-tree Android 16 6.12 (`6.12.69-android16-6-4k`) DDK nftables LKM project (39 modules: `nft_gki_shim` + 38 nftables, boot-load & `/data/local/tmp` hot-load Magisk/KSU packaging) |
| `mali-pidns-r44p1/` | Validated-callsite auxiliary LKM for Mali r44p1 context creation in PID namespaces; no GPU-module replacement (device validation pending) |
| `vgem-mt6989/` | External DRM VGEM module for MT6989 with binary and timeline syncobj flags |
| `storage-mt6989/` | NVMe target (loopback) and Btrfs external LKMs with buffered I/O fixes and per-inode compression levels |
| `ipvlan-mt6989/` | Out-of-tree `tap.ko`, `ipvlan.ko` (L2/L3 and experimental L3S), and `ipvtap.ko` for MT6989 6.1.115 with split BTF |
| `hybridswap-zram-mt6989/` | External LKM for the built-in Hybridswap loglevel getter and tagged printk calls |
| `linux-apfs-mt6989/` | APFS module build and artifacts |
| `zfs-mt6989/` | OpenZFS module build, patch and artifacts |

## Not included

This repository intentionally does **not** contain device-private or
build-specific data:

- `boot.img` and anything recovered from it (`Image`, BTF, kallsyms)
- the original target `Module.symvers`
- compiled `.ko` files, `.tar.gz` archives and Magisk zips
- `work/`, `output/` and `reports/logs/`

The target kernel config (`inputs/target.config`) and the original exported
symbol table (`inputs/Module.symvers`) are required to reproduce a binary
match. Their pinned SHA256 values are in `nftables-mt6989/inputs/manifest.json`;
supply your own copies at those paths before running `prepare.sh`. Never
replace them with a symbol table rebuilt from different source.

## Quick start

See `nftables-mt6989/README.md` for exact build, verification and Magisk
packaging instructions. In short:

```sh
export KERNEL_SOURCE=/path/to/android_kernel_oneplus_mt6989  # pinned commit
cd nftables-mt6989
JOBS=8 ./scripts/prepare.sh
JOBS=8 ./scripts/build.sh    # needs inputs/boot-image/target.btf for split .BTF
./scripts/verify.sh          # needs the local target BTF/Image inputs
```

Kbuild concurrency defaults to 8 and is capped at 8 (`JOBS` 1–8).

## Hybridswap log suppression

`hyb_zram_quiet.ko` leaves the Oplus zram driver untouched. On this device the
driver is the loadable `oplus_bsp_hybridswap_zram` module and
`hybridswap_loglevel` is its local symbol. One ARM64 entry Kprobe makes
out-of-line calls to that getter return `-1`. Inlined reads and direct `pr_*`
calls can bypass it, so a second probe returns from `_printk` before insertion
for the `HYB_ZRAM` / `[HYB_ZRAM]` prefixes and the known Oplus `hybp()` format
with that exact tag argument. Other messages follow the normal printk path.
Existing ring records and zram settings are untouched. An inlined sysfs
`hybridswap_loglevel` read may still display the original value.

Build against the device's exact prepared **ARM64 Linux 6.1.115** kernel output
and toolchain, including the original `.config`, generated headers, and
`Module.symvers`. Kprobes, kallsyms, printk, and module unload must be enabled;
kernel BTI is not supported. The module refuses to load unless both built-in
entry symbols and their supported instructions validate.

```sh
export PATH=/path/to/matching/clang/bin:$PATH
make -C hybridswap-zram-mt6989 KDIR=/path/to/exact/kernel/out test modules
```

On a recoverable test device, copy the matching `.ko` to `/data/local/tmp/`.
Use an Android root shell and confirm that **both** symbols below are listed
without a module suffix before loading. `hybridswap_loglevel` is normally
`[oplus_bsp_hybridswap_zram]` module text; the driver is a module here.

```sh
awk '$3 == "hybridswap_loglevel" || $3 == "_printk" { print $2, $3, $4 }' /proc/kallsyms
insmod /data/local/tmp/hyb_zram_quiet.ko
p=/sys/module/hyb_zram_quiet/parameters
for n in loglevel_active printk_active overrides dropped redirect_failures loglevel_missed printk_missed; do
    printf '%s=' "$n"; cat "$p/$n"
done
```

Both `*_active` values must be `1`. The old records already in the ring stay
until cleared; `dmesg` alone will keep showing that history:

```sh
dmesg -C                      # clear the ring once, after loading
```

Verify the live stream rather than the history. Some shells cannot read the
ring through `dmesg` at all; `/proc/kmsg` works from a root shell and is the
decisive check. Compare the module loaded against unloaded:

```sh
rmmod hyb_zram_quiet; timeout 2 head -c 5000000 /proc/kmsg | grep -c HYB_ZRAM
insmod /data/local/tmp/hyb_zram_quiet.ko; timeout 2 head -c 5000000 /proc/kmsg | grep -c HYB_ZRAM
```

Measured on MT6989-DS (`6.1.115-android14-oki-xiaoxiaow`): 37263 tagged
records in 2 s unloaded, 0 loaded, with `overrides` rising about 38k/s and
`dropped`, `*_missed` and `redirect_failures` at 0. Repeat the workload that
produced the spam and require no new tagged records plus a rising `overrides`.
Roll back with `rmmod hyb_zram_quiet`; do not unload the original driver or
force-load the helper. Reloading `oplus_bsp_hybridswap_zram` marks the getter
probe gone (`loglevel_active=0`); reload this helper afterwards. A reference
build or matching `vermagic` is not device validation.

The global `_printk` probe adds a trap to unrelated `_printk` calls too. It is
limited to the identified vendor formats and paths through `_printk`; nested
probe hits can be missed, and global Kprobes disarm suspends both hooks. Do not
combine this module with other instrumentation at either entry.

## Safety scope

The build and verification scripts do not load modules, write boot partitions,
change SELinux/network policy or touch kernel memory. A successful static
check is not a runtime safety guarantee. The Magisk loader is opt-in and only
runs from `post-fs-data.sh` after explicit installation and reboot.
