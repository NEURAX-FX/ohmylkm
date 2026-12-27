# zfs-mt6989

OpenZFS 2.4.99 kernel modules (`spl.ko`, `zfs.ko`) for the MT6989 (OnePlus Ace
5 Racing) host kernel, built from upstream `openzfs/zfs` master commit
`17d3768` ("zinject: count matches and injections atomically") with one local
change: [`zfs-mt6989-gpl-license.patch`](patches/zfs-mt6989-gpl-license.patch)
(applied to the clone at `../zfs/`).

## Artifacts (`output/`)

| Module | Size (stripped) | SHA256 |
|---|---|---|
| spl.ko | 235,000 | `036a15b720ea480edf27cf3143fef4ed4214a023e6da2fda66f9414c9d5d279f` |
| zfs.ko | 7,135,360 | `7099eba7745727ae61e4aaaafd7e9afa46c54c90015ce955e4ed05a968c100cb` |

Both vermagic `6.1.115-android14-oki-xiaoxiaow SMP preempt mod_unload
modversions aarch64`, version `2.4.99-1`. `zfs.ko` depends on `spl.ko` only;
`spl.ko` has no module dependencies. No `.BTF` sections (host has no
`vmlinux` ELF, same as the other module sets). Debug sections were removed
with `llvm-strip --strip-debug` from the toolchain; `.modinfo`,
`__versions` (modversions CRCs) and all loadable sections are untouched —
the stripped modules re-pass the full static verification.

## The license patch

Upstream declares `MODULE_LICENSE(ZFS_META_LICENSE)` ("CDDL") last in
`zfs_ioctl_os.c`. The host kernel exports the whole kernel crypto API
(`crypto_alloc_aead`, `crypto_shash_digest`, …) `EXPORT_SYMBOL_GPL` only, so
modpost refuses to link a CDDL-declared module against them and the build
fails. The patch declares GPL instead (keeping the upstream
`Dual MIT/GPL`/`Dual BSD/GPL` statements for lua/zstd) and sets
`META: License: GPL` so configure's `kernel_crypto_license` probe passes.

Effect: `HAVE_KERNEL_CRYPTO=1`, the KCAPI backend is used and `zfs.ko`
references 12 kernel `crypto_*` symbols (AES-GCM via
`CONFIG_CRYPTO_AES_ARM64_CE`, SHA512 via `CONFIG_CRYPTO_SHA512_ARM64_CE` on
this host) instead of the in-tree ICP software implementations.

## Build

The clone lives at `../zfs` (shallow, commit `17d3768`); userland configure
needs libuuid, extracted from Fedora `libuuid-devel` into
`../zfs/hostdeps/usr`. Kernel-only build against the pinned nftables-mt6989
trees:

```sh
cd ../zfs
export PATH="$PWD/../nftables-mt6989/work/toolchain/bin:$PWD/../nftables-mt6989/work/host/usr/bin:$PATH"
export LD_LIBRARY_PATH="$PWD/../nftables-mt6989/work/host/usr/lib64"
export KERNEL_CC=$PWD/../nftables-mt6989/work/toolchain/bin/clang
export KERNEL_LD=$PWD/../nftables-mt6989/work/toolchain/bin/ld.lld
export KERNEL_LLVM=1 KERNEL_ARCH=arm64 CC=clang
export CPPFLAGS=-I$PWD/hostdeps/usr/include LDFLAGS=-L$PWD/hostdeps/usr/lib64
./autogen.sh
./configure --with-config=kernel \
    --with-linux=../nftables-mt6989/work/kernel-abi-port \
    --with-linux-obj=../nftables-mt6989/work/build-storage
make -j8 -C module modules          # -> module/spl.ko module/zfs.ko
```

configure runs its kernel-conftest suite against the prepared
`build-storage` output tree with `KERNEL_CC`/`KERNEL_LLVM` pointing at the
pinned clang-17; every probe resolves (125 "no" results are all
API-variant probes, the chosen variants all pass).

## Verification (static, same gate as storage-mt6989)

`storage-mt6989/scripts/verify.py` functions with the license check widened
(zfs.ko carries three license declarations by upstream convention; the set
is GPL-compatible):

- spl.ko: 170 imports, 171 CRCs — all host-provided, no module dependencies
- zfs.ko: 440 imports, 441 CRCs — all resolved, depends exactly `spl`
- vermagic of both equals the one string inside the pinned host `Image`
- every modversion CRC matches its provider (host symvers / zfs exports);
  zfs exports 1149 symbols with no overlap against the host table

## Limits

Static checks only; nothing was loaded. Loading requires vermagic, modversions
and the kernel's signature/SELinux policy to match. A ZFS pool needs userland
(`zfs`, `zpool`, udev rules) which this build does not produce — kernel
modules only.
