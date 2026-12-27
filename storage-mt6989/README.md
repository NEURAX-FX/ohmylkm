# storage-mt6989

NVMe target (loopback) and Btrfs kernel modules for the MT6989 (OnePlus Ace 5
Racing) host kernel, built from the same pinned upstream source snapshot that
`nftables-mt6989` already verified.

The host kernel was built with `CONFIG_NVME_TARGET=n` and `CONFIG_BTRFS_FS=n`.
Enabling them changes **no** struct layout in core kernel code (unlike
`NF_TABLES`, which shifted `struct net`). Apply the storage patches to the
pinned snapshot before building.
`patches/nvmet-buf-wasync.patch` restricts the buffered-I/O `IOCB_NOWAIT`
fast path in `nvmet_file_execute_rw()` to files that also advertise
`FMODE_BUF_RASYNC` (reads) / `FMODE_BUF_WASYNC` (writes).  Filesystems that
set only `FMODE_NOWAIT` (F2FS) previously took the fast path and then failed
the buffered NOWAIT write inside `generic_write_checks_count()` with
`-EINVAL`, which surfaced as EIO on the block device; they now use the
blocking `buffered_io_wq` path.

## Btrfs compression levels

`patches/btrfs/` is an ordered kernel patch series. It includes signed ZSTD
levels (-15 through 15), the upstream defrag range ABI and incompat flag fix,
and the [six v6 RESEND property patches](https://lore-kernel.gnuweeb.org/linux-btrfs/20261203101904.204251-1-koray.fra%40gmail.com/).
No new on-disk fields or feature bits are required.

```sh
btrfs filesystem defrag -czstd -L 15 /path/to/file
btrfs property set /path/to/directory compression zstd:15
btrfs property set /path/to/file compression zstd:-5
```

Defrag selects the level for that rewrite only. A property applies to future
writes and is inherited by new children, not existing files. A bare algorithm
inherits the mount level only for the same algorithm; `zstd:0` selects the
ZSTD default (3). Mount and property numeric levels are clamped; the defrag
ioctl rejects out-of-range levels. A property value alone does not prove an
older kernel applied the level.

## Modules

Eight modules in dependency order (the last three are what the user asked for;
the rest are pulled in by Kconfig `select` and are required at load time):

| Module | Provides | Depends on |
|---|---|---|
| `xor-neon.ko` | `xor_block_inner_neon` (arm64 NEON template) | — |
| `raid6_pq.ko` | `raid6_call`, `raid6_2data_recov`, `raid6_datap_recov`, tables | — |
| `xor.ko` | `xor_blocks` | `xor-neon.ko` |
| `xxhash_generic.ko` | crypto algorithm `xxhash64` (btrfs softdep) | — |
| `nvme-fabrics.ko` | `nvmf_*` fabric helpers | — |
| `nvmet.ko` | NVMe target core + configfs | — |
| `nvme-loop.ko` | loopback transport (`nvmet-transport-254`) | `nvmet.ko`, `nvme-fabrics.ko` |
| `btrfs.ko` | Btrfs filesystem (with POSIX ACL) | `raid6_pq.ko`, `xor.ko` |

Soft dependencies of `btrfs.ko` (`crc32c`, `sha256`, `blake2b-256`) are built
into the host kernel; `xxhash64` comes from `xxhash_generic.ko`.

## Build

Requires the prepared nftables-mt6989 work tree (toolchain, kernel source
snapshot, prepared host config). The build never touches
`nftables-mt6989/work/build-abi-port` or the source snapshot; it uses its own
output tree `nftables-mt6989/work/build-storage/`.

To add the Btrfs changes to a prepared storage source tree, run from the
repository root before building. Skip the loop if already applied. The NVMe
fix is independent; the build scripts do not apply either patch set.

```sh
K=nftables-mt6989/work/kernel-abi-port
for p in storage-mt6989/patches/btrfs/*.patch; do
    patch -d "$K" -p1 < "$p" || exit 1
done
JOBS=2 storage-mt6989/scripts/prepare.sh   # one-time: isolated build-storage tree
JOBS=2 storage-mt6989/scripts/build.sh     # build all 8 modules into storage-mt6989/output/
./storage-mt6989/scripts/verify.sh         # static verification against the host kernel
python3 storage-mt6989/tests/test_verify.py  # negative tests for the verifier
```

The scripts never load a module or touch a device. The rebuilt Btrfs module
was also tested on the physical MT6989 device; the user reports that all
device tests passed. If `inputs/boot-image/` holds a different build, point
the verifier at the matching pinned recovery files instead of changing its
hash checks:

```sh
R=nftables-mt6989/work/boot-recovery
storage-mt6989/scripts/verify.sh --image "$R/Image" --host-config "$R/target.config"
```

## How it works

- `configs/storage.fragment` — the only host options this build adds
  (`NVME_TARGET=m`, `NVME_TARGET_LOOP=m`, `BTRFS_FS=m`, `BTRFS_FS_POSIX_ACL=y`).
- `configs/expected-delta.config` — the complete list of configuration
  differences the build accepts after `olddefconfig`. Anything else (for
  example a Kconfig change that alters an ABI-relevant option) fails the build.
- `configs/modules.json` — directories in dependency order and the modules each
  produces.
- `scripts/build.py` — for each directory, an in-tree `M=<relative path>` build
  against the isolated output tree; modpost exports of earlier modules are
  chained with `KBUILD_EXTRA_SYMBOLS`; nvme directories get their upstream
  `-I$(src)` via `EXTRA_CFLAGS+=` on the make command line (Kbuild ignores
  `ccflags-y` and environment `EXTRA_CFLAGS` for external builds).
- `scripts/verify.py` — per module: AArch64 ELF check, vermagic equality with
  the one vermagic string inside the pinned host `Image`, every import resolved
  by the host export table or the set, every ARM64 modversion CRC equal to its
  provider's, `modinfo depends` equal to the providers actually used, and every
  softdep provided. All host evidence (Image, symvers, target config) is
  checked against pinned SHA256 values first.
- `tests/test_verify.py` — 12 negative cases; each must be rejected with a
  named fault, the control must pass.

## Limits

- The target-device validation passed as reported by the user. Static symbol,
  CRC and vermagic checks remain recorded separately below/in `REPORT.md`.
- Btrfs here ships with POSIX ACL enabled (`CONFIG_BTRFS_FS_POSIX_ACL=y`,
  matching every distribution kernel); this is the only deviation from pure
  Kconfig defaults and only affects `fs/btrfs` code.
- Module `.BTF` sections are absent because the host `vmlinux` ELF is not
  available (same as nftables-mt6989).
- Loading requires matching vermagic, modversions, and the kernel's own
  signature/SELinux policy. Do not force-load a mismatched module.
