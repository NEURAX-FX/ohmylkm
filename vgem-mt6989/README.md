# MT6989 VGEM external LKM

This external module builds the Linux 6.1 VGEM driver for MT6989. Its only
driver change is in `vgem_driver.driver_features`: it retains `DRIVER_GEM`
and `DRIVER_RENDER` and advertises `DRIVER_SYNCOBJ` and
`DRIVER_SYNCOBJ_TIMELINE` for binary and timeline sync objects.

The target kernel currently has:

```text
CONFIG_DRM=y
CONFIG_DRM_GEM_SHMEM_HELPER=y
# CONFIG_DRM_VGEM is not set
```

The DRM core and GEM shmem helper are already built into vmlinux and export
the symbols required by VGEM. Enabling `CONFIG_DRM_VGEM=m` in an in-tree
kernel build is therefore unnecessary for this external-module project.
The build script refuses to build a duplicate provider when the target KDIR
already has `CONFIG_DRM_VGEM=y` or `m`.

## Build

`KDIR` must be the exact prepared output for the running kernel, including
its generated headers and the original target `Module.symvers`:

```sh
W=/path/to/ohmylkm/nftables-mt6989/work
cd /path/to/ohmylkm/vgem-mt6989
KDIR="$W/build-abi-port" \
TOOLCHAIN_BIN="$W/toolchain/bin" \
HOST_TOOLS="$W/host" \
JOBS=2 ./tools/build.sh
```

For a low-level Kbuild invocation, put the matching LLVM tools on `PATH`
first. Unlike `tools/build.sh`, this path does not check source hashes or
configuration prerequisites:

```sh
PATH="$W/toolchain/bin:$PATH" make KDIR="$W/build-abi-port" JOBS=2 modules
```

The script accepts only `JOBS=1` or `JOBS=2`, matching the repository's
existing Kbuild limit. It does not load the module or modify kernel policy.

## Static verification

Verify every undefined import and every ARM64 modversion CRC against the
original target export table:

```sh
TARGET_SYMVERS="$W/../inputs/Module.symvers" \
TOOLCHAIN_BIN="$W/toolchain/bin" \
./tools/verify.sh

modinfo ./vgem.ko
```

A successful check is expected to report 52 exported imports and 53 matching
CRCs, including `module_layout`. This proves compatibility with the supplied
symbol table only; it is not a connected-device or runtime test.

The artifact hash, vermagic and verification results are in [REPORT.md](REPORT.md).

## Runtime safety

Do not force-load a mismatched module and do not bypass vermagic, modversion,
KCFI, signature, or SELinux checks. Before any device test, confirm the live
kernel release, target configuration, exported symbols, module policy, and
`/dev/dri` state. Loading an unsigned module may taint the kernel even when
`CONFIG_MODULE_SIG_FORCE` is disabled. No automatic loader is included here;
manual device testing is deliberately a separate step.

## Provenance

The driver sources are based on the same pinned kernel commit as `nftables-mt6989`:

```text
OnePlusOSS/android_kernel_oneplus_mt6989
b1ea2c8ce2ef0f73927a593aa450f88143e3584a
```

`SOURCES.sha256` pins the patched `vgem_drv.c` and the two unchanged files; `tools/build.sh`
checks these hashes before invoking Kbuild. Generated `.ko`, `.o`, and
Kbuild metadata are ignored by Git, not removed from the local build.

The feature change does not modify the target kernel ABI. Re-run the import,
CRC, vermagic, and target-BTF checks after any kernel source, configuration,
compiler, or device-image change.
