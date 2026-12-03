# linux-apfs-mt6989

APFS (read-write) kernel module for the MT6989 (OnePlus Ace 5 Racing) host
kernel, built from upstream `linux-apfs/linux-apfs-rw` commit `e9bd164b`
("Free partially read ip bitmaps on apfs_allocate_spaceman() failure").

## Artifact

`output/apfs.ko` — 4,323,208 bytes, SHA256
`3b7c9021aefaf31a482d65147a602de1924b7e771c8e68fb50235f39d2b0dbc0`,
vermagic `6.1.115-android14-oki-xiaoxiaow SMP preempt mod_unload modversions aarch64`,
module version `e9bd164b`.

## Build

Reuses the pinned toolchain and isolated output tree prepared by
nftables-mt6989 (same build host conventions as storage-mt6989; JOBS=2 on
this EL host):

```sh
git clone --depth 1 https://github.com/linux-apfs/linux-apfs-rw.git
cd linux-apfs-rw
./genver.sh                                   # needs a tag; version.h hand-fixed to the commit hash
PATH="$PWD/../nftables-mt6989/work/toolchain/bin:$PWD/../nftables-mt6989/work/host/usr/bin:$PATH" \
LD_LIBRARY_PATH="$PWD/../nftables-mt6989/work/host/usr/lib64" \
make -C ../nftables-mt6989/work/kernel-abi-port O=$PWD/../nftables-mt6989/work/build-storage \
     ARCH=arm64 LLVM=1 LLVM_IAS=1 LOCALVERSION= -j2 M=$PWD
```

The build is an external `M=` build against the same prepared output tree;
no source or configuration change to the kernel snapshot.

## Verification (static, same gate as storage-mt6989)

`storage-mt6989/scripts/verify.py` run with `--module-dir` pointed at this
module:

```
PASS: 1 modules; 171 imports; 172 CRCs match their providers
  apfs.ko              host=172  modules=0   crcs=172  depends=-
```

- AArch64 ELF, vermagic equals the one string inside the pinned host `Image`
- all 171 imports exported by the host kernel; every modversion CRC equals
  the host's (no dependency on other modules; `depends` empty)
- no `.BTF` section (host has no `vmlinux` ELF, same as the other sets)

## Limits

Static checks only; nothing was loaded. Loading requires vermagic, modversions
and the kernel's signature/SELinux policy to match. APFS is only useful if
something on the device has APFS-formatted storage to mount.
