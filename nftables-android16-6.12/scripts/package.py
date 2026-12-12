#!/usr/bin/env python3
"""Package Magisk / KernelSU / APatch module ZIPs for nftables-android16-6.12.

Produces two ZIPs (no deprecated META-INF/update-binary, no /system mount):
  1. nftables-android16-6.12-magisk-v1.0.zip          (boot-load via post-fs-data.sh from $MODDIR/modules/)
  2. nftables-android16-6.12-magisk-v1.0-hotload.zip  (SKIPUNZIP=1: extracts to /data/local/tmp/nftables-android16-6.12/modules/ & hot-loads in-place + post-fs-data.sh)
"""
import hashlib
from pathlib import Path
import re
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'output'
MAGISK_DIR = ROOT / 'magisk'
MOD_SRC = MAGISK_DIR / 'nftables-android16-6.12'

VERSION = '1.1'
STANDARD_ZIP = MAGISK_DIR / f'nftables-android16-6.12-magisk-v{VERSION}.zip'
HOTLOAD_ZIP = MAGISK_DIR / f'nftables-android16-6.12-magisk-v{VERSION}-hotload.zip'


def parse_deps(dep_path):
    deps = {}
    for line in dep_path.read_text().splitlines():
        if not line.strip():
            continue
        mod, rest = line.split(':', 1)
        deps[Path(mod.strip()).stem] = [Path(x).stem for x in rest.split()]
    return deps


def verify_order_in_script(label, text, deps):
    m = re.search(r'^\s*ORDER="([^"]+)"', text, re.M)
    if not m:
        raise ValueError(f'{label}: missing ORDER="..."')
    order = m.group(1).split()
    if len(order) != len(set(order)):
        raise ValueError(f'{label}: duplicate module in ORDER')
    if set(order) != set(deps):
        raise ValueError(f'{label}: module set mismatch: {set(order) ^ set(deps)}')
    seen = set()
    for mod in order:
        missing = [d for d in deps[mod] if d not in seen]
        if missing:
            raise ValueError(f'{label}: {mod} listed before deps {missing}')
        seen.add(mod)
    return order


def add_bytes(zf, arcname, data, mode=0o644):
    zi = zipfile.ZipInfo(arcname, date_time=(1980, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = (mode & 0xFFFF) << 16
    zf.writestr(zi, data)


def build_zip(out_path, module_prop_bytes, customize_bytes, post_fs_bytes, deps_bytes, ko_files):
    with zipfile.ZipFile(out_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        add_bytes(zf, 'module.prop', module_prop_bytes, 0o644)
        add_bytes(zf, 'customize.sh', customize_bytes, 0o755)
        add_bytes(zf, 'post-fs-data.sh', post_fs_bytes, 0o755)
        add_bytes(zf, 'modules/modules.dep', deps_bytes, 0o644)
        for ko in ko_files:
            add_bytes(zf, f'modules/{ko.name}', ko.read_bytes(), 0o644)


def main():
    dep_path = OUTPUT / 'modules.dep'
    if not dep_path.is_file():
        sys.exit(f'missing {dep_path}; run scripts/build.py first')
    deps = parse_deps(dep_path)

    ko_files = sorted(OUTPUT.glob('*.ko'))
    if {p.stem for p in ko_files} != set(deps):
        sys.exit('output/*.ko does not match output/modules.dep')

    load_sh = (ROOT / 'load.sh').read_text()
    post_fs = (MOD_SRC / 'post-fs-data.sh').read_text()
    cust_std = (MOD_SRC / 'customize.sh').read_text()
    cust_hot = (MOD_SRC / 'customize.hotload.sh').read_text()
    prop_std = (MOD_SRC / 'module.prop').read_text()

    verify_order_in_script('load.sh', load_sh, deps)
    verify_order_in_script('post-fs-data.sh', post_fs, deps)
    verify_order_in_script('customize.hotload.sh', cust_hot, deps)

    prop_hot = (
        f'id=nftables-android16-6.12\n'
        f'name=Android 16 6.12 nftables LKM (Hot-Load)\n'
        f'version={VERSION}-hotload\n'
        f'versionCode=2\n'
        f'author=ohmylkm\n'
        f'description=Extracts all 39 ABI-compatible android16-6.12 (6.12.69-android16-6-4k) modules (nft_gki_shim + 38 nftables) to /data/local/tmp/nftables-android16-6.12/modules (no /system mount), hot-loads in-place in dependency order on flash, and persists at post-fs-data. Supports stock GKI CONFIG_TRIM_UNUSED_KSYMS=y with full KCFI.\n'
    )

    deps_bytes = dep_path.read_bytes()
    build_zip(
        STANDARD_ZIP,
        prop_std.encode(),
        cust_std.encode(),
        post_fs.encode(),
        deps_bytes,
        ko_files,
    )
    build_zip(
        HOTLOAD_ZIP,
        prop_hot.encode(),
        cust_hot.encode(),
        post_fs.encode(),
        deps_bytes,
        ko_files,
    )

    for zpath in (STANDARD_ZIP, HOTLOAD_ZIP):
        with zipfile.ZipFile(zpath, 'r') as zf:
            names = zf.namelist()
            assert not any(n.startswith(('META-INF/', 'system/')) for n in names), f'unexpected META-INF/system in {zpath}'
            kos = {Path(n).stem for n in names if n.startswith('modules/') and n.endswith('.ko')}
            assert kos == set(deps), f'ko mismatch in {zpath}'
        sha = hashlib.sha256(zpath.read_bytes()).hexdigest()
        size_mb = zpath.stat().st_size / (1024 * 1024)
        print(f'OK {zpath.name}: {len(ko_files)} modules, {size_mb:.2f} MiB, sha256={sha[:16]}...')


if __name__ == '__main__':
    main()
