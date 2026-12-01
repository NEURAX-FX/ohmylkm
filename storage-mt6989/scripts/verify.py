#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static verification of the storage module set against the exact host kernel.

For every module it checks:
  * ELF64 little-endian AArch64 relocatable object
  * vermagic equals the single vermagic string recorded in the host kernel image
  * every undefined symbol is provided, either by the host export table
    (vmlinux) or by a module of this set
  * every ARM64 modversion CRC equals the CRC of its provider
  * module_layout CRC, GPL license, and that modinfo "depends" equals the
    providers actually used

The host evidence itself is checked against pinned SHA256 values first, so a
different image or symbol table cannot be used as the reference by mistake.

It never loads a module and proves nothing about runtime behaviour.
"""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

# Modversion record on ARM64: u64 CRC followed by char name[56].
VERSION_RECORD = 64
# Bounded character classes only: an unbounded \S+ before a literal
# backtracks catastrophically on a 36 MB binary image.
VERMAGIC = re.compile(rb'(?<![0-9A-Za-z_.-])([0-9][0-9A-Za-z_.+-]* SMP [a-z_ ]+? modversions aarch64)(?![0-9A-Za-z_.-])')
# SHA256 of the host evidence; same values as nftables-mt6989/inputs/manifest.json and its
# boot-image recovery record (that record is private and gitignored, so pin it here too).
PINS = {
    'Module.symvers': 'fab1af59397cb4c2dfc900f0c08e5ee32f660d6aa9113481528fa9c1d0f71a96',
    'Image': '7fd80080035365a1e98ec2e9107e05cd5f036f73c955ee9d36226f000b6c126f',
    'target.config': '02afd1a2394053e3c53b43650e602256e933f966dd56e0bcd4324c7509dac5fa',
}
# A soft dependency names a module file or a crypto algorithm, not a Kconfig symbol, so
# each one is mapped explicitly to what provides it: either a module of this set or the
# host option that builds it in. An unmapped soft dependency fails verification.
HOST_BUILTIN_SOFTDEP = {
    'crc32c': 'CONFIG_CRYPTO_CRC32C',
    'sha256': 'CONFIG_CRYPTO_SHA256',
    'blake2b-256': 'CONFIG_CRYPTO_BLAKE2B',
}
SET_SOFTDEP = {
    'xxhash64': 'xxhash_generic',
}


def fail(message):
    raise SystemExit('FAIL: ' + message)

def parse_config(text):
    """Kconfig-style text -> {CONFIG_X: 'y' | 'm' | 'n' | value}; absent options are missing."""
    result = {}
    for line in text.splitlines():
        if line.startswith('CONFIG_') and '=' in line:
            key, value = line.split('=', 1)
            result[key] = value
        elif re.fullmatch(r'# CONFIG_\w+ is not set', line):
            result[line.split()[1]] = 'n'
    return result


def run(binary, *params):
    proc = subprocess.run([str(binary), *map(str, params)], capture_output=True, text=True)
    if proc.returncode:
        fail(f'{Path(binary).name} failed: {proc.stderr.strip()}')
    return proc.stdout


def require_pinned(path):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if PINS.get(path.name) != digest:
        fail(f'{path}: SHA256 {digest} is not the pinned host {path.name}')


def host_vermagic(image):
    """The one vermagic string compiled into the host kernel image."""
    found = set(match.group(1) for match in VERMAGIC.finditer(image.read_bytes()))
    if len(found) != 1:
        fail(f'{image.name}: expected exactly one vermagic string, found {sorted(found)}')
    return found.pop().decode('ascii')


def parse_symvers(text, origin):
    """CRC, providing module and export type for each exported symbol."""
    table = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 4:
            name, crc, module = fields[1], int(fields[0], 16), fields[2]
            if name in table and table[name][:2] != (crc, module):
                fail(f'conflicting duplicate export of {name} in {origin}')
            table[name] = (crc, module, fields[3])
    if not table:
        fail(f'no symbols in {origin}')
    return table


def parse_versions(dump, name):
    """Decode `llvm-readelf -x __versions` into name -> CRC."""
    raw = bytearray()
    for line in dump.splitlines():
        if not re.match(r'^\s*0x[0-9a-f]+\s', line):
            continue
        for word in line.split()[1:5]:
            if re.fullmatch(r'[0-9a-fA-F]{8}', word):
                raw.extend(bytes.fromhex(word))
            else:
                break
    if not raw or len(raw) % VERSION_RECORD:
        fail(f'{name}: missing or unexpected ARM64 __versions layout')
    versions = {}
    for offset in range(0, len(raw), VERSION_RECORD):
        entry = raw[offset:offset + VERSION_RECORD]
        versions[entry[8:].split(b'\0', 1)[0].decode('ascii')] = int.from_bytes(entry[:8], 'little')
    return versions


def check_elf(path):
    data = path.read_bytes()
    if data[:6] != b'\x7fELF\x02\x01':
        fail(f'{path.name}: not a little-endian ELF64 object')
    if struct.unpack_from('<HH', data, 16) != (1, 183):
        fail(f'{path.name}: not an AArch64 relocatable object')


def modinfo(text, field):
    """Values of one key from `llvm-readelf -p .modinfo` ("[ offset] key=value" lines)."""
    prefix = '] ' + field + '='
    return [line.split(prefix, 1)[1] for line in text.splitlines() if prefix in line]


def one(info, field, name):
    values = modinfo(info, field)
    if len(values) != 1:
        fail(f'{name}: expected exactly one {field} in .modinfo, found {values}')
    return values[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--module-dir', type=Path, required=True)
    parser.add_argument('--image', type=Path, required=True, help='host kernel Image; source of the expected vermagic')
    parser.add_argument('--target-symvers', type=Path, required=True)
    parser.add_argument('--module-exports', type=Path, required=True,
                        help='combined modpost output of this module set')
    parser.add_argument('--llvm-bin', type=Path, required=True)
    parser.add_argument('--host-config', type=Path, required=True,
                        help='the configuration the host kernel was built with')
    parser.add_argument('--json', type=Path, help='also write the per-module result here')
    args = parser.parse_args()

    require_pinned(args.target_symvers)
    require_pinned(args.image)
    require_pinned(args.host_config)
    llvm = lambda name: args.llvm_bin / name
    expected_vermagic = host_vermagic(args.image)
    host = parse_symvers(args.target_symvers.read_text(), args.target_symvers)
    built = parse_symvers(args.module_exports.read_text(), args.module_exports)
    overlap = sorted(set(host) & set(built))
    if overlap:
        fail('module set re-exports host symbols: ' + ', '.join(overlap[:8]))
    modules = sorted(args.module_dir.glob('*.ko'))
    if not modules:
        fail(f'no modules in {args.module_dir}')
    module_names = {path.stem for path in modules}
    host_config = parse_config(args.host_config.read_text())
    for symbol in ('CONFIG_BTRFS_FS', 'CONFIG_NVME_TARGET', 'CONFIG_NVME_TARGET_LOOP', 'CONFIG_NVME_FABRICS',
                   'CONFIG_RAID6_PQ', 'CONFIG_XOR_BLOCKS', 'CONFIG_CRYPTO_XXHASH'):
        if host_config.get(symbol, 'n') != 'n':
            fail(f'host kernel already has {symbol}={host_config[symbol]}; an external copy would duplicate it')

    report, imports_total, crcs_total = {}, 0, 0
    for path in modules:
        name = path.name
        check_elf(path)
        info = run(llvm('llvm-readelf'), '-p', '.modinfo', path)
        vermagic = one(info, 'vermagic', name)
        if vermagic != expected_vermagic:
            fail(f'{name}: vermagic {vermagic!r} != host {expected_vermagic!r}')
        license = one(info, 'license', name).lower()
        if not license.startswith('gpl'):
            fail(f'{name}: unexpected license {license!r}')
        # `llvm-nm -u` prints "         U symbol_name"; the name is the last field.
        undefined = {line.split()[-1] for line in run(llvm('llvm-nm'), '-u', path).splitlines() if line.split()}
        if not undefined:
            fail(f'{name}: no undefined symbols; not a kernel module')
        versions = parse_versions(run(llvm('llvm-readelf'), '-x', '__versions', path), name)
        if undefined - versions.keys():
            fail(f'{name}: imports without CRC: ' + ', '.join(sorted(undefined - versions.keys())))
        if 'module_layout' not in versions:
            fail(f'{name}: missing module_layout CRC')
        providers = {}
        for symbol, crc in versions.items():
            provider = host.get(symbol) or built.get(symbol)
            if provider is None:
                fail(f'{name}: {symbol} is exported by neither the host kernel nor this module set')
            if provider[0] != crc:
                fail(f'{name}: CRC mismatch for {symbol}: module={crc:#x}, provider={provider[0]:#x}')
            providers[symbol] = provider[1]
        from_host = sum(1 for module in providers.values() if module == 'vmlinux')
        # The export table names a provider by its path without ".ko"
        # ("lib/raid6/raid6_pq"); the module's name is the last path component.
        needed = {Path(module).name for module in providers.values() if module != 'vmlinux'}
        if not needed <= module_names:
            fail(f'{name}: imports from modules outside the set: {sorted(needed - module_names)}')
        depends = sorted(filter(None, one(info, 'depends', name).split(',')))
        if depends != sorted(needed):
            fail(f'{name}: dependency graph mismatch: modinfo={depends}, resolved={sorted(needed)}')
        # Soft dependencies are resolved by the user-space loader at load time. Each one
        # must exist as a module of this set or be built into the host kernel.
        soft = set()
        for entry in modinfo(info, 'softdep'):
            for part in entry.split()[1:]:
                if part not in ('pre:', 'post:'):
                    soft.add(part)
        missing_soft = sorted(m for m in soft
                              if m not in module_names
                              and SET_SOFTDEP.get(m) not in module_names
                              and host_config.get(HOST_BUILTIN_SOFTDEP.get(m, ''), 'n') != 'y')
        if missing_soft:
            fail(f'{name}: soft dependencies with no provider: {missing_soft}')
        report[name] = {'imports_from_host': from_host, 'imports_from_modules': len(providers) - from_host,
                        'crcs': len(versions), 'depends': depends, 'softdep': sorted(soft)}
        imports_total += len(undefined)
        crcs_total += len(versions)

    print(f'PASS: {len(modules)} modules; {imports_total} imports; {crcs_total} CRCs match their providers')
    for name, row in report.items():
        print(f"  {name:20s} host={row['imports_from_host']:<4} modules={row['imports_from_modules']:<3} "
              f"crcs={row['crcs']:<4} depends={' '.join(row['depends']) or '-'}")
    if args.json:
        args.json.write_text(json.dumps({'vermagic': expected_vermagic, 'modules': report}, indent=2) + '\n')
    print('This checks the supplied symbol tables and module metadata; it does not load modules or prove runtime behaviour.')


if __name__ == '__main__':
    try:
        main()
    except SystemExit as error:
        if str(error).startswith('FAIL: '):
            print(error, file=sys.stderr)
            sys.exit(1)
        raise
