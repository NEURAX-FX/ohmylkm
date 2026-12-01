#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Negative tests for scripts/verify.py: each case must be REJECTED, the control must pass.

Every case corrupts a copy of a real built module or a real input, runs the real
verifier, and asserts a non-zero exit whose message names the fault.
"""
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NFT = ROOT.parent / 'nftables-mt6989'
VERIFIER = ROOT / 'scripts' / 'verify.py'
LLVM = NFT / 'work' / 'toolchain' / 'bin'
INPUTS = {'image': NFT / 'inputs/boot-image/Image', 'host-config': NFT / 'inputs/target.config',
          'target-symvers': NFT / 'inputs/Module.symvers',
          'module-exports': ROOT / 'reports/storage-module-exports.symvers',
          'llvm-bin': LLVM}
CASES = []


def case(title):
    def register(function):
        CASES.append((title, function))
        return function
    return register


def verify(tmp, **overrides):
    arguments = dict(INPUTS, **{'module-dir': ROOT / 'output'})
    arguments.update(overrides)
    command = [sys.executable, str(VERIFIER)]
    for key, value in arguments.items():
        command += ['--' + key, str(value)]
    return subprocess.run(command, capture_output=True, text=True)


def modules(tmp):
    """A private copy of the built modules that a case may corrupt."""
    target = Path(tmp) / 'out'
    shutil.copytree(ROOT / 'output', target)
    return target


def rewrite(module, edit):
    data = bytearray(module.read_bytes())
    edit(data)
    module.write_bytes(data)


@case('control: real modules against real inputs pass')
def control(tmp):
    result = verify(tmp)
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith('PASS: 8 modules'), result.stdout


@case('one flipped CRC byte on a host import of btrfs.ko')
def flipped_crc(tmp):
    out = modules(tmp)
    dump = subprocess.run([str(LLVM / 'llvm-readelf'), '-SW', str(out / 'btrfs.ko')],
                          capture_output=True, text=True, check=True).stdout
    line = next(l for l in dump.splitlines() if ' __versions ' in l)
    offset, size = int(line.split()[4], 16), int(line.split()[5], 16)
    rewrite(out / 'btrfs.ko', lambda d: d.__setitem__(offset, d[offset] ^ 0x01))
    result = verify(tmp, **{'module-dir': out})
    assert result.returncode != 0 and 'CRC mismatch' in result.stderr, result.stderr


@case('version record for crc32c corrupted so it matches no CRC entry')
def corrupted_record_name(tmp):
    out = modules(tmp)
    # Corrupt the version record so its name no longer matches the ELF symbol the
    # import resolves to; the verifier must fail on the CRC-less record, not pass.
    dump = subprocess.run([str(LLVM / 'llvm-readelf'), '-SW', str(out / 'btrfs.ko')],
                          capture_output=True, text=True, check=True).stdout
    line = next(l for l in dump.splitlines() if ' __versions ' in l)
    offset, size = int(line.split()[4], 16), int(line.split()[5], 16)
    def edit(data):
        section = bytes(data[offset:offset + size])
        position = section.find(b'crc32c\0')
        assert position > 0 and position % 64 == 8, 'crc32c must start a version record'
        data[offset + position] = ord('x')
    rewrite(out / 'btrfs.ko', edit)
    result = verify(tmp, **{'module-dir': out})
    assert result.returncode != 0 and 'imports without CRC: crc32c' in result.stderr, result.stderr


@case('provider export of raid6_call removed from the module export table')
def missing_provider_export(tmp):
    table = Path(tmp) / 'exports.symvers'
    table.write_text(''.join(l for l in INPUTS['module-exports'].read_text().splitlines(True)
                             if l.split('\t')[1:2] != ['raid6_call']))
    result = verify(tmp, **{'module-exports': table})
    assert result.returncode != 0 and 'raid6_call is exported by neither' in result.stderr, result.stderr


@case('module-provider CRC differs from the importing module')
def provider_crc_mismatch(tmp):
    table = Path(tmp) / 'exports.symvers'
    rows = []
    for line in INPUTS['module-exports'].read_text().splitlines(True):
        fields = line.split('\t')
        rows.append('0x00000001\t' + '\t'.join(fields[1:]) if fields[1:2] == ['raid6_call'] else line)
    table.write_text(''.join(rows))
    result = verify(tmp, **{'module-exports': table})
    assert result.returncode != 0 and 'CRC mismatch for raid6_call' in result.stderr, result.stderr


@case('wrong vermagic in one module')
def wrong_vermagic(tmp):
    out = modules(tmp)
    module = out / 'nvmet.ko'
    def edit(data):
        position = data.find(b'vermagic=6.1.115')
        assert position > 0
        data[position + 11] = ord('7')          # 6.1.115 -> 6.7.115
    rewrite(module, edit)
    result = verify(tmp, **{'module-dir': out})
    assert result.returncode != 0 and "vermagic '6.7.115" in result.stderr, result.stderr


@case('a module of the set is missing while another depends on it')
def missing_dependency(tmp):
    out = modules(tmp)
    (out / 'raid6_pq.ko').unlink()
    result = verify(tmp, **{'module-dir': out})
    assert result.returncode != 0 and ('imports from modules outside the set' in result.stderr
                                       or 'dependency graph mismatch' in result.stderr), result.stderr


@case('non-module file placed in the output directory')
def not_a_module(tmp):
    out = modules(tmp)
    (out / 'bogus.ko').write_bytes(b'\x7fELF\x02\x01\x01' + b'\0' * 200)
    result = verify(tmp, **{'module-dir': out})
    assert result.returncode != 0 and 'bogus.ko' in result.stderr, result.stderr


@case('host symbol table is not the pinned file')
def unpinned_symvers(tmp):
    other = Path(tmp) / 'Module.symvers'
    other.write_text('\n'.join(INPUTS['target-symvers'].read_text().splitlines()[:-1]) + '\n')
    result = verify(tmp, **{'target-symvers': other})
    assert result.returncode != 0 and 'not the pinned host Module.symvers' in result.stderr, result.stderr


@case('host image is not the pinned file')
def unpinned_image(tmp):
    other = Path(tmp) / 'Image'
    other.write_bytes(b'\0' * 4096)
    result = verify(tmp, **{'image': other})
    assert result.returncode != 0 and 'not the pinned host Image' in result.stderr, result.stderr


@case('host configuration is not the pinned file')
def unpinned_config(tmp):
    other = Path(tmp) / 'target.config'
    other.write_text(INPUTS['host-config'].read_text() + 'CONFIG_EXTRA=y\n')
    result = verify(tmp, **{'host-config': other})
    assert result.returncode != 0 and 'not the pinned host target.config' in result.stderr, result.stderr


@case('__versions section removed from a module')
def no_versions(tmp):
    out = modules(tmp)
    stripped = out / 'nvmet.ko'
    subprocess.run([str(LLVM / 'llvm-objcopy'), '--strip-debug', '--remove-section=__versions',
                    str(ROOT / 'output/nvmet.ko'), str(stripped)], check=True, capture_output=True)
    result = verify(tmp, **{'module-dir': out})
    assert result.returncode != 0 and ('__versions' in result.stderr or 'no undefined symbols' in result.stderr
                                       or 'imports without CRC' in result.stderr), result.stderr


def main():
    failures = []
    with tempfile.TemporaryDirectory(prefix='storage-verify-neg-') as tmp:
        for title, function in CASES:
            work = Path(tmp) / function.__name__
            work.mkdir()
            try:
                function(work)
                print('PASS  ' + title)
            except AssertionError as error:
                failures.append(title)
                print('FAIL  ' + title + '\n      ' + str(error).strip().replace('\n', '\n      '))
            except Exception as error:  # a corrupted case must still fail the suite, not crash it
                failures.append(title)
                print(f'FAIL  {title}\n      {type(error).__name__}: {error}')
    print(f'\n{len(CASES) - len(failures)}/{len(CASES)} cases behaved as required')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
