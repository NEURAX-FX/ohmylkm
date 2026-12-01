#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Shared paths, pins and helpers for the storage module set (nvmet, nvme-loop, btrfs).

The host kernel was built without these options. Unlike nf_tables, enabling them
changes no struct layout in core kernel code, so the sources are built unmodified
from the same pinned upstream snapshot nftables-mt6989 already verified.
"""
import hashlib
import json
import os
import re
import shlex
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NFT = ROOT.parent / 'nftables-mt6989'
WORK = NFT / 'work'
KERNEL = WORK / 'kernel-abi-port'          # pinned upstream snapshot (already validated by nftables-mt6989)
HOST_OUT = WORK / 'build-abi-port'         # prepared host configuration; read only
OUT = WORK / 'build-storage'               # our own output tree; never touches HOST_OUT
LOGS = ROOT / 'reports' / 'logs'
OUTPUT = ROOT / 'output'

MANIFEST = json.loads((NFT / 'inputs' / 'manifest.json').read_text())
MODULES = json.loads((ROOT / 'configs' / 'modules.json').read_text())
PIN = MANIFEST['kernel']['commit']
RELEASE = MANIFEST['target_release']

# Options in the generated configuration that must not be touched by this build.
ABI_OPTIONS = ('CONFIG_ARM64', 'CONFIG_MODVERSIONS', 'CONFIG_CFI_CLANG', 'CONFIG_LTO_NONE',
               'CONFIG_MODULE_SIG_FORCE', 'CONFIG_NVME_CORE', 'CONFIG_NVME_MULTIPATH',
               'CONFIG_BLK_DEV_ZONED', 'CONFIG_KERNEL_MODE_NEON', 'CONFIG_FS_POSIX_ACL',
               'CONFIG_FS_IOMAP', 'CONFIG_FS_VERITY', 'CONFIG_CONFIGFS_FS', 'CONFIG_SG_POOL',
               'CONFIG_SGL_ALLOC', 'CONFIG_SRCU', 'CONFIG_TRACING')
REQUIRED_Y = ('CONFIG_ARM64', 'CONFIG_MODVERSIONS', 'CONFIG_CFI_CLANG', 'CONFIG_LTO_NONE',
              'CONFIG_NVME_CORE', 'CONFIG_NVME_MULTIPATH', 'CONFIG_BLK_DEV_ZONED',
              'CONFIG_KERNEL_MODE_NEON', 'CONFIG_FS_POSIX_ACL', 'CONFIG_FS_IOMAP',
              'CONFIG_FS_VERITY', 'CONFIG_CONFIGFS_FS', 'CONFIG_SG_POOL', 'CONFIG_SGL_ALLOC',
              'CONFIG_SRCU', 'CONFIG_TRACING')


def fail(message):
    raise SystemExit('error: ' + message)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def require_hash(path, expected):
    got = sha256(path)
    if got != expected:
        fail(f'SHA256 mismatch: {path}: {got} != {expected}')


def parse_config(text):
    result = {}
    for line in text.splitlines():
        if line.startswith('CONFIG_') and '=' in line:
            key, value = line.split('=', 1)
            result[key] = value
        elif re.fullmatch(r'# CONFIG_\w+ is not set', line):
            result[line.split()[1]] = 'n'
    return result


def read_config(path):
    return parse_config(Path(path).read_text())


def git_blob_id(path):
    data = Path(path).read_bytes()
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


def jobs():
    value = os.environ.get('JOBS', '2')
    if value not in ('1', '2'):
        fail('JOBS must be 1 or 2 on this EL build host; got ' + repr(value))
    return value


def tool(name):
    return WORK / 'toolchain' / 'bin' / name


def environment(extra=None):
    env = os.environ.copy()
    env['PATH'] = f'{WORK}/toolchain/bin:{WORK}/host/usr/bin:' + env['PATH']
    env['LD_LIBRARY_PATH'] = f'{WORK}/host/usr/lib64:' + env.get('LD_LIBRARY_PATH', '')
    env['BISON_PKGDATADIR'] = str(WORK / 'host/usr/share/bison')
    env['M4'] = str(WORK / 'host/usr/bin/m4')
    # Reproducible module metadata, identical to nftables-mt6989.
    env['KBUILD_BUILD_TIMESTAMP'] = 'Thu Jan 1 00:00:00 UTC 1970'
    env['KBUILD_BUILD_USER'] = 'native-static-build'
    env['KBUILD_BUILD_HOST'] = 'isolated'
    env.setdefault('LC_ALL', 'C')
    for key in ('EXTRA_CFLAGS', 'KBUILD_EXTRA_SYMBOLS'):
        env.pop(key, None)
    env.update(extra or {})
    return env


def run(name, command, env=None):
    """Run one step, log verbatim, and raise on failure. Nothing is swallowed."""
    LOGS.mkdir(parents=True, exist_ok=True)
    index, stem = 1, name
    while (LOGS / (stem + '.log')).exists():
        index += 1
        stem = f'{name}-{index}'
    command = list(map(str, command))
    print(f'RUN {stem}: {shlex.join(command)}', flush=True)
    with (LOGS / (stem + '.log')).open('w') as stream:
        stream.write('$ ' + shlex.join(command) + '\n')
        stream.flush()
        proc = subprocess.run(command, env=env, stdout=stream, stderr=subprocess.STDOUT)
    (LOGS / (stem + '.status')).write_text(str(proc.returncode) + '\n')
    print(f'EXIT {proc.returncode}; {LOGS / (stem + ".log")}', flush=True)
    if proc.returncode:
        fail(f'{stem} failed with exit {proc.returncode}; see log')
    return proc.returncode


def make(*args):
    """Native Kbuild command line, with the same pinned toolchain as nftables-mt6989."""
    return ['make', '-C', str(KERNEL), 'O=' + str(OUT), 'ARCH=arm64', 'LLVM=1', 'LLVM_IAS=1',
            'LOCALVERSION=', '-j' + jobs(),
            'HOSTCC=gcc -std=gnu11 -isystem ' + str(WORK / 'host-compat/usr/include') +
            ' -I' + str(WORK / 'host/usr/include'), 'HOSTCXX=g++', *args]


def load_symvers(path):
    """crc -> symbol -> module. Order and formatting of the file are preserved by callers."""
    table = {}
    for line in Path(path).read_text().splitlines():
        fields = line.split()
        if len(fields) >= 4:
            table[fields[1]] = (int(fields[0], 16), fields[2])
    return table


def undefined_symbols(module, env):
    output = subprocess.run([str(tool('llvm-nm')), '--undefined-only', '--format=posix', str(module)],
                            check=True, capture_output=True, text=True, env=env).stdout
    return {line.split()[0] for line in output.splitlines() if line.split()}
