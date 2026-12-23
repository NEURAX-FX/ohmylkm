#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Out-of-tree Kbuild for MT6989 6.1.115 tap, ipvlan (L2/L3/L3S), and ipvtap.

Patch only the staged ipvlan_l3s.c, leaving the baseline host kernel and
CONFIG_NET_L3_MASTER_DEV=n intact. Encode split BTF against target.btf.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
NFT = ROOT.parent / 'nftables-mt6989'
WORK_NFT = NFT / 'work'
KERNEL = WORK_NFT / 'kernel'
HOST_OUT = WORK_NFT / 'build-baseline'
TARGET_BTF = NFT / 'inputs' / 'boot-image' / 'target.btf'
MANIFEST = json.loads((NFT / 'inputs' / 'manifest.json').read_text())

WORK = ROOT / 'work'
SRC = WORK / 'src'
OUTPUT = ROOT / 'output'
REPORTS = ROOT / 'reports'
LOGS = REPORTS / 'logs'
L3S_PATCH = ROOT / 'patches/0001-ipvlan-l3s-prerouting.patch'

SOURCE_FILES = (
    ('drivers/net/tap.c', 'tap.c'),
    ('drivers/net/ipvlan/ipvlan.h', 'ipvlan.h'),
    ('drivers/net/ipvlan/ipvlan_core.c', 'ipvlan_core.c'),
    ('drivers/net/ipvlan/ipvlan_main.c', 'ipvlan_main.c'),
    ('drivers/net/ipvlan/ipvlan_l3s.c', 'ipvlan_l3s.c'),
    ('drivers/net/ipvlan/ipvtap.c', 'ipvtap.c'),
)

MODULES = ('tap.ko', 'ipvlan.ko', 'ipvtap.ko')

KBUILD_CONTENT = """\
# SPDX-License-Identifier: GPL-2.0-only
# Out-of-tree Kbuild for MT6989 6.1.115 (host CONFIG_NET_L3_MASTER_DEV=n).
obj-m := tap.o ipvlan.o ipvtap.o
ipvlan-y := ipvlan_core.o ipvlan_main.o ipvlan_l3s.o
ccflags-y += -DCONFIG_IPVLAN_L3S=1

CFLAGS_tap.o += -DCONFIG_TAP_MODULE=1
CFLAGS_ipvtap.o += -DCONFIG_TAP_MODULE=1
"""


def fail(message):
    raise SystemExit('error: ' + message)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def parse_config(text):
    result = {}
    for line in text.splitlines():
        if line.startswith('CONFIG_') and '=' in line:
            key, value = line.split('=', 1)
            result[key] = value
        elif line.startswith('# CONFIG_') and line.endswith(' is not set'):
            result[line.split()[1]] = 'n'
    return result


def jobs():
    value = os.environ.get('JOBS', '8')
    if not value.isdigit() or not 1 <= int(value) <= 8:
        fail(f'JOBS must be an integer 1..8, got {value!r}')
    return value


def environment():
    env = os.environ.copy()
    env['PATH'] = (
        f'{WORK_NFT / "toolchain/bin"}:'
        f'{WORK_NFT / "host/usr/bin"}:'
        f'{env.get("PATH", "")}'
    )
    libs = [str(WORK_NFT / 'host/usr/lib64'), str(WORK_NFT / 'host/usr/lib')]
    if env.get('LD_LIBRARY_PATH'):
        libs.append(env['LD_LIBRARY_PATH'])
    env['LD_LIBRARY_PATH'] = ':'.join(libs)
    env['PAHOLE'] = str(WORK_NFT / 'host/usr/bin/pahole')
    env['LLVM_OBJCOPY'] = str(WORK_NFT / 'toolchain/bin/llvm-objcopy')
    return env


def run(name, command, env=None, cwd=None):
    LOGS.mkdir(parents=True, exist_ok=True)
    log_path = LOGS / f'{name}.log'
    proc = subprocess.run(
        [str(c) for c in command],
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    log_path.write_text(proc.stdout)
    if proc.returncode:
        tail = '\n'.join(proc.stdout.splitlines()[-40:])
        fail(f'{name} failed (exit {proc.returncode}); see {log_path}\n{tail}')
    return proc.stdout


def check_prerequisites():
    required = [
        KERNEL / 'Makefile',
        KERNEL / 'scripts' / 'pahole-flags.sh',
        HOST_OUT / '.config',
        HOST_OUT / 'include' / 'generated' / 'autoconf.h',
        HOST_OUT / 'include' / 'config' / 'kernel.release',
        HOST_OUT / 'Module.symvers',
        HOST_OUT / 'tools' / 'bpf' / 'resolve_btfids' / 'resolve_btfids',
        WORK_NFT / 'toolchain' / 'bin' / 'clang',
        WORK_NFT / 'toolchain' / 'bin' / 'llvm-objcopy',
        WORK_NFT / 'host' / 'usr' / 'bin' / 'pahole',
        TARGET_BTF,
    ]
    for path in required:
        if not path.is_file():
            fail(f'missing prerequisite: {path}')

    clang_hash = sha256(WORK_NFT / 'toolchain' / 'bin' / 'clang')
    expected_clang = MANIFEST['toolchain']['clang_sha256']
    if clang_hash != expected_clang:
        fail(f'clang SHA256 mismatch: {clang_hash} != {expected_clang}')

    symvers_hash = sha256(HOST_OUT / 'Module.symvers')
    expected_symvers = MANIFEST['inputs']['Module.symvers']
    if symvers_hash != expected_symvers:
        fail(f'host Module.symvers SHA256 mismatch: {symvers_hash} != {expected_symvers}')

    release = (HOST_OUT / 'include' / 'config' / 'kernel.release').read_text().strip()
    if release != MANIFEST['target_release']:
        fail(f'host kernel.release mismatch: {release!r} != {MANIFEST["target_release"]!r}')

    cfg = parse_config((HOST_OUT / '.config').read_text())
    expected_cfg = {
        'CONFIG_NET_L3_MASTER_DEV': 'n',
        'CONFIG_NETFILTER': 'y',
        'CONFIG_IPV6': 'y',
        'CONFIG_IPVLAN': 'n',
        'CONFIG_MODVERSIONS': 'y',
        'CONFIG_CFI_CLANG': 'y',
        'CONFIG_LTO_NONE': 'y',
        'CONFIG_DEBUG_INFO_BTF': 'y',
        'CONFIG_DEBUG_INFO_BTF_MODULES': 'y',
    }
    for key, expected in expected_cfg.items():
        if cfg.get(key, 'n') != expected:
            fail(f'host .config mismatch for {key}: got {cfg.get(key, "n")!r}, expected {expected!r}')


def stage_sources():
    if SRC.exists():
        shutil.rmtree(SRC)
    SRC.mkdir(parents=True)
    source_hashes = {}
    for rel_src, dst_name in SOURCE_FILES:
        src_path = KERNEL / rel_src
        if not src_path.is_file():
            fail(f'missing upstream source: {src_path}')
        dst_path = SRC / dst_name
        shutil.copyfile(src_path, dst_path)
        source_hashes[rel_src] = sha256(dst_path)
    run('patch-l3s', ['patch', '-p1', '--batch', '--forward', '--fuzz=0', '-i', L3S_PATCH], cwd=SRC)
    (SRC / 'Kbuild').write_text(KBUILD_CONTENT)
    return source_hashes


def pahole_flags(env):
    out = subprocess.check_output(
        ['sh', str(KERNEL / 'scripts' / 'pahole-flags.sh')],
        env=env,
        text=True,
    )
    return out.split()


def encode_split_btf(ko_path, flags, env):
    objcopy = WORK_NFT / 'toolchain' / 'bin' / 'llvm-objcopy'
    pahole = WORK_NFT / 'host' / 'usr' / 'bin' / 'pahole'
    resolve_btfids = HOST_OUT / 'tools' / 'bpf' / 'resolve_btfids' / 'resolve_btfids'
    run(f'btf-strip-{ko_path.stem}', [
        objcopy, '--remove-section=.BTF', '--remove-section=.BTF.base', ko_path,
    ], env=env)
    run(f'btf-encode-{ko_path.stem}', [
        pahole, '-J', *flags, '--btf_base', TARGET_BTF, ko_path,
    ], env=env)
    run(f'btf-resolve-{ko_path.stem}', [
        resolve_btfids, '-b', TARGET_BTF, ko_path,
    ], env=env)


def build():
    check_prerequisites()
    env = environment()
    source_hashes = stage_sources()

    make_cmd = [
        'make',
        '-C', HOST_OUT,
        f'M={SRC}',
        'ARCH=arm64',
        'LLVM=1',
        'LLVM_IAS=1',
        'LOCALVERSION=',
        'KBUILD_MODPOST_WARN=',
        'HOSTCC=gcc',
        'HOSTCFLAGS=-O2 -I' + str(WORK_NFT / 'host/usr/include'),
        'HOSTCXX=g++',
        f'-j{jobs()}',
        'modules',
    ]
    run('kbuild-modules', make_cmd, env=env)

    flags = pahole_flags(env)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    built = {}
    for mod in MODULES:
        ko_src = SRC / mod
        if not ko_src.is_file():
            fail(f'expected module not built: {ko_src}')
        encode_split_btf(ko_src, flags, env)
        ko_dst = OUTPUT / mod
        shutil.copyfile(ko_src, ko_dst)
        built[mod] = {
            'path': str(ko_dst.relative_to(ROOT)),
            'size': ko_dst.stat().st_size,
            'sha256': sha256(ko_dst),
        }

    symvers_src = SRC / 'Module.symvers'
    if not symvers_src.is_file():
        fail(f'missing built Module.symvers: {symvers_src}')
    shutil.copyfile(symvers_src, OUTPUT / 'Module.symvers')

    report = {
        'target_release': MANIFEST['target_release'],
        'kernel_commit': MANIFEST['kernel']['commit'],
        'ipvlan_l3s': True,
        'l3s_patch_sha256': sha256(L3S_PATCH),
        'pahole_flags': flags,
        'target_btf_sha256': sha256(TARGET_BTF),
        'sources': source_hashes,
        'modules': built,
        'module_symvers_sha256': sha256(OUTPUT / 'Module.symvers'),
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / 'build-results.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    build()
