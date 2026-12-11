#!/usr/bin/env python3
"""Out-of-tree DDK Kbuild driver for android16-6.12 nftables modules.

Never modifies /opt/ddk. Stages only the required nftables/flowtable sources
and 5 shadowed headers into work/src/, applies the 3 host-ABI-preserving
patches, builds 21 modules + layout probe against /opt/ddk/kdir/android16-6.12,
and copies verified outputs to output/.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / 'work'
OUTPUT = ROOT / 'output'
REPORTS = ROOT / 'reports'
PATCHES_DIR = ROOT / 'patches'

DDK_ROOT = Path(os.environ.get('DDK_ROOT', '/opt/ddk'))
DDK_TARGET = os.environ.get('DDK_TARGET', 'android16-6.12')
DDK_SRC = DDK_ROOT / 'src' / DDK_TARGET
DDK_KDIR = DDK_ROOT / 'kdir' / DDK_TARGET
DDK_CLANG = Path(os.environ.get('DDK_CLANG', str(DDK_ROOT / 'clang' / 'clang-r536225')))

PATCHES = (
    '0001-preserve-struct-net-move-nft-state-to-pernet.patch',
    '0002-nft-chain-nat-inet-family-ops-adapter.patch',
    '0003-flowtable-private-pernet-host-abi.patch',
)

SHADOW_HEADERS = (
    'include/net/net_namespace.h',
    'include/net/netns/conntrack.h',
    'include/net/netns/flow_table.h',
    'include/net/netfilter/nf_tables.h',
    'include/net/netfilter/nf_flow_table.h',
)

NF_TABLES_OBJS = (
    'nf_tables_core.o', 'nf_tables_api.o', 'nft_chain_filter.o',
    'nf_tables_trace.o', 'nft_immediate.o', 'nft_cmp.o', 'nft_range.o',
    'nft_bitwise.o', 'nft_byteorder.o', 'nft_payload.o', 'nft_lookup.o',
    'nft_dynset.o', 'nft_meta.o', 'nft_rt.o', 'nft_exthdr.o', 'nft_last.o',
    'nft_counter.o', 'nft_objref.o', 'nft_inner.o',
    'nft_chain_route.o', 'nf_tables_offload.o',
    'nft_set_hash.o', 'nft_set_bitmap.o', 'nft_set_rbtree.o',
    'nft_set_pipapo.o',
)

NF_FLOW_TABLE_OBJS = (
    'nf_flow_table_core.o', 'nf_flow_table_ip.o',
    'nf_flow_table_offload.o', 'nf_flow_table_xdp.o',
    'nf_flow_table_bpf.o',
)

NETFILTER_SINGLE_MODS = (
    'nft_ct', 'nft_nat', 'nft_chain_nat', 'nft_masq', 'nft_limit',
    'nft_redir', 'nft_log', 'nft_fib', 'nft_reject',
    'nft_fib_inet', 'nft_reject_inet',
    'nf_flow_table_inet', 'nft_flow_offload',
    'nft_tproxy', 'nft_socket',
)

IPV4_MODS = ('nft_fib_ipv4', 'nft_reject_ipv4')
IPV6_MODS = ('nft_fib_ipv6', 'nft_reject_ipv6')

EXTRA_NETFILTER_HEADERS = (
    'nft_set_pipapo.h',
    'nft_set_pipapo_avx2.h',
)

ALL_MODULES = (
    ('net/netfilter', 'nf_tables'),
    *(('net/netfilter', m) for m in NETFILTER_SINGLE_MODS),
    ('net/netfilter', 'nf_flow_table'),
    *(('net/ipv4/netfilter', m) for m in IPV4_MODS),
    *(('net/ipv6/netfilter', m) for m in IPV6_MODS),
)

NFT_CONFIG_H = """#ifndef _NFT_OUT_OF_TREE_CONFIG_H
#define _NFT_OUT_OF_TREE_CONFIG_H
#define CONFIG_NF_TABLES_MODULE 1
#define CONFIG_NF_TABLES_INET 1
#define CONFIG_NF_TABLES_IPV4 1
#define CONFIG_NF_TABLES_IPV6 1
#define CONFIG_NF_TABLES_ARP 1
#define CONFIG_NF_TABLES_NETDEV 1
#define CONFIG_NFT_CT_MODULE 1
#define CONFIG_NFT_NAT_MODULE 1
#define CONFIG_NFT_MASQ_MODULE 1
#define CONFIG_NFT_LIMIT_MODULE 1
#define CONFIG_NFT_REDIR_MODULE 1
#define CONFIG_NFT_LOG_MODULE 1
#define CONFIG_NFT_FIB_MODULE 1
#define CONFIG_NFT_FIB_IPV4_MODULE 1
#define CONFIG_NFT_FIB_IPV6_MODULE 1
#define CONFIG_NFT_FIB_INET_MODULE 1
#define CONFIG_NFT_REJECT_MODULE 1
#define CONFIG_NFT_REJECT_IPV4_MODULE 1
#define CONFIG_NFT_REJECT_IPV6_MODULE 1
#define CONFIG_NFT_REJECT_INET_MODULE 1
#define CONFIG_NF_FLOW_TABLE_MODULE 1
#define CONFIG_NF_FLOW_TABLE_INET_MODULE 1
#define CONFIG_NFT_FLOW_OFFLOAD_MODULE 1
#define CONFIG_NFT_TPROXY_MODULE 1
#define CONFIG_NFT_SOCKET_MODULE 1
#endif
"""


def kbuild_jobs():
    value = os.environ.get('JOBS', '2')
    if value not in ('1', '2'):
        raise ValueError(f'JOBS must be 1 or 2; got {value!r}')
    return value


def find_pahole():
    if shutil.which('pahole'):
        return shutil.which('pahole'), None
    fallback_bin = ROOT.parent / 'nftables-mt6989/work/host/usr/bin/pahole'
    fallback_lib = ROOT.parent / 'nftables-mt6989/work/host/usr/lib64'
    if fallback_bin.is_file():
        return str(fallback_bin), str(fallback_lib)
    return None, None


def build_env():
    env = os.environ.copy()
    path_parts = [str(DDK_CLANG / 'bin')]
    pahole_bin, pahole_lib = find_pahole()
    if pahole_bin:
        path_parts.append(str(Path(pahole_bin).parent))
    env['PATH'] = ':'.join(path_parts) + ':' + env.get('PATH', '')
    if pahole_lib:
        env['LD_LIBRARY_PATH'] = pahole_lib + (':' + env['LD_LIBRARY_PATH'] if env.get('LD_LIBRARY_PATH') else '')
    env['KBUILD_BUILD_TIMESTAMP'] = 'Thu Jan 1 00:00:00 UTC 1970'
    env['KBUILD_BUILD_USER'] = 'ddk-build'
    env['KBUILD_BUILD_HOST'] = 'isolated'
    return env, pahole_bin


def stage_sources(src_dir):
    if src_dir.exists():
        shutil.rmtree(src_dir)
    src_dir.mkdir(parents=True)

    files_to_copy = list(SHADOW_HEADERS)
    for obj in NF_TABLES_OBJS + NF_FLOW_TABLE_OBJS:
        files_to_copy.append('net/netfilter/' + obj[:-2] + '.c')
    for mod in NETFILTER_SINGLE_MODS:
        files_to_copy.append('net/netfilter/' + mod + '.c')
    for hdr in EXTRA_NETFILTER_HEADERS:
        files_to_copy.append('net/netfilter/' + hdr)
    for mod in IPV4_MODS:
        files_to_copy.append('net/ipv4/netfilter/' + mod + '.c')
    for mod in IPV6_MODS:
        files_to_copy.append('net/ipv6/netfilter/' + mod + '.c')

    for rel in files_to_copy:
        src = DDK_SRC / rel
        if not src.is_file():
            raise FileNotFoundError(f'missing DDK source file: {src}')
        dst = src_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)

    for patch_name in PATCHES:
        patch_path = PATCHES_DIR / patch_name
        subprocess.run(
            ['patch', '-p1', '--no-backup-if-mismatch', '--fuzz=0', '-i', str(patch_path)],
            cwd=src_dir,
            check=True,
        )

    (src_dir / 'nft_config.h').write_text(NFT_CONFIG_H)

    (src_dir / 'Kbuild').write_text(
        'obj-m += net/netfilter/\n'
        'obj-m += net/ipv4/netfilter/\n'
        'obj-m += net/ipv6/netfilter/\n'
    )

    nf_kbuild = [
        'NOSTDINC_FLAGS += -I$(NFT_SRC)/include',
        'ccflags-y += -include $(NFT_SRC)/nft_config.h',
        'obj-m += nf_tables.o',
        'nf_tables-y := ' + ' '.join(NF_TABLES_OBJS),
        'obj-m += nf_flow_table.o',
        'nf_flow_table-y := ' + ' '.join(NF_FLOW_TABLE_OBJS),
    ]
    for mod in NETFILTER_SINGLE_MODS:
        nf_kbuild.append(f'obj-m += {mod}.o')
    (src_dir / 'net/netfilter/Kbuild').write_text('\n'.join(nf_kbuild) + '\n')

    v4_kbuild = [
        'NOSTDINC_FLAGS += -I$(NFT_SRC)/include',
        'ccflags-y += -include $(NFT_SRC)/nft_config.h',
        *(f'obj-m += {m}.o' for m in IPV4_MODS),
    ]
    (src_dir / 'net/ipv4/netfilter/Kbuild').write_text('\n'.join(v4_kbuild) + '\n')

    v6_kbuild = [
        'NOSTDINC_FLAGS += -I$(NFT_SRC)/include',
        'ccflags-y += -include $(NFT_SRC)/nft_config.h',
        *(f'obj-m += {m}.o' for m in IPV6_MODS),
    ]
    (src_dir / 'net/ipv6/netfilter/Kbuild').write_text('\n'.join(v6_kbuild) + '\n')

def build_strict_modpost(host_dir, env):
    """Build an unpatched modpost in work/host/ without modifying /opt/ddk.

    Ylarod's DDK intentionally comments out check_exports(mod) and
    s->module = exp->module in scripts/mod/modpost.c, which suppresses
    undefined-symbol checks, MODULE_INFO(depends), and all __versions /
    __version_ext_crcs records. Re-enabling them restores strict KMI CRC
    generation and real dependency tracking.
    """
    host_dir.mkdir(parents=True, exist_ok=True)
    src_mod = DDK_SRC / 'scripts/mod'
    kdir_mod = DDK_KDIR / 'scripts/mod'
    src_c = (src_mod / 'modpost.c').read_text()
    patched = (
        src_c
        .replace('//\t\tcheck_exports(mod);', '\t\tcheck_exports(mod);')
        .replace('//\t\ts->module = exp->module;', '\t\ts->module = exp->module;')
        .replace('__version_ext_names\\") = \\"\\"\\n', '__version_ext_names\\") =\\n')
    )
    if '\t\tcheck_exports(mod);' not in patched or '\t\ts->module = exp->module;' not in patched:
        raise RuntimeError('failed to restore check_exports/s->module in modpost.c')
    modpost_c = host_dir / 'modpost.c'
    modpost_o = host_dir / 'modpost.o'
    modpost_bin = host_dir / 'modpost'
    modpost_c.write_text(patched)
    clang = str(DDK_CLANG / 'bin' / 'clang')
    subprocess.run([
        clang, '-Wall', '-Wmissing-prototypes', '-Wstrict-prototypes',
        '-O2', '-fomit-frame-pointer', '-std=gnu11',
        '-I', str(DDK_SRC / 'scripts/include'),
        '-I', str(kdir_mod),
        '-I', str(src_mod),
        '-c', '-o', str(modpost_o), str(modpost_c),
    ], env=env, check=True)
    subprocess.run([
        clang, '-o', str(modpost_bin),
        str(modpost_o),
        str(kdir_mod / 'file2alias.o'),
        str(kdir_mod / 'sumversion.o'),
        str(kdir_mod / 'symsearch.o'),
    ], env=env, check=True)
    return modpost_bin



def main():
    jobs = kbuild_jobs()
    for p in (DDK_SRC, DDK_KDIR, DDK_CLANG / 'bin' / 'clang'):
        if not p.exists():
            sys.exit(f'missing DDK prerequisite: {p}')

    env, pahole_bin = build_env()
    src_dir = WORK / 'src'
    probe_dir = WORK / 'probe'
    REPORTS.mkdir(parents=True, exist_ok=True)
    modpost_bin = build_strict_modpost(WORK / 'host', env)
    stage_sources(src_dir)

    make_common = [
        'make', '-C', str(DDK_KDIR),
        'ARCH=arm64', 'LLVM=1', 'LLVM_IAS=1',
        f'NFT_SRC={src_dir}',
        f'MODPOST={modpost_bin}',
        'MODULE_PAHOLE_FLAGS=',
        f'-j{jobs}',
    ]
    if pahole_bin:
        make_common.append(f'PAHOLE={pahole_bin}')
    print(f'==> Building {len(ALL_MODULES)} modules against {DDK_KDIR} (JOBS={jobs})')
    subprocess.run([*make_common, f'M={src_dir}', 'modules'], env=env, check=True)

    # Compile host layout probe with identical shadow headers & nft_config.h
    if probe_dir.exists():
        shutil.rmtree(probe_dir)
    probe_dir.mkdir(parents=True)
    shutil.copyfile(ROOT / 'scripts/layout-probe.c', probe_dir / 'probe.c')
    (probe_dir / 'Kbuild').write_text(
        'NOSTDINC_FLAGS += -I$(NFT_SRC)/include\n'
        'ccflags-y += -include $(NFT_SRC)/nft_config.h\n'
        'obj-m := probe.o\n'
    )
    print('==> Building layout probe')
    subprocess.run([*make_common, f'M={probe_dir}', 'probe.o'], env=env, check=True)

    if OUTPUT.exists():
        shutil.rmtree(OUTPUT)
    OUTPUT.mkdir(parents=True)

    hashes = {}
    dep_lines = []
    built_set = {name for _, name in ALL_MODULES}
    for subdir, name in ALL_MODULES:
        ko_src = src_dir / subdir / f'{name}.ko'
        if not ko_src.is_file():
            sys.exit(f'expected module not built: {ko_src}')
        ko_dst = OUTPUT / f'{name}.ko'
        shutil.copyfile(ko_src, ko_dst)
        hashes[f'{name}.ko'] = hashlib.sha256(ko_dst.read_bytes()).hexdigest()

    for name in sorted(built_set):
        imported = subprocess.check_output(
            ['modinfo', '-F', 'depends', str(OUTPUT / f'{name}.ko')],
            text=True,
        ).strip()
        providers = sorted(filter(None, imported.split(',')))
        for prov in providers:
            if prov not in built_set:
                sys.exit(f'{name}.ko depends on unbuilt module {prov}')
        dep_lines.append(f'{name}.ko:' + ''.join(f' {p}.ko' for p in providers))

    (OUTPUT / 'modules.dep').write_text('\n'.join(dep_lines) + '\n')
    shutil.copyfile(src_dir / 'Module.symvers', REPORTS / 'built-module-exports.symvers')

    summary = {
        'ddk_target': DDK_TARGET,
        'ddk_kdir': str(DDK_KDIR),
        'kernel_release': (DDK_KDIR / 'include/config/kernel.release').read_text().strip(),
        'pahole': pahole_bin,
        'module_count': len(hashes),
        'artifacts_sha256': hashes,
    }
    (REPORTS / 'build-summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(f'==> Built {len(hashes)} modules into {OUTPUT}')


if __name__ == '__main__':
    main()
