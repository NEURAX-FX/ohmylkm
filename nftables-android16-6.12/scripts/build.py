#!/usr/bin/env python3
"""Out-of-tree DDK Kbuild driver for android16-6.12 nftables modules.

Never modifies /opt/ddk.
When real-device inputs extracted by scripts/extract_boot.py exist under inputs/
(inputs/Module.symvers, inputs/boot-image/target.btf, inputs/boot-image/summary.json),
automatically builds in real-target mode:
  - Overrides UTS_RELEASE to the real device's kernel release (exact vermagic)
  - Adds nft_gki_shim.ko (resolves the 84 CONFIG_TRIM_UNUSED_KSYMS=y trimmed
    symbols via kprobe kallsyms_lookup_name with KCFI-matching typed wrappers)
  - Redirects strict modpost exclusively to inputs/Module.symvers
  - Re-encodes split .BTF + .BTF_ids against inputs/boot-image/target.btf

Without inputs/, falls back to DDK-only mode (21 modules against /opt/ddk).
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / 'work'
OUTPUT = ROOT / 'output'
REPORTS = ROOT / 'reports'
PATCHES_DIR = ROOT / 'patches'
SHIM_DIR = ROOT / 'shim'
INPUTS_DIR = ROOT / 'inputs'

REAL_SYMVERS = INPUTS_DIR / 'Module.symvers'
REAL_BTF = INPUTS_DIR / 'boot-image' / 'target.btf'
REAL_SUMMARY = INPUTS_DIR / 'boot-image' / 'summary.json'

DDK_ROOT = Path(os.environ.get('DDK_ROOT', '/opt/ddk'))
DDK_TARGET = os.environ.get('DDK_TARGET', 'android16-6.12')
DDK_SRC = DDK_ROOT / 'src' / DDK_TARGET
DDK_KDIR = DDK_ROOT / 'kdir' / DDK_TARGET
DDK_CLANG = Path(os.environ.get('DDK_CLANG', str(DDK_ROOT / 'clang' / 'clang-r536225')))

BASE_PATCHES = (
    '0001-preserve-struct-net-move-nft-state-to-pernet.patch',
    '0002-nft-chain-nat-inet-family-ops-adapter.patch',
    '0003-flowtable-private-pernet-host-abi.patch',
)
SHIM_PATCHES = (
    '0004-audit-enabled-indirect-for-gki-shim.patch',
    '0005-align-6.12.69-conncount-and-nf-queue-abi.patch',
)

BASE_SHADOW_HEADERS = (
    'include/net/net_namespace.h',
    'include/net/netns/conntrack.h',
    'include/net/netns/flow_table.h',
    'include/net/netfilter/nf_tables.h',
    'include/net/netfilter/nf_flow_table.h',
)
SHIM_SHADOW_HEADERS = (
    'include/linux/audit.h',
    'include/net/netfilter/nf_conntrack_count.h',
    'include/net/netfilter/nf_queue.h',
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
    'nfnetlink_osf', 'nf_dup_netdev',
    'nft_ct', 'nft_nat', 'nft_chain_nat', 'nft_masq', 'nft_limit',
    'nft_redir', 'nft_log', 'nft_fib', 'nft_reject',
    'nft_compat', 'nft_connlimit', 'nft_numgen',
    'nft_queue', 'nft_quota', 'nft_tunnel', 'nft_hash', 'nft_osf',
    'nft_xfrm', 'nft_tproxy', 'nft_socket',
    'nft_dup_netdev', 'nft_fwd_netdev',
    'nft_fib_inet', 'nft_reject_inet', 'nft_fib_netdev', 'nft_reject_netdev',
    'nf_flow_table_inet', 'nft_flow_offload',
)

IPV4_MODS = ('nft_fib_ipv4', 'nft_reject_ipv4', 'nft_dup_ipv4')
IPV6_MODS = ('nft_fib_ipv6', 'nft_reject_ipv6', 'nft_dup_ipv6')

EXTRA_NETFILTER_HEADERS = (
    'nft_set_pipapo.h',
    'nft_set_pipapo_avx2.h',
)

PAHOLE_BTF_FEATURES = (
    'encode_force,var,float,enum64,decl_tag,type_tag,'
    'optimized_func,consistent_func,decl_tag_kfuncs'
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
#define CONFIG_NFT_COMPAT_MODULE 1
#define CONFIG_NFT_CONNLIMIT_MODULE 1
#define CONFIG_NFT_NUMGEN_MODULE 1
#define CONFIG_NFT_QUEUE_MODULE 1
#define CONFIG_NFT_QUOTA_MODULE 1
#define CONFIG_NFT_REJECT_NETDEV_MODULE 1
#define CONFIG_NFT_TUNNEL_MODULE 1
#define CONFIG_NFT_HASH_MODULE 1
#define CONFIG_NFT_FIB_NETDEV_MODULE 1
#define CONFIG_NETFILTER_NETLINK_OSF_MODULE 1
#define CONFIG_NFT_OSF_MODULE 1
#define CONFIG_NFT_XFRM_MODULE 1
#define CONFIG_NF_DUP_NETDEV_MODULE 1
#define CONFIG_NFT_DUP_NETDEV_MODULE 1
#define CONFIG_NFT_FWD_NETDEV_MODULE 1
#define CONFIG_NFT_DUP_IPV4_MODULE 1
#define CONFIG_NFT_DUP_IPV6_MODULE 1
#endif
"""


def kbuild_jobs():
    value = os.environ.get('JOBS', '8')
    if not value.isdigit() or not (1 <= int(value) <= 32):
        raise ValueError(f'JOBS must be an integer 1..32; got {value!r}')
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


def build_strict_modpost(host_dir, env, symvers_override=None):
    """Build an unpatched modpost in work/host/ without modifying /opt/ddk.

    Ylarod's DDK comments out check_exports(mod) and s->module = exp->module in
    scripts/mod/modpost.c, suppressing undefined-symbol checks, depends, and all
    modversions CRCs. Re-enabling them restores strict KMI CRC generation.
    If symvers_override is provided, returns a wrapper script that redirects
    modpost's host -i Module.symvers input to the real device's Module.symvers.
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

    if symvers_override is None:
        return modpost_bin

    wrap = host_dir / 'modpost-real.sh'
    wrap.write_text(
        '#!/bin/sh\n'
        'set -eu\n'
        f'REAL_MODPOST="{modpost_bin}"\n'
        f'REAL_SYMVERS="{symvers_override}"\n'
        'set -- "$@"\n'
        'n=$#\n'
        'i=1\n'
        'replace_next=0\n'
        'while [ "$i" -le "$n" ]; do\n'
        '  arg="$1"; shift\n'
        '  if [ "$replace_next" = 1 ]; then\n'
        '    case "$arg" in\n'
        '      ./Module.symvers|*/kdir/*/Module.symvers) arg="$REAL_SYMVERS" ;;\n'
        '    esac\n'
        '    replace_next=0\n'
        '  elif [ "$arg" = "-i" ]; then\n'
        '    replace_next=1\n'
        '  fi\n'
        '  set -- "$@" "$arg"\n'
        '  i=$((i + 1))\n'
        'done\n'
        'exec "$REAL_MODPOST" "$@"\n'
    )
    wrap.chmod(wrap.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return wrap


def stage_sources(src_dir, real_mode, target_release):
    if src_dir.exists():
        shutil.rmtree(src_dir)
    src_dir.mkdir(parents=True)

    shadow_headers = list(BASE_SHADOW_HEADERS)
    patches = list(BASE_PATCHES)
    if real_mode:
        shadow_headers.extend(SHIM_SHADOW_HEADERS)
        patches.extend(SHIM_PATCHES)

    files_to_copy = list(shadow_headers)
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

    if real_mode:
        shutil.copyfile(SHIM_DIR / 'nft_gki_shim.c', src_dir / 'net/netfilter/nft_gki_shim.c')
        uts = src_dir / 'include/generated/utsrelease.h'
        uts.parent.mkdir(parents=True, exist_ok=True)
        uts.write_text(f'#define UTS_RELEASE "{target_release}"\n')

    for patch_name in patches:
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
    ]
    if real_mode:
        nf_kbuild.append('obj-m += nft_gki_shim.o')
    nf_kbuild.extend([
        'obj-m += nf_tables.o',
        'nf_tables-y := ' + ' '.join(NF_TABLES_OBJS),
        'obj-m += nf_flow_table.o',
        'nf_flow_table-y := ' + ' '.join(NF_FLOW_TABLE_OBJS),
    ])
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


def reencode_btf_against_target(ko_path, pahole_bin, env):
    objcopy = str(DDK_CLANG / 'bin' / 'llvm-objcopy')
    resolve_btfids = str(DDK_KDIR / 'tools/bpf/resolve_btfids/resolve_btfids')
    btf_env = env.copy()
    btf_env['LLVM_OBJCOPY'] = objcopy
    subprocess.run([objcopy, '--remove-section=.BTF', '--remove-section=.BTF.base', str(ko_path)],
                   env=btf_env, check=True)
    subprocess.run([
        pahole_bin, '-J',
        f'--btf_features={PAHOLE_BTF_FEATURES}',
        '--lang_exclude=rust',
        '--btf_base', str(REAL_BTF),
        str(ko_path),
    ], env=btf_env, check=True)
    subprocess.run([resolve_btfids, '-b', str(REAL_BTF), str(ko_path)],
                   env=btf_env, check=True)


def main():
    jobs = kbuild_jobs()
    for p in (DDK_SRC, DDK_KDIR, DDK_CLANG / 'bin' / 'clang'):
        if not p.exists():
            sys.exit(f'missing DDK prerequisite: {p}')

    real_mode = (
        os.environ.get('DDK_ONLY', '0') != '1'
        and REAL_SYMVERS.is_file()
        and REAL_BTF.is_file()
        and REAL_SUMMARY.is_file()
    )
    if real_mode:
        real_meta = json.loads(REAL_SUMMARY.read_text())
        target_release = real_meta['vermagic'].split()[0]
    else:
        target_release = (DDK_KDIR / 'include/config/kernel.release').read_text().strip()

    all_modules = []
    if real_mode:
        all_modules.append(('net/netfilter', 'nft_gki_shim'))
    all_modules.extend([
        ('net/netfilter', 'nf_tables'),
        *(('net/netfilter', m) for m in NETFILTER_SINGLE_MODS),
        ('net/netfilter', 'nf_flow_table'),
        *(('net/ipv4/netfilter', m) for m in IPV4_MODS),
        *(('net/ipv6/netfilter', m) for m in IPV6_MODS),
    ])

    env, pahole_bin = build_env()
    if real_mode and not pahole_bin:
        sys.exit('pahole required to re-encode split BTF against target.btf')

    src_dir = WORK / 'src'
    probe_dir = WORK / 'probe'
    REPORTS.mkdir(parents=True, exist_ok=True)
    modpost_bin = build_strict_modpost(
        WORK / 'host', env, symvers_override=REAL_SYMVERS if real_mode else None
    )
    stage_sources(src_dir, real_mode, target_release)

    make_common = [
        'make', '-C', str(DDK_KDIR),
        'ARCH=arm64', 'LLVM=1', 'LLVM_IAS=1',
        f'NFT_SRC={src_dir}',
        f'MODPOST={modpost_bin}',
        'MODULE_PAHOLE_FLAGS=',
        f'-j{jobs}',
    ]
    if real_mode:
        # Ensure both stage-1 CC and stage-2 modfinal (.mod.o vermagic) see shadowed utsrelease.h
        make_common.append(f'NOSTDINC_FLAGS=-nostdinc -I{src_dir}/include')
    if pahole_bin:
        make_common.append(f'PAHOLE={pahole_bin}')

    mode_label = f'REAL TARGET ({target_release})' if real_mode else f'DDK ({target_release})'
    print(f'==> Building {len(all_modules)} modules [{mode_label}] (JOBS={jobs})')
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
    built_set = {name for _, name in all_modules}
    for subdir, name in all_modules:
        ko_src = src_dir / subdir / f'{name}.ko'
        if not ko_src.is_file():
            sys.exit(f'expected module not built: {ko_src}')
        ko_dst = OUTPUT / f'{name}.ko'
        shutil.copyfile(ko_src, ko_dst)
        if real_mode:
            reencode_btf_against_target(ko_dst, pahole_bin, env)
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
        'mode': 'real-target' if real_mode else 'ddk',
        'ddk_target': DDK_TARGET,
        'ddk_kdir': str(DDK_KDIR),
        'kernel_release': target_release,
        'symvers_source': str(REAL_SYMVERS if real_mode else DDK_KDIR / 'Module.symvers'),
        'btf_base': str(REAL_BTF if real_mode else DDK_KDIR / 'vmlinux'),
        'pahole': pahole_bin,
        'module_count': len(hashes),
        'artifacts_sha256': hashes,
    }
    (REPORTS / 'build-summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(f'==> Built {len(hashes)} modules into {OUTPUT} ({mode_label})')


if __name__ == '__main__':
    main()
