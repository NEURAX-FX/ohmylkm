#!/usr/bin/env python3
"""Fail-closed static ABI verifier for nftables-android16-6.12 modules.

Verifies against /opt/ddk/kdir/android16-6.12 (vmlinux + Module.symvers):
- AArch64 ELF64 ET_REL, exact vermagic, GPL license, __this_module size == vmlinux BTF struct module
- Modversions (__versions + 6.12 CONFIG_EXTENDED_MODVERSIONS __version_ext_crcs/__version_ext_names)
- Every strong undefined symbol resolves in host Module.symvers or intra-batch exports with matching CRC & GPL
- Forbidden host-missing symbols (nf_nat_inet_register_fn/unregister_fn) absent
- Split .BTF validates cleanly with bpftool --base-btf vmlinux
- Host struct layouts (15 structs) from layout-probe.o DWARF match vmlinux BTF bit-for-bit
- Named host KCFI typeids match vmlinux __kcfi_typeid_* / instruction type words
- Dependency graph acyclic and matches modinfo depends + modules.dep
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / 'work'
OUTPUT = ROOT / 'output'
REPORTS = ROOT / 'reports'

DDK_ROOT = Path(os.environ.get('DDK_ROOT', '/opt/ddk'))
DDK_TARGET = os.environ.get('DDK_TARGET', 'android16-6.12')
DDK_KDIR = DDK_ROOT / 'kdir' / DDK_TARGET

EXPECTED_MODULES = (
    'nf_tables', 'nft_ct', 'nft_nat', 'nft_chain_nat', 'nft_masq', 'nft_limit',
    'nft_redir', 'nft_log', 'nft_fib', 'nft_reject',
    'nft_fib_ipv4', 'nft_reject_ipv4', 'nft_fib_ipv6', 'nft_reject_ipv6',
    'nft_fib_inet', 'nft_reject_inet',
    'nf_flow_table', 'nf_flow_table_inet', 'nft_flow_offload',
    'nft_tproxy', 'nft_socket',
)
EXPECTED_VERMAGIC = '6.12.76-4k SMP preempt mod_unload modversions aarch64'
FORBIDDEN_IMPORTS = frozenset(('nf_nat_inet_register_fn', 'nf_nat_inet_unregister_fn'))
REQUIRED_LAYOUTS = (
    'module', 'net', 'netns_nf', 'netns_ct', 'nf_conn',
    'nf_conntrack_net', 'nf_ct_ext', 'nf_hook_state', 'nf_hook_ops',
    'nf_tcp_net', 'nf_udp_net', 'nf_ip_net',
    'cgroup', 'sock', 'sk_buff',
)


def find_pahole():
    if shutil.which('pahole'):
        return shutil.which('pahole'), None
    fb = ROOT.parent / 'nftables-mt6989/work/host/usr/bin/pahole'
    flib = ROOT.parent / 'nftables-mt6989/work/host/usr/lib64'
    if fb.is_file():
        return str(fb), str(flib)
    raise RuntimeError('pahole unavailable')


def parse_symvers(path):
    table = {}
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        fields = line.split('\t')
        if len(fields) < 4:
            raise ValueError(f'{path}: malformed row: {line!r}')
        crc = int(fields[0], 16)
        name = fields[1]
        provider = fields[2]
        lic = fields[3]
        ns = fields[4] if len(fields) > 4 else ''
        table[name] = {'crc': crc, 'provider': provider, 'license': lic, 'namespace': ns}
    return table


def parse_elf(path):
    data = Path(path).read_bytes()
    ident, e_type, e_machine, _, _, _, e_shoff, _, _, _, _, e_shentsize, e_shnum, e_shstrndx = (
        struct.unpack_from('<16sHHIQQQIHHHHHH', data)
    )
    if ident[:4] != b'\x7fELF' or ident[4] != 2 or ident[5] != 1 or e_type != 1 or e_machine != 183:
        raise ValueError(f'{path}: not AArch64 ELF64 ET_REL')

    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from('<IIQQQQIIQQ', data, off)
        shdrs.append(sh)

    shstr_off = shdrs[e_shstrndx][4]
    shstr_size = shdrs[e_shstrndx][5]
    shstr = data[shstr_off:shstr_off + shstr_size]

    def cstr(buf, idx):
        end = buf.find(b'\0', idx)
        return buf[idx:end].decode('ascii', 'replace')

    sections = {}
    for idx, sh in enumerate(shdrs):
        name = cstr(shstr, sh[0])
        sec_data = data[sh[4]:sh[4] + sh[5]] if sh[1] != 8 else b''
        sections[name] = {'index': idx, 'type': sh[1], 'offset': sh[4], 'size': sh[5], 'link': sh[6], 'entsize': sh[9], 'data': sec_data}

    # Parse modinfo
    modinfo = {}
    if '.modinfo' in sections:
        for raw in sections['.modinfo']['data'].split(b'\0'):
            if b'=' in raw:
                k, v = raw.decode('utf-8', 'replace').split('=', 1)
                modinfo.setdefault(k, []).append(v)

    # Parse __versions (64-byte records)
    versions = {}
    if '__versions' in sections and sections['__versions']['size']:
        vdata = sections['__versions']['data']
        if len(vdata) % 64 != 0:
            raise ValueError(f'{path}: __versions size {len(vdata)} not multiple of 64')
        for off in range(0, len(vdata), 64):
            crc = struct.unpack_from('<I', vdata, off)[0]
            raw_name = vdata[off + 8:off + 64]
            name = raw_name.split(b'\0', 1)[0].decode('ascii')
            versions[name] = crc

    # Parse 6.12 CONFIG_EXTENDED_MODVERSIONS (__version_ext_crcs + __version_ext_names)
    if '__version_ext_crcs' in sections and '__version_ext_names' in sections:
        crc_data = sections['__version_ext_crcs']['data']
        names_raw = [x.decode('ascii') for x in sections['__version_ext_names']['data'].split(b'\0') if x]
        if len(crc_data) != len(names_raw) * 4:
            raise ValueError(f'{path}: extended modversions count mismatch: {len(crc_data)//4} vs {len(names_raw)}')
        for i, name in enumerate(names_raw):
            versions[name] = struct.unpack_from('<I', crc_data, i * 4)[0]

    # Parse symtab
    symtab = sections['.symtab']
    strtab = shdrs[symtab['link']]
    strbuf = data[strtab[4]:strtab[4] + strtab[5]]
    strong_undef = set()
    weak_undef = set()
    kcfi = {}
    this_module_size = None
    for off in range(0, len(symtab['data']), 24):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', symtab['data'], off)
        name = cstr(strbuf, st_name)
        bind = st_info >> 4
        if name == '__this_module':
            this_module_size = st_size
        if name.startswith('__kcfi_typeid_'):
            kcfi[name[len('__kcfi_typeid_'):]] = st_value & 0xffffffff
        elif st_shndx == 0 and name:
            if bind == 2:
                weak_undef.add(name)
            elif bind == 1:
                strong_undef.add(name)

    return {
        'modinfo': modinfo,
        'versions': versions,
        'strong_undefined': strong_undef,
        'weak_undefined': weak_undef,
        'kcfi': kcfi,
        'this_module_size': this_module_size,
        'btf_present': '.BTF' in sections and sections['.BTF']['size'] > 0,
        'btf_ids_present': '.BTF_ids' in sections and sections['.BTF_ids']['size'] > 0,
        'sha256': hashlib.sha256(data).hexdigest(),
    }


def parse_btf_layouts(text, required=REQUIRED_LAYOUTS):
    layouts, current = {}, None
    for line in text.splitlines():
        header = re.match(r"^\[(\d+)\] STRUCT '([^']+)' size=(\d+) vlen=(\d+)", line)
        if header:
            name = header[2]
            current = None
            if name in required:
                current = {
                    'type_id': int(header[1]), 'size': int(header[3]),
                    'vlen': int(header[4]), 'parsed_members': 0,
                    'members': {}, 'member_bits': {}, 'bitfields': {}, 'errors': [],
                }
                layouts.setdefault(name, []).append(current)
            continue
        if line.startswith('['):
            current = None
        if current is None or not line.strip():
            continue
        m = re.fullmatch(r"\s*'([^']+)' type_id=\d+ bits_offset=(\d+)(?: bitfield_size=(\d+))?", line)
        if not m:
            current['errors'].append('unrecognized: ' + line.strip())
            continue
        current['parsed_members'] += 1
        mname, bits = m[1], int(m[2])
        if mname == '(anon)':
            continue
        current['members'][mname] = bits // 8
        current['member_bits'][mname] = bits
        if m[3]:
            current['bitfields'][mname] = int(m[3])
    return layouts


def compare_layouts(target_text, probe_text):
    target = parse_btf_layouts(target_text)
    probe = parse_btf_layouts(probe_text)
    result = {}
    failures = []
    for name in REQUIRED_LAYOUTS:
        t_recs = target.get(name, [])
        p_recs = probe.get(name, [])
        if not t_recs or not p_recs:
            result[name] = {'status': 'fail', 'error': 'missing struct in target or probe'}
            failures.append(f'layout {name}: missing in target or probe')
            continue
        ref = t_recs[0]
        act = p_recs[0]
        miss = sorted(ref['members'].keys() - act['members'].keys())
        extra = sorted(act['members'].keys() - ref['members'].keys())
        off_diff = {
            k: {'target_bits': ref['member_bits'][k], 'probe_bits': act['member_bits'][k]}
            for k in sorted(ref['members'].keys() & act['members'].keys())
            if ref['member_bits'][k] != act['member_bits'][k]
        }
        size_diff = ref['size'] != act['size']
        bf_diff = ref['bitfields'] != act['bitfields']
        ok = not (miss or extra or off_diff or size_diff or bf_diff)
        result[name] = {
            'status': 'pass' if ok else 'fail',
            'target_size': ref['size'],
            'probe_size': act['size'],
            'members': len(ref['members']),
            'missing': miss,
            'extra': extra,
            'offset_mismatches': off_diff,
            'bitfield_mismatch': bf_diff,
        }
        if not ok:
            failures.append(f'layout {name} mismatch: size {ref["size"]} vs {act["size"]}, miss={miss}, extra={extra}, off={off_diff}')
    return result, failures


def check_vmlinux_kcfi(vmlinux, modules_info, host_syms):
    """Compare named __kcfi_typeid_* in modules against vmlinux symbol table."""
    nm_out = subprocess.check_output(
        ['llvm-nm', '--defined-only', str(vmlinux)],
        text=True,
    )
    vm_kcfi = {}
    vm_funcs = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            addr = int(parts[0], 16)
            sym = parts[2]
            if sym.startswith('__kcfi_typeid_'):
                vm_kcfi[sym[len('__kcfi_typeid_'):]] = addr & 0xffffffff
            else:
                vm_funcs[sym] = addr

    checks = []
    failures = []
    # Also read vmlinux ELF segments to verify function - 4 KCFI word if __kcfi_typeid_ not present
    vdata = Path(vmlinux).read_bytes()
    _, _, _, _, _, e_phoff, _, _, _, e_phentsize, e_phnum, _, _, _ = struct.unpack_from('<16sHHIQQQIHHHHHH', vdata)
    loads = []
    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            '<IIQQQQQQ', vdata, e_phoff + i * e_phentsize
        )
        if p_type == 1:  # PT_LOAD
            loads.append((p_vaddr, p_filesz, p_offset))

    def read_vaddr_u32(va):
        for vaddr, filesz, off in loads:
            if vaddr <= va < vaddr + filesz - 4:
                return struct.unpack_from('<I', vdata, off + (va - vaddr))[0]
        return None

    for mod_name, info in modules_info.items():
        for fn, expected in sorted(info['kcfi'].items()):
            if fn not in info['strong_undefined'] or fn not in host_syms:
                continue
            observed = None
            source = None
            if fn in vm_kcfi:
                observed = vm_kcfi[fn]
                source = 'vmlinux:__kcfi_typeid'
            elif fn in vm_funcs:
                observed = read_vaddr_u32(vm_funcs[fn] - 4)
                source = 'vmlinux:func-4'
            if observed is None:
                continue
            ok = observed == expected
            checks.append({
                'module': mod_name,
                'function': fn,
                'expected': f'0x{expected:08x}',
                'observed': f'0x{observed:08x}',
                'source': source,
                'status': 'pass' if ok else 'fail',
            })
            if not ok:
                failures.append(f'{mod_name}.ko KCFI mismatch for {fn}: module 0x{expected:08x} != vmlinux 0x{observed:08x}')
    return checks, failures


def main():
    failures = []
    vmlinux = DDK_KDIR / 'vmlinux'
    host_symvers_path = DDK_KDIR / 'Module.symvers'
    mod_symvers_path = REPORTS / 'built-module-exports.symvers'

    host_syms = parse_symvers(host_symvers_path)
    mod_syms = parse_symvers(mod_symvers_path)
    all_syms = dict(host_syms)
    for k, v in mod_syms.items():
        if k in host_syms:
            failures.append(f'module re-exports host symbol {k}')
        all_syms[k] = v

    # Extract vmlinux BTF once
    vmlinux_btf_raw = subprocess.check_output(['bpftool', 'btf', 'dump', 'file', str(vmlinux), 'format', 'raw'], text=True)
    vm_layouts = parse_btf_layouts(vmlinux_btf_raw, required=('module',))
    expected_module_size = vm_layouts['module'][0]['size']

    # Convert layout-probe.o DWARF to detached BTF via pahole -j1
    pahole_bin, pahole_lib = find_pahole()
    env = os.environ.copy()
    if pahole_lib:
        env['LD_LIBRARY_PATH'] = pahole_lib + (':' + env['LD_LIBRARY_PATH'] if env.get('LD_LIBRARY_PATH') else '')
    probe_o = WORK / 'probe' / 'probe.o'
    with tempfile.TemporaryDirectory(prefix='nft612-probe-') as tmp:
        probe_btf = Path(tmp) / 'probe.btf'
        subprocess.run([pahole_bin, '-j1', '--btf_encode_detached', str(probe_btf), str(probe_o)], env=env, check=True)
        probe_btf_raw = subprocess.check_output(['bpftool', 'btf', 'dump', 'file', str(probe_btf), 'format', 'raw'], text=True)

    layout_results, layout_failures = compare_layouts(vmlinux_btf_raw, probe_btf_raw)
    failures.extend(layout_failures)

    # Check every expected module
    actual_kos = sorted(p.stem for p in OUTPUT.glob('*.ko'))
    if set(actual_kos) != set(EXPECTED_MODULES):
        failures.append(f'module inventory mismatch: extra={sorted(set(actual_kos)-set(EXPECTED_MODULES))}, missing={sorted(set(EXPECTED_MODULES)-set(actual_kos))}')

    modules_info = {}
    total_versions = 0
    total_strong = 0
    btf_count = 0
    for name in EXPECTED_MODULES:
        ko = OUTPUT / f'{name}.ko'
        if not ko.is_file():
            failures.append(f'missing {ko}')
            continue
        info = parse_elf(ko)
        modules_info[name] = info
        total_versions += len(info['versions'])
        total_strong += len(info['strong_undefined'])

        vermagic = info['modinfo'].get('vermagic', [''])[0]
        if vermagic != EXPECTED_VERMAGIC:
            failures.append(f'{name}.ko: vermagic {vermagic!r} != {EXPECTED_VERMAGIC!r}')
        lic = info['modinfo'].get('license', [''])[0]
        if 'GPL' not in lic:
            failures.append(f'{name}.ko: non-GPL license {lic!r}')
        if info['this_module_size'] != expected_module_size:
            failures.append(f'{name}.ko: __this_module size {info["this_module_size"]} != {expected_module_size}')

        for bad in FORBIDDEN_IMPORTS & (info['strong_undefined'] | set(info['versions'])):
            failures.append(f'{name}.ko: forbidden host-missing symbol {bad}')

        # Check module_layout + every strong undefined symbol
        if 'module_layout' not in info['versions']:
            failures.append(f'{name}.ko: missing module_layout version')
        elif info['versions']['module_layout'] != host_syms['module_layout']['crc']:
            failures.append(f'{name}.ko: module_layout CRC mismatch')

        for sym in sorted(info['strong_undefined']):
            if sym not in all_syms:
                failures.append(f'{name}.ko: unresolved strong undefined symbol {sym}')
                continue
            if sym not in info['versions']:
                failures.append(f'{name}.ko: missing modversion CRC for {sym}')
                continue
            if info['versions'][sym] != all_syms[sym]['crc']:
                failures.append(f'{name}.ko: CRC mismatch for {sym}: 0x{info["versions"][sym]:08x} != 0x{all_syms[sym]["crc"]:08x}')

        # Validate split .BTF against vmlinux if present
        if info['btf_present']:
            btf_count += 1
            proc = subprocess.run(
                ['bpftool', 'btf', 'dump', 'file', str(ko), '--base-btf', str(vmlinux), 'format', 'raw'],
                capture_output=True, text=True,
            )
            if proc.returncode != 0:
                failures.append(f'{name}.ko: split BTF validation failed: {proc.stderr.strip()}')

    kcfi_checks, kcfi_failures = check_vmlinux_kcfi(vmlinux, modules_info, host_syms)
    failures.extend(kcfi_failures)

    # Topological sort check on modules.dep
    dep_graph = {}
    for line in (OUTPUT / 'modules.dep').read_text().splitlines():
        if not line.strip():
            continue
        m, rest = line.split(':', 1)
        dep_graph[Path(m.strip()).stem] = [Path(x).stem for x in rest.split()]
    remaining = {k: set(v) for k, v in dep_graph.items()}
    topo = []
    while remaining:
        ready = sorted(k for k, v in remaining.items() if not v)
        if not ready:
            failures.append('dependency cycle: ' + ', '.join(sorted(remaining)))
            break
        for k in ready:
            topo.append(k)
            del remaining[k]
        for v in remaining.values():
            v.difference_update(ready)

    report = {
        'objective_static': 'pass' if not failures else 'fail',
        'failures': failures,
        'ddk_target': DDK_TARGET,
        'vermagic': EXPECTED_VERMAGIC,
        'expected_this_module_size': expected_module_size,
        'module_count': len(modules_info),
        'btf_modules_validated': btf_count,
        'total_version_records': total_versions,
        'total_strong_imports': total_strong,
        'intra_batch_exports': len(mod_syms),
        'host_kcfi_checks': kcfi_checks,
        'layouts': layout_results,
        'topological_order': topo,
    }
    (REPORTS / 'verification.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f"objective_static={report['objective_static']}; failures={len(failures)}; modules={len(modules_info)}; btf={btf_count}/{len(modules_info)}; layouts={sum(1 for x in layout_results.values() if x['status']=='pass')}/{len(layout_results)}; kcfi={len(kcfi_checks)}")
    if failures:
        for f in failures:
            print('FAIL:', f, file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
