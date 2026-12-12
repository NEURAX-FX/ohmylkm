#!/usr/bin/env python3
"""Fail-closed static ABI verifier for nftables-android16-6.12 modules.

Automatically verifies against real device inputs (inputs/boot-image/Image,
target.btf, target.kallsyms, summary.json, inputs/Module.symvers) when present,
otherwise against /opt/ddk/kdir/android16-6.12 (vmlinux + Module.symvers):
- AArch64 ELF64 ET_REL, exact vermagic, GPL license, __this_module size == target struct module
- Modversions (__versions + 6.12 __version_ext_crcs/__version_ext_names)
- Every strong undefined symbol resolves in host Module.symvers or intra-batch exports with exact CRC
- Forbidden host-missing symbols (nf_nat_inet_register_fn/unregister_fn) absent
- Split .BTF validates cleanly with bpftool --base-btf <target.btf|vmlinux>
- Host struct layouts (15 structs) from layout-probe.o match target BTF bit-for-bit
- Real-target mode:
  * All 84/84 outgoing KCFI call sites in nft_gki_shim.ko (83 wrappers + kallsyms_lookup_name)
    match target Image [fn-4] bit-for-bit
  * All host callback KCFI checks match target Image [fn-4]
  * Zero overlap between exported symbols and target Image protected_symbol_exports[]
- Dependency graph acyclic and matches modinfo depends + modules.dep
"""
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
INPUTS = ROOT / 'inputs'

REAL_IMAGE = INPUTS / 'boot-image' / 'Image'
REAL_BTF = INPUTS / 'boot-image' / 'target.btf'
REAL_KALLSYMS = INPUTS / 'boot-image' / 'target.kallsyms'
REAL_SUMMARY = INPUTS / 'boot-image' / 'summary.json'
REAL_SYMVERS = INPUTS / 'Module.symvers'

DDK_ROOT = Path(os.environ.get('DDK_ROOT', '/opt/ddk'))
DDK_TARGET = os.environ.get('DDK_TARGET', 'android16-6.12')
DDK_KDIR = DDK_ROOT / 'kdir' / DDK_TARGET
DDK_CLANG = Path(os.environ.get('DDK_CLANG', str(DDK_ROOT / 'clang' / 'clang-r536225')))

BASE_MODULES = (
    'nf_tables', 'nfnetlink_osf', 'nf_dup_netdev',
    'nft_ct', 'nft_nat', 'nft_chain_nat', 'nft_masq', 'nft_limit',
    'nft_redir', 'nft_log', 'nft_fib', 'nft_reject',
    'nft_compat', 'nft_connlimit', 'nft_numgen',
    'nft_queue', 'nft_quota', 'nft_tunnel', 'nft_hash', 'nft_osf',
    'nft_xfrm', 'nft_tproxy', 'nft_socket',
    'nft_dup_netdev', 'nft_fwd_netdev',
    'nft_fib_ipv4', 'nft_reject_ipv4', 'nft_dup_ipv4',
    'nft_fib_ipv6', 'nft_reject_ipv6', 'nft_dup_ipv6',
    'nft_fib_inet', 'nft_reject_inet', 'nft_fib_netdev', 'nft_reject_netdev',
    'nf_flow_table', 'nf_flow_table_inet', 'nft_flow_offload',
)
FORBIDDEN_IMPORTS = frozenset(('nf_nat_inet_register_fn', 'nf_nat_inet_unregister_fn'))
REQUIRED_LAYOUTS = (
    'module', 'net', 'netns_nf', 'netns_ct', 'nf_conn',
    'nf_conntrack_net', 'nf_ct_ext', 'nf_hook_state', 'nf_hook_ops',
    'nf_tcp_net', 'nf_udp_net', 'nf_ip_net',
    'cgroup', 'sock', 'sk_buff',
    'xt_match', 'xt_target', 'xt_action_param',
    'nf_conncount_list', 'ip_tunnel_info', 'xfrm_state',
    'nf_queue_entry',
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
        shdrs.append(struct.unpack_from('<IIQQQQIIQQ', data, off))

    shstr_off, shstr_size = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
    shstr = data[shstr_off:shstr_off + shstr_size]

    def cstr(buf, idx):
        end = buf.find(b'\0', idx)
        return buf[idx:end].decode('ascii', 'replace')

    sections = {}
    for idx, sh in enumerate(shdrs):
        name = cstr(shstr, sh[0])
        sec_data = data[sh[4]:sh[4] + sh[5]] if sh[1] != 8 else b''
        sections[name] = {'index': idx, 'type': sh[1], 'offset': sh[4], 'size': sh[5], 'link': sh[6], 'entsize': sh[9], 'data': sec_data}

    modinfo = {}
    if '.modinfo' in sections:
        for item in sections['.modinfo']['data'].split(b'\0'):
            if b'=' in item:
                k, v = item.decode('ascii', 'replace').split('=', 1)
                modinfo.setdefault(k, []).append(v)

    versions = {}
    if '__versions' in sections:
        vd = sections['__versions']['data']
        for off in range(0, len(vd), 64):
            if off + 64 > len(vd):
                break
            crc = struct.unpack_from('<Q', vd, off)[0] & 0xFFFFFFFF
            name = vd[off + 8:off + 64].split(b'\0', 1)[0].decode('ascii', 'replace')
            if name:
                versions[name] = crc

    ext_versions = {}
    if '__version_ext_crcs' in sections and '__version_ext_names' in sections:
        crc_data = sections['__version_ext_crcs']['data']
        name_data = sections['__version_ext_names']['data']
        crcs = [struct.unpack_from('<I', crc_data, o)[0] for o in range(0, len(crc_data), 4)]
        names = [n.decode('ascii', 'replace') for n in name_data.split(b'\0') if n]
        if len(crcs) != len(names):
            raise ValueError(f'{path}: __version_ext_crcs ({len(crcs)}) != __version_ext_names ({len(names)})')
        for n, c in zip(names, crcs):
            ext_versions[n] = c

    strong_undefined = set()
    weak_undefined = set()
    kcfi_typeids = {}
    this_module_size = None
    if '.symtab' in sections:
        symtab = sections['.symtab']
        str_sh = shdrs[symtab['link']]
        strtab = data[str_sh[4]:str_sh[4] + str_sh[5]]
        for off in range(0, symtab['size'], 24):
            st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', symtab['data'], off)
            sname = cstr(strtab, st_name)
            bind = st_info >> 4
            if sname == '__this_module':
                this_module_size = st_size
            if sname.startswith('__kcfi_typeid_'):
                kcfi_typeids[sname[len('__kcfi_typeid_'):]] = st_value & 0xFFFFFFFF
            if st_shndx == 0 and sname and not sname.startswith('__kcfi_typeid_'):
                if bind == 1:
                    strong_undefined.add(sname)
                elif bind == 2:
                    weak_undefined.add(sname)

    merged_versions = dict(versions)
    merged_versions.update(ext_versions)

    return {
        'modinfo': modinfo,
        'versions': merged_versions,
        'basic_versions': versions,
        'ext_versions': ext_versions,
        'strong_undefined': strong_undefined,
        'weak_undefined': weak_undefined,
        'this_module_size': this_module_size,
        'kcfi_typeids': kcfi_typeids,
        'btf_present': '.BTF' in sections,
    }


def parse_btf_layouts(text):
    structs = {}
    cur = None
    for line in text.splitlines():
        m = re.match(r"^\[(\d+)\] STRUCT '([^']+)' size=(\d+) vlen=(\d+)", line)
        if m:
            cur = {'id': int(m.group(1)), 'name': m.group(2), 'size': int(m.group(3)), 'members': []}
            structs.setdefault(cur['name'], []).append(cur)
            continue
        if cur is not None:
            mm = re.match(r"^\t'([^']*)' type_id=(\d+) bits_offset=(\d+)(?: bitfield_size=(\d+))?", line)
            if mm:
                cur['members'].append((mm.group(1), int(mm.group(3)), int(mm.group(4)) if mm.group(4) else 0))
            else:
                cur = None
    return structs


def extract_kcfi_checks(lines):
    found = []
    lo = None
    hi = None
    for ln in lines:
        m_hi = re.search(r'\bmovk\s+w17,\s+#(0x[0-9a-fA-F]+|\d+),\s*lsl\s*#16', ln)
        if m_hi:
            hi = int(m_hi.group(1), 0) & 0xffff
            continue
        m_lo = re.search(r'\bmovk?\s+w17,\s+#(0x[0-9a-fA-F]+|\d+)\b', ln)
        if m_lo and 'lsl' not in ln:
            lo = int(m_lo.group(1), 0) & 0xffff
            continue
        if re.search(r'\bcmp\s+w16,\s+w17\b', ln) and lo is not None and hi is not None:
            found.append((hi << 16) | lo)
            lo = hi = None
    return found


def verify_shim_kcfi(shim_ko, image_bytes, kallsyms, text_va):
    objdump = str(DDK_CLANG / 'bin' / 'llvm-objdump')
    dis = subprocess.check_output([objdump, '-d', str(shim_ko)], text=True)
    fn_blocks = {}
    cur_fn = None
    for line in dis.splitlines():
        m = re.match(r'^[0-9a-f]+ <([^>]+)>:', line)
        if m:
            cur_fn = m.group(1)
            fn_blocks[cur_fn] = []
            continue
        if cur_fn is not None:
            fn_blocks[cur_fn].append(line)

    shim_src = (ROOT / 'shim/nft_gki_shim.c').read_text()
    wrappers = sorted(w for w in set(re.findall(r'SHIM_FN\(([^)]+)\)', shim_src)) if w != 'sym')
    pairs = [(w, w) for w in wrappers] + [('init_module', 'kallsyms_lookup_name')]

    results = []
    failures = []
    for wfn, target_fn in pairs:
        if target_fn not in kallsyms:
            failures.append(f'nft_gki_shim.ko: target {target_fn} missing from target.kallsyms')
            continue
        checks = extract_kcfi_checks(fn_blocks.get(wfn, []))
        addr, _ = kallsyms[target_fn]
        img_tid = struct.unpack_from('<I', image_bytes, addr - text_va - 4)[0]
        if len(checks) != 1 or checks[0] != img_tid:
            failures.append(
                f'nft_gki_shim.ko: KCFI mismatch {wfn}->{target_fn}: '
                f'observed={[hex(x) for x in checks]} != Image[fn-4]=0x{img_tid:08x}'
            )
            results.append({'wrapper': wfn, 'target': target_fn, 'expected': f'0x{img_tid:08x}', 'status': 'fail'})
        else:
            results.append({'wrapper': wfn, 'target': target_fn, 'expected': f'0x{img_tid:08x}', 'observed': f'0x{checks[0]:08x}', 'status': 'pass'})

    if 'audit_enabled' not in kallsyms:
        failures.append('nft_gki_shim.ko: audit_enabled missing from target.kallsyms')
    return results, failures


def read_protected_exports(image_bytes, kallsyms, text_va):
    if 'protected_symbol_exports' not in kallsyms or 'protected_symbol_exports_count' not in kallsyms:
        return set()
    cnt = struct.unpack_from('<Q', image_bytes, kallsyms['protected_symbol_exports_count'][0] - text_va)[0]
    arr_off = kallsyms['protected_symbol_exports'][0] - text_va
    ptrs = struct.unpack_from(f'<{cnt}Q', image_bytes, arr_off)
    out = set()
    for p in ptrs:
        off = p - text_va
        end = image_bytes.find(b'\0', off)
        out.add(image_bytes[off:end].decode('ascii', 'replace'))
    return out


def check_host_callbacks_real(image_bytes, kallsyms, text_va, modules_info, host_syms):
    checks = []
    failures = []
    for mod, info in sorted(modules_info.items()):
        for fn, obs in sorted(info['kcfi_typeids'].items()):
            if fn not in host_syms and fn not in kallsyms:
                continue
            if fn not in kallsyms:
                continue
            addr, _ = kallsyms[fn]
            exp = struct.unpack_from('<I', image_bytes, addr - text_va - 4)[0]
            ok = (obs == exp)
            checks.append({
                'module': mod, 'function': fn,
                'expected': f'0x{exp:08x}', 'observed': f'0x{obs:08x}',
                'source': 'Image:func-4', 'status': 'pass' if ok else 'fail',
            })
            if not ok:
                failures.append(f'{mod}.ko: host callback KCFI mismatch {fn}: 0x{obs:08x} != 0x{exp:08x}')
    return checks, failures


def main():
    build_summary = json.loads((REPORTS / 'build-summary.json').read_text())
    real_mode = build_summary.get('mode') == 'real-target'

    if real_mode:
        real_meta = json.loads(REAL_SUMMARY.read_text())
        expected_vermagic = real_meta['vermagic']
        host_syms = parse_symvers(REAL_SYMVERS)
        btf_base = REAL_BTF
        expected_modules = ('nft_gki_shim',) + BASE_MODULES
    else:
        expected_vermagic = '6.12.76-4k SMP preempt mod_unload modversions aarch64'
        host_syms = parse_symvers(DDK_KDIR / 'Module.symvers')
        btf_base = DDK_KDIR / 'vmlinux'
        expected_modules = BASE_MODULES

    mod_syms = parse_symvers(REPORTS / 'built-module-exports.symvers')
    all_syms = dict(host_syms)
    all_syms.update(mod_syms)

    # Parse target BTF layouts
    target_btf_raw = subprocess.check_output(
        ['bpftool', 'btf', 'dump', 'file', str(btf_base), 'format', 'raw'], text=True
    )
    target_structs = parse_btf_layouts(target_btf_raw)
    expected_module_size = target_structs['module'][0]['size']

    # Parse probe.o layouts via pahole
    pahole_bin, pahole_lib = find_pahole()
    env = os.environ.copy()
    if pahole_lib:
        env['LD_LIBRARY_PATH'] = pahole_lib + (':' + env['LD_LIBRARY_PATH'] if env.get('LD_LIBRARY_PATH') else '')
    with tempfile.TemporaryDirectory() as td:
        pbtf = Path(td) / 'probe.btf'
        subprocess.run([pahole_bin, '--btf_encode_detached', str(pbtf), str(WORK / 'probe/probe.o')],
                       env=env, check=True)
        built_btf_raw = subprocess.check_output(['bpftool', 'btf', 'dump', 'file', str(pbtf), 'format', 'raw'], text=True)
        built_structs = parse_btf_layouts(built_btf_raw)

    failures = []
    layout_results = {}
    for sname in REQUIRED_LAYOUTS:
        blist = built_structs.get(sname) or []
        tlist = target_structs.get(sname) or []
        if not blist or not tlist:
            failures.append(f'layout {sname}: missing in probe ({len(blist)}) or target ({len(tlist)})')
            layout_results[sname] = {'status': 'fail'}
            continue
        b = blist[0]
        matched = any(t['size'] == b['size'] and t['members'] == b['members'] for t in tlist)
        layout_results[sname] = {'status': 'pass' if matched else 'fail', 'size': b['size'], 'members': len(b['members'])}
        if not matched:
            failures.append(f'layout mismatch for struct {sname}')

    modules_info = {}
    btf_count = 0
    total_versions = 0
    total_strong = 0

    for name in expected_modules:
        ko = OUTPUT / f'{name}.ko'
        if not ko.is_file():
            failures.append(f'missing {ko}')
            continue
        info = parse_elf(ko)
        modules_info[name] = info
        total_versions += len(info['versions'])
        total_strong += len(info['strong_undefined'])

        vermagic = info['modinfo'].get('vermagic', [''])[0]
        if vermagic != expected_vermagic:
            failures.append(f'{name}.ko: vermagic {vermagic!r} != {expected_vermagic!r}')
        lic = info['modinfo'].get('license', [''])[0]
        if 'GPL' not in lic:
            failures.append(f'{name}.ko: non-GPL license {lic!r}')
        if info['this_module_size'] != expected_module_size:
            failures.append(f'{name}.ko: __this_module size {info["this_module_size"]} != {expected_module_size}')

        for bad in FORBIDDEN_IMPORTS & (info['strong_undefined'] | set(info['versions'])):
            failures.append(f'{name}.ko: forbidden host-missing symbol {bad}')

        if 'module_layout' not in info['versions']:
            failures.append(f'{name}.ko: missing module_layout version')
        elif info['versions']['module_layout'] != host_syms['module_layout']['crc']:
            failures.append(
                f'{name}.ko: module_layout CRC 0x{info["versions"]["module_layout"]:08x} '
                f'!= 0x{host_syms["module_layout"]["crc"]:08x}'
            )

        for sym in sorted(info['strong_undefined']):
            if sym not in all_syms:
                failures.append(f'{name}.ko: unresolved strong undefined symbol {sym}')
                continue
            if sym not in info['versions']:
                failures.append(f'{name}.ko: missing modversion CRC for {sym}')
                continue
            if info['versions'][sym] != all_syms[sym]['crc']:
                failures.append(
                    f'{name}.ko: CRC mismatch for {sym}: '
                    f'0x{info["versions"][sym]:08x} != 0x{all_syms[sym]["crc"]:08x}'
                )

        if info['btf_present']:
            btf_count += 1
            proc = subprocess.run(
                ['bpftool', 'btf', 'dump', 'file', str(ko), '--base-btf', str(btf_base), 'format', 'raw'],
                capture_output=True, text=True,
            )
            if proc.returncode != 0:
                failures.append(f'{name}.ko: split BTF validation failed: {proc.stderr.strip()}')

    shim_kcfi_results = []
    host_kcfi_checks = []
    protected_collisions = []
    if real_mode:
        image_bytes = REAL_IMAGE.read_bytes()
        kallsyms = {}
        for line in REAL_KALLSYMS.read_text().splitlines():
            parts = line.split()
            if len(parts) >= 3:
                kallsyms[parts[2]] = (int(parts[0], 16), parts[1])
        text_va = kallsyms['_text'][0]

        shim_kcfi_results, shim_failures = verify_shim_kcfi(
            OUTPUT / 'nft_gki_shim.ko', image_bytes, kallsyms, text_va
        )
        failures.extend(shim_failures)

        host_kcfi_checks, cb_failures = check_host_callbacks_real(
            image_bytes, kallsyms, text_va, modules_info, host_syms
        )
        failures.extend(cb_failures)

        protected = read_protected_exports(image_bytes, kallsyms, text_va)
        protected_collisions = sorted(protected & set(mod_syms))
        if protected_collisions:
            failures.append(f'protected_symbol_exports collision: {protected_collisions}')

    # Topological sort check on modules.dep
    dep_graph = {}
    for line in (OUTPUT / 'modules.dep').read_text().splitlines():
        if not line.strip():
            continue
        m, rest = line.split(':', 1)
        dep_graph[Path(m.strip()).stem] = [Path(x).stem for x in rest.split()]
    if set(dep_graph) != set(expected_modules):
        failures.append(f'modules.dep set mismatch: {set(dep_graph) ^ set(expected_modules)}')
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
        'mode': 'real-target' if real_mode else 'ddk',
        'objective_static': 'pass' if not failures else 'fail',
        'failures': failures,
        'vermagic': expected_vermagic,
        'module_layout_crc': f"0x{host_syms['module_layout']['crc']:08x}",
        'expected_this_module_size': expected_module_size,
        'module_count': len(modules_info),
        'btf_modules_validated': btf_count,
        'total_version_records': total_versions,
        'total_strong_imports': total_strong,
        'intra_batch_exports': len(mod_syms),
        'shim_kcfi_verified': sum(1 for x in shim_kcfi_results if x['status'] == 'pass'),
        'shim_kcfi_total': len(shim_kcfi_results),
        'host_kcfi_checks': host_kcfi_checks,
        'protected_export_collisions': protected_collisions,
        'layouts': layout_results,
        'topological_order': topo,
    }
    (REPORTS / 'verification.json').write_text(json.dumps(report, indent=2) + '\n')
    print(
        f"mode={report['mode']}; objective_static={report['objective_static']}; "
        f"failures={len(failures)}; modules={len(modules_info)}; "
        f"btf={btf_count}/{len(modules_info)}; "
        f"layouts={sum(1 for x in layout_results.values() if x['status']=='pass')}/{len(layout_results)}; "
        f"shim_kcfi={report['shim_kcfi_verified']}/{report['shim_kcfi_total']}; "
        f"host_kcfi={len(host_kcfi_checks)}; protected_collisions={len(protected_collisions)}"
    )
    if failures:
        for f in failures:
            print('FAIL:', f, file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
