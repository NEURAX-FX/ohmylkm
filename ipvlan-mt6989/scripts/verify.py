#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict static verification of MT6989 6.1.115 tap.ko, ipvlan.ko, and ipvtap.ko.

Verifies against the pinned host evidence in nftables-mt6989/inputs/:
  1. Host inputs integrity (Module.symvers, target.config, Image vermagic, CONFIG_NET_L3_MASTER_DEV=n).
  2. Per-module ELF64 LE AArch64 ET_REL header, struct module size (1088 bytes), GPL license,
     exact vermagic, RTNL link aliases, and the L3S Netfilter implementation.
  3. Complete symbol closure in load order (tap -> ipvlan -> ipvtap), ARM64 __versions CRC
     equality against host/in-set providers, and exact .modinfo depends.
  4. Split .BTF header validity, absence of 6.1-incompatible .BTF.base, and bpftool --base-btf dump.
  5. Real-Image KCFI typeid preamble verification for every host indirect-call symbol in target.kallsyms.
  6. Core kernel struct size & field-offset layout match between compiled module DWARF and target.btf.
"""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
ROOT = Path(__file__).resolve().parents[1]
NFT = ROOT.parent / 'nftables-mt6989'
WORK_NFT = NFT / 'work'
HOST_OUT = WORK_NFT / 'build-baseline'
INPUTS = NFT / 'inputs'
BOOT = INPUTS / 'boot-image'
OUTPUT = ROOT / 'output'
REPORTS = ROOT / 'reports'

MANIFEST = json.loads((INPUTS / 'manifest.json').read_text())
EXPECTED_VERMAGIC = MANIFEST['expected_vermagic']
LOAD_ORDER = ('tap', 'ipvlan', 'ipvtap')
EXPECTED_DEPENDS = {
    'tap': set(),
    'ipvlan': set(),
    'ipvtap': {'tap', 'ipvlan'},
}
EXPECTED_ALIASES = {
    'tap': set(),
    'ipvlan': {'rtnl-link-ipvlan'},
    'ipvtap': {'rtnl-link-ipvtap'},
}
LAYOUT_STRUCTS = (
    ('ipvlan.ko', 'net_device'),
    ('ipvlan.ko', 'sk_buff'),
    ('ipvlan.ko', 'net'),
    ('ipvlan.ko', 'rtnl_link_ops'),
    ('ipvlan.ko', 'module'),
    ('ipvlan.ko', 'nf_hook_ops'),
    ('ipvlan.ko', 'nf_hook_state'),
    ('ipvlan.ko', 'pernet_operations'),
    ('tap.ko', 'sock'),
    ('tap.ko', 'socket'),
    ('tap.ko', 'file_operations'),
    ('ipvtap.ko', 'cdev'),
)

VERMAGIC_RE = re.compile(
    rb'(?<![0-9A-Za-z_.-])([0-9][0-9A-Za-z_.+-]* SMP [a-z_ ]+? modversions aarch64)(?![0-9A-Za-z_.-])'
)
PAHOLE_FIELD_RE = re.compile(r'/\*\s*(\d+)(?::\d+)?\s+(\d+)\s*\*/')
PAHOLE_SIZE_RE = re.compile(r'/\*\s*size:\s*(\d+),')


def fail(message):
    raise SystemExit('FAIL: ' + message)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tool_env():
    env = dict(**__import__('os').environ)
    env['PATH'] = f'{WORK_NFT / "toolchain/bin"}:{WORK_NFT / "host/usr/bin"}:{env.get("PATH", "")}'
    libs = [str(WORK_NFT / 'host/usr/lib64'), str(WORK_NFT / 'host/usr/lib')]
    if env.get('LD_LIBRARY_PATH'):
        libs.append(env['LD_LIBRARY_PATH'])
    env['LD_LIBRARY_PATH'] = ':'.join(libs)
    return env


def run_cmd(cmd, env=None):
    proc = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, env=env)
    if proc.returncode:
        fail(f'command failed ({proc.returncode}): {" ".join(map(str, cmd))}\n{proc.stderr.strip()}')
    return proc.stdout


def parse_config(text):
    result = {}
    for line in text.splitlines():
        if line.startswith('CONFIG_') and '=' in line:
            k, v = line.split('=', 1)
            result[k] = v
        elif line.startswith('# CONFIG_') and line.endswith(' is not set'):
            result[line.split()[1]] = 'n'
    return result


def parse_symvers(path):
    table = {}
    for lineno, line in enumerate(Path(path).read_text().splitlines(), 1):
        if not line.strip():
            continue
        fields = line.split('\t')
        if len(fields) < 4 or not re.fullmatch(r'0x[0-9a-f]{8}', fields[0]):
            fail(f'{path}:{lineno}: malformed Module.symvers row: {line!r}')
        crc = int(fields[0], 16)
        name = fields[1]
        provider = Path(fields[2]).name if '/' in fields[2] else fields[2]
        export_type = fields[3]
        if name in table and table[name][:2] != (crc, provider):
            fail(f'{path}:{lineno}: conflicting duplicate export {name}')
        table[name] = (crc, provider, export_type)
    if not table:
        fail(f'{path}: empty Module.symvers')
    return table


def c_string(data, offset, ctx):
    if offset < 0 or offset >= len(data):
        fail(f'{ctx}: string offset out of bounds')
    end = data.find(b'\0', offset)
    if end < 0:
        fail(f'{ctx}: unterminated string')
    return data[offset:end].decode('ascii')


def parse_elf(path):
    data = Path(path).read_bytes()
    if len(data) < 64:
        fail(f'{path.name}: truncated ELF header')
    fields = struct.unpack_from('<16sHHIQQQIHHHHHH', data)
    ident, etype, machine, version, _, _, shoff, _, ehsize, _, _, shentsize, shnum, shstrndx = fields
    if ident[:7] != b'\x7fELF\x02\x01\x01' or etype != 1 or machine != 183 or version != 1:
        fail(f'{path.name}: not an ELF64 LE AArch64 ET_REL object')
    if ehsize != 64 or shentsize != 64 or shstrndx == 0 or shstrndx >= shnum:
        fail(f'{path.name}: invalid ELF section header table')

    raw_sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i) for i in range(shnum)]
    shstr = raw_sections[shstrndx]
    shstr_data = data[shstr[4]:shstr[4] + shstr[5]]
    sections = {}
    for idx, row in enumerate(raw_sections):
        name = c_string(shstr_data, row[0], f'{path.name}:sh[{idx}]') if idx else ''
        sections[name] = {'index': idx, 'row': row, 'data': data[row[4]:row[4] + row[5]]}

    for req in ('.symtab', '.strtab', '.modinfo', '.gnu.linkonce.this_module', '__versions', '.BTF'):
        if req not in sections:
            fail(f'{path.name}: missing required section {req}')
    if '.BTF.base' in sections:
        fail(f'{path.name}: unexpected .BTF.base section (unsupported by 6.1 kernel)')

    # __this_module size
    strtab = sections['.strtab']['data']
    symdata = sections['.symtab']['data']
    strong_undef, weak_undef, defined, kcfi = set(), set(), set(), {}
    this_size = None
    for off in range(0, len(symdata), 24):
        name_off, info, _, shndx, val, size = struct.unpack_from('<IBBHQQ', symdata, off)
        name = c_string(strtab, name_off, f'{path.name}:sym') if name_off else ''
        bind = info >> 4
        if shndx == 0 and name:
            if bind == 1:
                strong_undef.add(name)
            elif bind == 2:
                weak_undef.add(name)
        elif shndx != 0 and name:
            defined.add(name)
            if name == '__this_module':
                this_size = size
            if name.startswith('__kcfi_typeid_'):
                if shndx != 0xFFF1 or bind != 2 or val > 0xFFFFFFFF:
                    fail(f'{path.name}: malformed KCFI symbol {name}')
                kcfi[name[len('__kcfi_typeid_'):]] = val

    this_sec_size = sections['.gnu.linkonce.this_module']['row'][5]
    if this_size != 1088 or this_sec_size != 1088:
        fail(f'{path.name}: struct module size {this_size}/{this_sec_size} != 1088')

    # .modinfo
    raw_mi = sections['.modinfo']['data']
    if not raw_mi or raw_mi[-1] != 0:
        fail(f'{path.name}: malformed .modinfo')
    modinfo = {}
    for entry in raw_mi[:-1].split(b'\0'):
        if not entry:
            continue
        k, v = entry.decode('utf-8').split('=', 1)
        if k in ('alias', 'author', 'import_ns', 'softdep'):
            modinfo.setdefault(k, []).append(v)
        else:
            if k in modinfo:
                fail(f'{path.name}: duplicate .modinfo key {k}')
            modinfo[k] = v

    # ARM64 __versions (64-byte records: u32 crc, u32 zero, char name[56])
    vdata = sections['__versions']['data']
    if not vdata or len(vdata) % 64:
        fail(f'{path.name}: invalid __versions section size {len(vdata)}')
    versions = {}
    for off in range(0, len(vdata), 64):
        rec = vdata[off:off + 64]
        if rec[4:8] != b'\0\0\0\0':
            fail(f'{path.name}: nonzero upper CRC word in __versions')
        raw_name = rec[8:64]
        nul = raw_name.find(b'\0')
        if nul <= 0 or any(raw_name[nul:]):
            fail(f'{path.name}: malformed __versions name padding')
        versions[raw_name[:nul].decode('ascii')] = struct.unpack_from('<I', rec)[0]

    # Split .BTF header
    btf = sections['.BTF']['data']
    if len(btf) < 24:
        fail(f'{path.name}: truncated .BTF header')
    magic, bver, _, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from('<HBBIIIII', btf)
    if magic != 0xEB9F or bver != 1 or hdr_len < 24 or hdr_len + str_off + str_len > len(btf) or hdr_len + type_off + type_len > len(btf):
        fail(f'{path.name}: malformed .BTF header')

    return {
        'modinfo': modinfo,
        'strong_undef': strong_undef,
        'weak_undef': weak_undef,
        'defined': defined,
        'kcfi': kcfi,
        'versions': versions,
        'btf_size': len(btf),
        'this_module_size': this_size,
        'sha256': sha256(path),
    }


def pahole_struct_summary(source_path, fmt, struct_name, env):
    out = run_cmd(['pahole', '-F', fmt, '-C', struct_name, str(source_path)], env=env)
    m = PAHOLE_SIZE_RE.search(out)
    if not m:
        fail(f'pahole did not find struct {struct_name} in {source_path} ({fmt})')
    size = int(m.group(1))
    # Extract top-level member offsets + sizes (first line match per comment)
    members = []
    for line in out.splitlines():
        if line.startswith('\t') and not line.startswith('\t\t'):
            fm = PAHOLE_FIELD_RE.search(line)
            if fm:
                decl = line.split('/*')[0].strip()
                members.append((int(fm.group(1)), int(fm.group(2)), decl))
    return size, members, out


def verify():
    env = tool_env()

    # 1. Host inputs
    if sha256(INPUTS / 'Module.symvers') != MANIFEST['inputs']['Module.symvers']:
        fail('host Module.symvers SHA256 mismatch against manifest.json')
    if sha256(INPUTS / 'target.config') != MANIFEST['inputs']['target.config']:
        fail('host target.config SHA256 mismatch against manifest.json')

    image_bytes = (BOOT / 'Image').read_bytes()
    found_vm = {m.group(1).decode('ascii') for m in VERMAGIC_RE.finditer(image_bytes)}
    if found_vm != {EXPECTED_VERMAGIC}:
        fail(f'Image vermagic mismatch: {sorted(found_vm)} != [{EXPECTED_VERMAGIC}]')

    for cfg_path in (INPUTS / 'target.config', HOST_OUT / '.config'):
        cfg = parse_config(cfg_path.read_text())
        for key in ('CONFIG_NET_L3_MASTER_DEV', 'CONFIG_IPVLAN', 'CONFIG_TAP'):
            if cfg.get(key, 'n') != 'n':
                fail(f'{cfg_path}: expected {key}=n, got {cfg.get(key)}')

    host_symvers = parse_symvers(INPUTS / 'Module.symvers')
    built_symvers = parse_symvers(OUTPUT / 'Module.symvers')
    target_btf = BOOT / 'target.btf'

    # 2. Load kallsyms for Image KCFI checks
    kallsyms = {}
    for line in (BOOT / 'target.kallsyms').read_text().splitlines():
        parts = line.split()
        if len(parts) >= 3:
            kallsyms[parts[2]] = int(parts[0], 16)
    if '_text' not in kallsyms:
        fail('target.kallsyms missing _text')
    text_base = kallsyms['_text']

    # 3. Verify each module in strict load order
    available = dict(host_symvers)
    module_reports = {}
    kcfi_checks = []
    kcfi_unverified = []

    for mod in LOAD_ORDER:
        ko = OUTPUT / f'{mod}.ko'
        if not ko.is_file():
            fail(f'missing output module: {ko}')
        run_cmd(['llvm-readelf', '--file-header', str(ko)], env=env)
        info = parse_elf(ko)
        mi = info['modinfo']

        if mi.get('name') != mod:
            fail(f'{ko.name}: modinfo name={mi.get("name")!r} != {mod!r}')
        if mi.get('vermagic') != EXPECTED_VERMAGIC:
            fail(f'{ko.name}: vermagic mismatch: {mi.get("vermagic")!r}')
        if mi.get('license') != 'GPL':
            fail(f'{ko.name}: expected GPL license, got {mi.get("license")!r}')
        aliases = set(mi.get('alias', ()))
        if aliases != EXPECTED_ALIASES[mod]:
            fail(f'{ko.name}: aliases {sorted(aliases)} != {sorted(EXPECTED_ALIASES[mod])}')

        if mod == 'ipvlan':
            callbacks = {'ipvlan_l3s_nf_prerouting', 'ipvlan_nf_input',
                         'ipvlan_l3s_register', 'ipvlan_l3s_unregister',
                         'ipvlan_l3s_init', 'ipvlan_l3s_cleanup', 'ipvlan_migrate_l3s_hook'}
            imports = {'ip_route_input_noref', 'ip6_route_input_lookup',
                       'nf_register_net_hooks', 'nf_unregister_net_hooks',
                       'register_pernet_subsys', 'unregister_pernet_subsys'}
            missing = (callbacks - info['defined']) | (imports - info['strong_undef'])
            if missing:
                fail(f'{ko.name}: missing L3S symbols: {sorted(missing)}')
            if 'ipvl_l3mdev_ops' in info['defined'] or 'ipvlan_l3_rcv' in info['defined']:
                fail(f'{ko.name}: unexpected native l3mdev implementation')

        # Symbol closure + CRC match
        if 'module_layout' not in info['versions']:
            fail(f'{ko.name}: missing module_layout in __versions')
        providers_used = set()
        for sym, crc in info['versions'].items():
            if sym not in available:
                fail(f'{ko.name}: unresolved versioned symbol {sym}')
            exp_crc, prov, _ = available[sym]
            if crc != exp_crc:
                fail(f'{ko.name}: CRC mismatch for {sym}: 0x{crc:08x} != 0x{exp_crc:08x} ({prov})')
            if prov != 'vmlinux':
                providers_used.add(prov)

        for sym in info['strong_undef']:
            if sym not in available:
                fail(f'{ko.name}: unresolved strong undefined symbol {sym}')
            if sym not in info['versions']:
                fail(f'{ko.name}: strong undefined symbol {sym} missing from __versions')

        mod_depends = {d for d in mi.get('depends', '').split(',') if d}
        if mod_depends != providers_used or mod_depends != EXPECTED_DEPENDS[mod]:
            fail(f'{ko.name}: depends={sorted(mod_depends)}, providers_used={sorted(providers_used)}, expected={sorted(EXPECTED_DEPENDS[mod])}')

        # Split BTF dump against real target.btf
        btf_dump = run_cmd(['bpftool', 'btf', 'dump', 'file', str(ko), '--base-btf', str(target_btf), 'format', 'raw'], env=env)
        btf_types = sum(1 for ln in btf_dump.splitlines() if ln.startswith('['))

        # Host Image KCFI preamble checks
        for sym, exp_tid in sorted(info['kcfi'].items()):
            if sym not in info['strong_undef'] or sym not in host_symvers:
                continue
            if sym not in kallsyms:
                kcfi_unverified.append(f'{ko.name}:{sym}')
                continue
            off = kallsyms[sym] - text_base
            if off < 4 or off > len(image_bytes) - 4:
                fail(f'{ko.name}: KCFI address out of Image bounds for {sym}')
            obs_tid = struct.unpack_from('<I', image_bytes, off - 4)[0]
            if obs_tid != exp_tid:
                fail(f'{ko.name}: KCFI typeid mismatch for {sym}: expected 0x{exp_tid:08x}, Image 0x{obs_tid:08x}')
            kcfi_checks.append({
                'module': mod,
                'function': sym,
                'typeid': f'0x{exp_tid:08x}',
            })

        # Add this module's exports for downstream modules
        mod_exports = {
            sym: entry for sym, entry in built_symvers.items() if entry[1] == mod
        }
        available.update(mod_exports)

        module_reports[mod] = {
            'file': f'output/{mod}.ko',
            'size': ko.stat().st_size,
            'sha256': info['sha256'],
            'vermagic': mi['vermagic'],
            'depends': sorted(mod_depends),
            'aliases': sorted(aliases),
            'imports_total': len(info['versions']),
            'exports_total': len(mod_exports),
            'btf_size': info['btf_size'],
            'btf_types': btf_types,
            'this_module_size': info['this_module_size'],
        }

    # 4. Core struct ABI layout comparison: standalone BTF from module DWARF vs host target.btf
    layout_checks = {}
    with tempfile.TemporaryDirectory(prefix='ipvlan-btf-check-') as tmpdir:
        detached_btf = {}
        for ko_name, sname in LAYOUT_STRUCTS:
            if ko_name not in detached_btf:
                out_btf = Path(tmpdir) / f'{ko_name}.btf'
                run_cmd(['pahole', '--btf_encode_detached', str(out_btf), str(OUTPUT / ko_name)], env=env)
                detached_btf[ko_name] = out_btf
            btf_size, btf_members, btf_text = pahole_struct_summary(target_btf, 'btf', sname, env)
            mod_size, mod_members, _ = pahole_struct_summary(detached_btf[ko_name], 'btf', sname, env)
            if btf_size != mod_size:
                fail(f'struct {sname} size mismatch: {ko_name}={mod_size} != target.btf={btf_size}')
            if sname == 'net_device' and 'l3mdev_ops' in btf_text:
                fail('target.btf struct net_device unexpectedly contains l3mdev_ops')
            btf_offsets = [(off, sz) for off, sz, _ in btf_members]
            mod_offsets = [(off, sz) for off, sz, _ in mod_members]
            if btf_offsets != mod_offsets:
                fail(f'struct {sname} top-level field offset/size layout mismatch between {ko_name} and target.btf')
            layout_checks[sname] = {
                'checked_via': ko_name,
                'size': btf_size,
                'top_level_fields': len(btf_offsets),
                'match': True,
            }

    report = {
        'status': 'pass',
        'target_release': MANIFEST['target_release'],
        'vermagic': EXPECTED_VERMAGIC,
        'load_order': list(LOAD_ORDER),
        'ipvlan_l3s': True,
        'modules': module_reports,
        'host_kcfi': {
            'verified_count': len(kcfi_checks),
            'unverified': kcfi_unverified,
            'checks': kcfi_checks,
        },
        'struct_layouts': layout_checks,
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / 'verification.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    verify()
