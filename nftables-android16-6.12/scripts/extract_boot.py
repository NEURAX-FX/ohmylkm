#!/usr/bin/env python3
"""Extract real-device kernel artifacts from Android boot.img (ARM64 Linux 6.12):
  - inputs/boot-image/Image
  - inputs/boot-image/target.config  (and inputs/target.config)
  - inputs/boot-image/target.btf
  - inputs/boot-image/target.kallsyms
  - inputs/boot-image/Module.symvers (and inputs/Module.symvers)
  - inputs/boot-image/summary.json
"""
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ROOT / 'inputs'
BOOT_OUT = INPUTS / 'boot-image'


def align_up(v, a):
    return (v + a - 1) & ~(a - 1)


def extract_image(boot_path):
    boot = boot_path.read_bytes()
    if boot[:8] != b'ANDROID!':
        raise ValueError(f'{boot_path}: not an Android boot image')
    hdr_ver = struct.unpack_from('<I', boot, 40)[0]
    if hdr_ver >= 3:
        ksize = struct.unpack_from('<I', boot, 8)[0]
        koff = 4096
    else:
        ksize = struct.unpack_from('<I', boot, 8)[0]
        koff = struct.unpack_from('<I', boot, 36)[0]
    kblob = boot[koff:koff + ksize]
    if kblob[0x38:0x3c] == b'ARMd':
        return kblob, hdr_ver, 'raw'
    if kblob[:2] == b'\x1f\x8b':
        return gzip.decompress(kblob), hdr_ver, 'gzip'
    if kblob[:4] in (b'\x02\x21\x4c\x18', b'\x04\x22\x4d\x18'):
        return subprocess.check_output(['lz4', '-dc'], input=kblob), hdr_ver, 'lz4'
    raise ValueError('unsupported kernel compression format in boot.img')


def extract_ikconfig(image):
    st = image.find(b'IKCFG_ST')
    if st == -1:
        raise ValueError('IKCFG_ST not found in Image')
    ed = image.find(b'IKCFG_ED', st + 8)
    if ed == -1:
        raise ValueError('IKCFG_ED not found in Image')
    return gzip.decompress(image[st + 8:ed])


def extract_btf(image):
    pos = 0
    while True:
        idx = image.find(b'\x9f\xeb\x01\x00\x18\x00\x00\x00', pos)
        if idx == -1:
            raise ValueError('vmlinux BTF header not found in Image')
        type_off, type_len, str_off, str_len = struct.unpack_from('<IIII', image, idx + 8)
        total = 24 + str_off + str_len
        if type_len > 100000 and str_len > 50000 and idx + total <= len(image):
            return image[idx:idx + total], idx
        pos = idx + 4


def find_kallsyms(image):
    """Locate Linux 6.12 kallsyms tables by finding kallsyms_token_table + kallsyms_token_index."""
    # kallsyms_token_table has 256 NUL-terminated ASCII strings (single chars '0'..'9','a'..'z', etc.)
    # followed (aligned to 8 bytes) by kallsyms_token_index: 256 strictly increasing uint16 starting at 0.
    # Search for the distinctive sequence '0\0'..'9\0' inside token_table.
    needle = b'0\x001\x002\x003\x004\x005\x006\x007\x008\x009\x00'
    pos = 0
    candidates = []
    while True:
        idx = image.find(needle, pos)
        if idx == -1:
            break
        # Walk backwards to find token 0 (the '0' token is at index 0x30 = 48 in ASCII)
        # Walk backwards 48 NUL-terminated strings from idx
        cur = idx
        ok = True
        for _ in range(48):
            if cur <= 1 or image[cur - 1] != 0:
                ok = False
                break
            cur -= 1
            while cur > 0 and image[cur - 1] != 0:
                cur -= 1
        if ok:
            # Now parse 256 NUL-terminated strings from cur
            tok_start = cur
            tokens = []
            offsets = []
            p = tok_start
            for _ in range(256):
                end = image.find(b'\x00', p)
                if end == -1 or end - p > 64:
                    ok = False
                    break
                offsets.append(p - tok_start)
                tokens.append(image[p:end].decode('ascii', 'replace'))
                p = end + 1
            if ok:
                # Verify kallsyms_token_index right after (aligned to 4 or 8 bytes)
                for align in (8, 4):
                    tidx_off = align_up(p, align)
                    if tidx_off + 512 > len(image):
                        continue
                    tidx = struct.unpack_from('<256H', image, tidx_off)
                    if list(tidx) == offsets:
                        candidates.append((tok_start, tidx_off, tokens))
                        break
        pos = idx + 1

    if not candidates:
        raise ValueError('failed to locate kallsyms_token_table / kallsyms_token_index in Image')

    tok_start, tidx_off, tokens = candidates[0]
    # Walk backwards from tok_start to find kallsyms_markers (strictly increasing u32 starting at 0)
    # markers end at tok_start (aligned down to 4/8 bytes; may have zero padding between markers and token_table)
    m_end = tok_start
    while m_end >= 4 and struct.unpack_from('<I', image, m_end - 4)[0] == 0:
        m_end -= 4
    # Walk backwards while strictly decreasing down to 0
    m_cur = m_end
    prev = struct.unpack_from('<I', image, m_cur - 4)[0]
    m_cur -= 4
    while m_cur >= 4:
        val = struct.unpack_from('<I', image, m_cur - 4)[0]
        if val < prev:
            prev = val
            m_cur -= 4
            if val == 0:
                break
        else:
            break
    if prev != 0:
        raise ValueError(f'failed to find start of kallsyms_markers (stopped at {prev})')
    markers_off = m_cur
    num_markers = (m_end - markers_off) // 4
    markers = struct.unpack_from(f'<{num_markers}I', image, markers_off)

    # Now locate kallsyms_names right before markers_off (with up to 8 bytes padding after last name)
    # And kallsyms_num_syms right before kallsyms_names!
    # num_syms is in ((num_markers - 1) * 256 + 1) .. (num_markers * 256)
    # Try walking back from markers_off - last_marker to find exact names_off + num_syms
    last_marker = markers[-1]
    min_syms = (num_markers - 1) * 256 + 1
    max_syms = num_markers * 256

    names_off = None
    num_syms = None
    # The last entry starts at names_off + last_marker; there are 1..256 entries after it,
    # each at least 2 bytes and at most ~64 bytes.
    for delta in range(2, 256 * 40):
        cand_names = markers_off - last_marker - delta
        if cand_names < 8:
            break
        # kallsyms_num_syms is aligned to 8 bytes right before kallsyms_names (4 or 8 bytes before)
        for back in (8, 4):
            ns_off = cand_names - back
            if ns_off < 0 or (ns_off % 4) != 0:
                continue
            cand_ns = struct.unpack_from('<I', image, ns_off)[0]
            if not (min_syms <= cand_ns <= max_syms):
                continue
            # Validate by walking from cand_names + markers[0] to markers[1] (256 entries)
            p = cand_names
            valid = True
            for _ in range(256):
                ln = image[p]
                p += 1
                if ln & 0x80:
                    ln = (ln & 0x7f) | (image[p] << 7)
                    p += 1
                if ln == 0 or ln > 512:
                    valid = False
                    break
                p += ln
            if valid and (p - cand_names) == markers[1]:
                names_off = cand_names
                num_syms = cand_ns
                break
        if names_off is not None:
            break

    if names_off is None:
        raise ValueError('failed to locate kallsyms_names / kallsyms_num_syms')

    # Decode all num_syms names
    names = []
    p = names_off
    for _ in range(num_syms):
        ln = image[p]
        p += 1
        if ln & 0x80:
            ln = (ln & 0x7f) | (image[p] << 7)
            p += 1
        parts = [tokens[image[p + j]] for j in range(ln)]
        p += ln
        full = ''.join(parts)
        names.append((full[0], full[1:]))

    # Locate kallsyms_offsets right after kallsyms_token_index (aligned to 8 bytes)
    offsets_off = align_up(tidx_off + 512, 8)
    rel_base_off = align_up(offsets_off + num_syms * 4, 8)
    rel_base = struct.unpack_from('<Q', image, rel_base_off)[0]
    if not (0xffff000000000000 <= rel_base <= 0xffffffffffffffff):
        raise ValueError(f'unexpected kallsyms_relative_base=0x{rel_base:x} at 0x{rel_base_off:x}')

    sym_offsets = struct.unpack_from(f'<{num_syms}i', image, offsets_off)

    # Check if negative offsets are used (CONFIG_KALLSYMS_ABSOLUTE_PERCPU)
    # In Linux 6.12 ARM64: if offset >= 0: addr = rel_base + offset; else: addr = rel_base - 1 - offset (WAIT: check kernel/kallsyms.c!)
    # Actually on ARM64 without KALLSYMS_ABSOLUTE_PERCPU, offsets are unsigned u32 (or relative to rel_base).
    # Verify with _text / _stext / __start___ksymtab!
    raw_u32 = struct.unpack_from(f'<{num_syms}I', image, offsets_off)
    syms = []
    for (stype, sname), off_u in zip(names, raw_u32):
        addr = rel_base + off_u
        syms.append((addr, stype, sname))

    return {
        'num_syms': num_syms,
        'rel_base': rel_base,
        'names_off': names_off,
        'markers_off': markers_off,
        'tok_start': tok_start,
        'tidx_off': tidx_off,
        'offsets_off': offsets_off,
        'rel_base_off': rel_base_off,
        'syms': syms,
    }


def cstr(buf, off):
    end = buf.find(b'\x00', off)
    if end == -1:
        raise ValueError(f'unterminated string at 0x{off:x}')
    return buf[off:end].decode('ascii', 'replace')


def extract_symvers(image, sym_map):
    text_va = sym_map['_text']
    entries = []
    for kind, start_s, stop_s, crc_start_s, crc_stop_s in (
        ('EXPORT_SYMBOL', '__start___ksymtab', '__stop___ksymtab', '__start___kcrctab', '__stop___kcrctab'),
        ('EXPORT_SYMBOL_GPL', '__start___ksymtab_gpl', '__stop___ksymtab_gpl', '__start___kcrctab_gpl', '__stop___kcrctab_gpl'),
    ):
        s_va, e_va = sym_map[start_s], sym_map[stop_s]
        cs_va, ce_va = sym_map[crc_start_s], sym_map[crc_stop_s]
        s_off, e_off = s_va - text_va, e_va - text_va
        cs_off, ce_off = cs_va - text_va, ce_va - text_va
        count = (e_off - s_off) // 12
        crc_count = (ce_off - cs_off) // 4
        if (e_off - s_off) % 12 != 0 or count != crc_count:
            raise ValueError(f'{kind}: size mismatch count={count} crc_count={crc_count}')
        for i in range(count):
            eo = s_off + i * 12
            val_rel, name_rel, ns_rel = struct.unpack_from('<iii', image, eo)
            name = cstr(image, eo + 4 + name_rel)
            ns = cstr(image, eo + 8 + ns_rel) if ns_rel != 0 else ''
            crc = struct.unpack_from('<I', image, cs_off + i * 4)[0]
            entries.append((crc, name, 'vmlinux', kind, ns))
    return entries


def main():
    boot_path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'boot.img'
    BOOT_OUT.mkdir(parents=True, exist_ok=True)

    image, hdr_ver, comp = extract_image(boot_path)
    (BOOT_OUT / 'Image').write_bytes(image)

    cfg = extract_ikconfig(image)
    (BOOT_OUT / 'target.config').write_bytes(cfg)
    (INPUTS / 'target.config').write_bytes(cfg)

    btf, btf_off = extract_btf(image)
    (BOOT_OUT / 'target.btf').write_bytes(btf)

    ks = find_kallsyms(image)
    sym_map = {name: addr for addr, _, name in ks['syms']}
    # Sanity check critical anchor symbols
    for req in ('_text', '__start___ksymtab', '__stop___ksymtab', '__start___kcrctab', 'module_layout'):
        if req not in sym_map:
            raise ValueError(f'kallsyms sanity check failed: missing {req}')
    if sym_map['_text'] != ks['rel_base']:
        print(f"NOTE: _text=0x{sym_map['_text']:x}, rel_base=0x{ks['rel_base']:x}")

    ks_lines = [f"{addr:016x} {stype} {sname}\n" for addr, stype, sname in ks['syms']]
    (BOOT_OUT / 'target.kallsyms').write_text(''.join(ks_lines))

    symvers = extract_symvers(image, sym_map)
    sv_lines = [f"0x{crc:08x}\t{name}\t{prov}\t{kind}\t{ns}\n" for crc, name, prov, kind, ns in symvers]
    (BOOT_OUT / 'Module.symvers').write_text(''.join(sv_lines))
    (INPUTS / 'Module.symvers').write_text(''.join(sv_lines))

    banner_m = re.search(rb'Linux version [^\x00\n]{10,250}', image)
    banner = banner_m.group(0).decode('ascii', 'replace') if banner_m else ''
    vm_m = re.search(rb'6\.12\.[^\x00\n]{5,120}aarch64', image)
    vermagic = vm_m.group(0).decode('ascii', 'replace') if vm_m else ''

    summary = {
        'boot_img': str(boot_path),
        'boot_img_sha256': hashlib.sha256(boot_path.read_bytes()).hexdigest(),
        'boot_header_version': hdr_ver,
        'kernel_compression': comp,
        'image_size': len(image),
        'banner': banner,
        'vermagic': vermagic,
        'config_lines': len(cfg.splitlines()),
        'btf_offset': btf_off,
        'btf_size': len(btf),
        'kallsyms_count': ks['num_syms'],
        'kallsyms_relative_base': f"0x{ks['rel_base']:016x}",
        'text_va': f"0x{sym_map['_text']:016x}",
        'exported_symbols_total': len(symvers),
        'exported_symbols_gpl': sum(1 for x in symvers if x[3] == 'EXPORT_SYMBOL_GPL'),
        'exported_symbols_non_gpl': sum(1 for x in symvers if x[3] == 'EXPORT_SYMBOL'),
    }
    (BOOT_OUT / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
