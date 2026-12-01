#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check undefined exports and every imported CRC against exact target symvers."""
import argparse
import re
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("ko", type=Path)
parser.add_argument("symvers", type=Path)
parser.add_argument("--llvm-bin", type=Path, required=True)
args = parser.parse_args()


def run(binary, *params):
    return subprocess.check_output([str(args.llvm_bin / binary), *map(str, params)], text=True)


exports = {}
for line in args.symvers.read_text().splitlines():
    fields = line.split()
    if len(fields) >= 4:
        exports[fields[1]] = int(fields[0], 16)

undefined = {line.split()[-1] for line in run("llvm-nm", "-u", args.ko).splitlines()}
missing = sorted(undefined - exports.keys())
if missing:
    raise SystemExit("Unexported imports: " + ", ".join(missing))

# Linux 6.1 ARM64 modversion_info: u64 CRC + char name[56].
text = run("llvm-readelf", "-x", "__versions", args.ko)
raw = bytearray()
for line in text.splitlines():
    if not re.match(r"^\s*0x[0-9a-f]+\s", line):
        continue
    for word in line.split()[1:5]:
        if re.fullmatch(r"[0-9a-fA-F]{8}", word):
            raw.extend(bytes.fromhex(word))
        else:
            break
if not raw or len(raw) % 64:
    raise SystemExit("Missing or unexpected ARM64 __versions layout")

versions = {}
for offset in range(0, len(raw), 64):
    entry = raw[offset:offset + 64]
    name = entry[8:].split(b"\0", 1)[0].decode("ascii")
    versions[name] = int.from_bytes(entry[:8], "little")

for name, crc in versions.items():
    if exports.get(name) != crc:
        raise SystemExit(
            f"CRC mismatch: {name}: module={crc:#x}, target={exports.get(name)}"
        )
if undefined - versions.keys():
    raise SystemExit(
        "Imports without CRC: " + ", ".join(sorted(undefined - versions.keys()))
    )
if "module_layout" not in versions:
    raise SystemExit("Missing module_layout CRC")

print(f"PASS: {len(undefined)} exported imports; {len(versions)} CRCs match supplied symvers")
print("This checks the supplied symbol table; it does not load the module or prove runtime behavior.")
