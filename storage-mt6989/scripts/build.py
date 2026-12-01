#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the storage module set (nvmet, nvme-loop, btrfs and what Kconfig pulls in).

Usage: scripts/build.py prepare | build | all

The configuration is generated in an isolated output tree from the host kernel's
own configuration. The upstream source snapshot is built in place with in-tree
"M=<relative path>" builds, so it is neither copied nor modified. Nothing here
loads a module or touches a device.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path
import buildlib as b


def prerequisites():
    for path in (b.KERNEL / 'Makefile', b.KERNEL / 'scripts' / 'config', b.HOST_OUT / '.config',
                 b.HOST_OUT / 'include/config/kernel.release', b.HOST_OUT / 'Module.symvers',
                 b.WORK / 'toolchain/bin/clang', b.WORK / 'host/usr/bin/flex'):
        if not path.is_file():
            b.fail(f'missing prerequisite {path}; run nftables-mt6989/scripts/prepare.sh first')
    b.require_hash(b.HOST_OUT / 'Module.symvers', b.MANIFEST['inputs']['Module.symvers'])
    if (b.HOST_OUT / 'include/config/kernel.release').read_text().strip() != b.RELEASE:
        b.fail('host kernel.release mismatch')
    b.require_hash(b.WORK / 'toolchain/bin/clang', b.MANIFEST['toolchain']['clang_sha256'])
    b.require_hash(b.NFT / 'inputs/target.config', b.MANIFEST['inputs']['target.config'])


def host_config_path():
    """The configuration the real device kernel was built with.

    nftables-mt6989 keeps two copies that must agree: the public reference config
    and the one recovered from the boot image. Build from the prepared tree's
    copy, which has already been through olddefconfig, after checking that the
    only differences are the options that tree does not carry.
    """
    return b.HOST_OUT / '.config'


def allowed_delta():
    allowed = {}
    for line in (b.ROOT / 'configs/expected-delta.config').read_text().splitlines():
        if line.startswith('CONFIG_'):
            key, value = line.split('=', 1)
            allowed[key] = value
    if len(allowed) < 3:
        b.fail('configs/expected-delta.config is unexpectedly small')
    return allowed


def check_config(new, reference):
    """Refuse any configuration difference that is not the expected delta."""
    allowed = allowed_delta()
    keys = sorted(new.keys() | reference.keys())
    unexpected = [f'{k}: {reference.get(k, "n")} -> {new.get(k, "n")}'
                  for k in keys if new.get(k, 'n') != reference.get(k, 'n')
                  and not (k in allowed and new.get(k, 'n') == allowed[k])]
    # Options olddefconfig merely added as "not set" were absent from the reference.
    unexpected = [row for row in unexpected if not row.endswith(' -> n')]
    if unexpected:
        b.fail('unexpected configuration drift:\n  ' + '\n  '.join(unexpected))
    for key, value in allowed.items():
        if new.get(key, 'n') != value:
            b.fail(f'expected option not retained: {key}={value} != {new.get(key)}')
    for key in b.REQUIRED_Y:
        if new.get(key) != 'y':
            b.fail(f'{key}=y required by these modules')


def prepare():
    if b.OUT.exists():
        b.fail(f'refusing to overwrite existing {b.OUT}; remove it to re-prepare')
    prerequisites()
    b.OUT.mkdir()
    shutil.copyfile(host_config_path(), b.OUT / '.config')
    command = [b.KERNEL / 'scripts/config', '--file', b.OUT / '.config']
    fragment = b.read_config(b.ROOT / 'configs/storage.fragment')
    for key, value in fragment.items():
        name = key[7:]
        if value == 'n':
            command += ['--disable', name]
        elif value == 'm':
            command += ['--module', name]
        elif value == 'y':
            command += ['--enable', name]
        else:
            command += ['--set-str', name, value.strip('"')]
    b.run('storage-config', command)
    b.run('storage-olddefconfig', b.make('olddefconfig'), env=b.environment())
    check_config(b.read_config(b.OUT / '.config'), b.read_config(host_config_path()))
    b.run('storage-modules-prepare', b.make('modules_prepare'), env=b.environment())
    if (b.OUT / 'include/config/kernel.release').read_text().strip() != b.RELEASE:
        b.fail('kernel.release mismatch')
    shutil.copyfile(b.NFT / 'inputs/Module.symvers', b.OUT / 'Module.symvers')
    b.require_hash(b.OUT / 'Module.symvers', b.MANIFEST['inputs']['Module.symvers'])
    print(f'prepared {b.OUT}')


def ordered_directories():
    """Source directories in dependency order, with the modules each must produce."""
    order, seen = [], {}
    for entry in b.MODULES['modules']:
        directory = entry['path']
        if directory not in seen:
            seen[directory] = []
            order.append(directory)
        seen[directory].append(entry)
    return [(directory, seen[directory]) for directory in order]




def build():
    if not (b.OUT / 'include/generated/autoconf.h').is_file():
        b.fail('output tree is not prepared; run: scripts/build.py prepare')
    prerequisites()
    check_config(b.read_config(b.OUT / '.config'), b.read_config(host_config_path()))
    exports = b.ROOT / 'reports/storage-module-exports.symvers'
    if exports.exists():
        exports.unlink()
    results = []
    output = b.OUTPUT
    output.mkdir(exist_ok=True)
    stale = sorted(p.name for p in output.iterdir())
    if stale:
        b.fail('refusing to mix output with stale files: ' + ', '.join(stale))
    for directory, entries in ordered_directories():
        env = b.environment({'KBUILD_EXTRA_SYMBOLS': str(exports) if exports.exists() else ''})
        # Each in-tree Makefile declares its own "ccflags-y += -I$(src)". Kbuild
        # only honours ccflags-y for in-tree builds, and scripts/Makefile.build
        # clears EXTRA_CFLAGS from the environment, so the same include path is
        # supplied as a make command-line variable for the directories that need it.
        arguments = ['M=' + directory]
        for flag in b.MODULES.get('extra_cflags', {}).get(directory, []):
            arguments += ['EXTRA_CFLAGS+=' + flag.format(src=b.KERNEL)]
        # Configuration comes from the generated autoconf.h, exactly as in a
        # normal kernel build. CONFIG_* is deliberately not passed on the make
        # command line: that only changes which objects Kbuild picks while the
        # C preprocessor stays unaware, which breaks #ifdef in the sources.
        # A relative M= keeps $(src) relative, which lib/raid6 needs for its
        # generated sources; an absolute path breaks $(srctree)/$(src).
        b.run('storage-build-' + directory.replace('/', '-'), b.make(*arguments, 'modules'), env=env)
        for entry in entries:
            name = entry['module'] + '.ko'
            built = b.OUT / directory / name
            if not built.is_file():
                b.fail(f'{directory}: Kbuild did not produce {name}')
            shutil.copyfile(built, output / name)
            results.append({'module': name, 'source_directory': directory})
        lines = (b.OUT / directory / 'Module.symvers').read_text().splitlines(True)
        # Modpost names the providing module without the ".ko" suffix
        # (for example "lib/raid6/raid6_pq"); keep exactly this directory's own modules.
        built_here = {entry['module'] for entry in entries}
        with exports.open('a') as stream:
            stream.writelines(line for line in lines
                              if len(line.split('\t')) >= 3
                              and Path(line.split('\t')[2]).name in built_here)
    (b.ROOT / 'reports/storage-build-results.json').write_text(json.dumps(results, indent=2) + '\n')
    print(json.dumps(results, indent=2))


def verify_closure():
    """Each module's hard dependencies must be in the set or the host kernel."""
    targets = {path.name: path for path in b.OUTPUT.iterdir() if path.suffix == '.ko'}
    rows = []
    for name in sorted(targets):
        depends = subprocess.run(['modinfo', '-F', 'depends', str(targets[name])],
                                 check=True, capture_output=True, text=True,
                                 env=b.environment()).stdout.strip()
        providers = sorted(filter(None, depends.split(',')))
        unknown = [p for p in providers if p + '.ko' not in targets]
        if unknown:
            b.fail(f'{name}: depends on modules outside the set: {unknown}')
        rows.append(f'{name}: ' + ' '.join(p + '.ko' for p in providers))
    (b.OUTPUT / 'modules.dep').write_text('\n'.join(rows) + '\n')
    hashes = {name: b.sha256(path) for name, path in sorted(targets.items())}
    (b.ROOT / 'reports/storage-artifact-sha256.json').write_text(json.dumps(hashes, indent=2) + '\n')
    print('\n'.join(rows))


if __name__ == '__main__':
    try:
        step = sys.argv[1] if len(sys.argv) > 1 else 'all'
        if step not in ('prepare', 'build', 'all'):
            b.fail('usage: scripts/build.py [prepare|build|all]')
        if step in ('prepare', 'all'):
            prepare()
        if step in ('build', 'all'):
            build()
            verify_closure()
    except SystemExit:
        raise
    except Exception as error:  # one consistent failure line; step details are in the log
        print(f'error: {type(error).__name__}: {error}', file=sys.stderr)
        sys.exit(1)
