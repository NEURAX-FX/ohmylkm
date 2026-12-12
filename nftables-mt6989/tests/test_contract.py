"""Breaks caught: accepting changed input bytes, ABI-option drift or CT drift."""
import importlib.util
import pathlib
import tempfile
import unittest
from unittest import mock

PATH = pathlib.Path(__file__).resolve().parents[1] / 'scripts' / 'buildlib.py'
SPEC = importlib.util.spec_from_file_location('buildlib', PATH) if PATH.exists() else None
LIB = importlib.util.module_from_spec(SPEC) if SPEC else None
if LIB:
    SPEC.loader.exec_module(LIB)

class ContractTests(unittest.TestCase):
    def need(self):
        self.assertIsNotNone(LIB, 'immutable input/config validator is not implemented')

    def test_modified_input_rejected(self):
        self.need()
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / 'input'
            p.write_bytes(b'abc')
            LIB.require_hash(p, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
            p.write_bytes(b'abd')
            with self.assertRaisesRegex(ValueError, 'SHA256 mismatch'):
                LIB.require_hash(p, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')

    def test_conntrack_flags_cannot_change(self):
        self.need()
        original = {'CONFIG_NF_CONNTRACK_LABELS': 'n', 'CONFIG_NF_NAT': 'y'}
        with self.assertRaisesRegex(ValueError, 'CONFIG_NF_CONNTRACK_LABELS'):
            LIB.preserve_host_config(original, dict(original, CONFIG_NF_CONNTRACK_LABELS='y'))
        LIB.preserve_host_config(original, dict(original, CONFIG_NF_TABLES='m'))

    def test_only_module_flowtable_bridge_ct_and_osf_configuration_is_allowed(self):
        original = {'CONFIG_NF_FLOW_TABLE': 'n', 'CONFIG_NF_FLOW_TABLE_INET': 'n',
                    'CONFIG_NF_FLOW_TABLE_PROCFS': 'n', 'CONFIG_NF_CONNTRACK_BRIDGE': 'n',
                    'CONFIG_NETFILTER_NETLINK_OSF': 'n', 'CONFIG_NF_CONNTRACK_LABELS': 'n'}
        enabled = dict(original, CONFIG_NF_FLOW_TABLE='m', CONFIG_NF_FLOW_TABLE_INET='m',
                       CONFIG_NF_CONNTRACK_BRIDGE='m', CONFIG_NETFILTER_NETLINK_OSF='m')
        LIB.preserve_host_config(original, enabled)
        for key, value in (('CONFIG_NF_FLOW_TABLE', 'y'), ('CONFIG_NF_FLOW_TABLE_PROCFS', 'y'),
                           ('CONFIG_NF_CONNTRACK_BRIDGE', 'y'), ('CONFIG_NETFILTER_NETLINK_OSF', 'y'),
                           ('CONFIG_NF_CONNTRACK_LABELS', 'y')):
            with self.subTest(key=key), self.assertRaises(ValueError):
                LIB.preserve_host_config(original, dict(enabled, **{key: value}))

    def test_disabled_config_parsed(self):
        self.need()
        self.assertEqual(LIB.parse_config('# CONFIG_NF_TABLES is not set\nCONFIG_NF_NAT=y\n'), {'CONFIG_NF_TABLES':'n', 'CONFIG_NF_NAT':'y'})

class ResourceLimitTests(unittest.TestCase):
    def test_kbuild_parallelism_defaults_to_eight_and_never_exceeds_it(self):
        self.assertIsNotNone(LIB, 'bounded make command is not implemented')
        with mock.patch.dict('os.environ', {}, clear=True):
            self.assertIn('-j8', LIB.make_command(pathlib.Path('/tmp/build')))
        for jobs in ('1', '2', '8'):
            with self.subTest(jobs=jobs), mock.patch.dict('os.environ', {'JOBS': jobs}, clear=True):
                self.assertIn(f'-j{jobs}', LIB.make_command(pathlib.Path('/tmp/build')))
        for jobs in ('0', '9', 'invalid'):
            with self.subTest(jobs=jobs), mock.patch.dict('os.environ', {'JOBS': jobs}, clear=True):
                with self.assertRaisesRegex(ValueError, 'JOBS'):
                    LIB.make_command(pathlib.Path('/tmp/build'))

if __name__ == '__main__':
    unittest.main()
