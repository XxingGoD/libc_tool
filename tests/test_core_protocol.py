import json
import os
import subprocess
import unittest

from libctool.core.proc import find_rust_core_binary


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CoreProtocolTest(unittest.TestCase):
    def _core(self):
        core_path = find_rust_core_binary()
        if core_path and not os.path.isfile(core_path):
            core_path = None
        require_core = os.environ.get('LIBC_TOOL_REQUIRE_CORE') == '1'
        if not core_path:
            if require_core:
                self.fail('native core is required but not built or found')
            self.skipTest('native core is not built')
        return core_path

    def test_protocol_version_handshake(self):
        core_path = self._core()
        result = subprocess.run(
            [core_path, '--protocol-version'],
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertEqual(result.stdout, '{"kind":"libc_tool_core.protocol","schemaVersion":1}\n')
        bad = subprocess.run(
            [core_path, '--protocol-version', 'extra'],
            text=True,
            capture_output=True,
        )
        self.assertEqual(bad.returncode, 2)

    def test_filter_package_urls_returns_metadata(self):
        core_path = self._core()
        control = (
            'Package: libc6\n'
            'Architecture: amd64\n'
            'Version: 2.31-0ubuntu9\n'
            'Filename: pool/main/g/glibc/libc6_2.31-0ubuntu9_amd64.deb\n'
            'Size: 42\n'
            'SHA256: deadbeef\n\n'
        )
        result = subprocess.run(
            [core_path, 'filter-package-urls', 'https://archive.test/ubuntu', 'amd64', 'libc6', '', ''],
            input=control,
            text=True,
            capture_output=True,
            check=True,
        )
        metadata = json.loads(result.stdout.strip())
        self.assertEqual(metadata['package_url'], 'https://archive.test/ubuntu/pool/main/g/glibc/libc6_2.31-0ubuntu9_amd64.deb')
        self.assertEqual(metadata['package_sha256'], 'deadbeef')
        self.assertEqual(metadata['package_size'], '42')

    def test_four_data_commands_and_usage(self):
        core_path = self._core()
        abi = subprocess.run(
            [core_path, 'extract-abi-tokens', 'GLIBC_'],
            input='GLIBC_2.31\n',
            text=True,
            capture_output=True,
        )
        self.assertEqual(abi.returncode, 0)
        self.assertIn('GLIBC_2.31', abi.stdout)
        bad = subprocess.run(
            [core_path, 'inspect-elf'],
            text=True,
            capture_output=True,
        )
        self.assertEqual(bad.returncode, 2)
        with self.assertRaises(Exception):
            subprocess.run([core_path, 'nope'], text=True, capture_output=True, check=True)


if __name__ == '__main__':
    unittest.main()
