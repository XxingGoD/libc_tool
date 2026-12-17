import json
import os
import subprocess
import sys
import tempfile
import unittest


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class MachineOutputTest(unittest.TestCase):
    def _run(self, args, **env_extra):
        env = dict(os.environ)
        env.update(env_extra)
        return subprocess.run(
            [sys.executable, '-m', 'libctool'] + args,
            cwd=ROOT,
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
        )

    def _assert_envelope(self, proc, kind=None):
        self.assertEqual(proc.stdout.count('\n'), 1, proc.stdout)
        payload = json.loads(proc.stdout)
        for key in ('schemaVersion', 'kind', 'kindVersion', 'ok', 'exitCode',
                    'tool', 'data', 'effects', 'diagnostics'):
            self.assertIn(key, payload)
        self.assertEqual(payload['schemaVersion'], 1)
        self.assertEqual(payload['kindVersion'], 1)
        if kind:
            self.assertEqual(payload['kind'], kind)
        self.assertIsInstance(payload['effects'], list)
        self.assertIsInstance(payload['diagnostics'], list)
        self.assertNotIn('\x1b', proc.stdout)
        return payload

    def test_capabilities_json(self):
        proc = self._run(['capabilities', '--json'])
        payload = self._assert_envelope(proc, 'libc_tool.capabilities')
        self.assertEqual(proc.returncode, 0)
        self.assertTrue(payload['ok'])
        names = [item['name'] for item in payload['data']['commands']]
        self.assertIn('capabilities', names)
        self.assertIn('core-info', names)
        self.assertEqual(payload['data']['schemaVersion'], 1)

    def test_core_info_and_offline_doctor(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, 'db')
            os.makedirs(db)
            env = {
                'LIBC_TOOL_DB_PATH': db,
                'LIBC_TOOL_INDEX_CACHE': os.path.join(tmp, 'index.json'),
                'LIBC_TOOL_CACHE_DIR': os.path.join(tmp, 'cache'),
                'LIBC_TOOL_DOCTOR_OFFLINE': '1',
            }
            core = self._assert_envelope(self._run(['core-info', '--json'], **env), 'libc_tool.core-info')
            self.assertIn('mode', core['data'])
            self.assertIn('protocol', core['data'])
            doctor = self._assert_envelope(self._run(['doctor', '--json'], **env), 'libc_tool.doctor')
            network = [item for item in doctor['data']['checks'] if item['name'].startswith('network:')]
            self.assertTrue(network)
            self.assertTrue(all(item['status'] == 'skipped' for item in network))
            self.assertTrue(all(not item['required'] for item in network))

    def test_usage_errors_are_json(self):
        proc = self._run(['find', '--json'])
        self.assertEqual(proc.returncode, 2)
        payload = self._assert_envelope(proc, 'libc_tool.usage')
        self.assertFalse(payload['ok'])
        self.assertEqual(payload['diagnostics'][0]['code'], 'USAGE')

    def test_restore_missing_target_has_json_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            elf = os.path.join(tmp, 'gone.elf')
            proc = self._run(['restore', '--json', elf])
            self.assertEqual(proc.returncode, 1)
            payload = self._assert_envelope(proc, 'libc_tool.restore')
            self.assertFalse(payload['ok'])
            self.assertTrue(payload['diagnostics'])

    def test_find_failure_stdout_has_only_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                'LIBC_TOOL_DB_PATH': os.path.join(tmp, 'db'),
                'LIBC_TOOL_INDEX_CACHE': os.path.join(tmp, 'index.json'),
                'LIBC_TOOL_CACHE_DIR': os.path.join(tmp, 'cache'),
            }
            proc = self._run(['find', '/bin/ls', '--json'], **env)
            payload = self._assert_envelope(proc, 'libc_tool.find')
            self.assertFalse(payload['ok'])
            self.assertTrue(payload['diagnostics'])


if __name__ == '__main__':
    unittest.main()
