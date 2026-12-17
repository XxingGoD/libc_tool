import os
import subprocess
import tempfile
import unittest


class InstallProgressTest(unittest.TestCase):
    def test_source_is_side_effect_free_and_progress_is_stderr(self):
        with tempfile.TemporaryDirectory() as root:
            log = os.path.join(root, 'log')
            with open(log, 'w') as handle:
                handle.write('^Get: one\n^Get: two\n')
            script = (
                'log="$0"; source install.sh; '
                'progress_text 1 2 label 3 ok; '
                'progress_scan "$log" count "^Get:" ""'
            )
            result = subprocess.run(
                ['bash', '-c', script, log],
                cwd=os.getcwd(),
                capture_output=True,
                text=True,
                timeout=10,
                env={**os.environ, 'NO_COLOR': '1', 'TERM': 'dumb'},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('OK', result.stdout)
            self.assertIn('2', result.stdout)
            self.assertNotIn('\r', result.stdout)


if __name__ == '__main__':
    unittest.main()
