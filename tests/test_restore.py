import json
import os
import tempfile
import unittest
from unittest import mock

from libctool.core import patch


class RestoreTest(unittest.TestCase):
    def _make(self, root):
        elf = os.path.join(root, 'sample.elf')
        backup = patch.get_patch_backup_path(elf)
        manifest = patch.get_patch_manifest_path(elf)
        original = b'\x7fELForiginal'
        patched = b'\x7fELFpatched'
        with open(backup, 'wb') as handle:
            handle.write(original)
        with open(elf, 'wb') as handle:
            handle.write(patched)
        data = {
            'schema_version': 2,
            'elf_path': elf,
            'elf_original_sha256': patch.sha256_of_file(backup),
            'elf_patched_sha256': patch.sha256_of_file(elf),
            'source_runtime_dir': root,
            'isolated_runtime_dir': patch.get_isolated_runtime_dir(root),
            'patched_runtime_sha256': patch.runtime_tree_fingerprint(root),
            'in_place_runtime': False,
            'managed_files': [],
        }
        with open(manifest, 'w', encoding='utf-8') as handle:
            json.dump(data, handle)
        return elf, backup, manifest, original, patched

    def test_existing_restore(self):
        with tempfile.TemporaryDirectory() as root:
            elf, backup, manifest, original, _ = self._make(root)
            self.assertEqual(patch.restore_patched_elf(elf), os.path.abspath(elf))
            with open(elf, 'rb') as handle:
                self.assertEqual(handle.read(), original)
            self.assertFalse(os.path.exists(backup))
            self.assertFalse(os.path.exists(manifest))

    def test_missing_restore(self):
        with tempfile.TemporaryDirectory() as root:
            elf, backup, manifest, original, _ = self._make(root)
            os.unlink(elf)
            self.assertEqual(patch.restore_patched_elf(elf), os.path.abspath(elf))
            with open(elf, 'rb') as handle:
                self.assertEqual(handle.read(), original)
            self.assertFalse(os.path.exists(backup))
            self.assertFalse(os.path.exists(manifest))

    def test_missing_without_manifest_rejects(self):
        with tempfile.TemporaryDirectory() as root:
            elf, backup, manifest, _, _ = self._make(root)
            os.unlink(elf)
            os.unlink(manifest)
            with self.assertRaisesRegex(RuntimeError, '缺少可验证'):
                patch.restore_patched_elf(elf)
            self.assertFalse(os.path.exists(elf))
            self.assertTrue(os.path.exists(backup))

    def test_hash_mismatch_preserves_evidence(self):
        with tempfile.TemporaryDirectory() as root:
            elf, backup, manifest, _, _ = self._make(root)
            with open(backup, 'wb') as handle:
                handle.write(b'bad')
            before = open(manifest, 'rb').read()
            with self.assertRaises(RuntimeError):
                patch.restore_patched_elf(elf)
            self.assertEqual(open(manifest, 'rb').read(), before)
            self.assertTrue(os.path.exists(elf))


if __name__ == '__main__':
    unittest.main()
