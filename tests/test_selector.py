import unittest
from unittest import mock

from libctool.ui import libc_select, selector


class SelectorTest(unittest.TestCase):
    def _matches(self):
        return [
            {'name': 'libc6_2.31_amd64.so', 'glibc_ver': '2.31', 'arch': 'amd64',
             'score': 9999, 'variants': 2, 'reason': 'exact', 'path': '/tmp/libc6_2.31_amd64.so',
             'info': 'Ubuntu', 'match_type': 'version'},
            {'name': 'libc6_2.27_amd64.so', 'glibc_ver': '2.27', 'arch': 'amd64',
             'score': 100, 'variants': 1, 'reason': 'version', 'path': '/tmp/libc6_2.27_amd64.so',
             'info': 'Debian', 'match_type': 'version'},
        ]

    def test_entries_have_compact_columns_and_zero_index(self):
        entries = libc_select.build_libc_selector_entries(self._matches())
        self.assertEqual(len(entries), 2)
        self.assertIn('compact_label', entries[0])
        self.assertIn('detail_lines', entries[0])
        self.assertIn('[0]', entries[0]['label'])
        self.assertEqual(entries[0]['glibc_ver'], '2.31')

    def test_control_chars_are_cleaned_and_width_truncates(self):
        self.assertEqual(selector.clean_ui_text('a\x1b[31mb\x00c'), 'a[31mbc')
        text = selector.truncate_ui_text('路径' * 80, max_length=12)
        self.assertLessEqual(len(text), 12)
        self.assertTrue(text.endswith('...'))

    def test_prompt_input_disabled_for_machine(self):
        with mock.patch('libctool.core.report.can_prompt', return_value=False):
            with self.assertRaises(EOFError):
                selector.prompt_input('choose')
        with mock.patch('libctool.core.report.can_prompt', return_value=False):
            self.assertFalse(selector.prompt_toolkit_selector_available())

    def test_window_bounds_keeps_selection_visible(self):
        self.assertEqual(selector.selector_window_bounds(5, 2, 3), (1, 4))
        self.assertEqual(selector.selector_window_bounds(3, 2, 10), (0, 3))


if __name__ == '__main__':
    unittest.main()
