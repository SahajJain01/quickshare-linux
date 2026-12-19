"""Dolphin sends literal paths; opening a selection never starts sharing."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qsdesktop import __main__ as entry
from qsdesktop.backend import QuickShareBackend
from qsdesktop.window import Gtk, ShareWindow


@unittest.skipUnless(Gtk.init_check()[0], 'GTK display required')
class FileMenu(unittest.TestCase):
    def launch(self, paths):
        windows = []
        def make(backend):
            window = ShareWindow(backend, tray=False)
            windows.append(window)
            self.addCleanup(window.shutdown)
            return window
        with patch.object(sys, 'argv', ['quickshare-linux', '--', *map(str, paths)]), \
                patch('qsdesktop.window.ShareWindow', side_effect=make), patch.object(Gtk, 'main'):
            try:
                entry.main()
            except SystemExit:
                self.fail('launcher did not accept Dolphin selection')
        self.assertEqual(len(windows), 1)
        backend = windows[0].backend
        self.assertIsInstance(backend, QuickShareBackend)
        self.assertFalse(backend._threads or backend._listener or backend._advertiser or backend._binding)
        self.assertFalse(hasattr(windows[0], 'lan_button'))
        self.assertNotIn('experimental', windows[0].get_title().lower())
        self.assertFalse(windows[0].visible_switch.get_active())
        return windows[0]

    def test_staged_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp)/name for name in ['--experimental-real', "R&D's 100% #1.txt", 'ảnh $.png']]
            for p in paths: p.touch()
            window = self.launch(paths)
            self.assertEqual(window.files, list(map(str, paths)))
            self.assertIn('3 files', window.headline.get_text())
            self.assertIsNone(window.offer_dialog)

    def test_bad_selection_never_stages_partial_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp)/'ok'; file.touch()
            link = Path(tmp)/'alias'; link.symlink_to(file)
            for paths in ([file, tmp], [file, link], [file, Path(tmp)/'missing'], [file]*33):
                window = self.launch(paths)
                self.assertEqual(window.files, [])
                self.assertIn('regular', window.notice.get_text())
