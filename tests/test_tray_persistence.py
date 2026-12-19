import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from qsdesktop.backend import QuickShareBackend, Limits
from qsdesktop.window import ShareWindow, Gtk
from qsdesktop.interface import Offer
from test_backend_receive import Advertisements
from test_radio_ui import until
from test_ui_shell import drain


@unittest.skipUnless(Gtk.init_check()[0], 'GTK display required')
class TrayTests(unittest.TestCase):
    def setUp(self):
        from qsdesktop.preferences import Preferences
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.pref = Preferences(self.root)
        self.ads = Advertisements()

    def window(self):
        backend = QuickShareBackend(address='127.0.0.1', output_dir=self.root/'received',
            limits=Limits(visibility_seconds=.2), advertiser_factory=self.ads)
        w = ShareWindow(backend, tray=False, preferences=self.pref)
        w._build_tray_menu()
        w.show_all()
        self.addCleanup(self.quit, w)
        return w

    def quit(self, w):
        w.shutdown()
        self.assertTrue(w.backend.wait_closed(2))
        drain()

    def test_name_from_tray_settings_and_restart(self):
        w = self.window()
        w.rename_item.activate()
        self.assertEqual(w.name_entry.get_text(), 'Quick Share')
        w.name_entry.set_text('  Café & PC  ')
        w.name_dialog.response(Gtk.ResponseType.OK)
        self.assertEqual(self.pref.device_name, 'Café & PC')
        self.assertFalse(self.ads.instances)
        w.always_item.activate()
        until(lambda: w._visible)
        self.assertEqual(self.ads.instances[0].name, 'Café & PC')
        w.rename_button.clicked()
        w.name_entry.set_text('Laptop')
        w.name_dialog.response(Gtk.ResponseType.OK)
        until(lambda: len(self.ads.instances)==2 and w._visible and w._visibility_pending is None)
        self.assertTrue(self.ads.instances[0].stopped.is_set())
        self.assertEqual(self.ads.instances[1].name, 'Laptop')
        self.assertTrue(self.pref.always)
        self.quit(w)
        next_window = self.window()
        next_window.restore_visibility()
        until(lambda: next_window._visible)
        self.assertEqual(self.ads.instances[-1].name, 'Laptop')

    def test_bad_name_cancel_and_busy(self):
        w = self.window()
        w.rename_item.activate()
        for bad in (' ', 'A\u202eB', 'é'*17):
            w.name_entry.set_text(bad)
            w.name_dialog.response(Gtk.ResponseType.OK)
            self.assertIsNotNone(w.name_dialog)
        w.name_entry.set_text('Trial')
        with patch.object(w.backend, '_operation', object()):
            w.name_dialog.response(Gtk.ResponseType.OK)
            self.assertIsNotNone(w.name_dialog)
        w.name_dialog.response(Gtk.ResponseType.CANCEL)
        self.assertEqual(self.pref.device_name, 'Quick Share')
        self.assertFalse(self.ads.instances)

    def test_always_survives_close_restart_then_hide(self):
        w = self.window()
        self.assertFalse(self.ads.instances)
        w.always_item.activate()
        until(lambda: w._visible)
        self.assertTrue(self.pref.always)
        with patch.object(w, '_tray_connected', return_value=True):
            w._delete()
            self.assertFalse(w.get_visible())
            time.sleep(.4); drain()
            self.assertTrue(w.backend._visible)
            self.assertFalse(w._closed)
        self.quit(w)
        self.assertTrue(self.ads.instances[0].stopped.is_set())
        second = self.window()
        second.restore_visibility()
        until(lambda: second._visible)
        second._tray_visibility_item.activate()
        until(lambda: not second._visible)
        self.assertFalse(self.pref.always)
        self.quit(second)
        third = self.window()
        third.restore_visibility()
        self.assertFalse(third.backend._desired_visible)

    def test_temporary_expires_without_persistence(self):
        w = self.window()
        w._tray_visibility_item.activate()
        until(lambda: w._visible)
        until(lambda: not w._visible)
        self.assertFalse(self.pref.always)

    def test_autostart_is_separate(self):
        w = self.window()
        self.assertFalse(self.pref.autostart)
        w.login_item.activate()
        self.assertTrue(self.pref.autostart)
        self.assertIn('--background', self.pref.login_path.read_text())
        self.assertFalse(self.pref.always or self.ads.instances)
        w.login_item.activate()
        self.assertFalse(self.pref.login_path.exists())

    def test_incoming_request_brings_back_window_but_requires_click(self):
        w = self.window()
        w.hide()
        answers = []
        w._handle_event(Offer('fixture','Document','1234',True,answers.append,'fixture'))
        self.assertTrue(w.get_visible())
        self.assertEqual(answers, [])
        w.offer_dialog.response(Gtk.ResponseType.REJECT)
        self.assertEqual(answers, [False])
