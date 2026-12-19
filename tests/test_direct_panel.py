import unittest
from test_wifi_direct import FakeNM
from test_radio_ui import until
from qsdesktop.window import ShareWindow, Gtk
from qsdesktop.backend import QuickShareBackend
from qsdesktop.wifi_direct import WifiDirectController


@unittest.skipUnless(Gtk.init_check()[0], 'GTK display required')
class PanelTests(unittest.TestCase):
    def setUp(self):
        self.w = ShareWindow(QuickShareBackend(interface='fixture0'), tray=False)
        self.addCleanup(self.w.shutdown)
        self.assertIsNotNone(getattr(self.w, 'direct_panel', None))
        self.p = self.w.direct_panel
        self.nm = FakeNM()
        self.p.controller = WifiDirectController(factory=lambda: self.nm)
        self.w.show_all()
        self.p.set_expanded(True)
        self.assertFalse(self.nm.calls)

    def test_scan_only_and_stop(self):
        p = self.p
        self.nm.peer_name = '<b>Test</b>'
        p.probe.clicked()
        until(lambda: p.scan.get_sensitive())
        self.assertNotIn('find', [v[0] for v in self.nm.calls])
        p.scan.clicked()
        until(lambda: '<b>Test</b>' in p.results.get_text())
        self.assertFalse(p.results.get_use_markup())
        self.assertFalse(self.w.peers)
        self.assertFalse(self.w.visible_switch.get_active())
        p.stop.clicked()
        until(lambda: p.operation is None)
        self.assertIn('may continue', p.status.get_text())
        self.assertNotIn('activate', [v[0] for v in self.nm.calls])
        self.assertEqual(p.results.get_text(), '')

    def test_busy_adapter_disabled(self):
        self.nm.busy = True
        self.p.probe.clicked()
        until(lambda: self.p.operation is None)
        self.assertFalse(self.p.scan.get_sensitive())
        self.assertNotIn('find', [v[0] for v in self.nm.calls])

    def test_close_during_scan(self):
        p = self.p
        p.probe.clicked()
        until(lambda: p.scan.get_sensitive())
        p.scan.clicked()
        until(lambda: any(v[0]=='find' for v in self.nm.calls))
        self.w.shutdown()
        self.assertTrue(p.controller.wait_closed(2))
        self.assertFalse(p.scan.get_sensitive())
