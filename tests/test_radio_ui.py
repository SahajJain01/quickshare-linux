"""GTK with injected workers only; never use a radio or a live bus."""
import threading
import time
import unittest
from qsdesktop.window import ShareWindow, Gtk, GLib
from qsdesktop.backend import QuickShareBackend
from qsdesktop.interface import Visibility, VisibilityFailed, Transfer
from qsdesktop.demo import DemoBackend


def until(predicate):
    end = time.monotonic() + 2
    ctx = GLib.MainContext.default()
    while time.monotonic() < end:
        while ctx.pending(): ctx.iteration(False)
        if predicate(): return
        time.sleep(.005)
    raise AssertionError('GTK condition did not become true')


@unittest.skipUnless(Gtk.init_check()[0], 'display required')
class RadioUI(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.w = ShareWindow(QuickShareBackend(interface='fixture0'), tray=False)
        self.w.show_all()
        self.addCleanup(self.close)

    def close(self):
        self.w.shutdown()
        until(lambda: not self.w.get_visible() or getattr(self.w, '_shutdown_uncertain', False))
        if self.w.get_visible(): self.w.shutdown()

    def worker(self, mode, stop, notify, *, timeout):
        self.calls.append((mode, stop, notify, timeout))
        notify('ready')
        stop.wait(3)
        notify('stopped')

    def test_opt_in_only_stop_and_stale_notifications(self):
        self.assertTrue(hasattr(self.w, 'ble_panel'))
        panel = self.w.ble_panel
        panel.worker = self.worker
        self.assertEqual(self.calls, [])
        panel.advertise.clicked()
        until(lambda: len(self.calls) == 1 and 'Broadcasting' in panel.status.get_text())
        mode, stop, notify, timeout = self.calls[0]
        self.assertEqual((mode, timeout), ('advertise', 30))
        panel.scan.clicked()
        self.assertEqual(len(self.calls), 1)
        panel.stop_button.clicked()
        until(lambda: stop.is_set() and panel.scan.get_sensitive())
        panel.scan.clicked()
        until(lambda: len(self.calls) == 2 and 'Listening' in panel.status.get_text())
        notify('detected')
        GLib.MainContext.default().iteration(False)
        self.assertIn('Listening', panel.status.get_text())
        self.assertEqual(self.calls[1][3], 5)
        self.calls[1][2]('detected')
        until(lambda: 'Nearby sender signal detected.' in panel.status.get_text())
        self.assertFalse(self.w.visible_switch.get_active())
        self.assertIsNone(self.w.offer_dialog)
        self.w._handle_event(Visibility(False))
        until(lambda: self.calls[1][1].is_set() and panel.scan.get_sensitive())

    def test_no_radio_in_demo_or_offline(self):
        for backend in (None, DemoBackend()):
            other = ShareWindow(backend, tray=False)
            try: self.assertIsNone(other.ble_panel)
            finally: other.shutdown()

    def test_quit_waits_for_actual_worker_exit(self):
        panel = self.w.ble_panel
        panel.worker = self.worker
        panel.scan.clicked()
        until(lambda: bool(self.calls))
        self.w._delete()
        until(lambda: not self.w.get_visible())
        self.assertTrue(self.calls[0][1].is_set())
        self.assertFalse(panel.running)

    def _parked_shutdown(self, failure):
        panel = self.w.ble_panel
        parked, release, joined = threading.Event(), threading.Event(), threading.Event()
        def worker(mode, stop, notify, *, timeout):
            notify('ready')
            if stop.wait(2):
                parked.set()
                release.wait(3)
            notify('stopped')
        def fail(*args):
            raise RuntimeError('fixture')
        original = panel.wait_closed
        def join(timeout):
            joined.set()
            return original(timeout)
        panel.worker, panel.wait_closed = worker, join
        if failure == 'missing': self.w.backend.wait_closed = None
        elif failure == 'close': self.w.backend.close = fail
        else: self.w.backend.wait_closed = fail
        panel.scan.clicked()
        until(lambda: 'Listening' in panel.status.get_text())
        try:
            self.w.shutdown()
            self.assertTrue(parked.wait(1))
            self.assertTrue(joined.wait(1), 'BLE join skipped')
            self.w.shutdown()
            self.assertTrue(self.w.get_visible())
        finally:
            release.set()
        until(lambda: getattr(self.w, '_shutdown_uncertain', False))
        self.assertFalse(panel.running)

    def test_missing_wait_still_joins(self): self._parked_shutdown('missing')
    def test_failed_close_still_joins(self): self._parked_shutdown('close')
    def test_failed_wait_still_joins(self): self._parked_shutdown('wait')

    def test_cancel_on_visibility_failure_or_transfer(self):
        panel = self.w.ble_panel
        panel.worker = self.worker
        for event in (VisibilityFailed(None, 'unknown'), Transfer('x', 'peer', 'pending')):
            panel.advertise.clicked()
            until(lambda: panel.running and not panel.advertise.get_sensitive())
            self.w._handle_event(event)
            until(lambda: not panel.running and panel.advertise.get_sensitive())

    def test_worker_failure_does_not_expose_exception_or_confirm_cleanup(self):
        panel = self.w.ble_panel
        def fail(*args, **kwargs): raise RuntimeError('sensitive detail')
        panel.worker = fail
        panel.scan.clicked()
        until(lambda: 'unconfirmed' in panel.status.get_text())
        self.assertNotIn('sensitive', panel.status.get_text())
        self.assertFalse(panel.advertise.get_sensitive())
