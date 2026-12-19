import os
import threading
import unittest

import gi
gi.require_version('Gtk', '3.0')
from gi.repository import Gtk, GLib
import qsdesktop.interface as interface
from qsdesktop.interface import Device, Devices, Offer, Transfer, Visibility, Error
from qsdesktop.window import ShareWindow


class FakeBackend:
    wait_closed = None
    def __init__(self):
        self.calls = []
    def subscribe(self, callback): self.callback = callback
    def browse(self): self.calls.append(('browse',))
    def set_visible(self, value): self.calls.append(('visible', value))
    def send(self, device, files, text): self.calls.append(('send', device, files, text))
    def cancel(self, transfer): self.calls.append(('cancel', transfer))
    def close(self): self.calls.append(('close',))
    def emit(self, event): self.callback(event)


def drain():
    context = GLib.MainContext.default()
    while context.pending(): context.iteration(False)


@unittest.skipUnless(Gtk.init_check()[0], 'GTK display unavailable')
class ShellTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()
        self.window = ShareWindow(self.backend, tray=False)
        self.window.show_all()
        drain()
    def tearDown(self):
        self.window.shutdown()
        drain()
    def test_offer_summary_displays_plaintext_without_markup(self):
        summary = 'File DOCUMENT: "R&D.pdf"; Text URL: "<b>Plans & notes</b>"'
        self.backend.emit(Offer('phone', summary, '1234', True, lambda _answer: None))
        drain()
        labels = [child for child in self.window.offer_dialog.get_content_area().get_children()
                  if isinstance(child, Gtk.Label)]
        rendered = next(item for item in labels if 'R&D.pdf' in item.get_text())
        self.assertEqual(rendered.get_text(), summary)
        self.assertFalse(rendered.get_use_markup())
    def test_initially_invisible_and_send_only_after_selection(self):
        self.assertFalse(self.window.visible_switch.get_active())
        self.assertNotIn(('visible', True), self.backend.calls)
        self.backend.emit(Devices((Device('one', '<b>untrusted</b>'),)))
        drain()
        self.assertEqual(self.window.device_store[0][1], '<b>untrusted</b>')
        self.window.device_combo.set_active(0)
        self.window.text_entry.get_buffer().set_text('https://example.test')
        self.window.send_button.clicked()
        self.assertIn(('send', 'one', (), 'https://example.test'), self.backend.calls)
    def test_mixed_selection_is_blocked_before_backend(self):
        self.backend.emit(Devices((Device('one', 'Phone'),))); drain()
        self.window.device_combo.set_active(0)
        self.window.files = ['sample.txt']
        self.window.text_entry.get_buffer().set_text('note')
        self.window.send_button.clicked()
        self.assertEqual(self.backend.calls, [])
        self.assertIn('separate', self.window.notice.get_text())

    def test_events_dispatched_from_worker_and_cancel(self):
        worker = threading.Thread(target=self.backend.emit, args=(Transfer('t1', 'peer', 'active', .25),))
        worker.start(); worker.join()
        drain()
        self.assertEqual(self.window.progress.get_fraction(), .25)
        self.window.cancel_button.clicked()
        self.assertIn(('cancel', 't1'), self.backend.calls)
        self.backend.emit(Transfer('t1', 'peer', 'failed', .25, 'No connection'))
        drain()
        self.assertIn('failed', self.window.transfer_status.get_text().lower())
    def test_finished_without_receipt_is_not_presented_as_failure_or_success(self):
        for detail in ('Transmission finished; device disconnected before receipt could be verified.',
                       'Transmission finished; receipt unverified (no valid acknowledgement).'):
            self.backend.emit(Transfer('out', 'Phone', 'failed', 1.0, detail))
            drain()
            text = self.window.transfer_status.get_text().lower()
            self.assertIn('delivery unverified', text)
            self.assertIn('check', text)
            self.assertNotIn('failed', text)
            self.assertNotIn('complete', text)
            self.assertFalse(self.window.cancel_button.get_sensitive())
        self.backend.emit(Transfer('out', 'Phone', 'failed', 1.0, 'The peer reported a transfer error.'))
        drain()
        self.assertIn('failed', self.window.transfer_status.get_text().lower())

    def test_offline_window_requires_explicit_interface_opt_in(self):
        from unittest.mock import patch
        other = ShareWindow(tray=False)
        try:
            self.assertTrue(hasattr(other, 'lan_button'))
            self.assertFalse(other.lan_button.get_sensitive())
            other.lan_interface.append_text('fixture0')
            other.lan_interface.set_active(len(other.lan_interface.get_model()) - 1)
            with patch('qsdesktop.backend.QuickShareBackend', return_value=FakeBackend()) as factory:
                other.lan_button.clicked()
                factory.assert_called_once_with(interface='fixture0')
            self.assertEqual(other.backend.calls, [])
            self.assertIn('fixture0', other.get_title())
            self.assertFalse(other.visible_switch.get_active())
        finally:
            other.shutdown()

    def test_default_backend_reports_unavailable_without_visibility(self):
        other = ShareWindow(tray=False)
        try:
            other.visible_switch.set_active(True)
            self.assertFalse(other.visible_switch.get_active())
            self.assertIn('No sharing backend', other.notice.get_text())
        finally:
            other.shutdown()

    def test_visibility_is_confirmed_by_backend(self):
        self.window.visible_switch.set_active(True)
        self.assertIn(('visible', True), self.backend.calls)
        self.assertTrue(self.window.visible_switch.get_active())
        self.assertIn('starting', self.window.notice.get_text().lower())
        self.backend.emit(Visibility(True)); drain()
        self.assertTrue(self.window.visible_switch.get_active())
        self.assertIn('visible', self.window.notice.get_text().lower())

    def test_tray_visibility_control_can_start_and_revoke_pending_visibility(self):
        self.assertTrue(hasattr(self.window, '_build_tray_menu'))
        menu = self.window._build_tray_menu()
        item = self.window._tray_visibility_item
        self.assertEqual(item.get_label(), 'Make visible')
        item.activate()
        self.assertEqual(self.backend.calls[-1], ('visible', True))
        self.assertEqual(item.get_label(), 'Cancel becoming visible')
        item.activate()
        self.assertEqual(self.backend.calls[-1], ('visible', False))
        self.assertEqual(item.get_label(), 'Stopping visibility…')
        self.assertFalse(item.get_sensitive())
        self.backend.emit(Visibility(False)); drain()
        self.assertEqual(item.get_label(), 'Make visible')
        menu.destroy()

    def test_pending_visibility_can_be_revoked(self):
        self.window.visible_switch.set_active(True)
        self.window.visible_switch.set_active(False)
        self.assertEqual(self.backend.calls[-2:], [('visible', True), ('visible', False)])
        self.backend.emit(Visibility(True)); drain()
        self.assertFalse(self.window.visible_switch.get_active())
        self.assertIn('stopping', self.window.notice.get_text().lower())
        self.backend.emit(Visibility(False)); drain()
        self.assertFalse(self.window.visible_switch.get_active())

    def test_failed_visibility_start_rolls_back_confirmed_state(self):
        self.assertTrue(hasattr(interface, 'VisibilityFailed'))
        self.window.visible_switch.set_active(True)
        self.backend.emit(interface.VisibilityFailed(False, 'could not advertise')); drain()
        self.assertFalse(self.window.visible_switch.get_active())
        self.assertIn('could not advertise', self.window.notice.get_text())

    def test_unknown_shutdown_state_is_not_reported_as_off(self):
        self.assertTrue(hasattr(interface, 'VisibilityFailed'))
        menu = self.window._build_tray_menu()
        self.window.visible_switch.set_active(True)
        self.backend.emit(Visibility(True)); drain()
        self.window.visible_switch.set_active(False)
        self.backend.emit(interface.VisibilityFailed(None, 'shutdown failed')); drain()
        self.assertIn('unknown', self.window.notice.get_text().lower())
        self.assertTrue(self.window._visible)
        self.assertIn('unknown', self.window._tray_visibility_item.get_label().lower())
        menu.destroy()

    def test_revoked_current_offer_closes_and_next_offer_appears(self):
        self.assertTrue(hasattr(interface, 'OfferRevoked'))
        decisions_a, decisions_b = [], []
        self.backend.emit(Offer('one', 'first', '1234', True, decisions_a.append, offer_id='a')); drain()
        self.backend.emit(Offer('two', 'second', '4321', True, decisions_b.append, offer_id='b')); drain()
        self.backend.emit(interface.OfferRevoked('a')); drain()
        self.assertEqual(decisions_a, [False])
        self.assertIsNotNone(self.window.offer_dialog)
        self.assertEqual(self.window._current_offer.offer_id, 'b')
        self.window.offer_dialog.response(Gtk.ResponseType.ACCEPT); drain()
        self.assertEqual(decisions_b, [True])

    def test_revoked_before_delivery_never_displays_old_offer(self):
        self.assertTrue(hasattr(interface, 'OfferRevoked'))
        decisions = []
        self.backend.emit(interface.OfferRevoked('old')); drain()
        self.backend.emit(Offer('peer', 'file', '1234', True, decisions.append, offer_id='old')); drain()
        self.assertIsNone(self.window.offer_dialog)
        self.assertEqual(decisions, [False])
    def test_close_with_tray_stops_and_waits_outside_gtk(self):
        started, release = threading.Event(), threading.Event()
        def barrier(timeout):
            started.set()
            return release.wait(timeout)
        self.backend.wait_closed = barrier
        self.window.tray = object()
        try:
            self.window._delete()
            self.assertIn(('close',), self.backend.calls)
            self.assertTrue(started.wait(1))
            self.assertTrue(self.window.get_visible())
            self.assertIn('Stopping', self.window.notice.get_text())
        finally:
            release.set()
        import time
        end = time.monotonic() + 2
        while self.window.get_visible() and time.monotonic() < end:
            drain(); time.sleep(.01)
        self.assertFalse(self.window.get_visible())

    def test_offer_rejected_on_close(self):
        decisions = []
        self.backend.emit(Offer('<peer>', '<file>', '1234', True, decisions.append)); drain()
        self.assertIsNotNone(self.window.offer_dialog)
        self.window.offer_dialog.response(Gtk.ResponseType.DELETE_EVENT)
        drain()
        self.assertEqual(decisions, [False])
    def test_offer_accepts_only_explicit_response(self):
        decisions = []
        self.backend.emit(Offer('peer', 'file', '9876', True, decisions.append)); drain()
        self.window.offer_dialog.response(Gtk.ResponseType.ACCEPT); drain()
        self.assertEqual(decisions, [True])
    def test_invalid_pin_is_rejected_without_dialog(self):
        decisions = []
        self.backend.emit(Offer('peer', 'file', '1234\u202e5', True, decisions.append)); drain()
        self.assertEqual(decisions, [False])
        self.assertIsNone(self.window.offer_dialog)

    def test_untrusted_device_name_hides_direction_controls(self):
        self.backend.emit(Devices((Device('x', 'phone\u202eevil'),))); drain()
        self.assertNotIn('\u202e', self.window.device_store[0][1])

    def test_backend_error_is_visible(self):
        self.backend.emit(Error('<bad>')); drain()
        self.assertIn('<bad>', self.window.notice.get_text())


if __name__ == '__main__': unittest.main()
