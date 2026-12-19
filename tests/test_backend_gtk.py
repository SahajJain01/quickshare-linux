"""Two real backends over loopback, driven through two actual GTK windows.

Only private fixture storage and fake mDNS advertisements are used. No phone,
clipboard, tray integration, installation, or host settings are touched.
"""
from pathlib import Path
import socket
import tempfile
import time
from types import SimpleNamespace
import unittest

try:
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk, GLib
except (ImportError, ValueError):
    Gtk = GLib = None

from qsdesktop.backend import QuickShareBackend, Limits
from qsdesktop.interface import Transfer
from test_backend import Events
from test_backend_audit import CountingSocket
from test_backend_receive import Advertisements


class ObservedBackend(QuickShareBackend):
    """Only tee events; discovery, handshake, consent and content stay real."""
    def __init__(self, *args, events, **kwargs):
        self.events = events
        super().__init__(*args, **kwargs)

    def subscribe(self, callback):
        def forward(event):
            self.events(event)
            callback(event)
        super().subscribe(forward)


@unittest.skipUnless(Gtk is not None and Gtk.init_check()[0], "GTK display unavailable")
class TwoEndedGtkBackendTests(unittest.TestCase):
    def pump_until(self, predicate, timeout=3):
        end = time.monotonic() + timeout
        context = GLib.MainContext.default()
        while time.monotonic() < end:
            while context.pending():
                context.iteration(False)
            value = predicate()
            if value:
                return value
            time.sleep(.005)
        self.fail("bounded GTK integration wait expired")

    def setUp(self):
        from qsdesktop.window import ShareWindow
        directory = tempfile.TemporaryDirectory(prefix="qs-backend-gtk-")
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name) / "received"
        self.ads = Advertisements()
        self.sent, self.received = Events(), Events()
        self.wires = []
        limits = Limits(io_timeout=1, offer_timeout=3, session_timeout=8)
        self.receiver = ObservedBackend(address="127.0.0.1", output_dir=self.output,
            advertiser_factory=self.ads, limits=limits, events=self.received)
        self.receiver_window = ShareWindow(self.receiver, tray=False)
        def socket_factory(*args):
            wire = CountingSocket(socket.socket(*args))
            self.wires.append(wire)
            return wire
        def discover(*args, **kwargs):
            advert = self.ads.instances[0]
            return [SimpleNamespace(endpoint_id=advert.endpoint_id, device_name="GTK fixture receiver",
                                    address=advert.address, port=advert.port)]
        self.sender = ObservedBackend(address="127.0.0.1", limits=limits, discover_fn=discover,
                                      socket_factory=socket_factory, events=self.sent)
        self.sender_window = ShareWindow(self.sender, tray=False)
        def cleanup():
            self.sender_window.shutdown()
            self.receiver_window.shutdown()
            self.assertTrue(self.sender.wait_closed(3))
            self.assertTrue(self.receiver.wait_closed(3))
            context = GLib.MainContext.default()
            while context.pending():
                context.iteration(False)
        self.addCleanup(cleanup)
        self.sender_window.show_all()
        self.receiver_window.show_all()
        self.receiver_window.visible_switch.set_active(True)
        self.pump_until(lambda: self.receiver_window._visible)
        self.sender.browse()
        self.pump_until(lambda: len(self.sender_window.device_store) == 1)
        self.sender_window.device_combo.set_active(0)
        if self._testMethodName == 'test_notification_file_receive':
            return
        self.sender_window.text_entry.get_buffer().set_text("actual GTK two-ended fixture")
        if self._testMethodName.startswith('test_one_click_'):
            self.sender_window.send_button.clicked()
            self.pump_until(lambda: self.receiver_window.offer_dialog is not None
                            and self.receiver_window.offer_dialog.get_mapped())
            self.assertIsNone(self.sender_window.offer_dialog)
            pin = self.receiver_window._current_offer.pin
            self.pump_until(lambda: pin in self.sender_window.transfer_status.get_text())
            self.assertTrue(self.sender_window.cancel_button.get_sensitive())
            self.assertFalse(list(self.output.iterdir()))
            self.baseline_writes = len(self.wires[0].writes)
            return
        # The lower-level programmatic API still requires manual comparison.
        self.sender.send(self.sender_window.device_store[0][0], (), 'actual GTK two-ended fixture')
        self.pump_until(lambda: self.sender_window.offer_dialog is not None
            and self.receiver_window.offer_dialog is not None
            and self.sender_window.offer_dialog.get_mapped()
            and self.receiver_window.offer_dialog.get_mapped())
        sender_offer, receiver_offer = self.sender_window._current_offer, self.receiver_window._current_offer
        self.assertEqual(sender_offer.pin, receiver_offer.pin)
        self.assertTrue(sender_offer.offer_id and receiver_offer.offer_id)
        for window, offer in ((self.sender_window, sender_offer), (self.receiver_window, receiver_offer)):
            texts = [widget.get_text() for widget in window.offer_dialog.get_content_area().get_children()
                     if isinstance(widget, Gtk.Label)]
            self.assertIn(offer.pin, texts, "the actual mapped dialog did not display the shared PIN")
        self.assertEqual(list(self.output.iterdir()), [])
        self.baseline_writes = len(self.wires[0].writes)

    def terminals(self, events, status):
        return any(isinstance(event, Transfer) and event.status == status for event in events.items)

    def test_notification_file_receive(self):
        from unittest.mock import Mock, patch
        from qsdesktop.notifications import Notifications
        proxy = Mock()
        proxy.get_name_owner.return_value = ':1.51'
        proxy.call_sync.side_effect = [v for i in (1, 2) for v in (
            GLib.Variant('(as)', (['actions'],)), GLib.Variant('(u)', (i,)))]
        receiver = self.receiver_window
        receiver.hide()
        service = receiver.notifications = Notifications(proxy)
        source = self.output.parent / 'tray test.txt'
        source.write_bytes(b'notification fixture')
        self.sender_window.stage_files([source.as_uri()])
        self.sender_window.send_button.clicked()
        self.pump_until(lambda: 1 in service.live)
        self.assertFalse(receiver.get_visible() or receiver.offer_dialog)
        self.assertFalse(list(self.output.iterdir()))
        def click(ident, label):
            args = proxy.call_sync.call_args.args[1].unpack()
            keys = dict(zip(args[5][1::2], args[5][::2]))
            service.signal(proxy, ':1.51', 'ActionInvoked', GLib.Variant('(us)', (ident, keys[label])))
        click(1, 'Accept')
        self.pump_until(lambda: 2 in service.live)
        saved = self.output / source.name
        self.assertEqual(saved.read_bytes(), source.read_bytes())
        self.assertFalse(receiver.get_visible() or receiver.offer_dialog)
        with patch.object(Gtk, 'show_uri_on_window', return_value=True) as launch:
            click(2, 'Open file')
            self.assertEqual(launch.call_args.args[1], saved.as_uri())

    def test_one_click_receiver_accepts(self):
        from unittest.mock import patch
        w = self.receiver_window
        self.assertTrue(w.folder_button.get_mapped())
        self.assertFalse(w.open_received.get_visible())
        self.receiver_window.offer_dialog.response(Gtk.ResponseType.ACCEPT)
        self.pump_until(lambda: self.terminals(self.sent, 'complete') and self.terminals(self.received, 'complete'))
        self.assertEqual([p.read_text() for p in self.output.iterdir()], ['actual GTK two-ended fixture'])
        self.assertIsNone(self.sender_window.offer_dialog)
        self.pump_until(lambda: w.open_received.get_mapped())
        self.assertFalse(self.sender_window.open_received.get_visible())
        with patch.object(Gtk, 'show_uri_on_window', return_value=True) as launch:
            w.open_received.clicked()
            self.assertEqual(launch.call_args.args[1], self.output.as_uri())
            w.done_button.clicked()
            w.folder_button.clicked()
            self.assertEqual(launch.call_count, 2)
            self.output.chmod(0o755)
            w.folder_button.clicked()
            self.assertEqual(launch.call_count, 2)
            self.assertIn('folder', w.notice.get_text())

    def test_one_click_receiver_declines(self):
        self.reject_from(self.receiver_window)

    def test_one_click_sender_cancels(self):
        self.sender_window.cancel_button.clicked()
        self.pump_until(lambda: self.receiver_window.offer_dialog is None and self.terminals(self.sent, 'cancelled'))
        self.assertFalse(list(self.output.iterdir()))

    def test_both_mapped_pin_dialogs_precede_either_decision_and_both_gate_content(self):
        self.sender_window.offer_dialog.response(Gtk.ResponseType.ACCEPT)
        self.pump_until(lambda: self.sender_window.offer_dialog is None)
        self.assertIsNotNone(self.receiver_window.offer_dialog)
        self.assertTrue(self.receiver_window.offer_dialog.get_mapped())
        self.assertEqual(len(self.wires[0].writes), self.baseline_writes)
        self.assertEqual(list(self.output.iterdir()), [])
        self.receiver_window.offer_dialog.response(Gtk.ResponseType.ACCEPT)
        self.pump_until(lambda: self.terminals(self.sent, "complete") and self.terminals(self.received, "complete"))
        self.assertEqual([path.read_text() for path in self.output.iterdir()], ["actual GTK two-ended fixture"])

    def reject_from(self, window):
        window.offer_dialog.response(Gtk.ResponseType.REJECT)
        self.pump_until(lambda: self.terminals(self.sent, "cancelled") and self.terminals(self.received, "cancelled")
            and self.sender_window.offer_dialog is None and self.receiver_window.offer_dialog is None)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(len(self.wires[0].writes), self.baseline_writes)
        self.assertFalse(self.terminals(self.sent, "complete") or self.terminals(self.received, "complete"))

    def test_sender_dialog_reject_revokes_receiver_dialog_without_content(self):
        self.reject_from(self.sender_window)

    def test_receiver_dialog_reject_revokes_sender_dialog_without_content(self):
        self.reject_from(self.receiver_window)


if __name__ == "__main__":
    unittest.main()
