"""Explicit Fast Initiation controls. A BLE indication is never an offer."""
import threading

import gi
gi.require_version('Gtk', '3.0')
from gi.repository import GLib, Gtk


def _run(mode, stop, notify, *, timeout):
    from .ble import run_ble
    run_ble(mode, stop, notify, timeout=timeout)


class BlePanel(Gtk.Expander):
    def __init__(self):
        super().__init__(label='Bluetooth discovery')
        self.worker = _run
        self._stop = None
        self._thread = None
        self._clean = True
        self._closing = False
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=5)
        self.add(box)
        self.status = Gtk.Label(xalign=0, wrap=True, label='Signal nearby receivers or listen for senders. Transfers still use the selected LAN.')
        box.pack_start(self.status, False, False, 0)
        row = Gtk.Box(spacing=6)
        box.pack_start(row, False, False, 0)
        self.advertise = Gtk.Button(label='Signal · 30 s')
        self.scan = Gtk.Button(label='Listen · 5 s')
        self.stop_button = Gtk.Button(label='Stop')
        for button in (self.advertise, self.scan, self.stop_button):
            row.pack_start(button, False, False, 0)
        self.advertise.connect('clicked', lambda *_: self.start('advertise'))
        self.scan.connect('clicked', lambda *_: self.start('scan'))
        self.stop_button.connect('clicked', lambda *_: self.cancel())
        self.stop_button.set_sensitive(False)

    @property
    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def start(self, mode):
        if self._closing or self._stop is not None or not self._clean:
            return
        stop = self._stop = threading.Event()
        self.scan.set_sensitive(False)
        self.advertise.set_sensitive(False)
        self.stop_button.set_sensitive(True)
        self.status.set_text('Starting Bluetooth discovery…')
        worker = self.worker

        def run():
            released = False
            def notify(value):
                nonlocal released
                if value == 'stopped':
                    released = True
                elif value in ('ready', 'detected'):
                    GLib.idle_add(self._update, stop, mode, value)
            try:
                worker(mode, stop, notify, timeout=5 if mode == 'scan' else 30)
            except Exception:
                released = False
            finally:
                self._clean = released
                GLib.idle_add(self._finished, stop)

        self._thread = threading.Thread(target=run, name='quickshare-ble', daemon=True)
        self._thread.start()

    def _update(self, stop, mode, value):
        if self._closing or self._stop is not stop or stop.is_set():
            return False
        if value == 'detected':
            message = 'Nearby sender signal detected. Turn on LAN visibility to receive.'
        elif mode == 'advertise':
            message = 'Broadcasting a sender signal · use Find devices to search the LAN.'
        else:
            message = 'Listening for sender signals · no content will be accepted automatically.'
        self.status.set_text(message)
        return False

    def _finished(self, stop):
        if self._closing or self._stop is not stop:
            return False
        if self.running:
            GLib.timeout_add(20, self._finished, stop)
            return False
        self._stop = None
        self.stop_button.set_sensitive(False)
        self.scan.set_sensitive(self._clean)
        self.advertise.set_sensitive(self._clean)
        self.status.set_text('Bluetooth discovery stopped.' if self._clean else
                             'Bluetooth unavailable or cleanup unconfirmed. Check Bluetooth and restart.')
        return False

    def cancel(self, *, closing=False):
        self._closing |= closing
        if self._stop is not None:
            self._stop.set()
            self.stop_button.set_sensitive(False)
            self.status.set_text('Stopping Bluetooth discovery…')

    def wait_closed(self, timeout):
        if self._thread is not None:
            self._thread.join(timeout)
        return not self.running and self._clean
