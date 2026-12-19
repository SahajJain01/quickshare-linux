"""Opt-in P2P diagnostics, deliberately separate from Quick Share recipients."""
from gi.repository import Gtk, GLib
from .canvas import box, button, caption
from . import wifi_direct as wd


class DirectPanel(Gtk.Expander):
    def __init__(self):
        super().__init__(label='Wi-Fi Direct · discovery only')
        self.controller = wd.WifiDirectController()
        self.operation = None
        self.closing = self.stopping = self.blocked = False
        self.timer = None
        content = box(True)
        self.add(content)
        self.adapters = Gtk.ComboBoxText()
        self.status = caption('Check for an idle Wi-Fi Direct adapter. Scans may briefly affect Wi-Fi. No pairing or transfers.', width=42)
        self.results = caption('', width=38)
        self.probe = button('Check adapters', lambda *_: self._start(False))
        self.scan = button('Scan · 15 s', lambda *_: self._start(True))
        self.stop = button('Stop', lambda *_: self.cancel())
        row = box()
        for child in (self.probe, self.scan, self.stop):
            row.pack_start(child, False, False, 0)
        for child in (self.status, self.adapters, row, self.results):
            content.pack_start(child, False, False, 0)
        self.connect('notify::expanded', lambda *_: None if self.get_expanded() else self.cancel())
        self._sync()

    def _sync(self):
        idle = not (self.operation or self.closing or self.blocked)
        self.probe.set_sensitive(idle)
        self.adapters.set_sensitive(idle)
        self.scan.set_sensitive(idle and self.adapters.get_active_id() is not None)
        self.stop.set_sensitive(bool(self.operation) and not (self.closing or self.stopping))

    def _start(self, scan):
        if self.operation or self.closing or self.blocked:
            return
        self.results.set_text('')
        self.stopping = False
        try:
            if scan:
                selected = self.adapters.get_active_id()
                if not selected:
                    return
                self.operation = self.controller.discover(selected, consent=True)
                self.status.set_text('Scanning for Wi-Fi Direct peers, not verified recipients…')
            else:
                self.adapters.remove_all()
                self.operation = self.controller.probe()
                self.status.set_text('Checking adapters…')
        except wd.WifiDirectError:
            self.status.set_text('Wi-Fi Direct unavailable. Check the adapter again.')
        else:
            self.timer = GLib.timeout_add(80, self._poll)
        self._sync()

    def _poll(self):
        self.controller.drain_events(self._event)
        if self.operation is None:
            self.timer = None
            return False
        return True

    def _event(self, event):
        if self.closing or event.operation_id != self.operation:
            return
        if isinstance(event, wd.Finished):
            self.operation = None
            self.blocked = not event.cleanup_confirmed
            if self.blocked:
                message = 'Cleanup unconfirmed. Check Wi-Fi before restarting.'
            elif event.outcome == wd.Outcome.FAILED:
                message = 'Wi-Fi Direct unavailable. Check the adapter again.'
                self.adapters.remove_all()
            elif self.stopping:
                message = 'Stopped watching.'
            elif event.discovery_may_continue:
                message = 'Scan finished. Results are not Quick Share recipients.'
            elif self.adapters.get_active_id():
                message = 'Ready. A scan may briefly affect Wi-Fi.'
            else:
                message = 'No idle Wi-Fi Direct adapter available.'
            if event.discovery_may_continue:
                message += ' System discovery may continue until its timeout.'
            self.status.set_text(message)
            self._sync()
        elif not self.stopping:
            if isinstance(event, wd.Adapters):
                for item in event.items:
                    if item.available:
                        self.adapters.append(item.path, item.interface)
                self.adapters.set_active(0)
            elif isinstance(event, wd.Peers):
                names = [peer.name[:36] or 'Unnamed peer' for peer in event.items[:4]]
                self.results.set_text('\n'.join(names) or 'No peers found')

    def cancel(self, *, closing=False):
        self.results.set_text('')
        if closing:
            self.closing = True
            if self.timer is not None:
                GLib.source_remove(self.timer)
                self.timer = None
            self.controller.close()
        elif self.operation and not self.stopping:
            self.stopping = True
            self.controller.cancel(self.operation)
            self.status.set_text('Stopping… System discovery may continue until its timeout.')
        self._sync()
