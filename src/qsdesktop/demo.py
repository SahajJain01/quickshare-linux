"""Explicit opt-in demo; all data are synthetic, no transport is used."""
from .interface import Device, Devices, Offer, Transfer, Visibility


class DemoBackend:
    def __init__(self):
        self.callback = lambda event: None
        self.number = 0
        self.active = {}
        self.closed = False

    def subscribe(self, callback):
        self.callback = callback

    def browse(self):
        self.callback(Devices((Device('demo-device', 'Demo phone (simulated)'),)))

    def set_visible(self, visible):
        self.callback(Visibility(visible))
        if visible:
            self.callback(Offer('Demo phone (simulated)', 'SIMULATED incoming example.txt', '1234', True, self._decision))

    def send(self, device_id, files, text):
        summary = f'SIMULATED: {len(files)} file(s)' + (' and text' if text else '')
        self.callback(Offer('Demo phone (simulated)', summary, '1234', False, self._decision))

    def _decision(self, accepted):
        if accepted and not self.closed:
            self.number += 1
            ident = f'demo-{self.number}'
            self.active[ident] = True
            self.callback(Transfer(ident, 'Demo phone', 'active', .3, 'SIMULATED — no data transferred; cancel to end'))

    def cancel(self, transfer_id):
        if self.active.pop(transfer_id, None):
            self.callback(Transfer(transfer_id, 'Demo phone', 'cancelled', .3, 'SIMULATED'))

    def close(self):
        self.closed = True
        self.active.clear()
