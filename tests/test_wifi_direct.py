"""Offline Wi-Fi P2P tests: no system bus, sockets, radios or devices."""
from __future__ import annotations

import importlib
import importlib.util
import threading
import time
import unittest
from unittest import mock
from types import SimpleNamespace
from typing import Any


class FakeNM:
    """Trusted, bounded replacement for the entire OS boundary."""
    def __init__(self):
        self.calls = []
        self.cancelled = threading.Event()
        self.peer_name = 'Test phone'
        self.peer_address = '02:11:22:33:44:55'
        self.peer_path = '/org/freedesktop/NetworkManager/WifiP2PPeer/1'
        self.adapter_path = '/org/freedesktop/NetworkManager/Devices/7'
        self.busy = False
        self.failure = None
        self.hold = None
        self.entered = threading.Event()
        self.cleanup_ok = True
        self.link_state = 2
        self.link_address = '192.168.49.2'
        self.clock = time.monotonic

    def open(self, cancelled, deadline):
        self.calls.append(('open',))
        self.cancelled = cancelled

    def devices(self, deadline):
        self.calls.append(('devices',))
        wd = importlib.import_module('qsdesktop.wifi_direct')
        return (wd.Adapter(self.adapter_path, 'p2p-dev-test', not self.busy),)

    def start_find(self, adapter, seconds, deadline):
        self.calls.append(('find', adapter.path, seconds))

    def peers(self, adapter, deadline):
        self.calls.append(('peers', adapter.path))
        wd = importlib.import_module('qsdesktop.wifi_direct')
        if self.hold == 'peers':
            self.entered.set()
            self.cancelled.wait(1)
        return (wd.ObservedPeer(self.peer_path, self.peer_address, self.peer_name, 70),)

    def activate(self, adapter, peer, uuid, deadline):
        self.calls.append(('activate', adapter.path, peer.path, uuid))
        self.entered.set()
        if self.hold == 'activate':
            self.cancelled.wait(1)
        if self.failure is not None:
            raise self.failure
        wd = importlib.import_module('qsdesktop.wifi_direct')
        return wd.Activation('/org/freedesktop/NetworkManager/Settings/9',
                             '/org/freedesktop/NetworkManager/ActiveConnection/9', uuid)

    def link(self, activation, deadline):
        self.calls.append(('link', activation.active_path))
        wd = importlib.import_module('qsdesktop.wifi_direct')
        if self.failure is not None:
            raise self.failure
        return wd.Link(self.link_state, 'p2p-test-0', (self.link_address,))

    def finish(self, activation, attempted, deadline):
        self.calls.append(('finish', activation, attempted))
        return self.cleanup_ok

    def cancel(self):
        self.cancelled.set()


def wd_module(test):
    test.assertIsNotNone(importlib.util.find_spec('qsdesktop.wifi_direct'),
                         'the opt-in Wi-Fi Direct module is missing')
    return importlib.import_module('qsdesktop.wifi_direct')


def pump_until(test, controller, predicate, timeout=2):
    events = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        controller.drain_events(events.append)
        if predicate(events):
            return events
        time.sleep(.005)
    test.fail('offline worker did not reach the expected event')


def scan_one(test, controller, fake):
    wd = wd_module(test)
    operation = controller.discover(fake.adapter_path, consent=True)
    events = pump_until(test, controller, lambda es: any(isinstance(e, wd.Peers) for e in es))
    peer = next(e.items[0] for e in events if isinstance(e, wd.Peers) and e.items)
    controller.cancel(operation)
    test.assertTrue(controller.wait_idle(1))
    controller.drain_events(lambda event: None)
    return peer


class OfflineTestCase(unittest.TestCase):
    def setUp(self):
        import gi
        gi.require_version('Gio', '2.0')
        from gi.repository import Gio
        forbidden = AssertionError('Live OS/network access is forbidden in this test.')
        targets = [
            mock.patch('socket.socket', side_effect=forbidden),
            mock.patch('socket.create_connection', side_effect=forbidden),
            mock.patch('subprocess.Popen', side_effect=forbidden),
            mock.patch.object(Gio, 'bus_get_sync', side_effect=forbidden),
            mock.patch.object(Gio, 'bus_get', side_effect=forbidden),
            mock.patch.object(Gio, 'dbus_address_get_for_bus_sync', side_effect=forbidden),
            mock.patch.object(Gio.DBusConnection, 'new_for_address_sync', side_effect=forbidden),
            mock.patch.object(Gio.DBusConnection, 'new_for_address', side_effect=forbidden),
        ]
        for target in targets:
            target.start()
            self.addCleanup(target.stop)


class WifiDirectTests(OfflineTestCase):
    def test_offline_guard_rejects_python_sockets_and_system_bus_factories(self):
        import socket
        from gi.repository import Gio
        with self.assertRaises(AssertionError):
            socket.socket()
        with self.assertRaises(AssertionError):
            Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        with self.assertRaises(AssertionError):
            Gio.dbus_address_get_for_bus_sync(Gio.BusType.SYSTEM, None)
        with self.assertRaises(AssertionError):
            Gio.DBusConnection.new_for_address_sync('fixture', 0, None, None)

    def test_construction_has_no_os_access_and_probe_is_explicit(self):
        wd = wd_module(self)
        fake = FakeNM()
        factory = mock.Mock(return_value=fake)
        controller = wd.WifiDirectController(factory=factory)
        self.assertEqual(controller.drain_events(lambda event: None), 0)
        factory.assert_not_called()
        operation = controller.probe()
        self.assertTrue(controller.wait_idle(1))
        events = []
        controller.drain_events(events.append)
        snapshots = [event for event in events if isinstance(event, wd.Adapters)]
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0].operation_id, operation)
        self.assertEqual(snapshots[0].items[0].interface, 'p2p-dev-test')
        self.assertEqual([call[0] for call in fake.calls], ['open', 'devices', 'finish'])
        controller.close()
        self.assertTrue(controller.wait_closed(1))

    def test_discovery_requires_literal_consent_and_never_connects(self):
        wd = wd_module(self)
        self.assertTrue(hasattr(wd.WifiDirectController, 'discover'),
                        'explicit P2P discovery is missing')
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake,
                    limits=wd.Limits(discovery_seconds=1, poll_seconds=.02))
        for consent in (False, None, 1, 'yes'):
            with self.assertRaises(wd.WifiDirectError) as caught:
                controller.discover(fake.adapter_path, consent=consent)
            self.assertEqual(caught.exception.code, wd.ErrorCode.CONSENT_REQUIRED)
        self.assertEqual(fake.calls, [])
        operation = controller.discover(fake.adapter_path, consent=True)
        try:
            events = pump_until(self, controller,
                                lambda es: any(isinstance(e, wd.Peers) for e in es))
            peers = next(e.items for e in events if isinstance(e, wd.Peers))
            self.assertEqual(len(peers), 1)
            self.assertEqual(peers[0].name, 'Test phone')
            self.assertTrue(peers[0].id)
            self.assertTrue(controller.cancel(operation))
            self.assertTrue(controller.wait_idle(1))
            controller.drain_events(events.append)
            finished = next(e for e in events if isinstance(e, wd.Finished))
            self.assertEqual(finished.outcome, wd.Outcome.CANCELLED)
            self.assertTrue(finished.discovery_may_continue)
            self.assertNotIn('activate', [c[0] for c in fake.calls])
            self.assertEqual(len([c for c in fake.calls if c[0] == 'find']), 1)
        finally:
            controller.close()
            self.assertTrue(controller.wait_closed(1))

    def test_only_a_fresh_selected_peer_can_start_a_temporary_group(self):
        wd = wd_module(self)
        self.assertTrue(hasattr(wd.WifiDirectController, 'connect'),
                        'explicit group connection is missing')
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake,
                    limits=wd.Limits(discovery_seconds=1, poll_seconds=.02))
        try:
            peer = scan_one(self, controller, fake)
            for consent in (False, None, 1, 'yes'):
                with self.assertRaises(wd.WifiDirectError) as caught:
                    controller.connect(peer.id, consent=consent)
                self.assertEqual(caught.exception.code, wd.ErrorCode.CONSENT_REQUIRED)
            operation = controller.connect(peer.id, consent=True)
            events = pump_until(self, controller,
                                lambda es: any(isinstance(e, wd.GroupReady) for e in es))
            group = next(e for e in events if isinstance(e, wd.GroupReady))
            self.assertEqual(group.operation_id, operation)
            self.assertEqual(group.peer_id, peer.id)
            self.assertEqual(group.interface, 'p2p-test-0')
            self.assertEqual(group.ipv4_addresses, ('192.168.49.2',))
            self.assertFalse(controller.cancel('old-operation'))
            self.assertTrue(controller.disconnect(operation))
            self.assertTrue(controller.wait_idle(1))
            controller.drain_events(events.append)
            self.assertEqual(len([c for c in fake.calls if c[0] == 'activate']), 1)
            activation_call = next(c for c in fake.calls if c[0] == 'activate')
            self.assertEqual(activation_call[1:3], (fake.adapter_path, fake.peer_path))
            finish_call = fake.calls[-1]
            self.assertEqual(finish_call[0], 'finish')
            self.assertEqual(finish_call[1].uuid, activation_call[3])
            self.assertIs(finish_call[2], True)
            self.assertEqual(events[-1].outcome, wd.Outcome.CANCELLED)
            self.assertTrue(events[-1].cleanup_confirmed)
        finally:
            controller.close()
            self.assertTrue(controller.wait_closed(1))


    def test_queued_group_ready_is_revoked_before_ui_callback_after_disconnect(self):
        wd = wd_module(self)
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake,
                    limits=wd.Limits(discovery_seconds=1, poll_seconds=.02))
        ready = threading.Event()
        original = controller._emit

        def observe(event):
            original(event)
            if isinstance(event, wd.GroupReady):
                ready.set()

        try:
            peer = scan_one(self, controller, fake)
            with mock.patch.object(controller, '_emit', side_effect=observe):
                operation = controller.connect(peer.id, consent=True)
                self.assertTrue(ready.wait(1), 'a real GroupReady must have been queued')
                controller.disconnect(operation)
                self.assertTrue(controller.wait_idle(1))
                events = []
                controller.drain_events(events.append)
            self.assertFalse(any(isinstance(e, wd.GroupReady) for e in events))
            self.assertTrue(any(isinstance(e, wd.Finished) for e in events))
        finally:
            controller.close()
            self.assertTrue(controller.wait_closed(1))


    def test_connected_group_address_changes_revoke_the_link_without_retry(self):
        wd = wd_module(self)
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake,
                    limits=wd.Limits(discovery_seconds=1, poll_seconds=.02))
        try:
            peer = scan_one(self, controller, fake)
            controller.connect(peer.id, consent=True)
            pump_until(self, controller, lambda es: any(isinstance(e, wd.GroupReady) for e in es))
            fake.link_address = '192.168.50.2'
            self.assertTrue(controller.wait_idle(.5), 'changed link was not revoked')
            events = []
            controller.drain_events(events.append)
            self.assertTrue(any(isinstance(e, wd.Failure) and e.code.value == 'link-changed' for e in events))
            self.assertEqual(len([c for c in fake.calls if c[0] == 'activate']), 1)
        finally:
            controller.close()
            self.assertTrue(controller.wait_closed(1))

    def test_unconfirmed_cleanup_prevents_reuse_and_a_false_closed_claim(self):
        wd = wd_module(self)
        fake = FakeNM()
        fake.cleanup_ok = False
        controller = wd.WifiDirectController(factory=lambda: fake)
        controller.probe()
        self.assertTrue(controller.wait_idle(1))
        events = []
        controller.drain_events(events.append)
        self.assertIs(events[-1].cleanup_confirmed, False)
        with self.assertRaises(wd.WifiDirectError) as caught:
            controller.probe()
        self.assertEqual(caught.exception.code.value, 'cleanup-unconfirmed')
        controller.close()
        self.assertFalse(controller.wait_closed(.02))


    def test_cancel_during_peer_revalidation_never_sends_an_activation(self):
        wd = wd_module(self)
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake,
                    limits=wd.Limits(discovery_seconds=1, poll_seconds=.02))
        try:
            peer = scan_one(self, controller, fake)
            fake.hold = 'peers'
            fake.entered.clear()
            operation = controller.connect(peer.id, consent=True)
            self.assertTrue(fake.entered.wait(1))
            with self.assertRaises(wd.WifiDirectError) as caught:
                controller.probe()
            self.assertEqual(caught.exception.code, wd.ErrorCode.BUSY)
            self.assertTrue(controller.cancel(operation))
            self.assertTrue(controller.wait_idle(1))
            self.assertFalse(any(c[0] == 'activate' for c in fake.calls))
            self.assertEqual(fake.calls[-1], ('finish', None, False))
        finally:
            controller.close()
            self.assertTrue(controller.wait_closed(1))

    def test_close_during_activation_cleans_up_a_late_successful_reply(self):
        wd = wd_module(self)
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake,
                    limits=wd.Limits(discovery_seconds=1, poll_seconds=.02))
        peer = scan_one(self, controller, fake)
        fake.hold = 'activate'
        fake.entered.clear()
        controller.connect(peer.id, consent=True)
        self.assertTrue(fake.entered.wait(1))
        controller.close()
        self.assertTrue(controller.wait_closed(1))
        events = []
        controller.drain_events(events.append)
        self.assertFalse(any(isinstance(e, wd.GroupReady) for e in events))
        self.assertEqual(events[-1].outcome, wd.Outcome.CANCELLED)
        self.assertTrue(fake.calls[-1][2])
        self.assertIsNotNone(fake.calls[-1][1])

    def test_callback_blocking_cannot_hold_the_network_worker_cleanup(self):
        wd = wd_module(self)
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake,
                    limits=wd.Limits(discovery_seconds=1, poll_seconds=.02))
        peer = scan_one(self, controller, fake)
        queued = threading.Event()
        original = controller._emit

        def observe(event):
            original(event)
            if isinstance(event, wd.GroupReady):
                queued.set()

        with mock.patch.object(controller, '_emit', side_effect=observe):
            controller.connect(peer.id, consent=True)
            self.assertTrue(queued.wait(1))
        entered = threading.Event()
        release = threading.Event()

        def callback(event):
            if isinstance(event, wd.GroupReady):
                entered.set()
                release.wait(2)

        dispatcher = threading.Thread(target=controller.drain_events, args=(callback,))
        dispatcher.start()
        try:
            self.assertTrue(entered.wait(1))
            controller.close()
            self.assertTrue(controller.wait_closed(1))
            self.assertTrue(dispatcher.is_alive())
        finally:
            release.set()
            dispatcher.join(1)
            controller.close()
            self.assertFalse(dispatcher.is_alive())

    def test_group_lease_expires_without_retry(self):
        wd = wd_module(self)
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake,
                    limits=wd.Limits(discovery_seconds=1, poll_seconds=.01, group_seconds=.08))
        try:
            peer = scan_one(self, controller, fake)
            controller.connect(peer.id, consent=True)
            pump_until(self, controller, lambda es: any(isinstance(e, wd.GroupReady) for e in es))
            self.assertTrue(controller.wait_idle(1))
            events = []
            controller.drain_events(events.append)
            self.assertEqual(events[-1].outcome, wd.Outcome.EXPIRED)
            self.assertEqual(len([c for c in fake.calls if c[0] == 'activate']), 1)
            with self.assertRaises(wd.WifiDirectError):
                controller.connect(peer.id, consent=True)
        finally:
            controller.close()
            self.assertTrue(controller.wait_closed(1))

    def test_changed_peer_identity_never_activates(self):
        wd = wd_module(self)
        for attribute, value in (('peer_address', '02:11:22:33:44:66'),
                                 ('peer_name', 'Different phone'),
                                 ('peer_path', '/org/freedesktop/NetworkManager/WifiP2PPeer/2')):
            with self.subTest(attribute=attribute):
                fake = FakeNM()
                controller = wd.WifiDirectController(factory=lambda: fake,
                            limits=wd.Limits(discovery_seconds=1, poll_seconds=.02))
                try:
                    peer = scan_one(self, controller, fake)
                    setattr(fake, attribute, value)
                    controller.connect(peer.id, consent=True)
                    self.assertTrue(controller.wait_idle(1))
                    events = []
                    controller.drain_events(events.append)
                    self.assertTrue(any(isinstance(e, wd.Failure) and e.code == wd.ErrorCode.PEER_CHANGED for e in events))
                    self.assertFalse(any(c[0] == 'activate' for c in fake.calls))
                finally:
                    controller.close()
                    self.assertTrue(controller.wait_closed(1))

    def test_unknown_and_expired_peer_ids_are_rejected_without_os_access(self):
        wd = wd_module(self)
        fake = FakeNM()
        now = [time.monotonic()]
        controller = wd.WifiDirectController(factory=lambda: fake, clock=lambda: now[0],
                    limits=wd.Limits(discovery_seconds=1, poll_seconds=.02))
        try:
            with self.assertRaises(wd.WifiDirectError):
                controller.connect('unseen-peer', consent=True)
            self.assertEqual(fake.calls, [])
            peer = scan_one(self, controller, fake)
            count = len(fake.calls)
            now[0] += 31
            with self.assertRaises(wd.WifiDirectError):
                controller.connect(peer.id, consent=True)
            self.assertEqual(len(fake.calls), count)
        finally:
            controller.close()
            self.assertTrue(controller.wait_closed(1))

    def test_busy_adapter_is_not_disconnected_or_used_for_discovery(self):
        wd = wd_module(self)
        fake = FakeNM()
        fake.busy = True
        controller = wd.WifiDirectController(factory=lambda: fake)
        controller.discover(fake.adapter_path, consent=True)
        self.assertTrue(controller.wait_idle(1))
        events = []
        controller.drain_events(events.append)
        self.assertTrue(any(isinstance(e, wd.Failure) and e.code == wd.ErrorCode.ADAPTER_UNAVAILABLE for e in events))
        self.assertEqual([c[0] for c in fake.calls], ['open', 'devices', 'finish'])
        controller.close()

    def test_activation_timeout_never_becomes_group_ready(self):
        wd = wd_module(self)
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake,
                    limits=wd.Limits(discovery_seconds=1, poll_seconds=.01, connect_seconds=.05))
        try:
            peer = scan_one(self, controller, fake)
            fake.link_state = 1
            controller.connect(peer.id, consent=True)
            self.assertTrue(controller.wait_idle(1))
            events = []
            controller.drain_events(events.append)
            self.assertFalse(any(isinstance(e, wd.GroupReady) for e in events))
            self.assertTrue(any(isinstance(e, wd.Failure) and e.code == wd.ErrorCode.TIMEOUT for e in events))
            self.assertTrue(fake.calls[-1][2])
        finally:
            controller.close()
            self.assertTrue(controller.wait_closed(1))

    def test_daemon_exception_text_is_not_exposed_to_the_event_consumer(self):
        wd = wd_module(self)
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake,
                    limits=wd.Limits(discovery_seconds=1, poll_seconds=.02))
        try:
            peer = scan_one(self, controller, fake)
            witness = 'synthetic-sensitive-daemon-detail'
            fake.failure = RuntimeError(witness)
            controller.connect(peer.id, consent=True)
            self.assertTrue(controller.wait_idle(1))
            events = []
            controller.drain_events(events.append)
            self.assertFalse(witness in repr(events), 'daemon diagnostic leaked')
            self.assertTrue(any(isinstance(e, wd.Failure) and e.code == wd.ErrorCode.FAILED for e in events))
        finally:
            controller.close()
            self.assertTrue(controller.wait_closed(1))

    def test_discovery_completes_without_any_global_stop_operation(self):
        wd = wd_module(self)
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake,
                    limits=wd.Limits(discovery_seconds=1, poll_seconds=.02))
        controller.discover(fake.adapter_path, consent=True)
        self.assertTrue(controller.wait_idle(2))
        events = []
        controller.drain_events(events.append)
        self.assertEqual(events[-1].outcome, wd.Outcome.COMPLETE)
        self.assertEqual(set(c[0] for c in fake.calls), {'open', 'devices', 'find', 'peers', 'finish'})
        controller.close()

    def test_invalid_limits_and_malformed_adapter_paths_are_not_repaired(self):
        wd = wd_module(self)
        for kwargs in ({'discovery_seconds': True}, {'discovery_seconds': 601},
                       {'call_seconds': float('nan')}, {'cleanup_seconds': float('inf')},
                       {'group_seconds': 0}, {'max_peers': 0}, {'poll_seconds': .001}):
            with self.assertRaises(ValueError):
                wd.Limits(**kwargs)
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake)
        for path in (fake.adapter_path + '\n', fake.adapter_path + '/extra', '/', None):
            with self.assertRaises(wd.WifiDirectError):
                controller.discover(path, consent=True)
        self.assertEqual(fake.calls, [])
        controller.close()

    def test_pending_events_are_bounded_even_when_the_ui_never_drains(self):
        wd = wd_module(self)
        fake = FakeNM()
        controller = wd.WifiDirectController(factory=lambda: fake)
        admitted = 0
        for _ in range(40):
            try:
                controller.probe()
            except wd.WifiDirectError as exc:
                self.assertEqual(exc.code, wd.ErrorCode.EVENTS_PENDING)
                break
            admitted += 1
            self.assertTrue(controller.wait_idle(1))
        self.assertGreater(admitted, 0)
        self.assertLess(admitted, 40)
        events = []
        count = controller.drain_events(events.append, limit=64)
        self.assertLessEqual(count, 64)
        self.assertEqual(len(events), admitted * 2)
        controller.close()


class FakeConnection:
    """D-Bus wire fixture using actual GLib.Variant, never a bus connection."""
    def __init__(self, GLib):
        self.GLib = GLib
        self.calls = []
        self.closed = False
        root = '/org/freedesktop/NetworkManager'
        device = root + '/Devices/7'
        self.root = root
        self.device = device
        self.peer = root + '/WifiP2PPeer/1'
        self.active = root + '/ActiveConnection/9'
        self.settings = root + '/Settings/9'
        self.connection_uuid = '3edc7d53-bb60-451d-b71a-3fc39679bd03'
        self.props: dict[tuple[str, str], dict[str, tuple[str, Any]]] = {
            (root, 'org.freedesktop.NetworkManager'): {
                'Version': ('s', '1.42.4'), 'NetworkingEnabled': ('b', True),
                'WirelessEnabled': ('b', True), 'WirelessHardwareEnabled': ('b', True),
                'ActiveConnections': ('ao', []),
            },
            (device, 'org.freedesktop.NetworkManager.Device'): {
                'DeviceType': ('u', 30), 'Interface': ('s', 'p2p-dev-test'),
                'IpInterface': ('s', 'p2p-test-0'), 'Managed': ('b', True),
                'State': ('u', 30), 'ActiveConnection': ('o', '/'),
                'Ip4Config': ('o', root + '/IP4Config/2'),
            },
            (device, 'org.freedesktop.NetworkManager.Device.WifiP2P'): {
                'Peers': ('ao', [self.peer]),
            },
            (self.peer, 'org.freedesktop.NetworkManager.WifiP2PPeer'): {
                'Name': ('s', 'Test phone'), 'HwAddress': ('s', '02:11:22:33:44:55'),
                'Strength': ('y', 70),
            },
            (self.active, 'org.freedesktop.NetworkManager.Connection.Active'): {
                'Connection': ('o', self.settings), 'Uuid': ('s', self.connection_uuid),
                'Type': ('s', 'wifi-p2p'), 'State': ('u', 2), 'Devices': ('ao', [device]),
            },
            (root + '/IP4Config/2', 'org.freedesktop.NetworkManager.IP4Config'): {
                'AddressData': ('aa{sv}', [{'address': GLib.Variant('s', '192.168.49.2'),
                                          'prefix': GLib.Variant('u', 24)}]),
            },
        }

    def call_sync(self, destination, path, interface, method, parameters, reply_type,
                  flags, timeout_msec, cancellable):
        arguments = parameters.unpack() if parameters is not None else ()
        self.calls.append((destination, path, interface, method, parameters, flags,
                           timeout_msec, cancellable))
        if method == 'GetNameOwner':
            assert arguments == ('org.freedesktop.NetworkManager',)
            return self.GLib.Variant('(s)', (':1.77',))
        if method == 'GetDevices':
            return self.GLib.Variant('(ao)', ([self.device],))
        if method == 'GetAll':
            values = self.props[(path, arguments[0])]
            return self.GLib.Variant('(a{sv})', ({k: self.GLib.Variant(*v) for k, v in values.items()},))
        if method == 'StartFind':
            return self.GLib.Variant('()', ())
        if method == 'AddAndActivateConnection2':
            self.props[(self.root, 'org.freedesktop.NetworkManager')]['ActiveConnections'] = ('ao', [self.active])
            self.props[(self.device, 'org.freedesktop.NetworkManager.Device')]['ActiveConnection'] = ('o', self.active)
            self.props[(self.device, 'org.freedesktop.NetworkManager.Device')]['State'] = ('u', 100)
            return self.GLib.Variant('(ooa{sv})', (self.settings, self.active, {}))
        if method == 'DeactivateConnection':
            assert arguments == (self.active,)
            self.props[(self.root, 'org.freedesktop.NetworkManager')]['ActiveConnections'] = ('ao', [])
            return self.GLib.Variant('()', ())
        raise AssertionError('unexpected fixture method')

    def close_sync(self, cancellable):
        self.closed = True
        return True

    def set_exit_on_close(self, value):
        assert value is False

    def is_closed(self):
        return self.closed


def gio_fixture(test):
    wd = wd_module(test)
    test.assertTrue(hasattr(wd, 'GioNetworkManager'), 'real Gio adapter is missing')
    import gi
    gi.require_version('Gio', '2.0')
    from gi.repository import Gio, GLib
    connection = FakeConnection(GLib)
    gio = SimpleNamespace(
        Cancellable=Gio.Cancellable, BusType=Gio.BusType,
        DBusConnectionFlags=Gio.DBusConnectionFlags, DBusCallFlags=Gio.DBusCallFlags,
        DBusError=Gio.DBusError, IOErrorEnum=Gio.IOErrorEnum,
        dbus_error_get_remote_error=Gio.dbus_error_get_remote_error,
        io_error_quark=Gio.io_error_quark,
        dbus_address_get_for_bus_sync=mock.Mock(return_value='unix:path=/fixture-only'),
        DBusConnection=SimpleNamespace(new_for_address_sync=mock.Mock(return_value=connection)),
    )
    return wd, gio, GLib, connection


class GioBoundaryTests(OfflineTestCase):
    def test_private_bus_close_is_cancellable_and_cannot_claim_unverified_closure(self):
        wd, gio, GLib, connection = gio_fixture(self)
        entered = threading.Event()
        cancelled = threading.Event()

        def held_close(token):
            token.connect(lambda *args: cancelled.set())
            entered.set()
            cancelled.wait(.5)
            return False

        with mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
            api = wd.GioNetworkManager()
            api.open(threading.Event(), time.monotonic() + 1)
            with mock.patch.object(connection, 'close_sync', side_effect=held_close):
                start = time.monotonic()
                self.assertFalse(api.finish(None, False, start + .04))
                self.assertLess(time.monotonic() - start, .5)
        self.assertTrue(entered.is_set())
        self.assertTrue(cancelled.is_set())
        self.assertFalse(connection.closed)

    def test_old_or_malformed_daemon_versions_do_not_fall_back_to_a_weaker_api(self):
        for version in ('1.18.8', '1.42.4\n', 'unknown'):
            wd, gio, GLib, connection = gio_fixture(self)
            connection.props[(connection.root, 'org.freedesktop.NetworkManager')]['Version'] = ('s', version)
            with self.subTest(version=version), mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
                api = wd.GioNetworkManager()
                deadline = time.monotonic() + 1
                with self.assertRaises(wd.WifiDirectError) as caught:
                    api.open(threading.Event(), deadline)
                self.assertEqual(caught.exception.code, wd.ErrorCode.UNSUPPORTED)
                self.assertTrue(api.finish(None, False, deadline))
                self.assertEqual([c[3] for c in connection.calls], ['GetNameOwner', 'GetAll'])

    def test_cancel_before_the_native_activation_request_needs_no_group_cleanup(self):
        wd, gio, GLib, connection = gio_fixture(self)
        with mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
            api = wd.GioNetworkManager()
            deadline = time.monotonic() + 1
            api.open(threading.Event(), deadline)
            adapter = api.devices(deadline)[0]
            peer = api.peers(adapter, deadline)[0]
            original = api.peers

            def revoke_after_revalidation(*args):
                result = original(*args)
                api.cancel()
                return result

            with mock.patch.object(api, 'peers', side_effect=revoke_after_revalidation):
                with self.assertRaises(Exception):
                    api.activate(adapter, peer, connection.connection_uuid, deadline)
            self.assertFalse(any(c[3] == 'AddAndActivateConnection2' for c in connection.calls))
            self.assertTrue(api.finish(None, True, deadline))
        self.assertTrue(connection.closed)

    def test_controller_cancel_interrupts_private_handshake_without_a_live_bus(self):
        wd, gio, GLib, connection = gio_fixture(self)
        entered = threading.Event()
        cancelled = threading.Event()

        def held_new(address, flags, observer, token):
            token.connect(lambda *args: cancelled.set())
            entered.set()
            cancelled.wait(1)
            raise GLib.Error('synthetic cancelled handshake')

        gio.DBusConnection.new_for_address_sync.side_effect = held_new
        with mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
            controller = wd.WifiDirectController()
            controller.probe()
            self.assertTrue(entered.wait(1))
            start = time.monotonic()
            controller.close()
            self.assertTrue(controller.wait_closed(.5))
            self.assertLess(time.monotonic() - start, .5)
            self.assertTrue(cancelled.is_set())
            events = []
            controller.drain_events(events.append)
            self.assertEqual(events[-1].outcome, wd.Outcome.CANCELLED)
        self.assertEqual(connection.calls, [])

    def test_lost_activation_reply_is_unconfirmed_and_never_retried_on_disk(self):
        wd, gio, GLib, connection = gio_fixture(self)
        original = connection.call_sync

        def lose_reply(*args):
            response = original(*args)
            if args[3] == 'AddAndActivateConnection2':
                raise GLib.Error('synthetic-sensitive-reply-loss')
            return response

        with mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
            api = wd.GioNetworkManager()
            deadline = time.monotonic() + 1
            api.open(threading.Event(), deadline)
            adapter = api.devices(deadline)[0]
            peer = api.peers(adapter, deadline)[0]
            with mock.patch.object(connection, 'call_sync', side_effect=lose_reply):
                with self.assertRaises(wd.WifiDirectError) as caught:
                    api.activate(adapter, peer, connection.connection_uuid, deadline)
            self.assertEqual(str(caught.exception), 'failed')
            self.assertFalse(api.finish(None, True, deadline))
        self.assertTrue(connection.closed)
        methods = [c[3] for c in connection.calls]
        self.assertEqual(methods.count('AddAndActivateConnection2'), 1)
        self.assertFalse(any(method in methods for method in
                             ('AddAndActivateConnection', 'AddConnection', 'StopFind', 'Disconnect', 'Delete')))

    def test_cleanup_revalidates_uuid_and_does_not_deactivate_a_foreign_replacement(self):
        wd, gio, GLib, connection = gio_fixture(self)
        with mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
            api = wd.GioNetworkManager()
            deadline = time.monotonic() + 1
            api.open(threading.Event(), deadline)
            adapter = api.devices(deadline)[0]
            activation = api.activate(adapter, api.peers(adapter, deadline)[0],
                                       connection.connection_uuid, deadline)
            connection.props[(connection.active, 'org.freedesktop.NetworkManager.Connection.Active')]['Uuid'] = ('s', 'different-client-uuid')
            self.assertFalse(api.finish(activation, True, deadline))
        self.assertTrue(connection.closed)
        self.assertFalse(any(c[3] == 'DeactivateConnection' for c in connection.calls))

    def test_cleanup_uses_an_uncancelled_token_and_verifies_deactivation(self):
        wd, gio, GLib, connection = gio_fixture(self)
        with mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
            api = wd.GioNetworkManager()
            deadline = time.monotonic() + 1
            api.open(threading.Event(), deadline)
            adapter = api.devices(deadline)[0]
            activation = api.activate(adapter, api.peers(adapter, deadline)[0],
                                       connection.connection_uuid, deadline)
            token = connection.calls[-1][7]
            api.cancel()
            self.assertTrue(token.is_cancelled())
            self.assertTrue(api.finish(activation, True, deadline))
        deactivation = next(c for c in connection.calls if c[3] == 'DeactivateConnection')
        self.assertIsNot(deactivation[7], token)
        self.assertFalse(deactivation[7].is_cancelled())
        self.assertTrue(connection.closed)

    def test_successful_deactivation_reply_without_state_readback_is_not_confirmation(self):
        wd, gio, GLib, connection = gio_fixture(self)
        original = connection.call_sync

        def keep_active(*args):
            reply = original(*args)
            if args[3] == 'DeactivateConnection':
                connection.props[(connection.root, 'org.freedesktop.NetworkManager')]['ActiveConnections'] = ('ao', [connection.active])
            return reply

        with mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
            api = wd.GioNetworkManager()
            deadline = time.monotonic() + 1
            api.open(threading.Event(), deadline)
            adapter = api.devices(deadline)[0]
            activation = api.activate(adapter, api.peers(adapter, deadline)[0],
                                       connection.connection_uuid, deadline)
            with mock.patch.object(connection, 'call_sync', side_effect=keep_active):
                start = time.monotonic()
                self.assertFalse(api.finish(activation, True, start + .08))
                self.assertLess(time.monotonic() - start, .5)
        self.assertTrue(connection.closed)
        self.assertEqual(len([c for c in connection.calls if c[3] == 'DeactivateConnection']), 1)

    def test_unsupported_api_and_permission_errors_have_fixed_safe_diagnostics(self):
        wd, gio, GLib, connection = gio_fixture(self)
        original = connection.call_sync

        def fail_find(*args):
            if args[3] == 'StartFind':
                raise GLib.Error('synthetic-sensitive-daemon-error')
            return original(*args)

        for remote, expected in (
                ('org.freedesktop.DBus.Error.UnknownMethod', wd.ErrorCode.UNSUPPORTED),
                ('org.freedesktop.NetworkManager.PermissionDenied', wd.ErrorCode.PERMISSION_DENIED)):
            with self.subTest(error=expected.value), mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
                api = wd.GioNetworkManager()
                deadline = time.monotonic() + 1
                api.open(threading.Event(), deadline)
                adapter = api.devices(deadline)[0]
                with mock.patch.object(connection, 'call_sync', side_effect=fail_find), \
                     mock.patch.object(gio, 'dbus_error_get_remote_error', return_value=remote):
                    with self.assertRaises(wd.WifiDirectError) as caught:
                        api.start_find(adapter, 1, deadline)
                self.assertEqual(caught.exception.code, expected)
                self.assertEqual(str(caught.exception), expected.value)
                self.assertTrue(api.finish(None, False, deadline))

    def test_disabled_radio_and_busy_device_never_cause_writes(self):
        wd, gio, GLib, connection = gio_fixture(self)
        for key, value in (('WirelessEnabled', ('b', False)),
                           ('WirelessHardwareEnabled', ('b', False))):
            with self.subTest(key=key), mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
                connection.props[(connection.root, 'org.freedesktop.NetworkManager')][key] = value
                api = wd.GioNetworkManager()
                deadline = time.monotonic() + 1
                api.open(threading.Event(), deadline)
                adapter = api.devices(deadline)[0]
                self.assertFalse(adapter.available)
                with self.assertRaises(wd.WifiDirectError):
                    api.start_find(adapter, 1, deadline)
                self.assertTrue(api.finish(None, False, deadline))
                connection.props[(connection.root, 'org.freedesktop.NetworkManager')][key] = ('b', True)
        self.assertFalse(any(c[3] in ('StartFind', 'Set', 'Enable', 'Disconnect') for c in connection.calls))

    def test_peer_names_and_addresses_are_not_trusted_as_authentication(self):
        wd, gio, GLib, connection = gio_fixture(self)
        with mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
            api = wd.GioNetworkManager()
            deadline = time.monotonic() + 1
            api.open(threading.Event(), deadline)
            adapter = api.devices(deadline)[0]
            props = connection.props[(connection.peer, 'org.freedesktop.NetworkManager.WifiP2PPeer')]
            props['Name'] = ('s', '\nPhone\u202e\t' + 'x' * 200)
            peer = api.peers(adapter, deadline)[0]
            self.assertLessEqual(len(peer.name), 80)
            self.assertFalse(any(c in peer.name for c in '\n\u202e\x00'))
            for address in ('not-a-mac', '01:11:22:33:44:55', '00:00:00:00:00:00'):
                props['HwAddress'] = ('s', address)
                self.assertEqual(api.peers(adapter, deadline), ())
            self.assertTrue(api.finish(None, False, deadline))

    def test_private_handshake_has_a_real_cancellable_deadline(self):
        wd, gio, GLib, connection = gio_fixture(self)
        reached = threading.Event()
        cancelled = threading.Event()

        def held_new(address, flags, observer, token):
            token.connect(lambda *args: cancelled.set())
            reached.set()
            if not cancelled.wait(.5):
                raise AssertionError('handshake budget did not cancel Gio')
            raise GLib.Error('synthetic handshake cancellation')

        gio.DBusConnection.new_for_address_sync.side_effect = held_new
        with mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
            api = wd.GioNetworkManager()
            start = time.monotonic()
            with self.assertRaises(wd.WifiDirectError) as caught:
                api.open(threading.Event(), start + .04)
            self.assertTrue(reached.is_set())
            self.assertTrue(cancelled.is_set())
            self.assertLess(time.monotonic() - start, .5)
            self.assertEqual(caught.exception.code, wd.ErrorCode.TIMEOUT)
            self.assertTrue(api.finish(None, False, time.monotonic() + .1))

    def test_cleanup_refuses_an_activation_not_returned_to_this_private_client(self):
        wd, gio, GLib, connection = gio_fixture(self)
        with mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
            api = wd.GioNetworkManager()
            api.open(threading.Event(), time.monotonic() + 1)
            connection.props[(connection.root, 'org.freedesktop.NetworkManager')]['ActiveConnections'] = ('ao', [connection.active])
            foreign = wd.Activation(connection.settings, connection.active,
                                    connection.connection_uuid, connection.device)
            self.assertFalse(api.finish(foreign, True, time.monotonic() + 1))
        self.assertTrue(connection.closed)
        self.assertFalse(any(c[3] == 'DeactivateConnection' for c in connection.calls))

    def test_group_link_does_not_borrow_an_unrelated_connections_ip_interface(self):
        wd, gio, GLib, connection = gio_fixture(self)
        with mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
            api = wd.GioNetworkManager()
            deadline = time.monotonic() + 2
            api.open(threading.Event(), deadline)
            adapter = api.devices(deadline)[0]
            peer = api.peers(adapter, deadline)[0]
            activation = api.activate(adapter, peer, connection.connection_uuid, deadline)
            connection.props[(connection.device, 'org.freedesktop.NetworkManager.Device')]['ActiveConnection'] = ('o', connection.root + '/ActiveConnection/88')
            try:
                with self.assertRaises(wd.WifiDirectError) as caught:
                    api.link(activation, deadline)
                self.assertEqual(caught.exception.code, wd.ErrorCode.ACTIVATION_FAILED)
            finally:
                api.finish(activation, True, deadline)

    def test_native_methods_use_private_owner_pinned_bus_and_volatile_profile(self):
        wd, gio, GLib, connection = gio_fixture(self)
        with mock.patch.object(wd, '_load_gio', return_value=(gio, GLib)):
            api = wd.GioNetworkManager()
            gio.dbus_address_get_for_bus_sync.assert_not_called()
            stop = threading.Event()
            deadline = time.monotonic() + 2
            api.open(stop, deadline)
            adapters = api.devices(deadline)
            self.assertEqual(adapters, (wd.Adapter(connection.device, 'p2p-dev-test', True),))
            api.start_find(adapters[0], 1, deadline)
            peers = api.peers(adapters[0], deadline)
            activation = api.activate(adapters[0], peers[0], connection.connection_uuid, deadline)
            link = api.link(activation, deadline)
            self.assertEqual(link, wd.Link(2, 'p2p-test-0', ('192.168.49.2',)))
            self.assertTrue(api.finish(activation, True, time.monotonic() + 1))
        self.assertTrue(connection.closed)
        create = gio.DBusConnection.new_for_address_sync.call_args.args
        self.assertEqual(create[1], gio.DBusConnectionFlags.AUTHENTICATION_CLIENT |
                         gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION)
        calls = connection.calls
        self.assertEqual(calls[0][3], 'GetNameOwner')
        self.assertTrue(all(c[0] == ':1.77' for c in calls[1:]))
        self.assertTrue(all(c[5] == gio.DBusCallFlags.NO_AUTO_START for c in calls))
        self.assertTrue(all(0 < c[6] <= 3000 for c in calls))
        find = next(c for c in calls if c[3] == 'StartFind')
        self.assertEqual(find[4].get_type_string(), '(a{sv})')
        self.assertEqual(find[4].unpack(), ({'timeout': 1},))
        self.assertEqual(find[4].get_child_value(0).lookup_value('timeout', None).get_type_string(), 'i')
        add = next(c for c in calls if c[3] == 'AddAndActivateConnection2')
        self.assertEqual(add[4].get_type_string(), '(a{sa{sv}}ooa{sv})')
        settings, device, peer, options = add[4].unpack()
        self.assertEqual(device, connection.device)
        self.assertEqual(peer, connection.peer)
        self.assertEqual(options, {'persist': 'volatile', 'bind-activation': 'dbus-client'})
        self.assertIs(settings['connection']['autoconnect'], False)
        self.assertEqual(settings['connection']['type'], 'wifi-p2p')
        self.assertEqual(settings['wifi-p2p'], {'peer': '02:11:22:33:44:55', 'wps-method': 4})
        self.assertTrue(settings['ipv4']['never-default'])
        self.assertTrue(settings['ipv4']['ignore-auto-routes'])
        self.assertTrue(settings['ipv4']['ignore-auto-dns'])
        self.assertEqual(settings['ipv6']['method'], 'disabled')
        methods = [c[3] for c in calls]
        deactivation = methods.index('DeactivateConnection')
        self.assertIn('GetAll', methods[deactivation + 1:])
        self.assertEqual(set(methods), {'GetNameOwner', 'GetAll', 'GetDevices', 'StartFind',
                                      'AddAndActivateConnection2', 'DeactivateConnection'})


if __name__ == '__main__':
    unittest.main()
