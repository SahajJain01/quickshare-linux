"""Offline BLE tests: no system bus, radio, network, or real devices."""
import importlib
import importlib.util
import threading
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

try:
    from gi.repository import Gio, GLib
except ImportError:
    Gio = GLib = None


UUID = "0000fe2c-0000-1000-8000-00805f9b34fb"
# v0.7 sender: V1=0, Silent=1, adjusted TX=45, require-BT=1.
SENDER_DATA = bytes.fromhex("fc128e042d" + "00" * 18 + "80")
ADAPTER = "/org/bluez/hci0"
DEVICE = ADAPTER + "/dev_00_11_22_33_44_55"


class PrivateBluez:
    """Real, AF_UNIX-only D-Bus daemon and minimal isolated BlueZ service."""
    XML = """<node>
      <interface name="org.freedesktop.DBus.ObjectManager">
        <method name="GetManagedObjects"><arg type="a{oa{sa{sv}}}" direction="out"/></method>
      </interface>
      <interface name="org.bluez.Adapter1">
        <method name="SetDiscoveryFilter"><arg type="a{sv}" direction="in"/></method>
        <method name="StartDiscovery"/><method name="StopDiscovery"/>
        <property name="Powered" type="b" access="read"/>
      </interface>
      <interface name="org.bluez.AdvertisementMonitorManager1">
        <method name="RegisterMonitor"><arg type="o" direction="in"/></method>
        <method name="UnregisterMonitor"><arg type="o" direction="in"/></method>
      </interface>
      <interface name="org.bluez.LEAdvertisingManager1">
        <method name="RegisterAdvertisement"><arg type="o" direction="in"/>
          <arg type="a{sv}" direction="in"/></method>
        <method name="UnregisterAdvertisement"><arg type="o" direction="in"/></method>
      </interface>
    </node>"""

    def __init__(self):
        self.temp = tempfile.TemporaryDirectory(prefix="qs-ble-")
        self.address = "unix:path=" + str(Path(self.temp.name) / "bus")
        self.process = None
        self.thread = None
        self.context = None
        self.connection = None
        self.ready = threading.Event()
        self.quit = threading.Event()
        self.peer_gone = threading.Event()
        self.calls = []
        self.ads = {}
        self.monitors = {}
        self.filters = {}
        self.scans = set()
        self.clients = set()
        self.errors = []
        self.fail = set()
        self.hang = set()
        self.held = []
        self.held_event = threading.Event()
        self.powered = True
        self.monitor_types = ["or_patterns"]
        self.activate = True
        self.before_start_reply = None
        self.address_patch = None

    def __enter__(self):
        self.process = subprocess.Popen(
            ["dbus-daemon", "--session", "--nofork", "--nopidfile", "--address=" + self.address],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        end = time.monotonic() + 2
        while not (Path(self.temp.name) / "bus").exists() and time.monotonic() < end:
            if self.process.poll() is not None:
                raise AssertionError("private D-Bus fixture did not start")
            time.sleep(.005)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        if not self.ready.wait(3) or self.errors:
            self.__exit__(None, None, None)
            raise AssertionError("private BlueZ fixture did not start")
        self.address_patch = mock.patch("qsdesktop.ble._system_bus_address", return_value=self.address)
        self.address_patch.start()
        return self

    def _serve(self):
        self.context = GLib.MainContext.new()
        self.context.push_thread_default()
        try:
            self.connection = Gio.DBusConnection.new_for_address_sync(
                self.address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT |
                Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
            self.connection.set_exit_on_close(False)
            self.connection.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus",
                "org.freedesktop.DBus", "RequestName", GLib.Variant("(su)", ("org.bluez", 0)),
                GLib.VariantType.new("(u)"), Gio.DBusCallFlags.NONE, 1000, None)
            node = Gio.DBusNodeInfo.new_for_xml(self.XML)
            for path, name in [("/", "org.freedesktop.DBus.ObjectManager"),
                               (ADAPTER, "org.bluez.Adapter1"),
                               (ADAPTER, "org.bluez.AdvertisementMonitorManager1"),
                               (ADAPTER, "org.bluez.LEAdvertisingManager1")]:
                register = getattr(self.connection, "register_object_with_closures2", self.connection.register_object)
                register(path, node.lookup_interface(name), self._method, None, None)
            self.connection.signal_subscribe("org.freedesktop.DBus", "org.freedesktop.DBus",
                "NameOwnerChanged", "/org/freedesktop/DBus", None, Gio.DBusSignalFlags.NONE,
                self._owner_changed, None)
            self.ready.set()
            while not self.quit.is_set():
                for _ in range(16):
                    if not self.context.iteration(False):
                        break
                self.quit.wait(.002)
        except BaseException as exc:
            self.errors.append(type(exc).__name__)
            self.ready.set()
        finally:
            if self.connection is not None and not self.connection.is_closed():
                self.connection.close_sync(None)
            self.context.pop_thread_default()

    def _owner_changed(self, connection, sender, path, interface, signal, params, data):
        name, old, new = params.unpack()
        if old and not new and name in self.clients:
            self.scans.discard(name)
            self.filters.pop(name, None)
            self.ads = {key: value for key, value in self.ads.items() if key[0] != name}
            self.monitors = {key: value for key, value in self.monitors.items() if key[0] != name}
            self.peer_gone.set()

    def snapshot(self):
        return {ADAPTER: {"org.bluez.Adapter1": {"Powered": GLib.Variant("b", self.powered)},
                          "org.bluez.AdvertisementMonitorManager1": {
                              "SupportedMonitorTypes": GLib.Variant("as", self.monitor_types)},
                          "org.bluez.LEAdvertisingManager1": {}},
                DEVICE: {"org.bluez.Device1": {
                    "Name": GLib.Variant("s", "private-fixture-device"),
                    "ServiceData": GLib.Variant("a{sv}", {UUID: GLib.Variant("ay", SENDER_DATA)})}}}

    def _method(self, connection, sender, path, interface, method, parameters, invocation):
        self.calls.append((sender, interface, method, parameters.unpack()))
        self.clients.add(sender)
        if method in self.hang:
            # Synthetic ambiguity: BlueZ may have accepted work before the
            # caller's cancelled/timed-out reply. Disconnect must release it.
            if method == "StartDiscovery":
                self.scans.add(sender)
            elif method == "RegisterAdvertisement":
                self.ads[(sender, parameters.unpack()[0])] = {}
            elif method == "RegisterMonitor":
                self.monitors[(sender, parameters.unpack()[0])] = {}
            self.held.append(invocation)
            self.held_event.set()
            return
        if method in self.fail:
            invocation.return_dbus_error("org.bluez.Error.Failed", "private-dbus-detail")
            return
        args = parameters.unpack()
        if method == "GetManagedObjects":
            invocation.return_value(GLib.Variant("(a{oa{sa{sv}}})", (self.snapshot(),)))
        elif method == "SetDiscoveryFilter":
            self.filters[sender] = args[0]
            invocation.return_value(GLib.Variant("()", ()))
        elif method == "StartDiscovery":
            self.scans.add(sender)
            if self.before_start_reply:
                self.before_start_reply()
            invocation.return_value(GLib.Variant("()", ()))
        elif method == "StopDiscovery":
            self.scans.discard(sender)
            invocation.return_value(GLib.Variant("()", ()))
        elif method == "RegisterMonitor":
            root = args[0]
            def monitors_done(conn, result, unused):
                try:
                    objects = conn.call_finish(result).unpack()[0]
                    self.monitors[(sender, root)] = objects
                    if not self.activate:
                        invocation.return_value(GLib.Variant("()", ()))
                        return
                    monitor_path = next(iter(objects))
                    def activated(conn, result, unused):
                        try:
                            conn.call_finish(result)
                            invocation.return_value(GLib.Variant("()", ()))
                        except BaseException:
                            invocation.return_dbus_error("org.bluez.Error.Failed", "fixture activation failed")
                    conn.call(sender, monitor_path, "org.bluez.AdvertisementMonitor1", "Activate",
                        None, GLib.VariantType.new("()"), Gio.DBusCallFlags.NO_AUTO_START, 1000,
                        None, activated, None)
                except BaseException:
                    invocation.return_dbus_error("org.bluez.Error.Failed", "fixture monitor read failed")
            connection.call(sender, root, "org.freedesktop.DBus.ObjectManager", "GetManagedObjects",
                None, GLib.VariantType.new("(a{oa{sa{sv}}})"), Gio.DBusCallFlags.NO_AUTO_START, 1000,
                None, monitors_done, None)
        elif method == "UnregisterMonitor":
            self.monitors.pop((sender, args[0]), None)
            invocation.return_value(GLib.Variant("()", ()))
        elif method == "RegisterAdvertisement":
            ad_path, options = args
            def properties_done(conn, result, unused):
                try:
                    props = conn.call_finish(result).unpack()[0]
                    self.ads[(sender, ad_path)] = props
                    invocation.return_value(GLib.Variant("()", ()))
                except BaseException:
                    invocation.return_dbus_error("org.bluez.Error.Failed", "fixture property read failed")
            connection.call(sender, ad_path, "org.freedesktop.DBus.Properties", "GetAll",
                GLib.Variant("(s)", ("org.bluez.LEAdvertisement1",)),
                GLib.VariantType.new("(a{sv})"), Gio.DBusCallFlags.NO_AUTO_START, 1000,
                None, properties_done, None)
        elif method == "UnregisterAdvertisement":
            self.ads.pop((sender, args[0]), None)
            invocation.return_value(GLib.Variant("()", ()))
        else:
            invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", "fixture method missing")

    def changed(self, changed, *, path=DEVICE, interface="org.bluez.Device1", connection=None):
        (connection or self.connection).emit_signal(None, path, "org.freedesktop.DBus.Properties",
            "PropertiesChanged", GLib.Variant("(sa{sv}as)", (interface, changed, [])))

    def peer(self):
        peer = Gio.DBusConnection.new_for_address_sync(self.address,
            Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
            None, None)
        peer.set_exit_on_close(False)
        return peer

    def monitor_event(self, member, *, path=DEVICE, connection=None):
        for (sender, root), objects in list(self.monitors.items()):
            for monitor_path in objects:
                (connection or self.connection).call(sender, monitor_path,
                    "org.bluez.AdvertisementMonitor1", member, GLib.Variant("(o)", (path,)),
                    GLib.VariantType.new("()"), Gio.DBusCallFlags.NO_AUTO_START, 1000,
                    None, None, None)

    def beacon(self, payload=SENDER_DATA, *, path=DEVICE, connection=None):
        self.changed({"ServiceData": GLib.Variant("a{sv}", {UUID: GLib.Variant("ay", payload)})},
                     path=path, connection=connection)
        self.monitor_event("DeviceFound", path=path, connection=connection)

    def __exit__(self, *_):
        self.quit.set()
        if self.thread is not None:
            self.thread.join(3)
        if self.process is not None:
            self.process.terminate()
            self.process.wait(3)
        self.temp.cleanup()
        if self.address_patch is not None:
            self.address_patch.stop()


class BLEWorker:
    def __init__(self, address, mode, *, notify=None, timeout=3):
        self.stop = threading.Event()
        self.ready = threading.Event()
        self.detected = threading.Event()
        self.events = []
        self.errors = []
        self.mode = mode
        self.timeout = timeout
        self.address = address
        self.notify = notify
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        ble = importlib.import_module("qsdesktop.ble")
        def notice(event):
            self.events.append(event)
            if event == "ready":
                self.ready.set()
            if event == "detected":
                self.detected.set()
            if self.notify:
                self.notify(event)
        try:
            if ble._system_bus_address() != self.address or not self.address.startswith("unix:path="):
                raise AssertionError("fixture refused a non-private bus address")
            ble.run_ble(self.mode, self.stop, notice, timeout=self.timeout)
        except BaseException as exc:
            self.errors.append(exc)

    def start(self, case):
        self.thread.start()
        case.addCleanup(self.finish)
        return self

    def finish(self):
        self.stop.set()
        self.thread.join(6)
        if self.thread.is_alive():
            raise AssertionError("BLE worker outlived its bound")


@unittest.skipUnless(Gio is not None and shutil.which("dbus-daemon"), "Gio/private D-Bus unavailable")
class BLEPrivateBusTests(unittest.TestCase):
    def test_stock_bluez_no_monitor_requires_new_fastinit_data(self):
        with PrivateBluez() as bus:
            original = bus.snapshot
            def stock():
                objects = original()
                del objects[ADAPTER]['org.bluez.AdvertisementMonitorManager1']
                return objects
            bus.snapshot = stock
            worker = BLEWorker(bus.address, 'scan').start(self)
            try:
                self.assertTrue(worker.ready.wait(1), 'stock BlueZ scan not started')
                self.assertFalse(bus.monitors)
                self.assertEqual(len(bus.scans), 1)
                bus.beacon()
                bus.changed({'RSSI': GLib.Variant('n', -35)})
                bus.changed({'ServiceData': GLib.Variant('a{sv}', {
                    UUID: GLib.Variant('ay', SENDER_DATA),
                    'other': GLib.Variant('ay', b'other')})})
                bus.beacon(b'bad')
                bus.beacon()
                self.assertFalse(worker.detected.wait(.12))
                bus.beacon(SENDER_DATA[:-1] + bytes([SENDER_DATA[-1] ^ 1]))
                self.assertTrue(worker.detected.wait(1))
            finally:
                worker.finish()
            self.assertEqual(worker.events, ['ready', 'detected', 'stopped'])
            self.assertFalse(bus.scans or bus.monitors or worker.errors)

    def test_service_data_signal_alone_cannot_reuse_a_cached_fastinit_entry(self):
        with PrivateBluez() as bus:
            worker = BLEWorker(bus.address, "scan").start(self)
            try:
                self.assertTrue(worker.ready.wait(2))
                # BlueZ ServiceData is a dictionary: an unrelated fresh update
                # may carry a cached FE2C entry. Require a live pattern match too.
                bus.changed({"ServiceData": GLib.Variant("a{sv}", {
                    UUID: GLib.Variant("ay", SENDER_DATA),
                    "0000180f-0000-1000-8000-00805f9b34fb": GLib.Variant("ay", b"\x01"),
                })})
                self.assertFalse(worker.detected.wait(.1), "unmatched cached entry was detected")
                bus.beacon()
                self.assertTrue(worker.detected.wait(1))
                objects = next(iter(bus.monitors.values()))
                props = next(iter(objects.values()))["org.bluez.AdvertisementMonitor1"]
                self.assertEqual(props["Type"], "or_patterns")
                self.assertEqual({(offset, ad_type, bytes(content))
                                  for offset, ad_type, content in props["Patterns"]},
                    {(0, 0x16, bytes.fromhex("2cfefc128e") + bytes([metadata]))
                     for metadata in range(8)})
            finally:
                worker.finish()
            self.assertEqual(worker.errors, [])
            self.assertEqual(bus.monitors, {})

    def test_receiver_uses_fresh_service_data_not_cached_or_rssi_updates(self):
        with PrivateBluez() as bus:
            bus.before_start_reply = bus.beacon
            worker = BLEWorker(bus.address, "scan").start(self)
            try:
                self.assertTrue(worker.ready.wait(2), "scanning did not become ready")
                self.assertEqual(len(bus.scans), 1)
                discovery = next(iter(bus.filters.values()))
                # Service Data (0x16) is not a UUID list (0x02/0x03).
                self.assertFalse(discovery.get('UUIDs'), 'Service Data-only FastInit would be filtered out')
                self.assertEqual(discovery, {"Transport": "le", "DuplicateData": True})
                self.assertFalse(worker.detected.wait(.08), "cached/startup data counted as fresh")
                bus.changed({"RSSI": GLib.Variant("n", -30)})
                self.assertFalse(worker.detected.wait(.08), "RSSI consulted cached ServiceData")
                bus.beacon()
                self.assertTrue(worker.detected.wait(1), "fresh FastInit was not detected")
                bus.beacon()
                self.assertFalse(worker.stop.wait(.05))
                self.assertEqual(worker.events, ["ready", "detected"])
            finally:
                worker.finish()
            self.assertEqual(worker.errors, [])
            self.assertEqual(worker.events, ["ready", "detected", "stopped"])
            self.assertTrue(bus.peer_gone.wait(1))
            self.assertEqual(bus.scans, set())
            self.assertEqual(bus.filters, {})
            self.assertEqual([entry[2] for entry in bus.calls],
                ["GetManagedObjects", "RegisterMonitor", "SetDiscoveryFilter", "StartDiscovery",
                 "StopDiscovery", "UnregisterMonitor"])

    def test_adapter_power_loss_fails_promptly_without_turning_it_back_on(self):
        with PrivateBluez() as bus:
            worker = BLEWorker(bus.address, "scan").start(self)
            try:
                self.assertTrue(worker.ready.wait(2))
                bus.powered = False
                bus.changed({"Powered": GLib.Variant("b", False)}, path=ADAPTER,
                            interface="org.bluez.Adapter1")
                worker.thread.join(.5)
                self.assertFalse(worker.thread.is_alive(), "powered-off adapter remained ready")
                self.assertEqual(len(worker.errors), 1)
                self.assertFalse(bus.powered)
                self.assertNotIn("Set", [call[2] for call in bus.calls])
            finally:
                worker.finish()
            self.assertTrue(bus.peer_gone.wait(1))
            self.assertEqual(bus.monitors, {})

    def test_bluez_owner_loss_fails_promptly_without_using_a_replacement(self):
        with PrivateBluez() as bus:
            worker = BLEWorker(bus.address, "scan").start(self)
            try:
                self.assertTrue(worker.ready.wait(2))
                bus.connection.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus",
                    "org.freedesktop.DBus", "ReleaseName", GLib.Variant("(s)", ("org.bluez",)),
                    GLib.VariantType.new("(u)"), Gio.DBusCallFlags.NONE, 1000, None)
                worker.thread.join(.5)
                self.assertFalse(worker.thread.is_alive(), "lost BlueZ owner remained ready")
                self.assertEqual(len(worker.errors), 1)
                self.assertEqual(str(worker.errors[0]), "Bluetooth operation failed.")
            finally:
                worker.finish()
            self.assertTrue(bus.peer_gone.wait(1))
            self.assertEqual(bus.scans, set())

    def test_two_sessions_do_not_borrow_or_stop_each_others_discovery(self):
        with PrivateBluez() as bus:
            first = BLEWorker(bus.address, "scan").start(self)
            second = None
            try:
                self.assertTrue(first.ready.wait(2))
                second = BLEWorker(bus.address, "scan").start(self)
                self.assertTrue(second.ready.wait(2))
                self.assertEqual(len(bus.scans), 2)
                self.assertEqual(len(bus.monitors), 2)
                self.assertEqual(len({root for sender, root in bus.monitors}), 2)
                first.finish()
                self.assertEqual(first.events, ["ready", "stopped"])
                self.assertEqual(len(bus.scans), 1)
                self.assertEqual(len(bus.monitors), 1)
                bus.beacon()
                self.assertTrue(second.detected.wait(1))
                self.assertEqual(first.events, ["ready", "stopped"])
            finally:
                first.finish()
                if second is not None:
                    second.finish()
            self.assertEqual(first.errors, [])
            self.assertEqual(second.errors, [])
            self.assertEqual(bus.scans, set())
            self.assertEqual(bus.monitors, {})

    def test_malformed_other_adapter_and_spoofed_events_are_ignored(self):
        with PrivateBluez() as bus:
            worker = BLEWorker(bus.address, "scan").start(self)
            foreign = bus.peer()
            try:
                self.assertTrue(worker.ready.wait(2))
                bus.beacon(connection=foreign)
                bus.beacon(path="/org/bluez/hci1/dev_00_11_22_33_44_55")
                for value in (b"", SENDER_DATA[:-1], SENDER_DATA + b"\0",
                              b"\x00" + SENDER_DATA[1:],
                              SENDER_DATA[:3] + b"\x20" + SENDER_DATA[4:],
                              SENDER_DATA[:3] + b"\x08" + SENDER_DATA[4:]):
                    bus.beacon(value)
                bus.changed({"ServiceData": GLib.Variant("s", "private-invalid-data")})
                self.assertFalse(worker.detected.wait(.1))
                # V1 Notify with both capability bits also identifies FastInit.
                bus.beacon(SENDER_DATA[:3] + b"\x03" + SENDER_DATA[4:])
                self.assertTrue(worker.detected.wait(1))
            finally:
                foreign.close_sync(None)
                worker.finish()
            self.assertEqual(worker.events, ["ready", "detected", "stopped"])
            self.assertEqual(worker.errors, [])

    def test_pattern_only_and_expired_data_cannot_consult_the_cached_snapshot(self):
        with PrivateBluez() as bus:
            worker = BLEWorker(bus.address, "scan").start(self)
            try:
                self.assertTrue(worker.ready.wait(2))
                bus.monitor_event("DeviceFound")
                self.assertFalse(worker.detected.wait(.08), "monitor consulted cached device data")
                bus.monitor_event("DeviceLost")
                bus.changed({"ServiceData": GLib.Variant("a{sv}", {UUID: GLib.Variant("ay", SENDER_DATA)})})
                self.assertFalse(worker.detected.wait(.6))
                bus.monitor_event("DeviceFound")
                self.assertFalse(worker.detected.wait(.08), "expired data correlated with a later match")
                bus.beacon()
                self.assertTrue(worker.detected.wait(1))
            finally:
                worker.finish()
            self.assertEqual(worker.errors, [])

    def test_failed_starts_are_private_and_release_every_attempted_resource(self):
        for method, mode in [("RegisterAdvertisement", "advertise"), ("RegisterMonitor", "scan"),
                             ("SetDiscoveryFilter", "scan"), ("StartDiscovery", "scan")]:
            with self.subTest(method=method), PrivateBluez() as bus:
                bus.fail.add(method)
                worker = BLEWorker(bus.address, mode).start(self)
                worker.thread.join(2)
                worker.finish()
                self.assertFalse(worker.ready.is_set())
                self.assertEqual(len(worker.errors), 1)
                self.assertEqual(str(worker.errors[0]), "Bluetooth operation failed.")
                self.assertIsNone(worker.errors[0].__context__)
                self.assertIsNone(worker.errors[0].__cause__)
                self.assertTrue(bus.peer_gone.wait(1))
                self.assertEqual(bus.ads, {})
                self.assertEqual(bus.scans, set())
                self.assertEqual(bus.monitors, {})
                if method == "StartDiscovery":
                    self.assertIn("StopDiscovery", [item[2] for item in bus.calls])
                    self.assertIn("UnregisterMonitor", [item[2] for item in bus.calls])

    def test_cancellation_of_accepted_but_unanswered_start_is_clean(self):
        for method, mode in [("RegisterAdvertisement", "advertise"), ("RegisterMonitor", "scan"),
                             ("StartDiscovery", "scan")]:
            with self.subTest(method=method), PrivateBluez() as bus:
                bus.hang.add(method)
                worker = BLEWorker(bus.address, mode).start(self)
                try:
                    self.assertTrue(bus.held_event.wait(1), "start never reached its ambiguous boundary")
                    self.assertTrue(bus.ads or bus.monitors or bus.scans, "fixture accepted no resource")
                finally:
                    worker.finish()
                self.assertEqual(worker.events, ["stopped"])
                self.assertEqual(worker.errors, [])
                self.assertTrue(bus.peer_gone.wait(1))
                self.assertEqual(bus.ads, {})
                self.assertEqual(bus.monitors, {})
                self.assertEqual(bus.scans, set())

    def test_unanswered_registration_is_bounded_by_the_whole_session_deadline(self):
        with PrivateBluez() as bus:
            bus.hang.add("RegisterAdvertisement")
            started = time.monotonic()
            worker = BLEWorker(bus.address, "advertise", timeout=1).start(self)
            self.assertTrue(bus.held_event.wait(1))
            worker.thread.join(2)
            worker.finish()
            self.assertLess(time.monotonic() - started, 2)
            self.assertFalse(worker.ready.is_set())
            self.assertEqual(len(worker.errors), 1)
            self.assertEqual(str(worker.errors[0]), "Bluetooth operation failed.")
            self.assertTrue(bus.peer_gone.wait(1))
            self.assertEqual(bus.ads, {})

    def test_each_dbus_call_has_a_shorter_cap_than_a_long_session(self):
        with PrivateBluez() as bus:
            bus.hang.add("GetManagedObjects")
            started = time.monotonic()
            worker = BLEWorker(bus.address, "scan", timeout=5).start(self)
            self.assertTrue(bus.held_event.wait(1))
            worker.thread.join(3)
            worker.finish()
            self.assertLess(time.monotonic() - started, 3)
            self.assertEqual(len(worker.errors), 1)
            self.assertTrue(bus.peer_gone.wait(1))
            self.assertEqual([call[2] for call in bus.calls], ["GetManagedObjects"])

    def test_idle_advertise_and_scan_expire_normally_and_clean_up(self):
        for mode in ("advertise", "scan"):
            with self.subTest(mode=mode), PrivateBluez() as bus:
                worker = BLEWorker(bus.address, mode, timeout=1).start(self)
                self.assertTrue(worker.ready.wait(1))
                worker.thread.join(2)
                worker.finish()
                self.assertEqual(worker.events, ["ready", "stopped"])
                self.assertEqual(worker.errors, [])
                self.assertTrue(bus.peer_gone.wait(1))
                self.assertEqual(bus.ads, {})
                self.assertEqual(bus.monitors, {})
                self.assertEqual(bus.scans, set())

    def test_cleanup_failures_attempt_all_unregistrations_and_do_not_claim_stopped(self):
        for mode, failures in [("advertise", {"UnregisterAdvertisement"}),
                               ("scan", {"StopDiscovery", "UnregisterMonitor"})]:
            with self.subTest(mode=mode), PrivateBluez() as bus:
                worker = BLEWorker(bus.address, mode).start(self)
                self.assertTrue(worker.ready.wait(2))
                bus.fail.update(failures)
                worker.finish()
                self.assertEqual(worker.events, ["ready"])
                self.assertEqual(len(worker.errors), 1)
                self.assertEqual(str(worker.errors[0]), "Bluetooth operation failed.")
                self.assertTrue(failures <= {call[2] for call in bus.calls})
                self.assertTrue(bus.peer_gone.wait(1))
                self.assertEqual(bus.ads, {})
                self.assertEqual(bus.monitors, {})
                self.assertEqual(bus.scans, set())

    def test_notify_exception_cannot_skip_cleanup_or_leak_its_text(self):
        for stage in ("ready", "detected", "stopped"):
            with self.subTest(stage=stage), PrivateBluez() as bus:
                def notify(event):
                    if event == stage:
                        raise RuntimeError("private-callback-detail")
                worker = BLEWorker(bus.address, "scan", notify=notify).start(self)
                self.assertTrue(worker.ready.wait(2))
                if stage == "detected":
                    bus.beacon()
                    self.assertTrue(worker.detected.wait(1))
                if stage == "stopped":
                    worker.stop.set()
                worker.thread.join(2)
                worker.finish()
                self.assertEqual(len(worker.errors), 1)
                self.assertEqual(str(worker.errors[0]), "Bluetooth operation failed.")
                self.assertIsNone(worker.errors[0].__context__)
                self.assertTrue(bus.peer_gone.wait(1))
                self.assertEqual(bus.scans, set())
                self.assertEqual(bus.monitors, {})

    def test_unpowered_or_unsupported_adapters_are_never_modified(self):
        for powered, monitor_types in [(False, ["or_patterns"]), (True, [])]:
            with self.subTest(powered=powered), PrivateBluez() as bus:
                bus.powered = powered
                bus.monitor_types = monitor_types
                worker = BLEWorker(bus.address, "scan").start(self)
                worker.thread.join(2)
                worker.finish()
                self.assertFalse(worker.ready.is_set())
                self.assertEqual(len(worker.errors), 1)
                self.assertEqual([call[2] for call in bus.calls], ["GetManagedObjects"])
                self.assertTrue(bus.peer_gone.wait(1))

    def test_stalled_authentication_can_be_cancelled_without_a_shared_connection(self):
        with tempfile.TemporaryDirectory(prefix="qs-ble-auth-") as temp:
            path = str(Path(temp) / "bus")
            address = "unix:path=" + path
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(path)
                listener.listen(1)
                listener.settimeout(2)
                with mock.patch("qsdesktop.ble._system_bus_address", return_value=address):
                    worker = BLEWorker(address, "scan").start(self)
                    accepted = None
                    try:
                        accepted, unused = listener.accept()
                        accepted.settimeout(1)
                        self.assertTrue(bool(accepted.recv(256)), "Gio did not begin private authentication")
                    finally:
                        worker.finish()
                        if accepted is not None:
                            accepted.close()
                self.assertEqual(worker.events, ["stopped"])
                self.assertEqual(worker.errors, [])

    def test_unactivated_monitor_never_becomes_ready_and_is_unregistered(self):
        with PrivateBluez() as bus:
            bus.activate = False
            worker = BLEWorker(bus.address, "scan", timeout=1).start(self)
            worker.thread.join(2)
            worker.finish()
            self.assertFalse(worker.ready.is_set())
            self.assertEqual(len(worker.errors), 1)
            self.assertTrue(bus.peer_gone.wait(1))
            self.assertEqual(bus.monitors, {})
            self.assertEqual([entry[2] for entry in bus.calls],
                             ["GetManagedObjects", "RegisterMonitor", "UnregisterMonitor"])

    def test_unanswered_cleanup_calls_share_one_cleanup_deadline(self):
        with PrivateBluez() as bus:
            worker = BLEWorker(bus.address, "scan").start(self)
            self.assertTrue(worker.ready.wait(2))
            bus.hang.update({"StopDiscovery", "UnregisterMonitor"})
            started = time.monotonic()
            worker.finish()
            self.assertLess(time.monotonic() - started, 3.5)
            self.assertEqual(worker.events, ["ready"])
            self.assertEqual(len(worker.errors), 1)
            self.assertTrue({"StopDiscovery", "UnregisterMonitor"} <= {call[2] for call in bus.calls})
            self.assertTrue(bus.peer_gone.wait(1))
            self.assertEqual(bus.scans, set())
            self.assertEqual(bus.monitors, {})

    def test_daemon_release_is_not_misreported_as_successful_running(self):
        for mode in ("advertise", "scan"):
            with self.subTest(mode=mode), PrivateBluez() as bus:
                worker = BLEWorker(bus.address, mode).start(self)
                self.assertTrue(worker.ready.wait(2))
                if mode == "advertise":
                    (sender, path), unused = next(iter(bus.ads.items()))
                    bus.ads.clear()
                    interface = "org.bluez.LEAdvertisement1"
                else:
                    (sender, root), objects = next(iter(bus.monitors.items()))
                    path = next(iter(objects))
                    bus.monitors.clear()
                    interface = "org.bluez.AdvertisementMonitor1"
                bus.connection.call_sync(sender, path, interface, "Release", None,
                    GLib.VariantType.new("()"), Gio.DBusCallFlags.NO_AUTO_START, 1000, None)
                worker.thread.join(.5)
                self.assertFalse(worker.thread.is_alive())
                worker.finish()
                self.assertEqual(len(worker.errors), 1)
                self.assertEqual(str(worker.errors[0]), "Bluetooth operation failed.")
                self.assertTrue(bus.peer_gone.wait(1))
                self.assertEqual(bus.ads, {})
                self.assertEqual(bus.scans, set())
                self.assertEqual(bus.monitors, {})

    def test_cancellation_from_ready_does_not_admit_queued_detection(self):
        with PrivateBluez() as bus:
            worker = BLEWorker(bus.address, "scan")
            def notify(event):
                if event == "ready":
                    worker.stop.set()
                    bus.beacon()
            worker.notify = notify
            worker.start(self)
            worker.thread.join(2)
            worker.finish()
            self.assertEqual(worker.events, ["ready", "stopped"])
            self.assertEqual(worker.errors, [])
            self.assertTrue(bus.peer_gone.wait(1))
            self.assertEqual(bus.monitors, {})

    def test_local_unexport_failure_still_disconnects_and_never_claims_stopped(self):
        connections = []
        original = Gio.DBusConnection.unregister_object
        def broken(connection, identifier):
            connections.append(connection)
            original(connection, identifier)
            raise RuntimeError("private-unexport-detail")
        with PrivateBluez() as bus:
            worker = BLEWorker(bus.address, "advertise").start(self)
            try:
                self.assertTrue(worker.ready.wait(2))
                with mock.patch.object(Gio.DBusConnection, "unregister_object", new=broken):
                    worker.finish()
                self.assertTrue(connections, "unexport fault was not injected")
                self.assertTrue(bus.peer_gone.wait(.3), "unexport exception leaked the dedicated owner")
                self.assertEqual(worker.events, ["ready"])
                self.assertEqual(len(worker.errors), 1)
                self.assertEqual(str(worker.errors[0]), "Bluetooth operation failed.")
            finally:
                worker.finish()
                for connection in connections:
                    if not connection.is_closed():
                        connection.close_sync(None)

    def test_sender_registers_real_silent_fastinit_and_cleans_its_connection(self):
        with PrivateBluez() as bus:
            worker = BLEWorker(bus.address, "advertise").start(self)
            try:
                self.assertTrue(worker.ready.wait(2), "advertising did not become ready")
                self.assertEqual(len(bus.ads), 1)
                props = next(iter(bus.ads.values()))
                self.assertEqual(props["Type"], "broadcast")
                self.assertEqual(bytes(props["ServiceData"][UUID]), SENDER_DATA)
                self.assertEqual(len(SENDER_DATA), 24)
                self.assertGreaterEqual(props["Timeout"], 1)
                self.assertLessEqual(props["Timeout"], 3)
                self.assertEqual(set(props), {"Type", "ServiceData", "Timeout"})
            finally:
                worker.finish()
            self.assertEqual(worker.events, ["ready", "stopped"])
            self.assertEqual(worker.errors, [])
            self.assertTrue(bus.peer_gone.wait(1), "dedicated owner did not disconnect")
            self.assertEqual(bus.ads, {})
            self.assertEqual(bus.scans, set())
            self.assertEqual([entry[2] for entry in bus.calls],
                             ["GetManagedObjects", "RegisterAdvertisement", "UnregisterAdvertisement"])


class BLEContractTests(unittest.TestCase):
    def test_module_import_and_precancelled_use_work_without_gio(self):
        code = '''import builtins, threading
original_import = builtins.__import__
def blocked(name, *args, **kwargs):
    if name == "gi" or name.startswith("gi."):
        raise ImportError("private-dependency-detail")
    return original_import(name, *args, **kwargs)
builtins.__import__ = blocked
from qsdesktop.ble import run_ble, BLEError
stop = threading.Event()
stop.set()
events = []
run_ble("scan", stop, events.append)
assert events == ["stopped"]
try:
    run_ble("advertise", threading.Event(), events.append)
except BLEError as exc:
    assert str(exc) == "Bluetooth operation failed."
    assert exc.__context__ is None
else:
    raise AssertionError("missing Gio did not fail")
'''
        result = subprocess.run([sys.executable, "-B", "-c", code],
            env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
            capture_output=True, timeout=3)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"")

    def test_pre_cancelled_worker_does_not_open_a_bus(self):
        self.assertIsNotNone(importlib.util.find_spec("qsdesktop.ble"),
                             "optional BLE worker is missing")
        ble = importlib.import_module("qsdesktop.ble")
        stop = threading.Event()
        stop.set()
        events = []
        with mock.patch.object(ble, "_system_bus_address") as address:
            ble.run_ble("advertise", stop, events.append)
        address.assert_not_called()
        self.assertEqual(events, ["stopped"])

    def test_invalid_options_are_rejected_before_bus_access(self):
        ble = importlib.import_module("qsdesktop.ble")
        for mode, timeout in [("SCAN\nprivate", 30), ("scan", 0), ("scan", -1),
                              ("scan", True), ("scan", 1.5), ("scan", 301)]:
            with self.subTest(mode_is_scan=mode == "scan", timeout_type=type(timeout).__name__):
                with mock.patch.object(ble, "_system_bus_address") as address:
                    with self.assertRaisesRegex(ValueError, "^Invalid BLE options\\.$"):
                        ble.run_ble(mode, threading.Event(), lambda _: None, timeout=timeout)
                address.assert_not_called()


if __name__ == "__main__":
    unittest.main()
