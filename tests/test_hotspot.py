"""Offline tests: an owned private D-Bus, never NetworkManager/system D-Bus."""
import contextlib
import importlib
import io
import os
from pathlib import Path
import select
import subprocess
import tempfile
import threading
import time
import traceback
import unittest
from unittest import mock

from gi.repository import Gio, GLib


NM = "org.freedesktop.NetworkManager"
ROOT = "/org/freedesktop/NetworkManager"
DEVICE = ROOT + "/Devices/1"
WIRED = ROOT + "/Devices/2"
PROFILE = ROOT + "/Settings/99"
ACTIVE = ROOT + "/ActiveConnection/99"
IP4 = ROOT + "/IP4Config/99"
PROPERTIES = "org.freedesktop.DBus.Properties"


def variant(signature, value):
    return GLib.Variant(signature, value)


class PrivateNM:
    """A real private bus with a small, deliberately non-system NM service."""

    def __enter__(self):
        self.temp = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        self.daemon = subprocess.Popen(
            ["dbus-daemon", "--session", "--nofork", "--print-address=1",
             "--address=unix:tmpdir=" + self.temp.name],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        if not select.select([self.daemon.stdout], [], [], 3)[0]:
            self.__exit__(None, None, None)
            raise AssertionError("Private test bus did not start")
        self.bus_address = self.daemon.stdout.readline().strip()
        self.calls = []
        self.settings = None
        self.options = None
        self.live = False
        self.present = False
        self.busy = False
        self.capabilities = 0x40 | 0x20 | 0x8  # AP, RSN, CCMP
        self.device_type = 2
        self.managed = True
        self.radio = True
        self.activated = True
        self.dropped = False
        self.unsaved = True
        self.flags = 1 | 4  # UNSAVED | VOLATILE
        self.fail_add = False
        self.fail_cleanup = False
        self.reply_key_error = False
        self.address = "192.168.247.1"
        self.wifi_mode = 3
        self.omit_forwarding = False
        self.lost_add_reply = False
        self.before_add = None
        self.hold_method = None
        self.held = threading.Event()
        self.pending = []
        self.wired_address = "10.23.1.5"
        self.busy_on_recheck = False
        self.device_reads = 0
        self.checkpoint = None
        self.checkpoint_options = None
        self.checkpoint_supported = True
        self.rollback_ok = True
        self.deactivate_delay = 0
        self.original_version = 1
        self.foreign_active = False
        self.readback_ssid = None
        self.readback_uuid = None
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._serve, name="private-NM")
        self.thread.start()
        if not self.ready.wait(3):
            self.__exit__(None, None, None)
            raise AssertionError("Private test service did not start")
        return self

    def connect(self, cancellable):
        return Gio.DBusConnection.new_for_address_sync(
            self.bus_address,
            Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
            | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
            None, cancellable,
        )

    def _serve(self):
        self.context = GLib.MainContext.new()
        self.context.push_thread_default()
        try:
            self.bus = self.connect(None)
            self.bus.set_exit_on_close(False)
            self.bus.call_sync(
                "org.freedesktop.DBus", "/org/freedesktop/DBus",
                "org.freedesktop.DBus", "RequestName", variant("(su)", (NM, 0)),
                None, Gio.DBusCallFlags.NONE, 1000, None,
            )
            xml = '''<node>
              <interface name="org.freedesktop.NetworkManager">
                <method name="GetDeviceByIpIface"><arg type="s" direction="in"/><arg type="o" direction="out"/></method>
                <method name="GetDevices"><arg type="ao" direction="out"/></method>
                <method name="AddAndActivateConnection2"><arg type="a{sa{sv}}" direction="in"/><arg type="o" direction="in"/><arg type="o" direction="in"/><arg type="a{sv}" direction="in"/><arg type="o" direction="out"/><arg type="o" direction="out"/><arg type="a{sv}" direction="out"/></method>
                <method name="DeactivateConnection"><arg type="o" direction="in"/></method>
                <method name="CheckpointCreate"><arg type="ao" direction="in"/><arg type="u" direction="in"/><arg type="u" direction="in"/><arg type="o" direction="out"/></method>
                <method name="CheckpointRollback"><arg type="o" direction="in"/><arg type="a{su}" direction="out"/></method>
                <method name="CheckpointDestroy"><arg type="o" direction="in"/></method>
              </interface>
              <interface name="org.freedesktop.DBus.Properties">
                <method name="GetAll"><arg type="s" direction="in"/><arg type="a{sv}" direction="out"/></method>
              </interface>
              <interface name="org.freedesktop.NetworkManager.Settings.Connection">
                <method name="GetSettings"><arg type="a{sa{sv}}" direction="out"/></method>
                <method name="Delete"/>
              </interface>
              <interface name="org.freedesktop.NetworkManager.Settings">
                <method name="ListConnections"><arg type="ao" direction="out"/></method>
                <method name="GetConnectionByUuid"><arg type="s" direction="in"/><arg type="o" direction="out"/></method>
              </interface>
            </node>'''
            self.info = Gio.DBusNodeInfo.new_for_xml(xml)
            for path in (ROOT, DEVICE, WIRED, ACTIVE, IP4, PROFILE, ROOT + "/Settings", ROOT + "/ActiveConnection/2", ROOT + "/IP4Config/2", ROOT + "/ActiveConnection/1", ROOT + "/Settings/1"):
                for interface in self.info.interfaces:
                    self.bus.register_object(path, interface, self._method, None, None)
            self.loop = GLib.MainLoop.new(self.context, False)
            source = GLib.idle_source_new()
            source.set_callback(lambda *unused: self.ready.set() or False)
            source.attach(self.context)
            self.loop.run()
            self.bus.close_sync(None)
        finally:
            self.context.pop_thread_default()

    def _props(self, path, interface):
        if path == ROOT:
            return {"WirelessEnabled": variant("b", self.radio),
                    "WirelessHardwareEnabled": variant("b", self.radio),
                    "Checkpoints": variant("ao", [self.checkpoint] if self.checkpoint else []),
                    "ActiveConnections": variant("ao", [ROOT + "/ActiveConnection/2"] + ([ACTIVE] if self.live else ([ROOT + "/ActiveConnection/1"] if self.busy else [])))}
        if path in (DEVICE, WIRED):
            wireless = path == DEVICE
            if interface == NM + ".Device.Wireless":
                return {"WirelessCapabilities": variant("u", self.capabilities),
                        "Mode": variant("u", self.wifi_mode if self.live else 2)}
            if wireless:
                self.device_reads += 1
                if self.busy_on_recheck and self.device_reads >= 2 and not self.live:
                    self.busy = True
            return {"Interface": variant("s", "wlo1" if wireless else "enp4s0"),
                    "IpInterface": variant("s", "wlo1" if wireless else "enp4s0"),
                    "DeviceType": variant("u", self.device_type if wireless else 1),
                    "Managed": variant("b", self.managed),
                    "State": variant("u", (100 if self.live else (100 if self.busy else 30)) if wireless else 100),
                    "ActiveConnection": variant("o", ((ROOT + "/ActiveConnection/2") if self.foreign_active else (ACTIVE if self.live else (ROOT + "/ActiveConnection/1" if self.busy else "/"))) if wireless else ROOT + "/ActiveConnection/2"),
                    "Ip4Config": variant("o", (IP4 if self.live else "/") if wireless else ROOT + "/IP4Config/2"),
                    "Master": variant("o", "/")}
        if path == ACTIVE:
            return {"State": variant("u", (2 if self.activated else 1) if not self.dropped else 4),
                    "Devices": variant("ao", [DEVICE]),
                    "Connection": variant("o", PROFILE),
                    "Ip4Config": variant("o", IP4),
                    "Default": variant("b", False),
                    "Default6": variant("b", False)}
        if path == ROOT + "/ActiveConnection/2":
            return {"Connection": variant("o", ROOT + "/Settings/2"), "State": variant("u", 2)}
        if path == ROOT + "/ActiveConnection/1":
            return {"Connection": variant("o", ROOT + "/Settings/1"), "State": variant("u", 2),
                    "Devices": variant("ao", [DEVICE]), "Type": variant("s", "802-11-wireless")}
        if path == ROOT + "/Settings/1":
            return {"Unsaved": variant("b", False), "Flags": variant("u", 0),
                    "VersionId": variant("t", self.original_version)}
        if path == IP4:
            return {"AddressData": variant("aa{sv}", [{"address": variant("s", self.address), "prefix": variant("u", 24)}]),
                    "RouteData": variant("aa{sv}", []),
                    "Gateway": variant("s", "")}
        if path == ROOT + "/IP4Config/2":
            return {"AddressData": variant("aa{sv}", [{"address": variant("s", self.wired_address), "prefix": variant("u", 24)}]),
                    "RouteData": variant("aa{sv}", [{"dest": variant("s", "0.0.0.0"), "prefix": variant("u", 0)}])}
        if path == PROFILE and self.present:
            return {"Unsaved": variant("b", self.unsaved), "Flags": variant("u", self.flags)}
        return {}

    def _method(self, connection, sender, path, interface, method, parameters, invocation):
        self.calls.append((path, interface, method, invocation.get_message().get_destination()))
        if method == self.hold_method:
            self.pending.append(invocation)
            self.held.set()
            return
        if method == "GetAll":
            invocation.return_value(variant("(a{sv})", (self._props(path, parameters.unpack()[0]),)))
        elif method == "GetDeviceByIpIface":
            invocation.return_value(variant("(o)", (DEVICE,)))
        elif method == "GetDevices":
            invocation.return_value(variant("(ao)", ([DEVICE, WIRED],)))
        elif method == "AddAndActivateConnection2":
            self.settings, device, specific, self.options = parameters.unpack()
            if self.before_add:
                self.before_add()
            if self.fail_add:
                # Generated secret is intentionally hostile error text, kept in memory.
                text = self.settings["802-11-wireless-security"]["psk"] if self.reply_key_error else "Denied"
                invocation.return_dbus_error(NM + ".PermissionDenied", text)
            else:
                self.live = self.present = True
                if self.lost_add_reply:
                    invocation.return_dbus_error("org.freedesktop.DBus.Error.NoReply", "Lost")
                else:
                    invocation.return_value(variant("(ooa{sv})", (PROFILE, ACTIVE, {})))
        elif method == "GetSettings":
            if self.present:
                # GetSettings excludes secrets on real NM.
                safe = {k: dict(v) for k, v in self.settings.items()}
                safe["802-11-wireless-security"].pop("psk", None)
                if self.omit_forwarding:
                    safe["ipv4"].pop("forwarding", None)
                if self.readback_ssid is not None:
                    safe["802-11-wireless"]["ssid"] = list(self.readback_ssid)
                if self.readback_uuid is not None:
                    safe["connection"]["uuid"] = self.readback_uuid
                safe = {k: {name: _wrap(value) for name, value in values.items()}
                        for k, values in safe.items()}
                invocation.return_value(variant("(a{sa{sv}})", (safe,)))
            else:
                invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownObject", "Gone")
        elif method == "DeactivateConnection":
            if self.fail_cleanup:
                invocation.return_dbus_error(NM + ".PermissionDenied", "Denied")
            else:
                if self.deactivate_delay:
                    source = GLib.timeout_source_new(int(self.deactivate_delay * 1000))
                    def finish(*unused):
                        self.live = self.present = False
                        return False
                    source.set_callback(finish)
                    source.attach(self.context)
                else:
                    self.live = self.present = False
                invocation.return_value(variant("()", ()))
        elif method == "Delete":
            if self.fail_cleanup:
                invocation.return_dbus_error(NM + ".PermissionDenied", "Denied")
            else:
                self.present = False
                invocation.return_value(variant("()", ()))
        elif method == "ListConnections":
            invocation.return_value(variant("(ao)", ([PROFILE] if self.present else [],)))
        elif method == "GetConnectionByUuid":
            if self.present and parameters.unpack()[0] == self.settings["connection"]["uuid"]:
                invocation.return_value(variant("(o)", (PROFILE,)))
            else:
                invocation.return_dbus_error(NM + ".Settings.InvalidConnection", "Not found")
        elif method == "CheckpointCreate":
            if self.checkpoint_supported:
                self.checkpoint_options = parameters.unpack()
                self.checkpoint = ROOT + "/Checkpoint/1"
                invocation.return_value(variant("(o)", (self.checkpoint,)))
            else:
                invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", "Unsupported")
        elif method == "CheckpointRollback":
            if self.rollback_ok:
                self.live = self.present = False
                self.busy = True
                self.checkpoint = None
            invocation.return_value(variant("(a{su})", ({DEVICE: 0 if self.rollback_ok else 1},)))
        elif method == "CheckpointDestroy":
            self.checkpoint = None
            invocation.return_value(variant("()", ()))
        else:
            invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", "Unsupported")

    def __exit__(self, *unused):
        if hasattr(self, "loop"):
            self.loop.quit()
        if hasattr(self, "thread"):
            self.thread.join(3)
        if hasattr(self, "daemon"):
            self.daemon.terminate()
            self.daemon.communicate(timeout=3)
        if hasattr(self, "temp"):
            self.temp.cleanup()


def _wrap(value):
    if isinstance(value, list) and value and isinstance(value[0], dict):
        return variant("aa{sv}", [{key: _wrap(item) for key, item in row.items()} for row in value])
    return variant(_signature(value), value)


def _signature(value):
    if isinstance(value, bool):
        return "b"
    if isinstance(value, str):
        return "s"
    if isinstance(value, bytes):
        return "ay"
    if isinstance(value, int):
        return "i"
    if isinstance(value, list):
        if value and isinstance(value[0], dict):
            return "aa{sv}"
        if value and isinstance(value[0], int):
            return "ay"
        return "as"
    raise AssertionError("Unexpected test setting type")


class HotspotTests(unittest.TestCase):
    def module(self):
        try:
            return importlib.import_module("qsdesktop.hotspot")
        except ImportError:
            self.fail("The local-only hotspot transport has not been implemented")

    @contextlib.contextmanager
    def worker(self, service, ready, *, timeout=3, isolation=True, replace=False):
        hotspot = self.module()
        entry = getattr(hotspot, "run_hotspot_replacing", None) if replace else hotspot.run_hotspot
        self.assertTrue(callable(entry), "Explicit reversible replacement mode is missing")
        stop = threading.Event()
        result = []
        def run():
            try:
                result.append(entry("wlo1", stop, ready, timeout=timeout))
            except BaseException as error:
                result.append(error)
        with mock.patch.object(hotspot, "_connect_system_bus", side_effect=service.connect), \
             mock.patch.object(hotspot, "_isolation_safe", return_value=isolation), \
             mock.patch.object(Gio, "bus_get_sync", side_effect=AssertionError("System bus forbidden")):
            thread = threading.Thread(target=run, name="hotspot-test-caller")
            thread.start()
            try:
                yield stop, thread, result
            finally:
                stop.set()
                thread.join(8)
                self.assertFalse(thread.is_alive(), "Hotspot worker did not terminate")

    def test_private_bus_volatile_rsn_hotspot_is_removed_on_stop(self):
        ready = threading.Event()
        published = []
        def on_ready(interface, ssid, password):
            published.append((interface, ssid, password))
            ready.set()
        with PrivateNM() as service:
            with self.worker(service, on_ready) as (stop, thread, result):
                self.assertTrue(ready.wait(2), "Hotspot did not become ready")
                self.assertTrue(service.live)
                self.assertTrue(service.options == {"persist": "volatile", "bind-activation": "dbus-client"})
                profile = service.settings
                self.assertTrue(profile["connection"]["autoconnect"] is False)
                self.assertTrue(profile["ipv4"]["method"] == "manual")
                self.assertTrue(profile["ipv4"]["forwarding"] == 0)
                self.assertTrue(profile["ipv4"]["never-default"] is True)
                self.assertTrue(profile["ipv6"]["method"] == "disabled")
                security = profile["802-11-wireless-security"]
                self.assertTrue(security["proto"] == ["rsn"])
                self.assertTrue(security["pairwise"] == ["ccmp"])
                self.assertTrue(security["group"] == ["ccmp"])
                self.assertTrue(security["psk-flags"] == 2)
                self.assertTrue(published[0][0] == "wlo1")
                self.assertTrue(len(published[0][2]) == 32)
                self.assertTrue(len(published[0][1].encode()) <= 32)
                stop.set()
                thread.join(3)
            self.assertTrue(result == [None], "Clean shutdown must return None")
            self.assertFalse(service.live)
            self.assertFalse(service.present)
    def test_active_wifi_is_not_displaced(self):
        with PrivateNM() as service:
            service.busy = True
            with self.worker(service, lambda *unused: self.fail("Busy interface became ready")) as (stop, thread, result):
                thread.join(1)
                self.assertFalse(thread.is_alive(), "Active Wi-Fi must be rejected before mutation")
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "busy")
            self.assertFalse(any(call[2] == "AddAndActivateConnection2" for call in service.calls))

    def test_non_ap_non_wifi_unmanaged_or_disabled_radio_is_rejected(self):
        for attribute, value in (("capabilities", 0), ("device_type", 1),
                                 ("managed", False), ("radio", False)):
            with self.subTest(rule=attribute), PrivateNM() as service:
                setattr(service, attribute, value)
                with self.worker(service, lambda *unused: None) as (stop, thread, result):
                    thread.join(1)
                    self.assertFalse(thread.is_alive(), "Unsupported hardware must be rejected before mutation")
                self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "unsupported")
                self.assertFalse(any(call[2] == "AddAndActivateConnection2" for call in service.calls))
    def test_deadline_cleans_up_while_ready_callback_is_parked(self):
        entered = threading.Event()
        release = threading.Event()
        def ready(*unused):
            entered.set()
            release.wait(4)
        with PrivateNM() as service:
            with self.worker(service, ready, timeout=.25) as (stop, thread, result):
                try:
                    self.assertTrue(entered.wait(1), "Ready callback was not reached")
                    end = time.monotonic() + 1.5
                    while service.live and time.monotonic() < end:
                        time.sleep(.01)
                    self.assertFalse(service.live, "Hotspot outlived its deadline while callback was held")
                    self.assertFalse(service.present)
                finally:
                    release.set()
                thread.join(2)
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "timeout")


    def test_ready_requires_volatile_profile_ap_mode_address_and_forwarding(self):
        cases = (("unsaved", False), ("flags", 1), ("wifi_mode", 2),
                 ("address", "192.168.200.1"), ("omit_forwarding", True))
        for attribute, value in cases:
            with self.subTest(rule=attribute), PrivateNM() as service:
                setattr(service, attribute, value)
                observed = threading.Event()
                with self.worker(service, lambda *unused: observed.set()) as (stop, thread, result):
                    thread.join(.7)
                    self.assertFalse(observed.is_set(), "Unsafe profile was advertised as usable")
                self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "isolation")
                self.assertFalse(service.live)
                self.assertFalse(service.present)

    def test_kernel_isolation_is_rechecked_after_ready(self):
        with PrivateNM() as service:
            observed = threading.Event()
            with self.worker(service, lambda *unused: observed.set()) as (stop, thread, result):
                self.assertTrue(observed.wait(1))
                with mock.patch.object(self.module(), "_isolation_safe", return_value=False):
                    thread.join(.7)
                    self.assertFalse(thread.is_alive(), "Isolation loss must stop the hotspot")
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "isolation")
            self.assertFalse(service.live)


    def test_input_rejection_and_precancel_never_open_a_bus(self):
        hotspot = self.module()
        with mock.patch.object(hotspot, "_connect_system_bus") as connect:
            stop = threading.Event()
            stop.set()
            self.assertIsNone(hotspot.run_hotspot("wlo1", stop, lambda *unused: None))
            connect.assert_not_called()
            for interface in ("", "../wlo1", "wlo1/forwarding", "wlo1\n", "x" * 16, None):
                with self.subTest(rule="interface"):
                    with self.assertRaises(hotspot.HotspotError) as caught:
                        hotspot.run_hotspot(interface, stop, lambda *unused: None)
                    self.assertTrue(caught.exception.code == "invalid")
            for timeout in (0, -1, 181, float("inf"), float("nan"), True, "180"):
                with self.subTest(rule="timeout"):
                    with self.assertRaises(hotspot.HotspotError) as caught:
                        hotspot.run_hotspot("wlo1", stop, lambda *unused: None, timeout=timeout)
                    self.assertTrue(caught.exception.code == "invalid")
            connect.assert_not_called()

    def test_calls_are_pinned_to_the_original_daemon_unique_owner(self):
        observed = threading.Event()
        with PrivateNM() as service:
            with self.worker(service, lambda *unused: observed.set()) as (stop, thread, result):
                self.assertTrue(observed.wait(1))
                stop.set()
                thread.join(2)
            self.assertTrue(result == [None])
            self.assertTrue(all(call[3].startswith(":") for call in service.calls),
                            "A daemon restart must not redirect calls to recycled object paths")


    def test_cancellation_during_startup_never_publishes_ready(self):
        with PrivateNM() as service:
            service.activated = False
            observed = threading.Event()
            with self.worker(service, lambda *unused: observed.set()) as (stop, thread, result):
                end = time.monotonic() + 1
                while not service.live and time.monotonic() < end:
                    time.sleep(.005)
                self.assertTrue(service.live, "Activation was not actually entered")
                stop.set()
                thread.join(2)
            self.assertFalse(observed.is_set())
            self.assertTrue(result == [None], "Cancellation is not an operational failure")
            self.assertFalse(service.present)

    def test_lost_activation_reply_finds_and_removes_only_own_uuid(self):
        observed = threading.Event()
        with PrivateNM() as service:
            service.lost_add_reply = True
            with self.worker(service, lambda *unused: observed.set()) as (stop, thread, result):
                thread.join(2)
                self.assertFalse(thread.is_alive())
            self.assertFalse(observed.is_set())
            self.assertTrue(service.settings is not None, "The ambiguous write must actually have happened")
            self.assertFalse(service.live, "An ambiguous activation left a live hotspot")
            self.assertFalse(service.present)
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "cleanup")

    def test_deactivation_failure_is_reported_without_claiming_off(self):
        observed = threading.Event()
        with PrivateNM() as service:
            service.fail_cleanup = True
            with self.worker(service, lambda *unused: observed.set()) as (stop, thread, result):
                self.assertTrue(observed.wait(1))
                stop.set()
                thread.join(2)
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "cleanup")
            self.assertTrue(any(call[2] == "GetAll" and call[0] == ROOT for call in service.calls),
                            "Cleanup must read back actual state")


    def test_cancel_interrupts_an_actual_pending_preflight_bus_call(self):
        with PrivateNM() as service:
            service.hold_method = "GetDeviceByIpIface"
            with self.worker(service, lambda *unused: self.fail("Cancelled session became ready")) as (stop, thread, result):
                self.assertTrue(service.held.wait(1), "Bus call was not positively held")
                stop.set()
                thread.join(1)
                self.assertFalse(thread.is_alive(), "Cancellation did not interrupt Gio")
            self.assertTrue(result == [None])
            self.assertFalse(any(call[2] == "AddAndActivateConnection2" for call in service.calls))

    def test_deadline_before_readiness_is_classified_as_timeout(self):
        with PrivateNM() as service:
            service.hold_method = "GetDeviceByIpIface"
            with self.worker(service, lambda *unused: self.fail("Expired session became ready"), timeout=.2) as (stop, thread, result):
                self.assertTrue(service.held.wait(1))
                thread.join(1)
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "timeout")
            self.assertFalse(service.present)


    def test_overlapping_existing_network_is_rejected_before_activation(self):
        with PrivateNM() as service:
            service.wired_address = "192.168.247.50"
            with self.worker(service, lambda *unused: None) as (stop, thread, result):
                thread.join(.5)
                self.assertFalse(thread.is_alive(), "Subnet conflict was not rejected")
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "conflict")
            self.assertFalse(any(call[2] == "AddAndActivateConnection2" for call in service.calls))

    def test_idle_interface_is_rechecked_immediately_before_activation(self):
        with PrivateNM() as service:
            service.busy_on_recheck = True
            with self.worker(service, lambda *unused: None) as (stop, thread, result):
                thread.join(.5)
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "busy")
            self.assertFalse(any(call[2] == "AddAndActivateConnection2" for call in service.calls))

    def test_parallel_local_workers_cannot_reserve_the_same_interface(self):
        with PrivateNM() as service:
            service.hold_method = "GetDeviceByIpIface"
            with self.worker(service, lambda *unused: None) as (stop1, thread1, result1):
                self.assertTrue(service.held.wait(1))
                with self.worker(service, lambda *unused: None) as (stop2, thread2, result2):
                    thread2.join(.5)
                    self.assertFalse(thread2.is_alive(), "A second worker entered an owned interface")
                self.assertTrue(len(result2) == 1 and getattr(result2[0], "code", None) == "busy")


    def test_explicit_replacement_is_scoped_checkpointed_and_restored(self):
        observed = threading.Event()
        with PrivateNM() as service:
            service.busy = True
            with self.worker(service, lambda *unused: observed.set(), replace=True) as (stop, thread, result):
                self.assertTrue(observed.wait(1), "Explicit replacement never became ready")
                targets, rollback_timeout, flags = service.checkpoint_options
                self.assertTrue(targets == [DEVICE])
                self.assertTrue(0 < rollback_timeout <= 190)
                self.assertTrue(flags == 0)
                self.assertTrue(service.live)
                stop.set()
                thread.join(2)
            self.assertTrue(result == [None], "Replaced Wi-Fi was not restored")
            self.assertTrue(service.busy)
            self.assertIsNone(service.checkpoint)
            self.assertTrue(any(call[2] == "CheckpointRollback" for call in service.calls))
            self.assertFalse(service.present)

    def test_replacement_without_checkpoint_support_does_not_displace_wifi(self):
        with PrivateNM() as service:
            service.busy = True
            service.checkpoint_supported = False
            with self.worker(service, lambda *unused: None, replace=True) as (stop, thread, result):
                thread.join(1)
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "unsupported")
            self.assertFalse(any(call[2] == "AddAndActivateConnection2" for call in service.calls))
            self.assertTrue(service.busy)


    def test_shutdown_waits_for_asynchronous_nm_deactivation(self):
        observed = threading.Event()
        with PrivateNM() as service:
            service.deactivate_delay = .15
            with self.worker(service, lambda *unused: observed.set()) as (stop, thread, result):
                self.assertTrue(observed.wait(1))
                stop.set()
                thread.join(2)
            self.assertTrue(result == [None], "A deactivation acknowledgement is not yet OFF")
            self.assertFalse(service.live)
            self.assertFalse(service.present)

    def test_terminal_activation_state_does_not_wait_for_the_deadline(self):
        observed = threading.Event()
        with PrivateNM() as service:
            service.dropped = True
            with self.worker(service, lambda *unused: observed.set()) as (stop, thread, result):
                thread.join(.7)
                self.assertFalse(thread.is_alive(), "A failed activation must not wait for lifetime expiry")
            self.assertFalse(observed.is_set())
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "disconnected")
            self.assertFalse(service.live)

    def test_remote_and_callback_errors_never_disclose_generated_credentials(self):
        for fail_remote in (True, False):
            with self.subTest(rule="remote" if fail_remote else "callback"), PrivateNM() as service:
                service.fail_add = fail_remote
                service.reply_key_error = True
                def ready(interface, ssid, password):
                    raise RuntimeError(password)
                output = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    with self.worker(service, ready) as (stop, thread, result):
                        thread.join(2)
                    self.assertTrue(len(result) == 1 and isinstance(result[0], self.module().HotspotError))
                    rendered = output.getvalue() + "".join(traceback.format_exception(result[0]))
                secret = service.settings["802-11-wireless-security"]["psk"]
                self.assertTrue(secret not in rendered, "A generated credential escaped in diagnostics")
                self.assertFalse(service.present)


    def test_owned_bus_close_failure_cannot_be_reported_as_clean_shutdown(self):
        observed = threading.Event()
        with PrivateNM() as service:
            original_connect = service.connect
            class FailingClose:
                def __init__(self, connection):
                    self.connection = connection
                def __getattr__(self, name):
                    return getattr(self.connection, name)
                def close_sync(self, cancellable):
                    self.connection.close_sync(cancellable)
                    raise GLib.Error("Synthetic close error")
            service.connect = lambda cancellable: FailingClose(original_connect(cancellable))
            with self.worker(service, lambda *unused: observed.set()) as (stop, thread, result):
                self.assertTrue(observed.wait(1))
                stop.set()
                thread.join(2)
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "cleanup")

    def test_extreme_numeric_timeout_has_a_static_validation_error(self):
        hotspot = self.module()
        try:
            hotspot.run_hotspot("wlo1", threading.Event(), lambda *unused: None, timeout=10 ** 1000)
        except hotspot.HotspotError as error:
            self.assertTrue(error.code == "invalid")
        except Exception:
            self.fail("Invalid lifetimes must not escape as raw runtime errors")
        else:
            self.fail("An out-of-range lifetime was accepted")


    def test_fresh_session_credentials_are_not_reused(self):
        seen = []
        for unused in range(2):
            observed = threading.Event()
            def ready(interface, ssid, password):
                seen.append((ssid, password))
                observed.set()
            with PrivateNM() as service:
                with self.worker(service, ready) as (stop, thread, result):
                    self.assertTrue(observed.wait(1))
                    stop.set()
                    thread.join(2)
                self.assertTrue(result == [None])
        self.assertTrue(seen[0][0] != seen[1][0], "An SSID was reused")
        self.assertTrue(seen[0][1] != seen[1][1], "A session key was reused")

    def test_external_disconnect_cleans_up_without_reporting_transfer_success(self):
        observed = threading.Event()
        with PrivateNM() as service:
            with self.worker(service, lambda *unused: observed.set()) as (stop, thread, result):
                self.assertTrue(observed.wait(1))
                service.dropped = True
                thread.join(1)
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "disconnected")
            self.assertFalse(service.live)
            self.assertFalse(service.present)

    def test_replacement_rollback_failure_is_not_a_restoration_receipt(self):
        observed = threading.Event()
        with PrivateNM() as service:
            service.busy = True
            service.rollback_ok = False
            with self.worker(service, lambda *unused: observed.set(), replace=True) as (stop, thread, result):
                self.assertTrue(observed.wait(1))
                stop.set()
                thread.join(2)
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "cleanup")
            self.assertFalse(service.present)
            self.assertTrue(any(call[2] == "CheckpointRollback" for call in service.calls))

    def test_kernel_isolation_probe_uses_only_read_only_private_fixtures(self):
        hotspot = self.module()
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as directory:
            root = Path(directory)
            for family, name, value in (("ipv4", "forwarding", "0"), ("ipv6", "disable_ipv6", "1")):
                path = root / family / "wlo1"
                path.mkdir(parents=True)
                (path / name).write_text(value)
            (root / "sys" / "wlo1").mkdir(parents=True)
            mapping = {"/proc/sys/net/ipv4/conf": root / "ipv4",
                       "/proc/sys/net/ipv6/conf": root / "ipv6", "/sys/class/net": root / "sys"}
            with mock.patch.object(hotspot, "Path", side_effect=lambda path: mapping[path]):
                self.assertTrue(hotspot._isolation_safe("wlo1"))
                (root / "ipv4" / "wlo1" / "forwarding").write_text("1")
                self.assertFalse(hotspot._isolation_safe("wlo1"))
                (root / "ipv4" / "wlo1" / "forwarding").write_text("0")
                (root / "ipv6" / "wlo1" / "disable_ipv6").write_text("0")
                self.assertFalse(hotspot._isolation_safe("wlo1"))
                (root / "ipv6" / "wlo1" / "disable_ipv6").write_text("1")
                (root / "sys" / "wlo1" / "master").touch()
                self.assertFalse(hotspot._isolation_safe("wlo1"))


    def test_replacement_does_not_rollback_an_externally_edited_saved_profile(self):
        observed = threading.Event()
        with PrivateNM() as service:
            service.busy = True
            with self.worker(service, lambda *unused: observed.set(), replace=True) as (stop, thread, result):
                self.assertTrue(observed.wait(1))
                service.original_version += 1
                stop.set()
                thread.join(2)
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "cleanup")
            self.assertFalse(any(call[2] == "CheckpointRollback" for call in service.calls),
                             "Rollback could overwrite another controller's saved settings")
            self.assertIsNone(service.checkpoint, "The delayed rollback must also be disarmed")


    def test_import_is_passive_without_any_dbus_connection(self):
        hotspot = self.module()
        forbidden = AssertionError("Import must never open a bus")
        with mock.patch.object(Gio, "bus_get_sync", side_effect=forbidden), \
             mock.patch.object(Gio, "dbus_address_get_for_bus_sync", side_effect=forbidden), \
             mock.patch.object(Gio.DBusConnection, "new_for_address_sync", side_effect=forbidden):
            importlib.reload(hotspot)

    def test_replacement_never_rolls_back_another_controllers_new_connection(self):
        observed = threading.Event()
        with PrivateNM() as service:
            service.busy = True
            with self.worker(service, lambda *unused: observed.set(), replace=True) as (stop, thread, result):
                self.assertTrue(observed.wait(1))
                service.foreign_active = True
                thread.join(1)
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "cleanup")
            self.assertFalse(any(call[2] == "CheckpointRollback" for call in service.calls))
            self.assertIsNone(service.checkpoint)
            self.assertFalse(service.present)

    def test_stop_cleans_up_before_a_parked_ready_callback_returns(self):
        entered = threading.Event()
        release = threading.Event()
        def ready(*unused):
            entered.set()
            release.wait(4)
        with PrivateNM() as service:
            with self.worker(service, ready) as (stop, thread, result):
                try:
                    self.assertTrue(entered.wait(1))
                    self.assertTrue(service.live)
                    stop.set()
                    end = time.monotonic() + 1.5
                    while service.live and time.monotonic() < end:
                        time.sleep(.01)
                    self.assertFalse(service.live, "A held UI callback prevented shutdown")
                    self.assertFalse(service.present)
                finally:
                    release.set()
                thread.join(2)
            self.assertTrue(result == [None])


    def test_ready_requires_the_actual_profile_ssid_to_match_the_disclosed_ssid(self):
        observed = threading.Event()
        with PrivateNM() as service:
            service.readback_ssid = b"Different-local-AP"
            with self.worker(service, lambda *unused: observed.set()) as (stop, thread, result):
                thread.join(.5)
                self.assertFalse(observed.is_set(), "Credentials for a different AP were disclosed")
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "isolation")
            self.assertFalse(service.live)


    def test_ready_never_discloses_credentials_for_a_mismatched_profile_uuid(self):
        observed = threading.Event()
        with PrivateNM() as service:
            service.readback_uuid = "00000000-0000-4000-8000-000000000001"
            with self.worker(service, lambda *unused: observed.set()) as (stop, thread, result):
                thread.join(.5)
                self.assertFalse(observed.is_set(), "Profile identity was not checked before disclosure")
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "cleanup")


    def test_production_bus_factory_owns_a_non_exiting_private_connection(self):
        hotspot = self.module()
        with PrivateNM() as service:
            cancellable = Gio.Cancellable()
            with mock.patch.object(Gio, "dbus_address_get_for_bus_sync", return_value=service.bus_address) as address, \
                 mock.patch.object(Gio, "bus_get_sync", side_effect=AssertionError("Shared/system bus forbidden")):
                connection = hotspot._connect_system_bus(cancellable)
            try:
                address.assert_called_once_with(Gio.BusType.SYSTEM, cancellable)
                self.assertFalse(connection.get_exit_on_close())
                self.assertTrue(connection.get_unique_name().startswith(":"))
            finally:
                connection.close_sync(None)


    def test_callback_base_exception_is_sanitized_after_teardown(self):
        def ready(interface, ssid, password):
            raise KeyboardInterrupt(password)
        with PrivateNM() as service:
            with self.worker(service, ready) as (stop, thread, result):
                thread.join(2)
            self.assertTrue(len(result) == 1 and getattr(result[0], "code", None) == "callback",
                            "Even callback aborts must not expose generated credentials")
            self.assertFalse(service.live)
            self.assertFalse(service.present)


if __name__ == "__main__":
    unittest.main()
