# SPDX-License-Identifier: Apache-2.0
# FastInit wire layout: Copyright 2022 Google LLC, Apache-2.0.
# Independent Python/Gio implementation; provenance and changes: docs/BLE.md.
"""Explicit, optional Fast Initiation BLE worker; importing opens nothing."""
from __future__ import annotations

import math
import os
import threading
import time
from typing import Callable
import uuid

_SERVICE = "0000fe2c-0000-1000-8000-00805f9b34fb"
_BLUEZ = "org.bluez"
_ADAPTER = "org.bluez.Adapter1"
_ADV_MANAGER = "org.bluez.LEAdvertisingManager1"
_ADV = "org.bluez.LEAdvertisement1"
_MONITOR_MANAGER = "org.bluez.AdvertisementMonitorManager1"
_MONITOR = "org.bluez.AdvertisementMonitor1"
_OBJECT_MANAGER = "org.freedesktop.DBus.ObjectManager"
_PROPERTIES = "org.freedesktop.DBus.Properties"
_BUS = "org.freedesktop.DBus"
_BUS_PATH = "/org/freedesktop/DBus"
# V1 (enum value 0), Silent (enum value 1), adjusted TX=45; no identities.
_BEACON = bytes.fromhex("fc128e042d" + "00" * 18 + "80")
_CALL_SECONDS = 2.0
_CLEANUP_SECONDS = 3.0


class BLEError(RuntimeError):
    """Fixed, non-identifying failure; underlying D-Bus errors are not exposed."""


class _Failure(Exception):
    pass


class _Cancelled(Exception):
    pass


def _system_bus_address() -> str:
    return os.environ.get("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/run/dbus/system_bus_socket")


class _Session:
    def __init__(self, stop, timeout):
        # Lazy dependency: ordinary desktop use and module import do not need Gio.
        from gi.repository import Gio, GLib
        self.Gio, self.GLib = Gio, GLib
        self.stop = stop
        self.deadline = time.monotonic() + timeout
        self.context = GLib.MainContext.new()
        self.connection = None
        self.owner = None
        self.adapter = None
        self.path = "/org/quickshare/ble/s" + uuid.uuid4().hex
        self.registrations = []
        self.subscriptions = []
        self.pending = set()
        self.ad_attempted = False
        self.scan_attempted = False
        self.monitor_attempted = False
        self.monitor_released = False
        self.activated = False
        self.samples = {}
        self.compat_scan = False
        self.cached_service = {}
        self.matches = {}
        self.active = False
        self.detected = False
        self.presence = False
        self.released = False
        self.unavailable = False
        self.cleaning = False

    def _guard(self):
        if self.stop.is_set():
            raise _Cancelled
        if time.monotonic() >= self.deadline or self.unavailable or self.released:
            raise _Failure
        if self.connection is not None and self.connection.is_closed():
            raise _Failure

    def _await(self, start, finish, *, deadline=None):
        """Drive only this thread's context; bound async calls and cancellation."""
        Gio, GLib = self.Gio, self.GLib
        if not self.cleaning:
            self._guard()
        hard_end = min(self.deadline if deadline is None else deadline,
                       time.monotonic() + _CALL_SECONDS)
        # The cancellation handoff is inside the advertised call/session cap,
        # not an extra grace period added after the lifetime has expired.
        end = hard_end - .1
        if time.monotonic() >= end:
            raise _Failure
        loop = GLib.MainLoop.new(self.context, False)
        cancel = Gio.Cancellable.new()
        self.pending.add(cancel)
        state = {"done": False, "failed": False, "value": None, "abort": None}
        grace = [hard_end]

        def completed(source, result, data):
            try:
                state["value"] = finish(result)
            except BaseException:
                state["failed"] = True
            finally:
                state["done"] = True
                self.pending.discard(cancel)
                loop.quit()

        def tick(*unused):
            if state["abort"] is None:
                try:
                    if not self.cleaning:
                        self._guard()
                    if time.monotonic() >= end:
                        raise _Failure
                except (_Cancelled, _Failure) as exc:
                    state["abort"] = exc
                    cancel.cancel()
                    grace[0] = min(hard_end, time.monotonic() + .1)
            if state["done"] or (state["abort"] is not None and time.monotonic() >= grace[0]):
                loop.quit()
                return False
            return True

        timer = GLib.timeout_source_new(10)
        timer.set_callback(tick)
        timer.attach(self.context)
        try:
            start(cancel, completed, max(1, math.ceil((end - time.monotonic()) * 1000)))
            loop.run()
        finally:
            timer.destroy()
            if not state["done"]:
                cancel.cancel()
        if state["abort"] is not None:
            raise state["abort"]
        if state["failed"]:
            raise _Failure
        if not self.cleaning:
            self._guard()
        return state["value"]

    def call(self, destination, path, interface, method, parameters=None, reply="()", *, deadline=None):
        Gio, GLib = self.Gio, self.GLib
        return self._await(lambda cancel, done, milliseconds: self.connection.call(
            destination, path, interface, method, parameters, GLib.VariantType.new(reply),
            Gio.DBusCallFlags.NO_AUTO_START, milliseconds, cancel, done, None),
            self.connection.call_finish, deadline=deadline)

    def connect(self):
        Gio, GLib = self.Gio, self.GLib
        def connected(result):
            self.connection = Gio.DBusConnection.new_for_address_finish(result)
            self.connection.set_exit_on_close(False)
            return self.connection
        self._await(lambda cancel, done, milliseconds: Gio.DBusConnection.new_for_address(
            _system_bus_address(), Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT |
            Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, cancel, done, None), connected)
        self.subscriptions.append(self.connection.signal_subscribe(
            _BUS, _BUS, "NameOwnerChanged", _BUS_PATH, _BLUEZ,
            Gio.DBusSignalFlags.NONE, self._owner_changed, None))
        self.owner = self.call(_BUS, _BUS_PATH, _BUS, "GetNameOwner",
                              GLib.Variant("(s)", (_BLUEZ,)), "(s)").unpack()[0]
        # Recheck after the subscription is installed; do not follow restarts.
        if self.call(_BUS, _BUS_PATH, _BUS, "GetNameOwner",
                     GLib.Variant("(s)", (_BLUEZ,)), "(s)").unpack()[0] != self.owner:
            raise _Failure

    def _owner_changed(self, connection, sender, path, interface, member, parameters, unused):
        try:
            name, old, new = parameters.unpack()
            if self.owner is not None and name == _BLUEZ and new != self.owner:
                self.unavailable = True
        except BaseException:
            self.unavailable = True

    def choose_adapter(self, mode):
        objects = self.call(self.owner, "/", "org.freedesktop.DBus.ObjectManager",
                            "GetManagedObjects", reply="(a{oa{sa{sv}}})").unpack()[0]
        for path, interfaces in sorted(objects.items()):
            if interfaces.get(_ADAPTER, {}).get("Powered") is not True:
                continue
            if mode == "advertise" and _ADV_MANAGER not in interfaces:
                continue
            if mode == "scan" and _MONITOR_MANAGER in interfaces and "or_patterns" not in interfaces[
                    _MONITOR_MANAGER].get("SupportedMonitorTypes", []):
                continue
            self.compat_scan = mode == 'scan' and _MONITOR_MANAGER not in interfaces
            self.adapter = path
            self.subscriptions.append(self.connection.signal_subscribe(
                self.owner, _PROPERTIES, "PropertiesChanged", path, _ADAPTER,
                self.Gio.DBusSignalFlags.NONE, self._adapter_changed, None))
            return
        raise _Failure

    def _adapter_changed(self, connection, sender, path, interface, member, parameters, unused):
        try:
            name, changed, invalidated = parameters.unpack()
            if name == _ADAPTER and ("Powered" in invalidated or
                    ("Powered" in changed and changed["Powered"] is not True)):
                self.unavailable = True
        except BaseException:
            self.unavailable = True

    def advertise(self):
        Gio, GLib = self.Gio, self.GLib
        properties = {
            "Type": GLib.Variant("s", "broadcast"),
            "ServiceData": GLib.Variant("a{sv}", {_SERVICE: GLib.Variant("ay", _BEACON)}),
            "Timeout": GLib.Variant("q", max(1, math.ceil(self.deadline - time.monotonic()))),
        }
        xml = '''<node><interface name="org.bluez.LEAdvertisement1">
          <method name="Release"/>
          <property name="Type" type="s" access="read"/>
          <property name="ServiceData" type="a{sv}" access="read"/>
          <property name="Timeout" type="q" access="read"/>
        </interface></node>'''
        def method(connection, sender, path, interface, member, params, invocation):
            if sender != self.owner:
                invocation.return_dbus_error("org.freedesktop.DBus.Error.AccessDenied", "Not permitted.")
                return
            self.released = True
            invocation.return_value(GLib.Variant("()", ()))
        def get_property(connection, sender, path, interface, name):
            return properties.get(name)
        interface = Gio.DBusNodeInfo.new_for_xml(xml).interfaces[0]
        register = getattr(self.connection, "register_object_with_closures2", self.connection.register_object)
        self.registrations.append(register(self.path, interface, method, get_property, None))
        self._guard()
        self.ad_attempted = True  # Also undo an ambiguous timed-out registration.
        self.call(self.owner, self.adapter, _ADV_MANAGER, "RegisterAdvertisement",
                  GLib.Variant("(oa{sv})", (self.path, {})))

    def _monitor(self):
        Gio, GLib = self.Gio, self.GLib
        child = self.path + "/monitor"
        properties = {
            "Type": GLib.Variant("s", "or_patterns"),
            # AD type 0x16 includes the UUID in little-endian wire order. Eight
            # exact prefixes cover V1 Notify/Silent and the two capability bits.
            "Patterns": GLib.Variant("a(yyay)", [
                (0, 0x16, b"\x2c\xfe\xfc\x12\x8e" + bytes([metadata]))
                for metadata in range(8)]),
        }
        xml = '''<node><interface name="org.freedesktop.DBus.ObjectManager">
          <method name="GetManagedObjects"><arg type="a{oa{sa{sv}}}" direction="out"/></method>
        </interface><interface name="org.bluez.AdvertisementMonitor1">
          <method name="Release"/><method name="Activate"/>
          <method name="DeviceFound"><arg type="o" direction="in"/></method>
          <method name="DeviceLost"><arg type="o" direction="in"/></method>
          <property name="Type" type="s" access="read"/>
          <property name="Patterns" type="a(yyay)" access="read"/>
        </interface></node>'''
        def method(connection, sender, path, interface, member, params, invocation):
            if sender != self.owner:
                invocation.return_dbus_error("org.freedesktop.DBus.Error.AccessDenied", "Not permitted.")
                return
            try:
                if member == "GetManagedObjects":
                    invocation.return_value(GLib.Variant("(a{oa{sa{sv}}})",
                        ({child: {_MONITOR: properties}},)))
                    return
                if member == "Activate":
                    self.activated = True
                elif member == "Release":
                    self.monitor_released = True
                    self.released = True
                elif member == "DeviceFound":
                    self._fresh(params.unpack()[0], self.matches)
                elif member == "DeviceLost":
                    device = params.unpack()[0]
                    self.samples.pop(device, None)
                    self.matches.pop(device, None)
                invocation.return_value(GLib.Variant("()", ()))
            except BaseException:
                invocation.return_dbus_error("org.freedesktop.DBus.Error.Failed", "Bluetooth operation failed.")
        def get_property(connection, sender, path, interface, name):
            return properties.get(name)
        node = Gio.DBusNodeInfo.new_for_xml(xml)
        register = getattr(self.connection, "register_object_with_closures2", self.connection.register_object)
        self.registrations.append(register(self.path, node.lookup_interface(_OBJECT_MANAGER), method, None, None))
        self.registrations.append(register(child, node.lookup_interface(_MONITOR), method, get_property, None))
        self._guard()
        self.monitor_attempted = True
        self.call(self.owner, self.adapter, _MONITOR_MANAGER, "RegisterMonitor",
                  GLib.Variant("(o)", (self.path,)))
        end = min(self.deadline, time.monotonic() + _CALL_SECONDS)
        loop = GLib.MainLoop.new(self.context, False)
        def tick(*unused):
            if (self.activated or self.stop.is_set() or self.unavailable or
                    self.released or self.connection.is_closed() or time.monotonic() >= end):
                loop.quit()
                return False
            return True
        timer = GLib.timeout_source_new(10)
        timer.set_callback(tick)
        timer.attach(self.context)
        try:
            if not self.activated:
                loop.run()
        finally:
            timer.destroy()
        self._guard()
        if not self.activated:
            raise _Failure

    def _fresh(self, path, target):
        if (not self.active or self.detected or self.stop.is_set() or
                time.monotonic() >= self.deadline or
                path.rpartition("/")[0] != self.adapter or
                not path.startswith(self.adapter + "/dev_")):
            return
        now = time.monotonic()
        # Retain only bounded, short-lived correlation tokens, never cached peer
        # metadata. Both a current pattern match and a live data update are needed.
        for collection in (self.samples, self.matches):
            for device, observed in list(collection.items()):
                if now - observed > .5:
                    del collection[device]
            if len(collection) >= 64:
                collection.clear()
        target[path] = now
        if path in self.samples and path in self.matches:
            self.presence = True
            self.samples.clear()
            self.matches.clear()

    def scan(self):
        Gio, GLib = self.Gio, self.GLib
        if not self.compat_scan:
            self._monitor()
        # FastInit may carry FE2C only as Service Data. A kernel UUID-list
        # filter would drop it before our pattern and freshness checks.
        self.call(self.owner, self.adapter, _ADAPTER, "SetDiscoveryFilter",
                  GLib.Variant("(a{sv})", ({
                      "Transport": GLib.Variant("s", "le"),
                      "DuplicateData": GLib.Variant("b", True),
                  },)))
        self._guard()
        # Always acquire our own sender-scoped session, even if another client
        # is discovering. Never stop or borrow another client's discovery.
        self.scan_attempted = True
        self.call(self.owner, self.adapter, _ADAPTER, "StartDiscovery")
        self.subscriptions.append(self.connection.signal_subscribe(
            self.owner, _PROPERTIES, "PropertiesChanged", None, "org.bluez.Device1",
            Gio.DBusSignalFlags.NONE, self._changed, None))
        # A bus round trip orders AddMatch before readiness. Anything dispatched
        # during this barrier is ignored; no cached objects/InterfacesAdded used.
        self.call(_BUS, _BUS_PATH, _BUS, "GetId", reply="(s)")
        if self.compat_scan:
            # A snapshot after scan startup can veto, never trigger, a hint.
            objects = self.call(self.owner, '/', 'org.freedesktop.DBus.ObjectManager',
                                'GetManagedObjects', reply='(a{oa{sa{sv}}})').unpack()[0]
            for path, interfaces in objects.items():
                if path.rpartition('/')[0] != self.adapter:
                    continue
                data = interfaces.get('org.bluez.Device1', {}).get('ServiceData', {})
                for key, value in data.items():
                    if key.lower() == _SERVICE and len(value) == 24:
                        if len(self.cached_service) >= 512:
                            raise _Failure
                        self.cached_service[path] = bytes(value)

    def _changed(self, connection, sender, path, interface, member, parameters, unused):
        if (not self.active or self.detected or self.stop.is_set() or
                time.monotonic() >= self.deadline or sender != self.owner or
                path.rpartition("/")[0] != self.adapter or
                not path.startswith(self.adapter + "/dev_")):
            return
        try:
            if not parameters.is_of_type(self.GLib.VariantType.new("(sa{sv}as)")):
                return
            name, changed, invalidated = parameters.unpack()
            if name != "org.bluez.Device1":
                return
            if "ServiceData" in changed or "ServiceData" in invalidated:
                self.samples.pop(path, None)
            data = changed.get("ServiceData", {})
            if not isinstance(data, dict):
                return
            for service, value in data.items():
                if not isinstance(service, str) or service.lower() != _SERVICE:
                    continue
                if not isinstance(value, (bytes, list, tuple)) or len(value) != 24:
                    continue
                if any(type(byte) is not int or not 0 <= byte <= 255 for byte in value):
                    continue
                payload = bytes(value)
                if (payload[:3] == b"\xfc\x12\x8e" and payload[3] >> 5 == 0 and
                        (payload[3] >> 2) & 7 in (0, 1)):
                    if self.compat_scan:
                        # Reject mixed dictionaries and repeats of cached FE2C.
                        if (len(data) == 1 and 'ServiceData' not in invalidated
                                and self.cached_service.get(path) != payload):
                            self.presence = True
                    else:
                        self._fresh(path, self.samples)
        except BaseException:
            # Untrusted/malformed advertisements must not escape a Gio callback
            # (which otherwise writes a traceback outside our privacy boundary).
            return

    def wait(self, notify):
        GLib = self.GLib
        while True:
            loop = GLib.MainLoop.new(self.context, False)
            failed = [False]
            finished = [False]
            def tick(*unused):
                if self.stop.is_set() or time.monotonic() >= self.deadline:
                    finished[0] = True
                elif self.unavailable or self.released or self.connection.is_closed():
                    failed[0] = True
                elif not (self.presence and not self.detected):
                    return True
                loop.quit()
                return False
            timer = GLib.timeout_source_new(10)
            timer.set_callback(tick)
            timer.attach(self.context)
            try:
                loop.run()
            finally:
                timer.destroy()
            if failed[0]:
                raise _Failure
            if finished[0]:
                return
            self._guard()
            self.detected = True
            notify("detected")

    def close(self):
        self.active = False
        self.samples.clear()
        self.cached_service.clear()
        self.matches.clear()
        self.cleaning = True
        end = time.monotonic() + _CLEANUP_SECONDS
        cleaned = not self.pending
        if self.connection is None:
            return cleaned
        if self.scan_attempted:
            try:
                self.call(self.owner, self.adapter, _ADAPTER, "StopDiscovery", deadline=end - .5)
            except BaseException:
                cleaned = False
        if self.monitor_attempted and not self.monitor_released:
            try:
                self.call(self.owner, self.adapter, _MONITOR_MANAGER, "UnregisterMonitor",
                          self.GLib.Variant("(o)", (self.path,)), deadline=end - .5)
            except BaseException:
                cleaned = False
        if self.ad_attempted and not self.released:
            try:
                self.call(self.owner, self.adapter, _ADV_MANAGER, "UnregisterAdvertisement",
                          self.GLib.Variant("(o)", (self.path,)), deadline=end - .5)
            except BaseException:
                cleaned = False
        for identifier in self.subscriptions:
            try:
                self.connection.signal_unsubscribe(identifier)
            except BaseException:
                cleaned = False
        for identifier in self.registrations:
            try:
                if not self.connection.unregister_object(identifier):
                    cleaned = False
            except BaseException:
                cleaned = False
        try:
            if not self.connection.is_closed():
                self._await(lambda cancel, done, milliseconds: self.connection.close(cancel, done, None),
                            self.connection.close_finish, deadline=end)
            if not self.connection.is_closed() or self.pending:
                cleaned = False
        except BaseException:
            cleaned = False
        return cleaned


def run_ble(mode: str, stop: threading.Event, notify: Callable[[str], None], *,
            timeout: int = 30) -> None:
    """Run explicitly on a worker. Events contain only ready/detected/stopped.

    Timeout is a whole-session limit, 1..300 integer seconds, plus at most three
    seconds for cleanup. notify must return promptly and must not run GTK work
    directly. No discovery, connection, radio change, or import of Gio on import.
    """
    if mode not in ("advertise", "scan") or type(timeout) is not int or not 1 <= timeout <= 300:
        raise ValueError("Invalid BLE options.")
    session = None
    failed = False
    cleaned = True
    try:
        if not stop.is_set():
            session = _Session(stop, timeout)
            session.context.push_thread_default()
            session.connect()
            session.choose_adapter(mode)
            if mode == "advertise":
                session.advertise()
            else:
                session.scan()
            session._guard()
            notify("ready")
            session.active = True
            session.wait(notify)
    except _Cancelled:
        pass
    except BaseException:
        failed = True
    finally:
        if session is not None:
            try:
                cleaned = session.close()
            except BaseException:
                cleaned = False
            finally:
                session.context.pop_thread_default()
        if cleaned:
            try:
                notify("stopped")
            except BaseException:
                failed = True
    if failed or not cleaned:
        # Outside the except block: no private D-Bus exception context/chain.
        raise BLEError("Bluetooth operation failed.") from None
