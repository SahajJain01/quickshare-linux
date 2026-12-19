"""Opt-in, local-only NetworkManager AP. See docs/HOTSPOT.md.

Importing this module does not connect to D-Bus or change networking.
"""
from pathlib import Path
import ipaddress
import math
import re
import secrets
import threading
import time
import uuid

from gi.repository import Gio, GLib


_NM = "org.freedesktop.NetworkManager"
_ROOT = "/org/freedesktop/NetworkManager"
_PROPS = "org.freedesktop.DBus.Properties"
_SETTINGS = _NM + ".Settings.Connection"
HOTSPOT_ADDRESS = "192.168.247.1"
PHONE_ADDRESS = "192.168.247.2"
HOTSPOT_PREFIX = 24
_reservations = set()
_reservation_lock = threading.Lock()


class HotspotError(RuntimeError):
    """A credential-free error suitable for presentation, not a transfer result."""

    def __init__(self, code):
        self.code = code
        super().__init__({
            "invalid": "Invalid hotspot interface, callback, stop event or lifetime.",
            "busy": "The selected Wi-Fi interface is already in use; no connection was displaced.",
            "unsupported": "The selected interface cannot provide a safe local hotspot.",
            "unavailable": "NetworkManager hotspot operation is unavailable or denied.",
            "permission": "NetworkManager denied permission to create the temporary hotspot.",
            "notfound": "The temporary hotspot profile is absent.",
            "conflict": "The hotspot subnet overlaps an existing network; use the existing LAN instead.",
            "isolation": "Local-only hotspot isolation could not be verified.",
            "timeout": "The temporary hotspot expired.",
            "disconnected": "The temporary hotspot disconnected.",
            "cleanup": "Hotspot shutdown could not be confirmed; check networking manually.",
            "callback": "The hotspot ready callback failed; the hotspot was stopped.",
        }[code])


def _connect_system_bus(cancellable):
    # Never use bus_get_sync: a shared app connection cannot safely own lifetime.
    address = Gio.dbus_address_get_for_bus_sync(Gio.BusType.SYSTEM, cancellable)
    bus = Gio.DBusConnection.new_for_address_sync(
        address,
        Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
        | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
        None, cancellable,
    )
    bus.set_exit_on_close(False)
    return bus


def _isolation_safe(interface):
    """Read-only kernel checks, after NM has applied the profile."""
    try:
        return (
            (Path("/proc/sys/net/ipv4/conf") / interface / "forwarding").read_text().strip() == "0"
            and (Path("/proc/sys/net/ipv6/conf") / interface / "disable_ipv6").read_text().strip() == "1"
            and not (Path("/sys/class/net") / interface / "master").exists()
        )
    except OSError:
        return False


def _profile(interface, ssid, password):
    def v(signature, value):
        return GLib.Variant(signature, value)
    return {
        "connection": {
            "id": v("s", "QuickShare temporary local AP"),
            "uuid": v("s", str(uuid.uuid4())),
            "type": v("s", "802-11-wireless"),
            "interface-name": v("s", interface),
            "autoconnect": v("b", False),
        },
        "802-11-wireless": {
            "ssid": v("ay", ssid.encode("ascii")),
            "mode": v("s", "ap"),
            "band": v("s", "bg"),
            "hidden": v("b", False),
        },
        "802-11-wireless-security": {
            "key-mgmt": v("s", "wpa-psk"),
            "proto": v("as", ["rsn"]),
            "pairwise": v("as", ["ccmp"]),
            "group": v("as", ["ccmp"]),
            "psk": v("s", password),
            "psk-flags": v("u", 2),  # NOT_SAVED; key supplied only in memory.
        },
        "ipv4": {
            "method": v("s", "manual"),
            "address-data": v("aa{sv}", [{"address": v("s", HOTSPOT_ADDRESS),
                                             "prefix": v("u", HOTSPOT_PREFIX)}]),
            "forwarding": v("i", 0),
            "never-default": v("b", True),
            "may-fail": v("b", False),
            "ignore-auto-dns": v("b", True),
        },
        "ipv6": {"method": v("s", "disabled"), "never-default": v("b", True)},
    }


class _Cancelled(Exception):
    pass


class _Session:
    def __init__(self, interface, stop, timeout, replace=False):
        self.interface = interface
        self.stop = stop
        self.deadline = time.monotonic() + timeout
        self.cancel = Gio.Cancellable()
        self.bus = None
        self.owner = _NM
        self.profile = None
        self.active = None
        self.abort = threading.Event()
        self.uuid = None
        self.requested = False
        self.uncertain = False
        self.cleanup_deadline = 0.0
        self.replace = replace
        self.original_active = None
        self.original_profile = None
        self.original_version = None
        self.checkpoint = None
        self.device = None
        self.ssid = ""

    def stopped(self):
        return self.stop.is_set() or self.abort.is_set()

    def wait(self, seconds):
        self.abort.wait(seconds)
        return self.stopped()

    def call(self, path, interface, method, parameters=None, *, cleanup=False):
        if not cleanup and self.stopped():
            raise _Cancelled()
        remaining = (self.cleanup_deadline if cleanup else self.deadline) - time.monotonic()
        if remaining <= 0:
            raise HotspotError("cleanup" if cleanup else "timeout")
        try:
            if method == "AddAndActivateConnection2":
                self.requested = True
            return self.bus.call_sync(
                self.owner, path, interface, method, parameters, None,
                Gio.DBusCallFlags.NO_AUTO_START,
                max(1, min(750 if cleanup else 1000, math.ceil(remaining * 1000))),
                None if cleanup else self.cancel,
            ).unpack()
        except GLib.Error as error:
            name = Gio.DBusError.get_remote_error(error) or ""
            denied = name.endswith((".PermissionDenied", ".NotAuthorized", ".AccessDenied"))
            unsupported = name.endswith((".UnknownMethod", ".UnknownProperty", ".InvalidArgs"))
            if method == "AddAndActivateConnection2":
                self.uncertain = not (denied or unsupported)
                self.requested = self.uncertain
            if name == _NM + ".Settings.InvalidConnection":
                raise HotspotError("notfound") from None
            if not cleanup and self.stopped():
                raise _Cancelled() from None
            if not cleanup and time.monotonic() >= self.deadline:
                raise HotspotError("timeout") from None
            code = "cleanup" if cleanup else ("permission" if denied else "unsupported" if unsupported else "unavailable")
            raise HotspotError(code) from None

    def props(self, path, interface, *, cleanup=False):
        return self.call(path, _PROPS, "GetAll", GLib.Variant("(s)", (interface,)), cleanup=cleanup)[0]

    def preflight(self, device):
        radio = self.props(_ROOT, _NM)
        props = self.props(device, _NM + ".Device")
        if (props.get("DeviceType") != 2 or not props.get("Managed")
                or props.get("Interface") != self.interface
                or not radio.get("WirelessEnabled") or not radio.get("WirelessHardwareEnabled")):
            raise HotspotError("unsupported")
        capabilities = self.props(device, _NM + ".Device.Wireless").get("WirelessCapabilities", 0)
        # NMDeviceWifiCapabilities: AP | WPA2/RSN | AES/CCMP.
        if capabilities & (0x40 | 0x20 | 0x8) != (0x40 | 0x20 | 0x8):
            raise HotspotError("unsupported")
        if props.get("Master", "/") != "/":
            raise HotspotError("busy")
        if props.get("State") == 30 and props.get("ActiveConnection") == "/":
            if self.original_active is not None:
                raise HotspotError("busy")
            return
        if not self.replace or props.get("State") != 100 or props.get("ActiveConnection", "/") == "/":
            raise HotspotError("busy")
        active = props["ActiveConnection"]
        info = self.props(active, _NM + ".Connection.Active")
        if info.get("Type") != "802-11-wireless" or info.get("Devices") != [device]:
            raise HotspotError("busy")
        profile = info.get("Connection", "/")
        saved = self.props(profile, _SETTINGS)
        version = saved.get("VersionId")
        if (saved.get("Unsaved") is not False or saved.get("Flags", 12) & 12
                or not isinstance(version, int) or version <= 0):
            raise HotspotError("unsupported")
        if self.original_active is None:
            self.original_active, self.original_profile = active, profile
            self.original_version = version
        elif active != self.original_active or profile != self.original_profile or version != self.original_version:
            raise HotspotError("busy")

    def check_subnet(self):
        network = ipaddress.ip_network(f"{HOTSPOT_ADDRESS}/{HOTSPOT_PREFIX}", strict=False)
        for device in self.call(_ROOT, _NM, "GetDevices")[0]:
            path = self.props(device, _NM + ".Device").get("Ip4Config", "/")
            if path == "/":
                continue
            config = self.props(path, _NM + ".IP4Config")
            for field, key in (("AddressData", "address"), ("RouteData", "dest")):
                for item in config.get(field, []):
                    if field == "RouteData" and item.get("prefix") == 0:
                        continue  # Every uplink's default route overlaps by definition.
                    try:
                        other = ipaddress.ip_network(f"{item[key]}/{item['prefix']}", strict=False)
                        if network.overlaps(other):
                            raise HotspotError("conflict")
                    except (KeyError, ValueError, TypeError):
                        raise HotspotError("conflict") from None

    def run(self, ready):
        ssid = "QuickShare-" + secrets.token_hex(4)
        self.ssid = ssid
        password = secrets.token_urlsafe(24)
        try:
            self.bus = _connect_system_bus(self.cancel)
            self.owner = self.bus.call_sync(
                "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                "GetNameOwner", GLib.Variant("(s)", (_NM,)), None,
                Gio.DBusCallFlags.NO_AUTO_START, 1000, self.cancel,
            ).unpack()[0]
            device = self.call(_ROOT, _NM, "GetDeviceByIpIface",
                               GLib.Variant("(s)", (self.interface,)))[0]
            self.device = device
            self.preflight(device)
            settings = _profile(self.interface, ssid, password)
            self.uuid = settings["connection"]["uuid"].unpack()
            self.check_subnet()
            if self.original_profile is not None:
                self.checkpoint = self.call(
                    _ROOT, _NM, "CheckpointCreate", GLib.Variant("(aouu)", (
                        [device], max(1, math.ceil(self.deadline - time.monotonic())) + 5, 0,
                    )),
                )[0]
            self.preflight(device)
            self.profile, self.active, _ = self.call(
                _ROOT, _NM, "AddAndActivateConnection2",
                GLib.Variant("(a{sa{sv}}ooa{sv})", (
                    settings, device, "/",
                    {"persist": GLib.Variant("s", "volatile"),
                     "bind-activation": GLib.Variant("s", "dbus-client")},
                )),
            )
            while True:
                state = self.props(self.active, _NM + ".Connection.Active")["State"]
                if state == 2:
                    break
                if state != 1:
                    raise HotspotError("disconnected")
                if self.wait(.05):
                    return None
            self.verify_profile()
            self.verify_link(device)
            ready(self.interface, ssid, password)
            while not self.wait(.1):
                if time.monotonic() >= self.deadline:
                    raise HotspotError("timeout")
                if self.props(self.active, _NM + ".Connection.Active")["State"] != 2:
                    raise HotspotError("disconnected")
                self.verify_link(device)
            return None
        except _Cancelled:
            return None
        finally:
            try:
                self.cleanup_deadline = time.monotonic() + 4
                failed = False
                try:
                    self.cleanup()
                except Exception:
                    failed = True
                try:
                    self.restore()
                except Exception:
                    failed = True
                if failed:
                    raise HotspotError("cleanup") from None
            finally:
                if self.bus is not None:
                    close_cancel = Gio.Cancellable()
                    timer = threading.Timer(.75, close_cancel.cancel)
                    timer.start()
                    try:
                        self.bus.close_sync(close_cancel)
                    except Exception:
                        raise HotspotError("cleanup") from None
                    finally:
                        timer.cancel()
                        timer.join()

    def find_profile(self):
        try:
            return self.call(_ROOT + "/Settings", _NM + ".Settings", "GetConnectionByUuid",
                             GLib.Variant("(s)", (self.uuid,)), cleanup=True)[0]
        except HotspotError as error:
            if error.code == "notfound":
                return None
            raise

    def cleanup(self):
        if not self.requested:
            return
        owned_actives = {self.active} if self.active is not None else set()
        profile = self.find_profile()
        if profile:
            metadata = self.call(profile, _SETTINGS, "GetSettings", cleanup=True)[0]
            if metadata.get("connection", {}).get("uuid") != self.uuid:
                raise HotspotError("cleanup")
            active_paths = self.props(_ROOT, _NM, cleanup=True)["ActiveConnections"]
            for active in active_paths:
                info = self.props(active, _NM + ".Connection.Active", cleanup=True)
                if info.get("Connection") == profile:
                    owned_actives.add(active)
                    self.call(_ROOT, _NM, "DeactivateConnection",
                              GLib.Variant("(o)", (active,)), cleanup=True)
            profile = self.find_profile()
            if profile:
                self.call(profile, _SETTINGS, "Delete", cleanup=True)
        while True:
            absent = self.find_profile() is None
            remaining = self.props(_ROOT, _NM, cleanup=True)["ActiveConnections"]
            if absent and owned_actives.isdisjoint(remaining):
                break
            if time.monotonic() + .05 >= self.cleanup_deadline:
                raise HotspotError("cleanup")
            time.sleep(.05)
        if self.uncertain:
            # The server may still complete a timed-out request. Closing our
            # unique client is the bind-activation fallback, not an OFF receipt.
            raise HotspotError("cleanup")

    def restore(self):
        if self.checkpoint is None:
            return
        checkpoints = self.props(_ROOT, _NM, cleanup=True)["Checkpoints"]
        try:
            saved = self.props(self.original_profile, _SETTINGS, cleanup=True)
        except Exception:
            if self.checkpoint in checkpoints:
                self.destroy_checkpoint()
            raise HotspotError("cleanup") from None
        if saved.get("VersionId") != self.original_version:
            if self.checkpoint in checkpoints:
                self.destroy_checkpoint()
            raise HotspotError("cleanup")
        dev = self.props(self.device, _NM + ".Device", cleanup=True)
        current = dev.get("ActiveConnection", "/")
        if current != "/":
            info = self.props(current, _NM + ".Connection.Active", cleanup=True)
            if info.get("Connection") not in (self.original_profile, self.profile):
                # Respect another controller's new choice, not just our snapshot.
                if self.checkpoint in checkpoints:
                    self.destroy_checkpoint()
                raise HotspotError("cleanup")
        if self.checkpoint in checkpoints:
            result = self.call(_ROOT, _NM, "CheckpointRollback",
                               GLib.Variant("(o)", (self.checkpoint,)), cleanup=True)[0]
            if result.get(self.device) != 0:
                raise HotspotError("cleanup")
        while True:
            dev = self.props(self.device, _NM + ".Device", cleanup=True)
            path = dev.get("ActiveConnection", "/")
            if path != "/" and dev.get("State") == 100:
                current = self.props(path, _NM + ".Connection.Active", cleanup=True)
                if current.get("Connection") == self.original_profile and current.get("State") == 2:
                    break
            if time.monotonic() + .05 >= self.cleanup_deadline:
                raise HotspotError("cleanup")
            time.sleep(.05)
        if self.requested and self.find_profile() is not None:
            raise HotspotError("cleanup")
        if self.checkpoint in self.props(_ROOT, _NM, cleanup=True)["Checkpoints"]:
            self.destroy_checkpoint()

    def destroy_checkpoint(self):
        self.call(_ROOT, _NM, "CheckpointDestroy", GLib.Variant("(o)", (self.checkpoint,)), cleanup=True)
        if self.checkpoint in self.props(_ROOT, _NM, cleanup=True)["Checkpoints"]:
            raise HotspotError("cleanup")

    def verify_profile(self):
        flags = self.props(self.profile, _SETTINGS)
        # NMSettingsConnectionFlags: UNSAVED (1) and VOLATILE (4), both required.
        if flags.get("Unsaved") is not True or flags.get("Flags", 0) & 5 != 5:
            raise HotspotError("isolation")
        settings = self.call(self.profile, _SETTINGS, "GetSettings")[0]
        required = {
            "connection": {"autoconnect": False, "interface-name": self.interface,
                           "uuid": self.uuid},
            "802-11-wireless": {"mode": "ap", "ssid": list(self.ssid.encode("ascii"))},
            "802-11-wireless-security": {"key-mgmt": "wpa-psk", "proto": ["rsn"],
                                         "pairwise": ["ccmp"], "group": ["ccmp"],
                                         "psk-flags": 2},
            "ipv4": {"method": "manual", "forwarding": 0, "never-default": True},
            "ipv6": {"method": "disabled", "never-default": True},
        }
        if any(settings.get(group, {}).get(key) != value
               for group, values in required.items() for key, value in values.items()):
            raise HotspotError("isolation")

    def verify_link(self, device):
        active = self.props(self.active, _NM + ".Connection.Active")
        dev = self.props(device, _NM + ".Device")
        wifi = self.props(device, _NM + ".Device.Wireless")
        if (active.get("State") != 2 or active.get("Connection") != self.profile
                or active.get("Devices") != [device] or dev.get("State") != 100
                or dev.get("Interface") != self.interface or dev.get("IpInterface") != self.interface
                or dev.get("ActiveConnection") != self.active):
            raise HotspotError("disconnected")
        ip_path = active.get("Ip4Config", "/")
        if ip_path == "/":
            raise HotspotError("isolation")
        ip = self.props(ip_path, _NM + ".IP4Config")
        addresses = ip.get("AddressData", [])
        if (wifi.get("Mode") != 3 or dev.get("Master", "/") != "/"
                or active.get("Default") is not False or active.get("Default6") is not False
                or len(addresses) != 1 or addresses[0].get("address") != HOTSPOT_ADDRESS
                or addresses[0].get("prefix") != HOTSPOT_PREFIX or ip.get("Gateway") != ""
                or any(route.get("prefix") == 0 for route in ip.get("RouteData", []))
                or not _isolation_safe(self.interface)):
            raise HotspotError("isolation")


def run_hotspot(interface, stop, ready, *, timeout=180):
    """Run an explicitly requested temporary AP; never call on the GTK thread.

    The owned lifetime thread can tear down networking even if ``ready`` stalls.
    Callbacks must still return promptly for this calling worker itself to return.
    """
    return _run_gate(interface, stop, ready, timeout, False)


def run_hotspot_replacing(interface, stop, ready, *, timeout=180):
    """Explicitly consented Wi-Fi displacement with scoped checkpoint rollback.

    Never substitute this for run_hotspot automatically after a busy error.
    Restoration is verified, not guaranteed; see docs/HOTSPOT.md.
    """
    return _run_gate(interface, stop, ready, timeout, True)


def _run_gate(interface, stop, ready, timeout, replace):
    if (not isinstance(interface, str) or re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface) is None
            or interface in (".", "..")
            or isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not 0 < timeout <= 180
            or not callable(ready) or not callable(getattr(stop, "is_set", None))):
        raise HotspotError("invalid") from None
    if stop.is_set():
        return None
    with _reservation_lock:
        if interface in _reservations:
            raise HotspotError("busy")
        _reservations.add(interface)
    try:
        return _serve_hotspot(interface, stop, ready, timeout, replace)
    finally:
        with _reservation_lock:
            _reservations.remove(interface)


def _serve_hotspot(interface, stop, ready, timeout, replace):
    session = _Session(interface, stop, timeout, replace)
    available = threading.Event()
    done = threading.Event()
    credentials = []
    errors = []

    def publish(*args):
        credentials.append(args)
        available.set()

    def lifetime():
        try:
            session.run(publish)
        except HotspotError as error:
            errors.append(error.code)
        except GLib.Error:
            if time.monotonic() >= session.deadline:
                errors.append("timeout")
            elif not session.stopped():
                errors.append("unavailable")
        except Exception:
            errors.append("unavailable")
        finally:
            done.set()

    owner = threading.Thread(target=lifetime, name="quickshare-hotspot")
    owner.start()
    callback_failed = False
    try:
        published = False
        while not done.wait(.02):
            if session.stopped() or time.monotonic() >= session.deadline:
                session.cancel.cancel()
            elif available.is_set() and not published:
                published = True
                try:
                    ready(*credentials.pop())
                except BaseException:
                    # A callback abort may embed the key just like an ordinary
                    # exception. Sanitize it too, after owned teardown finishes.
                    callback_failed = True
                    session.abort.set()
    finally:
        session.abort.set()
        session.cancel.cancel()
        owner.join()
        credentials.clear()
    if errors:
        raise HotspotError(errors[0]) from None
    if callback_failed:
        raise HotspotError("callback") from None
    return None
