"""Explicit, temporary NetworkManager Wi-Fi P2P; NOT a Quick Share transport.

Import/construction never contact D-Bus. See docs/WIFI-DIRECT.md for the
consent, event-draining, cleanup and native Nearby BWU integration contract.
"""
from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
import ipaddress
import math
import re
import threading
import time
from typing import Any, Callable, Iterator, Protocol, TypeAlias
import unicodedata
import uuid


class ErrorCode(str, Enum):
    UNAVAILABLE = 'unavailable'
    FAILED = 'failed'
    TIMEOUT = 'timeout'
    CONSENT_REQUIRED = 'consent-required'
    BUSY = 'busy'
    CLOSED = 'closed'
    EVENTS_PENDING = 'events-pending'
    ADAPTER_UNAVAILABLE = 'adapter-unavailable'
    INVALID_SELECTION = 'invalid-selection'
    PEER_CHANGED = 'peer-changed'
    ACTIVATION_FAILED = 'activation-failed'
    UNSUPPORTED = 'unsupported'
    PERMISSION_DENIED = 'permission-denied'
    BAD_RESPONSE = 'bad-response'
    CLEANUP_UNCONFIRMED = 'cleanup-unconfirmed'
    LINK_CHANGED = 'link-changed'


class WifiDirectError(RuntimeError):
    """Static diagnostics only; never propagate daemon errors/credentials."""
    def __init__(self, code: ErrorCode) -> None:
        self.code = code
        super().__init__(code.value)


@dataclass(frozen=True)
class Adapter:
    path: str
    interface: str
    available: bool


@dataclass(frozen=True)
class Adapters:
    operation_id: str
    items: tuple[Adapter, ...]


@dataclass(frozen=True)
class ObservedPeer:
    """OS boundary value; never presented as an authenticated identity."""
    path: str = field(repr=False)
    address: str = field(repr=False)
    name: str
    strength: int


@dataclass(frozen=True)
class Peer:
    id: str
    name: str
    strength: int


@dataclass(frozen=True)
class Peers:
    operation_id: str
    items: tuple[Peer, ...]


@dataclass(frozen=True)
class _Candidate:
    peer: Peer
    observed: ObservedPeer
    adapter_path: str
    expires_at: float


@dataclass(frozen=True)
class Activation:
    settings_path: str = field(repr=False)
    active_path: str = field(repr=False)
    uuid: str = field(repr=False)
    device_path: str = field(default='', repr=False)


@dataclass(frozen=True)
class Link:
    state: int
    interface: str
    ipv4_addresses: tuple[str, ...]


@dataclass(frozen=True)
class GroupReady:
    """An OS link only. No Nearby endpoint, authentication or payload session."""
    operation_id: str
    peer_id: str
    interface: str
    ipv4_addresses: tuple[str, ...]


class Outcome(str, Enum):
    COMPLETE = 'complete'
    CANCELLED = 'cancelled'
    FAILED = 'failed'
    EXPIRED = 'expired'


@dataclass(frozen=True)
class Failure:
    operation_id: str
    code: ErrorCode


@dataclass(frozen=True)
class Finished:
    operation_id: str
    outcome: Outcome
    cleanup_confirmed: bool
    discovery_may_continue: bool = False


Event: TypeAlias = Adapters | Peers | GroupReady | Failure | Finished
EventCallback: TypeAlias = Callable[[Event], None]


@dataclass(frozen=True)
class Limits:
    setup_seconds: float = 10.0
    call_seconds: float = 3.0
    cleanup_seconds: float = 5.0
    discovery_seconds: int = 15
    poll_seconds: float = .25
    peer_ttl_seconds: float = 30.0
    max_peers: int = 64
    connect_seconds: float = 30.0
    group_seconds: float = 120.0

    def __post_init__(self) -> None:
        for name, maximum in (('setup_seconds', 15), ('call_seconds', 5),
                              ('cleanup_seconds', 10), ('poll_seconds', 1),
                              ('peer_ttl_seconds', 60), ('connect_seconds', 60),
                              ('group_seconds', 600)):
            value = getattr(self, name)
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= maximum:
                raise ValueError('Invalid Wi-Fi P2P limits.')
        if self.poll_seconds < .01:
            raise ValueError('Invalid Wi-Fi P2P limits.')
        for name, maximum in (('discovery_seconds', 60), ('max_peers', 128)):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError('Invalid Wi-Fi P2P limits.')


class NetworkManager(Protocol):
    """Trusted bounded OS adapter. Deadlines are absolute monotonic times."""
    def open(self, cancelled: threading.Event, deadline: float) -> None: ...
    def devices(self, deadline: float) -> tuple[Adapter, ...]: ...
    def start_find(self, adapter: Adapter, seconds: int, deadline: float) -> None: ...
    def peers(self, adapter: Adapter, deadline: float) -> tuple[ObservedPeer, ...]: ...
    def activate(self, adapter: Adapter, peer: ObservedPeer, connection_uuid: str,
                 deadline: float) -> Activation: ...
    def link(self, activation: Activation, deadline: float) -> Link: ...
    def finish(self, activation: Activation | None, attempted: bool, deadline: float) -> bool: ...
    def cancel(self) -> None: ...


@dataclass
class _Operation:
    id: str
    stop: threading.Event = field(default_factory=threading.Event)
    api: NetworkManager | None = None
    find_attempted: bool = False
    activation_attempted: bool = False
    activation: Activation | None = None


class WifiDirectController:
    """One bounded worker; callbacks run ONLY in the caller's drain_events()."""
    def __init__(self, *, factory: Callable[[], NetworkManager] | None = None,
                 limits: Limits = Limits(), clock: Callable[[], float] = time.monotonic) -> None:
        self.limits = limits
        self._factory = factory if factory is not None else lambda: GioNetworkManager(limits=limits)
        self._clock = clock
        self._lock = threading.RLock()
        self._events: deque[Event] = deque()
        self._active: _Operation | None = None
        self._idle = threading.Event()
        self._idle.set()
        self._closed = False
        self._cleaned = True
        self._candidates: dict[str, _Candidate] = {}

    def drain_events(self, callback: EventCallback, *, limit: int = 32) -> int:
        if type(limit) is not int or not 1 <= limit <= 64 or not callable(callback):
            raise ValueError('Invalid event drain.')
        count = 0
        while count < limit:
            with self._lock:
                if not self._events:
                    break
                event = self._events.popleft()
                if isinstance(event, GroupReady) and (self._active is None or self._closed
                        or self._active.id != event.operation_id or self._active.stop.is_set()):
                    continue
            callback(event)
            count += 1
        return count

    def _emit(self, event: Event) -> None:
        with self._lock:
            if isinstance(event, GroupReady) and (self._closed or self._active is None
                    or self._active.id != event.operation_id or self._active.stop.is_set()):
                return
            if isinstance(event, Peers):
                self._events = deque(e for e in self._events
                                     if not isinstance(e, Peers) or e.operation_id != event.operation_id)
            self._events.append(event)

    def _begin(self, work: Callable[[_Operation], None]) -> str:
        with self._lock:
            if self._closed:
                raise WifiDirectError(ErrorCode.CLOSED)
            if self._active is not None:
                raise WifiDirectError(ErrorCode.BUSY)
            if not self._cleaned:
                raise WifiDirectError(ErrorCode.CLEANUP_UNCONFIRMED)
            if len(self._events) >= 56:
                raise WifiDirectError(ErrorCode.EVENTS_PENDING)
            op = _Operation(uuid.uuid4().hex)
            self._active = op
            self._idle.clear()
            thread = threading.Thread(target=self._run, args=(op, work),
                                      name='wifi-p2p', daemon=True)
            try:
                thread.start()
            except Exception:
                self._active = None
                self._idle.set()
                raise WifiDirectError(ErrorCode.UNAVAILABLE) from None
            return op.id

    def _check(self, op: _Operation, deadline: float) -> None:
        if op.stop.is_set():
            raise _Cancelled()
        if self._clock() >= deadline:
            raise WifiDirectError(ErrorCode.TIMEOUT)

    def _run(self, op: _Operation, work: Callable[[_Operation], None]) -> None:
        outcome = Outcome.COMPLETE
        cleaned = True
        try:
            deadline = self._clock() + self.limits.setup_seconds
            self._check(op, deadline)
            api = self._factory()
            with self._lock:
                op.api = api
            self._check(op, deadline)
            api.open(op.stop, deadline)
            self._check(op, deadline)
            work(op)
        except _Cancelled:
            outcome = Outcome.CANCELLED
        except _Expired:
            outcome = Outcome.EXPIRED
        except Exception as exc:
            if op.stop.is_set():
                outcome = Outcome.CANCELLED
            else:
                outcome = Outcome.FAILED
                code = exc.code if isinstance(exc, WifiDirectError) else ErrorCode.FAILED
                self._emit(Failure(op.id, code))
        finally:
            if op.api is not None:
                try:
                    cleaned = op.api.finish(op.activation, op.activation_attempted,
                                            self._clock() + self.limits.cleanup_seconds)
                except Exception:
                    cleaned = False
            with self._lock:
                self._cleaned = self._cleaned and cleaned
                if not cleaned:
                    self._events.append(Failure(op.id, ErrorCode.CLEANUP_UNCONFIRMED))
                self._events.append(Finished(op.id, outcome, cleaned, op.find_attempted))
                self._active = None
                self._idle.set()

    def probe(self) -> str:
        def work(op: _Operation) -> None:
            assert op.api is not None
            deadline = self._clock() + self.limits.setup_seconds
            items = op.api.devices(deadline)
            self._check(op, deadline)
            self._emit(Adapters(op.id, items))
        return self._begin(work)

    def _adapter(self, op: _Operation, path: str, deadline: float) -> Adapter:
        assert op.api is not None
        devices = op.api.devices(deadline)
        self._check(op, deadline)
        for adapter in devices:
            if adapter.path == path and adapter.available:
                return adapter
        raise WifiDirectError(ErrorCode.ADAPTER_UNAVAILABLE)

    def discover(self, adapter_path: str, *, consent: bool = False) -> str:
        if consent is not True:
            raise WifiDirectError(ErrorCode.CONSENT_REQUIRED)
        if not isinstance(adapter_path, str) or re.fullmatch(
                r'/org/freedesktop/NetworkManager/Devices/[0-9]+', adapter_path) is None:
            raise WifiDirectError(ErrorCode.INVALID_SELECTION)

        def work(op: _Operation) -> None:
            assert op.api is not None
            deadline = self._clock() + self.limits.setup_seconds
            adapter = self._adapter(op, adapter_path, deadline)
            with self._lock:
                self._candidates.clear()
            self._check(op, deadline)
            op.find_attempted = True
            op.api.start_find(adapter, self.limits.discovery_seconds, deadline)
            scan_deadline = self._clock() + self.limits.discovery_seconds
            last: tuple[Peer, ...] | None = None
            while self._clock() < scan_deadline:
                self._check(op, scan_deadline)
                observed = op.api.peers(adapter, scan_deadline)
                self._check(op, scan_deadline)
                with self._lock:
                    old = {(c.observed.path, c.observed.address, c.observed.name): c.peer.id
                           for c in self._candidates.values()}
                    candidates = {}
                    for item in observed[:self.limits.max_peers]:
                        key = (item.path, item.address, item.name)
                        peer = Peer(old.get(key, uuid.uuid4().hex), item.name, item.strength)
                        candidates[peer.id] = _Candidate(peer, item, adapter_path,
                                                       self._clock() + self.limits.peer_ttl_seconds)
                    self._candidates = candidates
                    peers = tuple(c.peer for c in candidates.values())
                if peers != last:
                    self._emit(Peers(op.id, peers))
                    last = peers
                if op.stop.wait(min(self.limits.poll_seconds, max(0, scan_deadline - self._clock()))):
                    raise _Cancelled()
        return self._begin(work)

    def connect(self, peer_id: str, *, consent: bool = False) -> str:
        if consent is not True:
            raise WifiDirectError(ErrorCode.CONSENT_REQUIRED)
        with self._lock:
            selected = self._candidates.get(peer_id) if isinstance(peer_id, str) else None
            if selected is None or self._clock() >= selected.expires_at:
                raise WifiDirectError(ErrorCode.INVALID_SELECTION)
            candidate: _Candidate = selected

            def work(op: _Operation) -> None:
                assert op.api is not None
                deadline = self._clock() + self.limits.connect_seconds
                adapter = self._adapter(op, candidate.adapter_path, deadline)
                current = op.api.peers(adapter, deadline)
                self._check(op, deadline)
                if self._clock() >= candidate.expires_at or not any(
                        (p.path, p.address, p.name) == (candidate.observed.path,
                        candidate.observed.address, candidate.observed.name) for p in current):
                    raise WifiDirectError(ErrorCode.PEER_CHANGED)
                self._check(op, deadline)
                op.activation_attempted = True
                op.activation = op.api.activate(adapter, candidate.observed, str(uuid.uuid4()), deadline)
                while True:
                    self._check(op, deadline)
                    link = op.api.link(op.activation, deadline)
                    self._check(op, deadline)
                    if link.state == 2 and link.interface and link.ipv4_addresses:
                        break
                    if link.state not in (0, 1, 2):
                        raise WifiDirectError(ErrorCode.ACTIVATION_FAILED)
                    op.stop.wait(min(self.limits.poll_seconds, max(0, deadline - self._clock())))
                self._emit(GroupReady(op.id, candidate.peer.id, link.interface, link.ipv4_addresses))
                lease = self._clock() + self.limits.group_seconds
                while self._clock() < lease:
                    self._check(op, lease)
                    if op.api.link(op.activation, lease) != link:
                        raise WifiDirectError(ErrorCode.LINK_CHANGED)
                    if op.stop.wait(min(self.limits.poll_seconds, max(0, lease - self._clock()))):
                        raise _Cancelled()
                raise _Expired()

            operation_id = self._begin(work)
            del self._candidates[peer_id]
            return operation_id

    def cancel(self, operation_id: str) -> bool:
        with self._lock:
            op = self._active
            if op is None or op.id != operation_id:
                return False
            op.stop.set()
            api = op.api
        if api is not None:
            api.cancel()
        return True

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._candidates.clear()
            op = self._active
        if op is not None:
            self.cancel(op.id)

    def disconnect(self, operation_id: str) -> bool:
        """Cancel only this operation, including its owned group, if still live."""
        return self.cancel(operation_id)

    def wait_idle(self, timeout: float = 0.0) -> bool:
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 <= timeout <= 30:
            raise ValueError('Invalid wait bound.')
        return self._idle.wait(timeout)

    def wait_closed(self, timeout: float = 0.0) -> bool:
        with self._lock:
            closed = self._closed
        idle = closed and self.wait_idle(timeout)
        with self._lock:
            return idle and self._cleaned


class _Cancelled(Exception):
    pass


class _Expired(Exception):
    pass


_NM = 'org.freedesktop.NetworkManager'
_ROOT = '/org/freedesktop/NetworkManager'
_DEVICE = _NM + '.Device'
_P2P = _DEVICE + '.WifiP2P'
_PEER = _NM + '.WifiP2PPeer'
_ACTIVE = _NM + '.Connection.Active'
_PROPERTIES = 'org.freedesktop.DBus.Properties'


def _load_gio() -> tuple[Any, Any]:
    """GI is an optional, lazily imported boundary, not a desktop dependency."""
    try:
        import gi
        gi.require_version('Gio', '2.0')
        from gi.repository import Gio, GLib
        return Gio, GLib
    except (ImportError, ValueError):
        raise WifiDirectError(ErrorCode.UNAVAILABLE) from None


def _path(value: object, kind: str) -> str:
    if not isinstance(value, str) or re.fullmatch(re.escape(_ROOT + '/' + kind) + r'/[0-9]+', value) is None:
        raise WifiDirectError(ErrorCode.BAD_RESPONSE)
    return value


def _paths(value: object, kind: str, cap: int = 256) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or len(value) > cap:
        raise WifiDirectError(ErrorCode.BAD_RESPONSE)
    return tuple(_path(v, kind) for v in value)


def _label(value: object) -> str:
    if not isinstance(value, str):
        raise WifiDirectError(ErrorCode.BAD_RESPONSE)
    return ''.join(c for c in value[:256] if not unicodedata.category(c).startswith('C'))[:80].strip() or 'Unnamed P2P device'


class GioNetworkManager:
    """One private D-Bus identity per operation; no shared bus_get connection.

    The only writes are StartFind, AddAndActivateConnection2 (volatile,
    bus-client-bound), and DeactivateConnection for a verified owned activation.
    All properties are read with GetAll; secrets are never requested.
    """
    def __init__(self, *, limits: Limits = Limits()) -> None:
        self.limits = limits
        self._gio: Any = None
        self._glib: Any = None
        self._connection: Any = None
        self._token: Any = None
        self._cleanup_token: Any = None
        self._cancelled = threading.Event()
        self._owner = ''
        self._activation: Activation | None = None
        self._activation_requested = False

    @contextmanager
    def _timer(self, deadline: float, token: Any) -> Iterator[None]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WifiDirectError(ErrorCode.TIMEOUT)
        timer = threading.Timer(remaining, token.cancel)
        timer.daemon = True
        timer.start()
        try:
            yield
        finally:
            timer.cancel()

    def open(self, cancelled: threading.Event, deadline: float) -> None:
        self._cancelled = cancelled
        self._gio, self._glib = _load_gio()
        self._token = self._gio.Cancellable.new()
        if cancelled.is_set():
            self._token.cancel()
            raise _Cancelled()
        try:
            with self._timer(deadline, self._token):
                address = self._gio.dbus_address_get_for_bus_sync(self._gio.BusType.SYSTEM, self._token)
                self._connection = self._gio.DBusConnection.new_for_address_sync(
                    address, self._gio.DBusConnectionFlags.AUTHENTICATION_CLIENT |
                    self._gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, self._token)
                self._connection.set_exit_on_close(False)
            owner = self._call('/org/freedesktop/DBus', 'org.freedesktop.DBus',
                               'GetNameOwner', '(s)', (_NM,), '(s)', deadline,
                               destination='org.freedesktop.DBus')[0]
            if not isinstance(owner, str) or re.fullmatch(r':[0-9]+\.[0-9]+', owner) is None:
                raise WifiDirectError(ErrorCode.BAD_RESPONSE)
            self._owner = owner
            props = self._get(_ROOT, _NM, deadline)
            version = props.get('Version')
            match = re.fullmatch(r'([0-9]+)\.([0-9]+)(?:\.[0-9]+)?(?:[-+~][A-Za-z0-9.+~_-]+)?', version) if isinstance(version, str) else None
            if match is None or tuple(map(int, match.group(1, 2))) < (1, 20):
                raise WifiDirectError(ErrorCode.UNSUPPORTED)
        except (_Cancelled, WifiDirectError):
            raise
        except Exception:
            if cancelled.is_set():
                raise _Cancelled() from None
            code = ErrorCode.TIMEOUT if time.monotonic() >= deadline else ErrorCode.UNAVAILABLE
            raise WifiDirectError(code) from None

    def _call(self, path: str, interface: str, method: str, signature: str,
              arguments: tuple[object, ...], reply: str, deadline: float, *,
              cleanup: bool = False, destination: str | None = None) -> tuple[Any, ...]:
        if not cleanup and self._cancelled.is_set():
            raise _Cancelled()
        remaining = min(self.limits.call_seconds, deadline - time.monotonic())
        if remaining <= 0:
            raise WifiDirectError(ErrorCode.TIMEOUT)
        token = self._cleanup_token if cleanup else self._token
        try:
            parameters = self._glib.Variant(signature, arguments)
            reply_type = self._glib.VariantType.new(reply)
            if not cleanup and self._cancelled.is_set():
                raise _Cancelled()
            if method == 'AddAndActivateConnection2':
                self._activation_requested = True
            result = self._connection.call_sync(
                destination or self._owner, path, interface, method,
                parameters, reply_type,
                self._gio.DBusCallFlags.NO_AUTO_START, max(1, int(remaining * 1000)), token)
            if result.get_type_string() != reply:
                raise WifiDirectError(ErrorCode.BAD_RESPONSE)
            unpacked = result.unpack()
            if not isinstance(unpacked, tuple):
                raise WifiDirectError(ErrorCode.BAD_RESPONSE)
            return unpacked
        except self._glib.Error as exc:
            if not cleanup and self._cancelled.is_set():
                raise _Cancelled() from None
            remote = self._gio.dbus_error_get_remote_error(exc) or ''
            if remote in ('org.freedesktop.DBus.Error.UnknownMethod', 'org.freedesktop.DBus.Error.UnknownInterface'):
                code = ErrorCode.UNSUPPORTED
            elif remote.endswith(('.PermissionDenied', '.NotAuthorized', '.AccessDenied')):
                code = ErrorCode.PERMISSION_DENIED
            elif remote in ('org.freedesktop.DBus.Error.ServiceUnknown', 'org.freedesktop.DBus.Error.NameHasNoOwner'):
                code = ErrorCode.UNAVAILABLE
            elif exc.matches(self._gio.io_error_quark(), self._gio.IOErrorEnum.TIMED_OUT):
                code = ErrorCode.TIMEOUT
            else:
                code = ErrorCode.FAILED
            raise WifiDirectError(code) from None

    def _get(self, path: str, interface: str, deadline: float, *, cleanup: bool = False) -> dict[str, Any]:
        values = self._call(path, _PROPERTIES, 'GetAll', '(s)', (interface,),
                            '(a{sv})', deadline, cleanup=cleanup)[0]
        if not isinstance(values, dict):
            raise WifiDirectError(ErrorCode.BAD_RESPONSE)
        return values

    def devices(self, deadline: float) -> tuple[Adapter, ...]:
        props = self._get(_ROOT, _NM, deadline)
        enabled = all(props.get(key) is True for key in
                      ('NetworkingEnabled', 'WirelessEnabled', 'WirelessHardwareEnabled'))
        device_paths = self._call(_ROOT, _NM, 'GetDevices', '()', (), '(ao)', deadline)[0]
        adapters = []
        for path in _paths(device_paths, 'Devices', cap=64):
            props = self._get(path, _DEVICE, deadline)
            if props.get('DeviceType') != 30:
                continue
            interface = props.get('Interface')
            if not isinstance(interface, str) or re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', interface) is None:
                raise WifiDirectError(ErrorCode.BAD_RESPONSE)
            available = enabled and props.get('Managed') is True and props.get('State') == 30 and props.get('ActiveConnection') == '/'
            adapters.append(Adapter(path, interface, available))
        return tuple(adapters)

    def start_find(self, adapter: Adapter, seconds: int, deadline: float) -> None:
        if type(seconds) is not int or not 1 <= seconds <= 60:
            raise ValueError('Invalid discovery timeout.')
        if not any(d.path == adapter.path and d.available for d in self.devices(deadline)):
            raise WifiDirectError(ErrorCode.ADAPTER_UNAVAILABLE)
        self._call(adapter.path, _P2P, 'StartFind', '(a{sv})',
                   ({'timeout': self._glib.Variant('i', seconds)},), '()', deadline)

    def peers(self, adapter: Adapter, deadline: float) -> tuple[ObservedPeer, ...]:
        values = self._get(adapter.path, _P2P, deadline)
        result = []
        for path in _paths(values.get('Peers'), 'WifiP2PPeer')[:self.limits.max_peers]:
            props = self._get(path, _PEER, deadline)
            address = props.get('HwAddress')
            strength = props.get('Strength')
            if not isinstance(address, str) or re.fullmatch(r'(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', address) is None:
                continue
            if address == '00:00:00:00:00:00' or int(address[:2], 16) & 1:
                continue
            if type(strength) is not int or not 0 <= strength <= 100:
                continue
            result.append(ObservedPeer(path, address, _label(props.get('Name')), strength))
        return tuple(result)

    def activate(self, adapter: Adapter, peer: ObservedPeer, connection_uuid: str,
                 deadline: float) -> Activation:
        if not any(d.path == adapter.path and d.available for d in self.devices(deadline)):
            raise WifiDirectError(ErrorCode.ADAPTER_UNAVAILABLE)
        if not any((p.path, p.address, p.name) == (peer.path, peer.address, peer.name)
                   for p in self.peers(adapter, deadline)):
            raise WifiDirectError(ErrorCode.PEER_CHANGED)
        v = self._glib.Variant
        settings = {
            'connection': {'id': v('s', 'Quick Share temporary P2P'),
                           'uuid': v('s', connection_uuid), 'type': v('s', 'wifi-p2p'),
                           'autoconnect': v('b', False)},
            'wifi-p2p': {'peer': v('s', peer.address), 'wps-method': v('u', 4)},
            'ipv4': {'method': v('s', 'auto'), 'never-default': v('b', True),
                     'ignore-auto-routes': v('b', True), 'ignore-auto-dns': v('b', True),
                     'may-fail': v('b', False)},
            'ipv6': {'method': v('s', 'disabled'), 'never-default': v('b', True)},
        }
        response = self._call(_ROOT, _NM, 'AddAndActivateConnection2', '(a{sa{sv}}ooa{sv})',
                              (settings, adapter.path, peer.path,
                               {'persist': v('s', 'volatile'), 'bind-activation': v('s', 'dbus-client')}),
                              '(ooa{sv})', deadline)
        activation = Activation(_path(response[0], 'Settings'), _path(response[1], 'ActiveConnection'),
                                connection_uuid, adapter.path)
        self._activation = activation
        return activation

    def _owned(self, activation: Activation, values: dict[str, Any]) -> bool:
        return (values.get('Uuid') == activation.uuid and values.get('Type') == 'wifi-p2p'
                and values.get('Connection') == activation.settings_path
                and activation.device_path in values.get('Devices', ()))

    def link(self, activation: Activation, deadline: float) -> Link:
        props = self._get(activation.active_path, _ACTIVE, deadline)
        if not self._owned(activation, props):
            raise WifiDirectError(ErrorCode.ACTIVATION_FAILED)
        state = props.get('State')
        if type(state) is not int or not 0 <= state <= 4:
            raise WifiDirectError(ErrorCode.BAD_RESPONSE)
        if state != 2:
            return Link(state, '', ())
        device = self._get(activation.device_path, _DEVICE, deadline)
        if device.get('ActiveConnection') != activation.active_path:
            raise WifiDirectError(ErrorCode.ACTIVATION_FAILED)
        interface = device.get('IpInterface')
        if not isinstance(interface, str) or re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', interface) is None:
            raise WifiDirectError(ErrorCode.BAD_RESPONSE)
        ip4 = device.get('Ip4Config')
        if ip4 == '/':
            return Link(state, interface, ())
        addresses = self._get(_path(ip4, 'IP4Config'), _NM + '.IP4Config', deadline).get('AddressData')
        if not isinstance(addresses, list) or len(addresses) > 16:
            raise WifiDirectError(ErrorCode.BAD_RESPONSE)
        result = []
        for row in addresses:
            try:
                address = ipaddress.IPv4Address(row['address'])
            except (ValueError, KeyError, TypeError):
                continue
            if not (address.is_unspecified or address.is_loopback or address.is_multicast or address.is_reserved):
                result.append(str(address))
        return Link(state, interface, tuple(dict.fromkeys(result)))

    def finish(self, activation: Activation | None, attempted: bool, deadline: float) -> bool:
        # The controller's conservative admission marker may precede our read-only
        # revalidation. Only the native call boundary knows whether a request ran.
        confirmed = not self._activation_requested and activation is None
        if self._connection is None:
            return confirmed
        self._cleanup_token = self._gio.Cancellable.new()
        # Reserve part of the same deadline for closing the private bus identity.
        release_deadline = deadline - min(.25, max(0, deadline - time.monotonic()) / 4)
        try:
            if activation is not None and activation is self._activation:
                active = self._get(_ROOT, _NM, release_deadline, cleanup=True).get('ActiveConnections')
                if activation.active_path not in _paths(active, 'ActiveConnection'):
                    confirmed = True
                else:
                    props = self._get(activation.active_path, _ACTIVE, release_deadline, cleanup=True)
                    if self._owned(activation, props):
                        self._call(_ROOT, _NM, 'DeactivateConnection', '(o)', (activation.active_path,),
                                   '()', release_deadline, cleanup=True)
                        while time.monotonic() < release_deadline:
                            active = self._get(_ROOT, _NM, release_deadline, cleanup=True).get('ActiveConnections')
                            if activation.active_path not in _paths(active, 'ActiveConnection'):
                                confirmed = True
                                break
                            time.sleep(min(.02, max(0, release_deadline - time.monotonic())))
        except Exception:
            confirmed = False
        finally:
            try:
                with self._timer(deadline, self._cleanup_token):
                    self._connection.close_sync(self._cleanup_token)
                confirmed = confirmed and self._connection.is_closed()
            except Exception:
                confirmed = False
            self._connection = None
        return confirmed

    def cancel(self) -> None:
        self._cancelled.set()
        token = self._token
        if token is not None:
            token.cancel()
