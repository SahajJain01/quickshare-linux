"""Opt-in Bluetooth Classic byte streams, independent of GTK and BLE.

Import and construction are passive. See docs/BLUETOOTH-STREAM.md for the
source evidence, approval boundary, API and unimplemented integration gates.
"""
from __future__ import annotations

import base64
import binascii
import errno
import hashlib
import re
import select
import socket
import threading
import time
import uuid
from dataclasses import dataclass

NEARBY_SERVICE_ID = "NearbySharing"


def nearby_service_uuid() -> str:
    """Java UUID.nameUUIDFromBytes(service_id), NOT namespace-based uuid3.

    MD5 is an interoperability identifier here, never authentication.
    """
    digest = hashlib.md5(NEARBY_SERVICE_ID.encode("utf-8"), usedforsecurity=False).digest()
    return str(uuid.UUID(bytes=digest, version=3))


NEARBY_SERVICE_UUID = nearby_service_uuid()


@dataclass(frozen=True)
class NearbyEndpoint:
    """Unauthenticated discovery hints, never a peer-authentication result."""

    endpoint_id: bytes
    endpoint_info: bytes
    pcp: int
    webrtc_connectable: bool
    uwb_address: bytes = b""

    def __post_init__(self):
        if (type(self.endpoint_id) is not bytes or len(self.endpoint_id) != 4
                or type(self.endpoint_info) is not bytes or len(self.endpoint_info) > 131
                or type(self.pcp) is not int or self.pcp not in (1, 2, 3)
                or type(self.webrtc_connectable) is not bool
                or type(self.uwb_address) is not bytes or len(self.uwb_address) not in (0, 2, 8)):
            raise ValueError("invalid immutable Nearby endpoint hints")


def parse_classic_name(name: str) -> NearbyEndpoint:
    """Decode a Nearby V1 Device1.Name, not its user-editable Alias.

    Accept valid PCPs 1/2/3; Quick Share uses 3 (point-to-point). Deliberately
    reject oversized info, unknown UWB sizes and trailing data rather than
    inheriting the reference decoder's truncation/permissiveness.
    """
    if not isinstance(name, str) or not 1 <= len(name) <= 208:
        raise ValueError("invalid Nearby Classic name")
    if re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", name) is None:
        raise ValueError("invalid Nearby Classic name")
    try:
        raw = base64.b64decode(name + "=" * (-len(name) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("invalid Nearby Classic name") from None
    canonical = base64.urlsafe_b64encode(raw).decode("ascii")
    if name not in (canonical, canonical.rstrip("=")) or len(raw) < 16:
        raise ValueError("invalid Nearby Classic name")
    if raw[0] >> 5 != 1 or raw[0] & 31 not in (1, 2, 3):
        raise ValueError("unsupported Nearby Classic version or PCP")
    if raw[5:8] != hashlib.sha256(NEARBY_SERVICE_ID.encode("utf-8")).digest()[:3]:
        raise ValueError("not a Nearby Sharing endpoint")
    size = raw[15]
    end = 16 + size
    if size > 131 or len(raw) < end:
        raise ValueError("invalid Nearby endpoint info")
    tail = raw[end:]
    if tail and (tail[0] not in (0, 2, 8) or len(tail) != 1 + tail[0]):
        raise ValueError("invalid Nearby UWB address")
    return NearbyEndpoint(raw[1:5], raw[16:end], raw[0] & 31, bool(raw[8] & 1), tail[1:])


def build_connection_request(local_endpoint: NearbyEndpoint) -> bytes:
    """Pure handoff to the existing initiator encoder, with the correct medium.

    This is the LOCAL identity, shared with discovery, not the selected peer's.
    Does not perform UKEY2, accept a PIN, or approve an attachment.
    """
    if (not isinstance(local_endpoint, NearbyEndpoint) or local_endpoint.pcp != 3
            or not local_endpoint.endpoint_id.isascii()):
        raise ValueError("a local ASCII point-to-point endpoint is required")
    from quickshare.proto import offline_wire_formats_pb2 as off_pb2
    from quickshare.send import build_connection_request as encode_request

    wire = encode_request(local_endpoint.endpoint_id, local_endpoint.endpoint_info)
    frame = off_pb2.OfflineFrame.FromString(wire)
    frame.v1.connection_request.mediums[:] = [off_pb2.ConnectionRequestFrame.BLUETOOTH]
    return frame.SerializeToString()


@dataclass(frozen=True)
class RfcommTarget:
    """Selected adapter, remote endpoint and caller-resolved SDP service channel."""

    local_address: str
    peer_address: str
    channel: int
    service_uuid: str
    endpoint: NearbyEndpoint

    def __post_init__(self):
        for address in (self.local_address, self.peer_address):
            if (not isinstance(address, str)
                    or re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", address) is None
                    or address.upper() in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF")):
                raise ValueError("a concrete Bluetooth address is required")
        if self.local_address.upper() == self.peer_address.upper():
            raise ValueError("local and remote Bluetooth devices must differ")
        if type(self.channel) is not int or not 1 <= self.channel <= 30:
            raise ValueError("an SDP-resolved RFCOMM channel from 1 to 30 is required")
        if not isinstance(self.service_uuid, str) or self.service_uuid.lower() != NEARBY_SERVICE_UUID:
            raise ValueError("the Nearby Sharing RFCOMM service is required")
        if not isinstance(self.endpoint, NearbyEndpoint) or self.endpoint.pcp != 3:
            raise ValueError("a point-to-point Nearby endpoint is required")


def _seconds(value, maximum: float) -> float:
    if type(value) not in (int, float) or not 0 < value <= maximum:
        raise ValueError("Bluetooth timeout must be positive, finite and within its cap")
    return float(value)


@dataclass(frozen=True, eq=False)
class ConnectionRequest:
    """Opaque, adapter-bound one-shot approval intent; use prepare(), not this constructor."""

    target: RfcommTarget
    expires_at: float
    connect_timeout: float
    io_timeout: float


def _rfcomm_socket():
    return socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)


def _close_socket(raw) -> None:
    try:
        raw.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    raw.close()


class _Operation:
    def __init__(self, request, release):
        self.request = request
        self._release = release
        self._lock = threading.Lock()
        self._raw = None
        self._error = None
        self._timer = threading.Timer(max(0, request.expires_at - time.monotonic()), self._expire)
        self._timer.daemon = True

    def start(self):
        self._timer.start()

    def _expire(self):
        self.close(TimeoutError("Bluetooth lifetime expired"))

    def check(self):
        if time.monotonic() >= self.request.expires_at:
            self._expire()
        with self._lock:
            if self._error is not None:
                raise self._error

    def attach(self, raw):
        with self._lock:
            rejected = self._error is not None
            if not rejected:
                self._raw = raw
        if rejected:
            _close_socket(raw)
        self.check()

    def close(self, error=None):
        with self._lock:
            if self._error is not None:
                return
            self._error = error or ConnectionAbortedError("Bluetooth stream closed")
            raw, self._raw = self._raw, None
            self._timer.cancel()
        if raw is not None:
            _close_socket(raw)
        self._release(self)


def _wait(raw, *, reading: bool, deadline: float, operation: _Operation) -> None:
    while True:
        operation.check()
        remaining = min(deadline, operation.request.expires_at) - time.monotonic()
        if remaining <= 0:
            error = TimeoutError("Bluetooth operation timed out")
            operation.close(error)
            raise error
        try:
            readable, writable, _ = select.select(
                [raw] if reading else [], [] if reading else [raw], [], min(.05, remaining)
            )
        except (OSError, ValueError):
            operation.check()
            raise
        operation.check()
        if time.monotonic() >= deadline:
            continue
        if readable or writable:
            return


class BluetoothStream:
    """Socket-like ordered byte stream; no protocol approval or delivery claims."""

    def __init__(self, raw, operation: _Operation):
        self._raw = raw
        self._operation = operation
        self.target = operation.request.target
        self._timeout = operation.request.io_timeout

    def recv(self, size: int) -> bytes:
        self._operation.check()
        if size == 0:
            return b""
        deadline = time.monotonic() + self._timeout
        while True:
            _wait(self._raw, reading=True, deadline=deadline, operation=self._operation)
            try:
                result = self._raw.recv(size)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                self._operation.check()
                self.close()
                raise
            self._operation.check()
            return result

    def sendall(self, data) -> None:
        self._operation.check()
        remaining = memoryview(data).cast("B")
        deadline = time.monotonic() + self._timeout
        while remaining:
            _wait(self._raw, reading=False, deadline=deadline, operation=self._operation)
            try:
                sent = self._raw.send(remaining)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                self._operation.check()
                self.close()
                raise
            if sent == 0:
                self.close()
                raise ConnectionError("Bluetooth stream closed during send")
            remaining = remaining[sent:]
        self._operation.check()

    def fileno(self) -> int:
        return self._raw.fileno()

    def settimeout(self, timeout: float) -> None:
        self._timeout = _seconds(timeout, 30)

    def gettimeout(self) -> float:
        return self._timeout

    def shutdown(self, how=socket.SHUT_RDWR) -> None:
        """Only full shutdown is supported; stop all owned I/O."""
        if how != socket.SHUT_RDWR:
            raise ValueError("Bluetooth stream supports full shutdown only")
        self.close()

    def __enter__(self):
        self._operation.check()
        return self

    def __exit__(self, *_):
        self.close()

    def close(self) -> None:
        self._operation.close()


class BluetoothStreamAdapter:
    """Passive until a current prepare() request is opened with literal approval."""

    def __init__(self, *, enabled: bool = False, socket_factory=None):
        self._enabled = enabled is True
        self._factory = _rfcomm_socket if socket_factory is None else socket_factory
        self._lock = threading.Lock()
        self._pending = None
        self._closed = False
        self._active = None

    def prepare(self, target: RfcommTarget, *, lifetime: float = 120.0,
                connect_timeout: float = 10.0, io_timeout: float = 10.0) -> ConnectionRequest:
        if not isinstance(target, RfcommTarget):
            raise ValueError("a selected RFCOMM target is required")
        lifetime = _seconds(lifetime, 300)
        connect_timeout = _seconds(connect_timeout, 15)
        io_timeout = _seconds(io_timeout, 30)
        with self._lock:
            if self._closed:
                raise RuntimeError("Bluetooth adapter is closed")
            if self._active is not None:
                raise RuntimeError("Bluetooth adapter already has an active operation")
            request = ConnectionRequest(target, time.monotonic() + lifetime, connect_timeout, io_timeout)
            self._pending = request
            return request

    def open(self, request: ConnectionRequest, *, approved: bool = False) -> BluetoothStream:
        with self._lock:
            if (not isinstance(request, ConnectionRequest) or request is not self._pending
                    or self._closed or self._active is not None):
                raise PermissionError("Bluetooth approval is no longer current")
            self._pending = None
            if not self._enabled or approved is not True:
                raise PermissionError("Bluetooth connection is not approved")
            if time.monotonic() >= request.expires_at:
                raise TimeoutError("Bluetooth approval expired")
            operation = _Operation(request, self._release)
            self._active = operation
        try:
            operation.start()
            raw = self._factory()
            operation.attach(raw)
            # Linux UAPI: SOL_BLUETOOTH=274, BT_SECURITY=4,
            # struct bt_security { uint8_t level, key_size; }; LOW=1.
            raw.setsockopt(274, 4, b"\x01\x00")
            operation.check()
            raw.setblocking(False)
            operation.check()
            raw.bind((request.target.local_address, 0))
            operation.check()
            result = raw.connect_ex((request.target.peer_address, request.target.channel))
            if result in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR):
                _wait(raw, reading=False, deadline=time.monotonic() + request.connect_timeout,
                      operation=operation)
                result = raw.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if result not in (0, errno.EISCONN):
                raise OSError(result, "Bluetooth connection failed")
            local, peer = raw.getsockname(), raw.getpeername()
            if (local[0].upper() != request.target.local_address.upper()
                    or peer[0].upper() != request.target.peer_address.upper()
                    or peer[1] != request.target.channel):
                raise PermissionError("Bluetooth socket does not match the selected target")
            operation.check()
            return BluetoothStream(raw, operation)
        except BaseException:
            operation.close()
            raise

    def _release(self, operation):
        with self._lock:
            if self._active is operation:
                self._active = None

    def cancel(self) -> None:
        """Revoke the current request/stream; a fresh prepare() may be used later."""
        with self._lock:
            self._pending = None
            operation = self._active
        if operation is not None:
            operation.close(ConnectionAbortedError("Bluetooth operation canceled"))

    def close(self) -> None:
        with self._lock:
            self._closed = True
        self.cancel()
