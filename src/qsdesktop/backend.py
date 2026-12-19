"""Opt-in LAN adapter for :mod:`qsdesktop.interface`, NOT the default backend.

Integration/privacy contract
----------------------------
* Construction/subscription perform no networking, listener/advertising, GTK or
  clipboard access, or output-directory creation. Explicit browse calls
  quickshare.discover.browse in an owned, killable spawned process.
* Visibility binds one enumerated local IPv4 address, never 0.0.0.0, advertises
  on that interface and expires after 600 seconds by default. Names are generic
  and endpoint/host IDs ephemeral. Repeated ON does not renew the deadline.
  OFF/close close the listener/current connection and synchronously signal the
  owned advertiser's cancellation, including during startup. Visibility(False)
  follows confirmed teardown, not merely an OFF request. VisibilityFailed uses
  False for confirmed-off startup failure and None for unconfirmed shutdown.
* One incoming OR outgoing session at a time. The sender sends an authenticated
  metadata introduction BEFORE its local PIN choice, so the receiving UI can
  display the same PIN. No attachment content is sent until BOTH fresh literal
  True local comparison and authenticated remote ACCEPT. Every incoming offer
  also needs explicit, one-shot consent. Decisions are operation/epoch/deadline
  bound; unique nonempty offer IDs are revoked on resolution/timeout/cancel/close.
* Every authenticated incoming desktop session injects one InboundControl into
  ReceiveSession. The transport gate never separately observes sharing frames;
  the parked-consent reader uses that same bounded assembly and policy. It is
  joined before local approval, writer creation or sharing ACCEPT. Peer ACCEPT,
  progress/start_transfer and bandwidth retry cannot grant/renew consent.
  Revocation signals admission synchronously and queues cleanup, never entering
  policy methods from an in-policy callback or a synchronous signal handler.
* Mixed outgoing files+text are rejected: send them in separate sessions.
  Incoming mixed offers share consent, but publication is not transactional:
  earlier published attachments survive later failure/cancellation. Paths are
  walked through O_NOFOLLOW directory FDs; missing directories are created
  owner-only, unsafe existing directories/symlinks rejected, never chmodded.
  Default output is ~/.local/share/quickshare/received. Text/URLs become private
  plain .txt files, never opened, launched or copied to a clipboard.
* FILE and text persistence pin the approved receive-directory inode from the
  offer through publication. FILE writer-open, content admission, actual writer
  FD and pre/post-link gates share text's no-follow identity/owner/private-mode
  checks. Both paths recheck after final verification/private cleanup, before
  ACK. No modes are repaired. Checks are not a lease against same-UID mutation;
  a change during a real link can still leave a possible publication.
* Declining with an incomplete authenticated pending sharing control can wait
  for the sole reader's bounded handoff (io_timeout plus two 0.1-second join
  allowances, also constrained by consent/session deadlines), then close as a
  failed handoff rather than an ordinary decline. This known limitation avoids
  discarding live assembly or introducing a second reader/sequence owner.
* cancel/close shut real TCP sockets. Filesystem cleanup and advertiser teardown
  run off the caller thread; transfer terminal events follow worker cleanup.
  Incomplete cleanup is disclosed. PublicationError(published=True), including
  cancellation after a real link, reports 'a file may remain', never rollback or
  discard. Published paths are not unlinked on behalf of cancellation.
  Post-close dispatch is limited to offer revocation/unconfirmed teardown, plus
  callbacks already dispatched. Late choices cannot revive a closed operation.
  wait_closed(timeout) is an optional OFF-UI barrier: False means a held worker,
  callback or failed teardown, not successful closure.

Receipt semantics, dependencies and remaining limitations
--------------------------------------------------------
A sender reports complete only after authenticated matching ID/offset receipts
for EVERY attachment AFTER its final chunk was transmitted. An independent
reader handles keepalive, peer cancel/error and receipts during local consent
and streaming. EOF/no ACK is failed with 'receipt unverified', not success:
Android peers omitting optional receipts may receive content without a confirmed
completion in this UI. A peer ACK asserts protocol receipt, not independent
content verification or durable remote storage. ReceiveSession must invoke a
callable on_text before marking/ACKing text and recheck cancellation afterward;
this adapter persists text in that callback. Failed/uncertain persistence never
sends a success ACK. This depends on the hardened receive/send private helpers,
not just the desktop interface. _ReceiveGate supplies incoming keepalive ACKs
because ReceiveSession currently does not send them itself.

The interface fingerprint (name/index/address/netmask) is freshly checked for
operations/connections and by active-session/visibility watchdogs. Observed
change, including a same-IP netmask change or enumeration failure, invalidates
discovery and closes sharing; create a new backend and browse again. Linux
SO_BINDTODEVICE pins TCP ingress/egress when permitted. Otherwise verified
IP_UNICAST_IF pins unicast egress, with an explicit warning that ingress NIC
cannot be enforced. If neither pin works, fail closed. Enumeration/socket I/O
is not an atomic network-configuration lease. SSID/BSSID and network transitions
preserving the complete fingerprint are not detectable. IPv4 subnet policy is
not proof of same-Wi-Fi membership; select address/interface on multi-NIC hosts.

There is no Bluetooth, Wi-Fi Direct, contacts/certificate authentication,
autoaccept, resume or retry. PIN comparison remains mandatory; advertised names
are untrusted identity hints. Queued/in-flight multicast packets cannot be
retracted or totally ordered against OFF; remote caches can remain stale. Owned
child cancellation prevents a held startup from later initiating registration,
and teardown closes its sockets, but cannot undo a library call already running.
Injected providers are trusted test/integration dependencies and must honor
cancellation and bounded start/stop; arbitrary blocked injected Python callbacks
and local filesystem I/O cannot be forcibly killed. Same-UID filesystem mutation
is not a sandbox boundary. Process timeouts include bounded terminate/kill grace.

This remains an integration candidate, not an independent review of protocol
crypto, framing, UKEY2 or receive. Offline tests use actual socketpairs, loopback
backends and GTK dialogs, not a phone or live multicast. Keep the unavailable
application default until independent review and deliberate integration.
"""
from __future__ import annotations

import ipaddress
import math
import multiprocessing
import os
from pathlib import Path
import secrets
import select
import socket
import stat
import sys
import threading
import time
import uuid
from urllib.parse import urlsplit
from dataclasses import dataclass, field

from .interface import (BackendUnavailable, Device, Devices, Error, Offer, OfferRevoked,
                        Transfer, Visibility, VisibilityFailed, FINISHED_DISCONNECTED, FINISHED_NO_ACK)


@dataclass(frozen=True)
class Limits:
    browse_seconds: float = 2.0
    connect_timeout: float = 5.0
    io_timeout: float = 10.0
    offer_timeout: float = 60.0
    session_timeout: float = 300.0
    ack_timeout: float = 5.0
    max_text_bytes: int = 1024 * 1024
    max_files: int = 32
    max_file_bytes: int = 256 * 1024**2
    max_total_bytes: int = 512 * 1024**2
    max_texts: int = 8
    visibility_seconds: float = 600.0
    max_discovered: int = 128
    device_ttl: float = 60.0
    discovery_timeout: float = 8.0
    advertiser_timeout: float = 5.0

    def __post_init__(self):
        time_caps = dict(browse_seconds=5, connect_timeout=30, io_timeout=60,
                         offer_timeout=120, session_timeout=600, ack_timeout=30,
                         visibility_seconds=600, device_ttl=300, discovery_timeout=15,
                         advertiser_timeout=15)
        quota_caps = dict(max_text_bytes=1024**2, max_files=128,
                          max_file_bytes=256 * 1024**2, max_total_bytes=512 * 1024**2,
                          max_texts=32, max_discovered=128)
        for name, cap in time_caps.items():
            value = getattr(self, name)
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= cap:
                raise ValueError("Timeouts must be finite, positive and within desktop policy.")
        for name, cap in quota_caps.items():
            value = getattr(self, name)
            if type(value) is not int or not 0 < value <= cap:
                raise ValueError("Quotas must be positive integers within desktop policy.")


@dataclass(frozen=True)
class _Peer:
    endpoint_id: bytes
    device_name: str
    address: str
    port: int


@dataclass
class _Operation:
    peer: str
    incoming: bool = False
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    cancel: threading.Event = field(default_factory=threading.Event)
    sock: object = None
    decision: object = None
    from_send_button: bool = False
    saved: tuple = field(default=(), repr=False)
    deadline: float = 0
    progress: float = 0
    receiver: object = None
    visibility_epoch: int = 0
    done: threading.Event = field(default_factory=threading.Event)
    cancel_failed: bool = False
    cancel_detail: str = "Sharing cancelled; connection closed. Already saved attachments are kept."
    remote_answer: threading.Event = field(default_factory=threading.Event)
    remote_accepted: threading.Event = field(default_factory=threading.Event)
    write_lock: threading.RLock = field(default_factory=threading.RLock)
    expected_receipts: dict = field(default_factory=dict)
    received_receipts: set = field(default_factory=set)
    payloads_ended: set = field(default_factory=set)
    receipts_done: threading.Event = field(default_factory=threading.Event)
    content_sent: threading.Event = field(default_factory=threading.Event)
    ack_deadline: float = 0
    incoming_payload_ids: set = field(default_factory=set)
    consent_deadline: float = 0
    offers: list = field(default_factory=list)


class _Stopped(Exception):
    pass


class _ReceiptMissing(Exception):
    pass


class _NetworkChanged(Exception):
    pass


class _PeerCancelled(Exception):
    pass


class _PeerDisconnected(Exception):
    pass


class _PeerError(Exception):
    pass


def _standalone_web_link(value: str) -> bool:
    """Classify for metadata only. Never resolve, open or rewrite the input."""
    if not value[:8].lower().startswith(('http://', 'https://')):
        return False
    if not value.isprintable() or ' ' in value or '\\' in value:
        return False
    try:
        parts = urlsplit(value)
        return bool(parts.hostname and parts.username is None and parts.port != 0)
    except ValueError:
        return False


def _new_payload_id(used: set[int]) -> int:
    """Allocate a distinct positive attachment identifier within a session."""
    for _ in range(128):
        candidate = secrets.randbits(63)
        if candidate and candidate not in used:
            used.add(candidate)
            return candidate
    raise ValueError("Could not allocate a unique payload identifier.")


def _peer_control(transfer, identifiers=None):
    from quickshare.proto import offline_wire_formats_pb2 as off
    if ({field.name for field, _ in transfer.ListFields()} != {"packet_type", "payload_header", "control_message"}
            or transfer.packet_type != off.PayloadTransferFrame.CONTROL
            or not transfer.payload_header.HasField("id")
            or not transfer.control_message.HasField("event")):
        raise ValueError("Invalid peer payload control.")
    identifier, message = transfer.payload_header.id, transfer.control_message
    if identifiers is not None and identifier not in identifiers:
        raise ValueError("Peer control referenced an unoffered payload.")
    if message.HasField("offset") and message.offset < 0:
        raise ValueError("Invalid peer payload control offset.")
    if message.event == off.PayloadTransferFrame.ControlMessage.PAYLOAD_CANCELED:
        raise _PeerCancelled()
    if message.event == off.PayloadTransferFrame.ControlMessage.PAYLOAD_ERROR:
        raise _PeerError()
    if message.event != off.PayloadTransferFrame.ControlMessage.PAYLOAD_RECEIVED_ACK or not message.HasField("offset"):
        raise ValueError("Invalid peer receipt.")
    return identifier, message.offset


def _sharing_cancel(data):
    from quickshare.proto import wire_format_pb2 as wf
    frame = wf.Frame.FromString(data)
    if frame.v1.type != wf.V1Frame.CANCEL:
        return False
    if frame.version != wf.Frame.V1 or {field.name for field, _ in frame.v1.ListFields()} != {"type"}:
        raise ValueError("Invalid sharing cancellation.")
    return True


def _validate_sharing(data, expected):
    """Validate the expected authenticated sharing envelope, not just its bytes."""
    from quickshare.proto import wire_format_pb2 as wf
    if len(data) > 256 * 1024:
        raise ValueError("Sharing control exceeds desktop policy.")
    frame = wf.Frame.FromString(data)
    body = {wf.V1Frame.PAIRED_KEY_ENCRYPTION: "paired_key_encryption",
            wf.V1Frame.PAIRED_KEY_RESULT: "paired_key_result",
            wf.V1Frame.RESPONSE: "connection_response",
            wf.V1Frame.INTRODUCTION: "introduction"}[expected]
    if (frame.version != wf.Frame.V1 or not frame.HasField("v1")
            or frame.v1.type != expected or not frame.v1.HasField(body)
            or {field.name for field, _ in frame.v1.ListFields()} != {"type", body}):
        raise ValueError("Unexpected, unsupported or out-of-order sharing control.")
    if expected == wf.V1Frame.PAIRED_KEY_ENCRYPTION:
        encryption = frame.v1.paired_key_encryption
        if not encryption.signed_data or not encryption.secret_id_hash:
            raise ValueError("Paired-key encryption metadata is missing.")
    if expected == wf.V1Frame.PAIRED_KEY_RESULT:
        result = frame.v1.paired_key_result
        if not result.HasField("status") or result.status not in (wf.PairedKeyResultFrame.SUCCESS, wf.PairedKeyResultFrame.UNABLE):
            raise ValueError("Paired-key verification failed or is indeterminate.")
    return frame


class _ControlAssembly:
    """One bounded, contiguous BYTES control payload, never attachment content."""
    def __init__(self):
        self.identifier = self.total = None
        self.body = bytearray()
        self.packets = 0

    def feed(self, transfer):
        from quickshare.proto import offline_wire_formats_pb2 as off
        header, chunk = transfer.payload_header, transfer.payload_chunk
        self.packets += 1
        if (self.packets > 1024 or transfer.packet_type != off.PayloadTransferFrame.DATA
                or {field.name for field, _ in transfer.ListFields()} != {"packet_type", "payload_header", "payload_chunk"}
                or not header.HasField("id") or not header.HasField("total_size")
                or header.type != off.PayloadTransferFrame.PayloadHeader.BYTES
                or not 0 <= header.total_size <= 256 * 1024 or not chunk.HasField("offset")
                or chunk.flags not in (0, off.PayloadTransferFrame.PayloadChunk.LAST_CHUNK)):
            raise ValueError("Invalid sharing control payload.")
        if self.identifier is None:
            self.identifier, self.total = header.id, header.total_size
        if (header.id != self.identifier or header.total_size != self.total
                or chunk.offset != len(self.body) or len(self.body) + len(chunk.body) > self.total):
            raise ValueError("Interleaved, inconsistent or unordered sharing control.")
        self.body.extend(chunk.body)
        if chunk.flags == off.PayloadTransferFrame.PayloadChunk.LAST_CHUNK:
            if len(self.body) != self.total:
                raise ValueError("Truncated sharing control.")
            return bytes(self.body)
        return None


@dataclass(frozen=True)
class _PendingFrame:
    """Desktop-private plaintext intent, NEVER a wire-ready SecureMessage."""
    clear: bytes


class _ReceiveGate:
    """Decrypt once and handle bounded LAN transport controls only.

    ReceiveSession owns assembly and the single injected inbound sharing policy
    across both readers. Never observe sharing bytes here a second time.
    Its encrypt/send API is adapted as one deferred send: encrypt returns an
    immutable intent, and the desktop glue encrypts AND writes under write_lock.
    Locking only its already-encrypted result could reverse sequence numbers
    relative to transport replies; holding a lock across two API calls could
    leak the lock on failure. Only this gate's paired sender accepts the intent.
    """
    def __init__(self, channel, transport=None):
        self.channel = channel
        self.transport = transport

    def encrypt(self, data):
        return _PendingFrame(data)

    def decrypt(self, data):
        from quickshare import receive
        from quickshare.proto import offline_wire_formats_pb2 as off
        clear = self.channel.decrypt(data)
        frame = receive.parse_offline_frame(clear)
        if frame.v1.type in (off.V1Frame.KEEP_ALIVE, off.V1Frame.BANDWIDTH_UPGRADE_RETRY) and self.transport is not None:
            self.transport(frame)
        return clear


def _incoming_summary(files, texts, total):
    """Bound this offer's declared metadata to the shell's 300-char label.

    These are untrusted labels/types, not verified content or destination paths.
    Render only here (never in progress/errors), with explicit preview omission.
    ReceiveSession already supplies defensive, sanitized offer copies; do not
    mutate them or consult later policy/UI state to describe a different offer.
    """
    import unicodedata
    from quickshare.proto import wire_format_pb2 as wf

    def label(value):
        clean = "".join(char for char in value if not unicodedata.category(char).startswith("C")
                        and unicodedata.category(char) not in ("Zl", "Zp")) or "(untitled)"
        # Offer.summary is plain text. GTK renders it with markup disabled; an
        # HTML escape here changes the actual name that the recipient sees.
        return clean if len(clean) <= 39 else clean[:39] + "…"

    files, texts = tuple(files), tuple(texts)
    cohort = [("File", wf.FileMetadata.Type.Name(item.type), item.name) for item in files]
    cohort += [("Text", wf.TextMetadata.Type.Name(item.type), item.text_title) for item in texts]
    entries = [f'{kind} {declared_type}: "{label(name)}"' for kind, declared_type, name in cohort[:3]]
    if len(cohort) > 3:
        entries.append(f"{len(cohort) - 3} more attachment(s) not shown")
    return (f"Receive {len(files)} file(s) and {len(texts)} text attachment(s), {total} bytes; "
            + "; ".join(entries))


class _Decision:
    def __init__(self, backend, operation, timeout):
        self.backend = backend
        self.operation = operation
        self.deadline = min(operation.deadline, time.monotonic() + timeout)
        self.event = threading.Event()
        self.accepted = False
        self.offer_id = operation.id + ":" + uuid.uuid4().hex
        self.revoked = False

    def __call__(self, answer):
        with self.backend._lock:
            if self.event.is_set():
                return
            self.accepted = (answer is True and not self.backend._closed
                             and self.backend._operation is self.operation
                             and not self.operation.cancel.is_set()
                             and time.monotonic() < self.deadline)
            self.event.set()


class _Socket:
    """A real socket with a per-call and absolute session deadline."""
    def __init__(self, raw, operation, limits):
        self.raw, self.operation, self.limits = raw, operation, limits
        self.phase_deadline = operation.deadline

    def _prepare(self, timeout):
        if self.operation.cancel.is_set():
            raise _Stopped()
        remaining = min(self.operation.deadline, self.phase_deadline) - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("session deadline exceeded")
        self.raw.settimeout(min(timeout, remaining))

    def connect(self, address):
        self._prepare(self.limits.connect_timeout)
        self.raw.connect(address)

    def recv(self, size):
        self._prepare(self.limits.io_timeout)
        return self.raw.recv(size)

    def sendall(self, value):
        self._prepare(self.limits.io_timeout)
        self.raw.sendall(value)

    def close(self):
        try:
            self.raw.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.raw.close()


def _close_socket(sock):
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()


def _open_private_directory(path, *, create):
    """Return an owned directory FD; no symlink following or chmod repairs."""
    path = Path(path).absolute()
    if ".." in path.parts:
        raise ValueError("Receive directory must not contain parent traversal.")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:]:
            if create:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("Receive directory must be owner-only and owned by this user.")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _private_directory(path, *, create):
    """Walk using directory FDs, never resolving symlinks or chmodding a path."""
    path = Path(path).absolute()
    fd = _open_private_directory(path, create=create)
    try:
        info = os.fstat(fd)
        return path, (info.st_dev, info.st_ino)
    finally:
        os.close(fd)


def _advertise_process(options, pipe, cancel=None):
    from zeroconf import IPVersion, ServiceInfo, Zeroconf
    from quickshare import mdns
    name, port, address, endpoint = options
    zc = None
    try:
        if cancel is not None and cancel.is_set():
            return
        zc = Zeroconf(interfaces=[address], ip_version=IPVersion.V4Only)
        info = ServiceInfo(type_=mdns.SERVICE_TYPE,
            name=f"{mdns.build_service_instance_name(endpoint)}.{mdns.SERVICE_TYPE}",
            server=f"qs-{secrets.token_hex(8)}.local.", addresses=[socket.inet_aton(address)],
            port=port, properties={b"n": mdns.build_endpoint_info_txt_value(name, mdns.ShareTargetType.LAPTOP),
                                   b"IPv4": address.encode("ascii")})
        if cancel is not None and cancel.is_set():
            return
        zc.register_service(info, allow_name_change=False)
        if cancel is not None and cancel.is_set():
            return
        pipe.send(True)
        next_announce = time.monotonic() + 60
        while cancel is None or not cancel.is_set():
            if pipe.poll(.1):
                pipe.recv()  # Fixed stop message from the owner.
                break
            if time.monotonic() >= next_announce:
                if cancel is not None and cancel.is_set():
                    break
                zc.update_service(info)
                next_announce = time.monotonic() + 60
    except BaseException:
        try:
            pipe.send(False)
        except (OSError, EOFError):
            pass
    finally:
        if zc is not None:
            zc.close()
        pipe.close()


class _LanAdvertiser:
    """A bounded, killable mDNS owner; no hostname or stable endpoint ID."""
    def __init__(self, *, device_name, port, address, endpoint_id, cancel, timeout=5,
                 worker=None):
        self.options = device_name, port, address, endpoint_id
        self.cancel, self.timeout = cancel, timeout
        self.worker = worker or _advertise_process
        self.process = self.pipe = None
        self.worker_cancel = None

    def request_stop(self):
        """Signal the owned child synchronously; never wait for network I/O."""
        self.cancel.set()
        if self.worker_cancel is not None:
            self.worker_cancel.set()

    def start(self):
        if self.cancel.is_set():
            raise _Stopped()
        context = multiprocessing.get_context("spawn")
        parent, child = context.Pipe()
        self.pipe = parent
        self.worker_cancel = context.Event()
        self.process = context.Process(target=self.worker, args=(self.options, child, self.worker_cancel), daemon=True)
        deadline = time.monotonic() + self.timeout
        try:
            if self.cancel.is_set():
                self.worker_cancel.set()
                raise _Stopped()
            self.process.start()
            child.close()
            while time.monotonic() < deadline:
                if self.cancel.is_set():
                    raise _Stopped()
                if parent.poll(.02):
                    if parent.recv() is not True:
                        raise RuntimeError("Advertisement failed.")
                    if self.cancel.is_set():
                        raise _Stopped()
                    return
                if not self.process.is_alive():
                    raise RuntimeError("Advertisement worker exited.")
            raise TimeoutError("Advertisement startup timed out.")
        except BaseException:
            self.stop()
            raise
        finally:
            child.close()

    def stop(self):
        if self.pipe is not None:
            self.request_stop()
            try:
                self.pipe.send("stop")
            except (OSError, EOFError):
                pass
            self.pipe.close()
            self.pipe = None
        _stop_process(self.process, grace=.15)

    def is_alive(self):
        return self.process is not None and self.process.is_alive()


class _Advertisement:
    """Serialize start/stop once; callbacks never own this resource lock."""
    def __init__(self, wrapped, cancel=None):
        self.wrapped = wrapped
        self.lock = threading.Lock()
        self.stopped = False
        self.cancel = cancel or threading.Event()

    def request_stop(self):
        self.cancel.set()
        if isinstance(self.wrapped, _LanAdvertiser):
            self.wrapped.request_stop()

    def start(self):
        with self.lock:
            if not self.stopped and not self.cancel.is_set():
                self.wrapped.start()

    def stop(self):
        self.request_stop()
        with self.lock:
            if not self.stopped:
                self.wrapped.stop()
                self.stopped = True

    def is_alive(self):
        check = getattr(self.wrapped, "is_alive", None)
        return not self.stopped and (check() if callable(check) else True)


def _stop_process(process, grace=.1):
    if process is None or process.pid is None:
        return
    process.join(grace)
    if process.is_alive():
        process.terminate()
        process.join(.5)
    if process.is_alive():
        process.kill()
        process.join(.5)
    if process.is_alive():
        raise RuntimeError("A transport worker could not be stopped.")


def _call_process(fn, args, kwargs, pipe):
    try:
        result = fn(*args, **kwargs)
        pipe.send((True, result))
    except BaseException:
        # Child diagnostics must not disclose peer data, paths or text bodies.
        try:
            pipe.send((False, None))
        except (OSError, EOFError):
            pass
    finally:
        pipe.close()


class _ProcessCall:
    """Isolate legacy synchronous discovery so close can actually stop mDNS."""
    def __init__(self, fn, args=(), kwargs=None):
        self.fn, self.args, self.kwargs = fn, args, kwargs or {}
        self.process = None

    def run(self, *, cancel, timeout):
        context = multiprocessing.get_context("spawn")
        parent, child = context.Pipe()
        self.process = context.Process(target=_call_process, args=(self.fn, self.args, self.kwargs, child), daemon=True)
        deadline = time.monotonic() + timeout
        try:
            if cancel.is_set():
                raise _Stopped()
            self.process.start()
            child.close()
            while time.monotonic() < deadline:
                if cancel.is_set():
                    raise _Stopped()
                if parent.poll(.02):
                    success, value = parent.recv()
                    if not success:
                        raise RuntimeError("Discovery worker failed.")
                    return value
                if not self.process.is_alive():
                    raise RuntimeError("Discovery worker exited without a result.")
            raise TimeoutError("Discovery timed out.")
        finally:
            parent.close()
            child.close()
            _stop_process(self.process)


def _discover(seconds, *, address, cancel, timeout=8):
    from quickshare import discover
    return _ProcessCall(discover.browse, (seconds,), dict(address=address)).run(cancel=cancel, timeout=timeout)


class QuickShareBackend:
    """Explicitly activated backend; dependencies can be replaced for offline tests.

    discover_fn(seconds, *, address, cancel) returns discovered protocol devices.
    Injected discovery must honor cancel and return within its specified budget.

    advertiser_factory(*, device_name, port, address, endpoint_id, cancel)
    constructs a passive object with bounded start()/stop() and optional
    is_alive(). Injected dependencies are trusted: they must honor cancellation
    and must not create unowned networking; Python cannot kill an injected
    thread. The production discovery/advertiser use owned spawned processes.

    socket_factory(family, type) returns a real socket-compatible object. All
    transfer sockets are tracked before connect/handshake, bound to the selected
    interface, deadline-limited and shutdown on cancellation. Event handlers may
    be concurrent and must return promptly (GTK's handler just enqueues events).
    """
    supports_radio_controls = True

    def __init__(self, *, address=None, interface=None, output_dir=None,
                 device_name="Quick Share", limits=None, discover_fn=None,
                 advertiser_factory=None, socket_factory=None):
        self.limits = limits or Limits()
        self._address = address
        self._network = None
        self._binding = None
        self._network_invalid = threading.Event()
        self._network_reported = threading.Event()
        self._routing_warning = threading.Event()
        self._interface = interface
        self._discover_fn = discover_fn
        self._advertiser_factory = advertiser_factory
        self._socket_factory = socket_factory or socket.socket
        self._lock = threading.RLock()
        self._callback = None
        self._closed = False
        self._browse_cancel = None
        self._threads = set()
        self._devices = {}
        self._operation = None
        self._device_name = device_name
        self._visibility_deadline = None
        self._output_dir = Path(output_dir) if output_dir is not None else Path.home() / ".local/share/quickshare/received"
        self._output_identity = None
        self._visibility_epoch = 0
        self._desired_visible = False
        self._visible = False
        self._keep_visible = False
        self._listener = None
        self._advertiser = None
        self._visibility_worker_started = False
        self._visibility_wake = threading.Event()
        self._visibility_cancel = threading.Event()
        self._shutdown_failed = threading.Event()

    def subscribe(self, on_event):
        if not callable(on_event):
            raise TypeError("event handler must be callable")
        with self._lock:
            if self._closed:
                raise BackendUnavailable("The sharing backend is closed.")
            if self._callback is not None:
                raise BackendUnavailable("The sharing backend already has a subscriber.")
            self._callback = on_event

    def _ready(self):
        if self._closed or self._callback is None:
            raise BackendUnavailable("Subscribe before using an open sharing backend.")
        if self._shutdown_failed.is_set():
            raise BackendUnavailable("Transport shutdown failed; restart the sharing backend.")

    def _emit(self, event, *, visibility_epoch=None):
        with self._lock:
            if visibility_epoch is not None and visibility_epoch != self._visibility_epoch:
                return False
            # Revocation/unknown teardown are allowed after close: a UI may
            # still have an Offer queued, or shutdown may remain unconfirmed.
            post_close = isinstance(event, OfferRevoked) or isinstance(event, VisibilityFailed) and event.visible is None
            callback = None if self._closed and not post_close else self._callback
        if callback is not None:
            try:
                callback(event)
            except Exception:
                # A broken UI cannot grant consent or stop resource teardown.
                return False
            return True
        return False

    def _spawn(self, target, *args):
        def run():
            try:
                target(*args)
            finally:
                with self._lock:
                    self._threads.discard(threading.current_thread())
        worker = threading.Thread(target=run, name="quickshare-worker", daemon=True)
        with self._lock:
            self._threads.add(worker)
            worker.start()
        return worker

    def _select_address(self):
        # Re-enumerate, including prefix/interface identity: the same IP can be
        # reassigned on a different network. Never bless a changed binding.
        import ifaddr
        with self._lock:
            if self._network_invalid.is_set():
                raise _NetworkChanged()
            explicit = self._address
            previous = self._binding
        if explicit is not None:
            candidate = ipaddress.IPv4Address(explicit)
            if candidate.is_unspecified or candidate.is_multicast:
                raise ValueError("Select a specific reachable local IPv4 address.")
        try:
            adapters = ifaddr.get_adapters()
        except Exception:
            with self._lock:
                initialized = self._binding is not None
                if initialized:
                    self._network_invalid.set()
                    self._devices.clear()
            if initialized:
                raise _NetworkChanged() from None
            raise BackendUnavailable("The local interface configuration could not be verified.") from None
        automatic = previous is None and explicit is None and self._interface is None
        if automatic:
            from .lan_choice import ranked
            adapters = ranked(adapters)
        for adapter in adapters:
            if previous is not None and adapter.nice_name != previous[0]:
                continue
            if self._interface is not None and adapter.nice_name != self._interface:
                continue
            if explicit is None and self._interface is None and adapter.nice_name.startswith(
                    ("lo", "docker", "veth", "virbr", "br-", "vmnet")):
                continue
            for item in adapter.ips:
                if not item.is_IPv4 or (explicit is not None and item.ip != explicit):
                    continue
                candidate = ipaddress.IPv4Address(item.ip)
                if (candidate.is_unspecified or candidate.is_multicast
                        or automatic and (candidate.is_link_local or candidate.is_reserved or item.network_prefix > 30)
                        or explicit is None and candidate.is_loopback
                        or not 1 <= item.network_prefix <= 32):
                    continue
                network = ipaddress.IPv4Network(f"{item.ip}/{item.network_prefix}", strict=False)
                index = getattr(adapter, "index", None)
                if not isinstance(index, int) or index <= 0:
                    try:
                        index = socket.if_nametoindex(adapter.nice_name)
                    except OSError:
                        if previous is not None:
                            with self._lock:
                                self._network_invalid.set()
                                self._devices.clear()
                            raise _NetworkChanged() from None
                        raise BackendUnavailable("The local interface index could not be verified.") from None
                binding = (adapter.nice_name, index, item.ip, item.network_prefix)
                with self._lock:
                    if self._binding is not None and binding != self._binding:
                        self._network_invalid.set()
                        self._devices.clear()
                        raise _NetworkChanged()
                    self._binding = binding
                    self._address, self._network = item.ip, network
                return item.ip
        if previous is not None:
            with self._lock:
                self._network_invalid.set()
                self._devices.clear()
            raise _NetworkChanged()
        raise BackendUnavailable("Connect to Wi-Fi or Ethernet, then try again.")

    def _peer_allowed(self, address):
        self._select_address()
        try:
            peer = ipaddress.IPv4Address(address)
            network = self._network
            return (network is not None and peer in network and not peer.is_multicast
                    and not peer.is_unspecified
                    and peer.is_loopback == ipaddress.IPv4Address(self._address).is_loopback
                    and (network.prefixlen >= 31 or peer not in (network.network_address, network.broadcast_address)))
        except (TypeError, ValueError):
            return False

    def _pin_socket(self, raw):
        """Pin Linux egress without elevating privileges; prefer ingress pinning.

        Linux IP_UNICAST_IF (50) is usable without CAP_NET_RAW; it pins egress
        but cannot prove ingress NIC isolation. SO_BINDTODEVICE pins both when
        allowed. Refuse a real LAN socket if neither mechanism is available.
        AF_UNIX is accepted only for explicitly loopback-routed test fixtures.
        """
        self._select_address()
        if raw.family == socket.AF_UNIX and ipaddress.ip_address(self._address).is_loopback:
            return "local-fixture"
        if raw.family != socket.AF_INET or not sys.platform.startswith("linux"):
            raise BackendUnavailable("Interface-pinned IPv4 sockets require Linux.")
        name, index, _, _ = self._binding
        # Accepted sockets inherit the listener's binding. Re-applying an
        # existing SO_BINDTODEVICE can require privileges on Linux, even though
        # setting the first binding on a fresh socket was allowed.
        existing = raw.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 64).rstrip(b"\0")
        if existing == os.fsencode(name):
            return "device"
        if existing:
            raise BackendUnavailable("A socket is bound to a different interface.")
        option = getattr(socket, "IP_UNICAST_IF", 50)
        if raw.getsockopt(socket.IPPROTO_IP, option) == socket.htonl(index):
            return "unicast-only"
        try:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, os.fsencode(name) + b"\0")
            if raw.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 64).rstrip(b"\0") != os.fsencode(name):
                raise OSError("interface binding was not retained")
            return "device"
        except OSError:
            raw.setsockopt(socket.IPPROTO_IP, option, socket.htonl(index))
            if raw.getsockopt(socket.IPPROTO_IP, option) != socket.htonl(index):
                raise BackendUnavailable("The OS could not pin traffic to the selected interface.")
            if not self._routing_warning.is_set():
                self._routing_warning.set()
                self._emit(Error("Outgoing traffic is interface-pinned, but the OS denied ingress NIC isolation."))
            return "unicast-only"

    def browse(self):
        with self._lock:
            self._ready()
            if self._browse_cancel is not None:
                return
            cancel = self._browse_cancel = threading.Event()
        self._spawn(self._browse, cancel)

    def _browse(self, cancel):
        try:
            address = self._select_address()
            if self._discover_fn is None:
                found = _discover(self.limits.browse_seconds, address=address, cancel=cancel,
                                  timeout=self.limits.discovery_timeout)
            else:
                found = self._discover_fn(self.limits.browse_seconds, address=address, cancel=cancel)
            deduplicated = {}
            for index, item in enumerate(found):
                if index >= self.limits.max_discovered * 4:
                    break
                if (not isinstance(item.endpoint_id, bytes) or len(item.endpoint_id) != 4
                        or not isinstance(item.device_name, str) or len(item.device_name) > 255
                        or type(item.port) is not int or not 1 <= item.port <= 65535
                        or not self._peer_allowed(item.address)):
                    continue
                if len(deduplicated) >= self.limits.max_discovered and item.endpoint_id not in deduplicated:
                    continue
                deduplicated[item.endpoint_id] = _Peer(item.endpoint_id, item.device_name, item.address, item.port)
            devices = {}
            for item in deduplicated.values():
                key = uuid.uuid4().hex
                devices[key] = item
            with self._lock:
                if self._closed or cancel.is_set():
                    return
                self._devices = devices
                self._devices_expire = time.monotonic() + self.limits.device_ttl
            self._emit(Devices(tuple(Device(key, item.device_name) for key, item in devices.items())))
        except _NetworkChanged:
            self._network_changed()
        except Exception:
            if not cancel.is_set():
                self._emit(Error("Device discovery failed."))
        finally:
            with self._lock:
                if self._browse_cancel is cancel:
                    self._browse_cancel = None

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._browse_cancel is not None:
                self._browse_cancel.set()
            self._devices.clear()
            operation = self._operation
            if operation is not None:
                operation.cancel.set()
                if operation.receiver is not None:
                    operation.receiver.request_cancel()
                if operation.decision is not None:
                    operation.decision(False)
            self._desired_visible = self._visible = False
            self._visibility_epoch += 1
            listener, self._listener = self._listener, None
            advertiser, self._advertiser = self._advertiser, None
            self._visibility_wake.set()
            self._visibility_cancel.set()
        _close_socket(listener)
        if advertiser is not None:
            advertiser.request_stop()
            self._spawn(self._stop_advertisement, advertiser)
        if operation is not None and operation.sock is not None:
            operation.sock.close()
            if operation.receiver is not None:
                self._spawn(operation.receiver.cancel)
        if operation is not None:
            self._revoke_offers(operation)

    def wait_closed(self, timeout=5.0):
        """Optional bounded teardown barrier, never called by GTK methods."""
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                workers = tuple(t for t in self._threads if t is not threading.current_thread())
            if not workers:
                return self._closed and not self._shutdown_failed.is_set()
            for worker in workers:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                worker.join(remaining)

    def received_folder_uri(self):
        with self._lock:
            directory, expected = self._output_dir, self._output_identity
        path, identity = _private_directory(directory, create=expected is None)
        if expected is not None and identity != expected:
            raise ValueError('Receive directory changed.')
        return path.as_uri()

    def rename_device(self, name, save=None):
        """Rotate an idle advertisement, preserving its original expiry and mode."""
        from .preferences import checked_name
        name = checked_name(name)
        with self._lock:
            self._ready()
            if self._operation is not None or self._desired_visible != self._visible:
                raise ValueError('Wait for the current transfer or visibility change to finish.')
            if (self._visible and not self._keep_visible and
                    (self._visibility_deadline is None or self._visibility_deadline <= time.monotonic() + 10)):
                raise ValueError('Temporary visibility is ending. Rename once hidden.')
            if save is not None:
                save(name)
            if self._device_name == name:
                return False
            self._device_name = name
            if not self._visible:
                return False
            self._visible = False
            self._visibility_epoch += 1
            self._visibility_cancel.set()
            self._visibility_cancel = threading.Event()
            self._visibility_wake.set()
            return True

    def set_visible(self, visible, *, persistent=False):
        if type(visible) is not bool or type(persistent) is not bool:
            raise ValueError("Visibility must be an explicit boolean.")
        with self._lock:
            self._ready()
            # Explicit OFF is a revocation barrier, even when already hidden.
            if visible and self._desired_visible:
                if persistent:
                    self._keep_visible = True
                return
            self._visibility_deadline = None
            self._keep_visible = visible and persistent
            self._desired_visible = visible
            self._visibility_epoch += 1
            self._visibility_cancel.set()
            if visible:
                self._visibility_cancel = threading.Event()
            operation = None
            listener = None
            advertiser = None
            if not visible:
                self._visible = False
                listener, self._listener = self._listener, None
                operation = self._operation
                if operation is not None:
                    operation.cancel.set()
                    if operation.receiver is not None:
                        operation.receiver.request_cancel()
                    if operation.decision is not None:
                        operation.decision(False)
                advertiser, self._advertiser = self._advertiser, None
            if not self._visibility_worker_started:
                self._visibility_worker_started = True
                self._spawn(self._visibility_loop)
            self._visibility_wake.set()
        _close_socket(listener)
        if advertiser is not None:
            advertiser.request_stop()
            self._spawn(self._stop_advertisement, advertiser)
        if operation is not None and operation.sock is not None:
            operation.sock.close()
            if operation.receiver is not None:
                self._spawn(operation.receiver.cancel)
        if operation is not None:
            self._revoke_offers(operation)

    def _stop_advertisement(self, advertiser):
        try:
            advertiser.stop()
            return True
        except Exception:
            self._shutdown_failed.set()
            message = "Advertisement shutdown failed; visibility could not be confirmed off. Restart the backend."
            self._emit(VisibilityFailed(None, message))
            self._emit(Error(message))
            return False

    def _visibility_loop(self):
        listener = advertiser = None
        resource_epoch = -1
        deadline = 0
        reported_off = -1
        try:
            while True:
                with self._lock:
                    self._visibility_wake.clear()
                    epoch, desired, closed = self._visibility_epoch, self._desired_visible, self._closed
                    visibility_cancel = self._visibility_cancel
                if advertiser is not None and (epoch != resource_epoch or not desired or closed):
                    _close_socket(listener)
                    if not self._stop_advertisement(advertiser):
                        return
                    listener = advertiser = None
                if closed:
                    return
                if not desired:
                    if reported_off != epoch:
                        self._emit(Visibility(False), visibility_epoch=epoch)
                        reported_off = epoch
                    self._visibility_wake.wait(.2)
                    continue
                if advertiser is None:
                    try:
                        output, identity = _private_directory(self._output_dir, create=True)
                        address = self._select_address()
                        listener = self._socket_factory(socket.AF_INET, socket.SOCK_STREAM)
                        with self._lock:
                            if self._closed or epoch != self._visibility_epoch:
                                _close_socket(listener)
                                listener = None
                                continue
                            self._listener = listener
                        self._pin_socket(listener)
                        listener.bind((address, 0))
                        listener.listen(1)
                        listener.settimeout(.2)
                        endpoint = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(4)).encode("ascii")
                        advert_options = dict(device_name=self._device_name, address=address,
                            port=listener.getsockname()[1], endpoint_id=endpoint, cancel=visibility_cancel)
                        advertiser = _Advertisement(self._advertiser_factory(**advert_options) if self._advertiser_factory is not None
                                      else _LanAdvertiser(**advert_options, timeout=self.limits.advertiser_timeout), cancel=visibility_cancel)
                        resource_epoch = epoch
                        with self._lock:
                            if epoch == self._visibility_epoch and not self._closed:
                                self._advertiser = advertiser
                        advertiser.start()
                        with self._lock:
                            if self._closed or epoch != self._visibility_epoch or not self._desired_visible:
                                continue
                            if (self._visibility_deadline is not None and not self._keep_visible
                                    and time.monotonic() >= self._visibility_deadline):
                                raise TimeoutError('Visibility expired during refresh.')
                            self._output_dir, self._output_identity = output, identity
                            self._visible = True
                            deadline = self._visibility_deadline or (time.monotonic() + self.limits.visibility_seconds)
                            self._visibility_deadline = deadline
                            self._spawn(self._accept_loop, listener, epoch)
                            self._spawn(self._watch_visibility, epoch, visibility_cancel, deadline)
                        self._emit(Visibility(True), visibility_epoch=epoch)
                    except Exception:
                        _close_socket(listener)
                        if advertiser is not None:
                            if not self._stop_advertisement(advertiser):
                                return
                        listener = advertiser = None
                        with self._lock:
                            report = epoch == self._visibility_epoch and not self._closed
                            if report:
                                self._listener = None
                                self._desired_visible = self._visible = False
                        if report:
                            message = "Could not enable visibility; check the local interface and private receive directory."
                            self._emit(VisibilityFailed(False, message), visibility_epoch=epoch)
                            self._emit(Error(message))
                        continue
                if callable(getattr(advertiser, "is_alive", None)) and not advertiser.is_alive():
                    with self._lock:
                        if epoch != self._visibility_epoch or self._closed:
                            continue
                        self.set_visible(False)
                    self._emit(Error("Visibility stopped because advertisement was lost."))
                    continue
                if self._expire_visibility(epoch, deadline):
                    continue
                self._visibility_wake.wait(.2)
        finally:
            _close_socket(listener)
            if advertiser is not None:
                self._stop_advertisement(advertiser)

    def _expire_visibility(self, epoch, deadline):
        if time.monotonic() < deadline:
            return False
        with self._lock:
            if self._keep_visible or epoch != self._visibility_epoch or not self._desired_visible or self._closed:
                return False
            self.set_visible(False)
            return True

    def _watch_visibility(self, epoch, cancel, deadline):
        while not cancel.wait(.1):
            try:
                self._select_address()
            except _NetworkChanged:
                self._network_changed()
                return
            except Exception:
                self._fail_network_closed()
                return
            if self._expire_visibility(epoch, deadline):
                return

    def _accept_loop(self, listener, epoch):
        while True:
            with self._lock:
                if self._closed or not self._visible or epoch != self._visibility_epoch:
                    return
            try:
                raw, address = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            try:
                allowed = self._peer_allowed(address[0])
                if allowed:
                    self._pin_socket(raw)
            except _NetworkChanged:
                _close_socket(raw)
                self._network_changed()
                return
            except (OSError, BackendUnavailable):
                _close_socket(raw)
                self._emit(Error("The accepted connection could not be pinned to the selected interface."))
                with self._lock:
                    if epoch == self._visibility_epoch and not self._closed:
                        self.set_visible(False)
                return
            with self._lock:
                if (self._closed or not self._visible or epoch != self._visibility_epoch
                        or self._operation is not None or not allowed):
                    _close_socket(raw)
                    continue
                operation = _Operation(f"Nearby device ({address[0]})", incoming=True,
                    deadline=time.monotonic() + self.limits.session_timeout, visibility_epoch=epoch)
                operation.sock = _Socket(raw, operation, self.limits)
                self._operation = operation
            self._spawn(self._receive, operation)

    def _receive(self, operation):
        from quickshare import framing, receive, server
        from quickshare.inbound_control import InboundControl
        status, detail = "failed", "Incoming session failed or timed out; incomplete content was discarded."
        session = None
        declined = False
        total = 0
        saved_texts = []
        text_staging = []
        publication_may_remain = False
        receive_directory = self._output_dir
        output_fd, output_identity = -1, None
        try:
            self._spawn(self._watch_session, operation)
            secure_channel, pin = server._run_handshake(operation.sock)
            channel = _ReceiveGate(secure_channel,
                transport=lambda frame: self._handle_transport(operation, secure_channel, frame))
            policy = InboundControl()
            self._transfer(operation, "pending", "Incoming session; waiting for an offer.")

            def on_offer(files, offered_pin, texts):
                nonlocal declined, total, output_fd, output_identity
                self._check(operation)
                total = sum(item.size for item in files) + sum(item.size for item in texts)
                if (len(files) > self.limits.max_files or len(texts) > self.limits.max_texts
                        or any(item.size > self.limits.max_file_bytes for item in files)
                        or sum(item.size for item in texts) > self.limits.max_text_bytes
                        or total > self.limits.max_total_bytes):
                    raise ValueError("Incoming offer exceeds desktop quotas.")
                output_fd = _open_private_directory(receive_directory, create=False)
                info = os.fstat(output_fd)
                identity = output_identity = (info.st_dev, info.st_ino)
                if identity != self._output_identity:
                    raise ValueError("Receive directory was replaced.")
                summary = _incoming_summary(files, texts, total)
                operation.incoming_payload_ids = {item.payload_id for item in list(files) + list(texts)}
                accepted = self._ask(operation, summary, offered_pin)
                if accepted:
                    _, current = _private_directory(receive_directory, create=False)
                    if current != identity:
                        raise ValueError("Receive directory was replaced.")
                    self._transfer(operation, "active", "Receiving approved content.")
                declined = not accepted
                return accepted

            def on_progress(_incoming):
                self._check(operation)
                count = sum(item.bytes_written for item in session.files_by_payload_id.values())
                count += sum(item.size for item in session.texts_by_payload_id.values() if item.received)
                self._transfer(operation, "active", "Receiving approved content.", count / total if total else 0)

            def check_receive_directory(incoming=None):
                # Keep the approved inode pinned from offer through publication;
                # validate both the current no-follow path and the actual
                # writer FD, never merely a new same-UID directory's safety.
                _, current = _private_directory(receive_directory, create=False)
                if current != output_identity:
                    raise ValueError("Receive directory was replaced.")
                for fd in (output_fd,) if incoming is None else (output_fd, incoming._dir_fd):
                    info = os.fstat(fd)
                    if ((info.st_dev, info.st_ino) != output_identity
                            or info.st_uid != os.geteuid() or info.st_mode & 0o077):
                        raise ValueError("Receive directory changed or is no longer private.")

            def on_text(incoming):
                assert session is not None  # Installed before any callback can run.
                session._check_active()
                check_receive_directory()
                data = incoming.body.encode("utf-8")
                destination = receive_directory / f"received-text-{uuid.uuid4().hex}.txt"
                text_file = receive.IncomingFile(incoming.payload_id, destination.name, len(data), destination)
                text_staging.append(text_file)
                try:
                    text_file.open()
                    check_receive_directory(text_file)
                    text_file.write_chunk(0, data)
                    def check_publication():
                        session._check_active()
                        check_receive_directory(text_file)
                    text_file.finalize(check_publication)
                    # Verification/cleanup inside finalize also perform I/O.
                    # Revalidate the pinned offer directory at adapter return,
                    # after the writer's own FD has been closed by finalize.
                    session._check_active()
                    check_receive_directory()
                    saved_texts.append(text_file.dest_path)
                finally:
                    text_file.discard()

            def check_consent():
                # Under ReceiveSession's admission lock, outside policy calls.
                # No callback/dispatch or network lookup may occur here.
                with self._lock:
                    self._check_state_locked(operation)
                    if time.monotonic() >= operation.consent_deadline:
                        raise TimeoutError("incoming consent deadline exceeded")

            def send_pending(value):
                assert session is not None  # No sends during construction.
                if not isinstance(value, _PendingFrame):
                    raise ValueError("Incoming sender requires a deferred frame.")
                self._channel_send(operation, secure_channel, value.clear, receiver=session)

            def check_active():
                assert session is not None
                try:
                    self._check_current(operation, receiver=session)
                except TimeoutError:
                    # A post-link check may be wrapped as PublicationError.
                    # Record the timeout before that wrapper/policy cleanup;
                    # this signal is nonblocking and dispatches no callbacks.
                    session.request_cancel(timed_out=True)
                    raise

            session = receive.ReceiveSession(channel=channel, output_dir=receive_directory, pin=pin,
                auto_accept=False, on_offer=on_offer, on_progress=on_progress, on_text=on_text,
                control_policy=policy, check_active=check_active,
                check_consent=check_consent, check_file_directory=check_receive_directory,
                channel_send=send_pending)
            with self._lock:
                operation.receiver = session
                self._check_state_locked(operation)
            self._check(operation)
            session.start()
            while True:
                self._check(operation)
                result = session.handle_encrypted_frame(framing.recv_frame(operation.sock))
                if declined:
                    status, detail = "cancelled", "Incoming offer declined or timed out; no content was accepted."
                    return
                if result == receive.SENDER_CANCELED:
                    status, detail = "cancelled", "The sender cancelled; incomplete content was discarded."
                    return
                if result is not None:
                    self._check(operation)
                    from .notifications import saved_file
                    try:
                        operation.saved = tuple(saved_file(path) for path in [*result, *saved_texts])
                    except OSError:
                        operation.saved = ()  # No file action if a published path disappeared.
                    status, detail = "complete", f"Received {len(result)} file(s) and {len(saved_texts)} text attachment(s) in {self._output_dir}."
                    operation.progress = 1.0
                    return
        except receive.PublicationError as error:
            publication_may_remain = error.published is True
            status, detail = "failed", "Incoming publication could not be confirmed."
            # finalize intentionally hides its post-link exception. The
            # irreversible interface-invalid flag survives that wrapper; drain
            # it here, after session/admission/send locks have unwound, rather
            # than waiting for a watchdog (the session may already be done).
            if self._network_invalid.is_set():
                self._network_changed()
        except _Stopped:
            status, detail = "cancelled", "Sharing cancelled; connection closed and incomplete content discarded."
        except _NetworkChanged:
            # Session/admission/send locks have unwound before UI dispatch.
            self._network_changed()
        except TimeoutError:
            if session is not None:
                session.request_cancel(timed_out=True)
        except Exception:
            pass
        finally:
            if output_fd != -1:
                os.close(output_fd)
            operation.sock.close()
            if session is not None:
                session.cancel()
                session.discard_incomplete()
            staged = text_staging + (list(session.files_by_payload_id.values()) if session is not None else [])
            cleanup_incomplete = False
            for incoming in staged:
                if incoming.partial_path is None:
                    continue
                try:
                    os.lstat(incoming.partial_path.parent)
                    cleanup_incomplete = True
                except FileNotFoundError:
                    pass
                except OSError:
                    cleanup_incomplete = True
            with self._lock:
                if operation.cancel.is_set():
                    status = "failed" if operation.cancel_failed else "cancelled"
                    detail = operation.cancel_detail
                if operation.decision is not None:
                    operation.decision(False)
                operation.done.set()
                if self._operation is operation:
                    self._operation = None
            if publication_may_remain or status != "complete" and any(item.finalized for item in staged):
                if status == "complete":
                    status = "failed"
                detail = "Transfer ended without confirmed receipt; a file may remain in the receive directory."
            if cleanup_incomplete:
                if status == "complete":
                    status = "failed"
                detail = detail.replace("incomplete content was discarded", "cleanup could not be confirmed")
                detail += " Private staging cleanup incomplete. Inspect the receive directory."
            self._transfer(operation, status, detail)

    def _claim_outgoing_locked(self, device_id):
        device = self._devices.get(device_id)
        if device is None or time.monotonic() >= self._devices_expire:
            raise ValueError("Find and select the device again before sending.")
        return device

    def send_selected(self, device_id, files, text):
        """The GTK Send click authorizes only this selection, never a receive."""
        self._begin_send(device_id, files, text, from_send_button=True)

    def send(self, device_id, files, text):
        self._begin_send(device_id, files, text, from_send_button=False)

    def _begin_send(self, device_id, files, text, *, from_send_button):
        with self._lock:
            self._ready()
            if files and text:
                raise ValueError("Mixed files and text are not atomic; send them in separate sessions.")
            if self._operation is not None:
                raise BackendUnavailable("Another sharing session is already running.")
            if not isinstance(files, tuple) or len(files) > self.limits.max_files:
                raise ValueError("Choose a bounded tuple of file paths.")
            if (not isinstance(text, str) or (not files and not text)
                    or len(text) > self.limits.max_text_bytes
                    or len(text.encode("utf-8")) > self.limits.max_text_bytes):
                raise ValueError("Choose nonempty text within the text size limit.")
            device = self._claim_outgoing_locked(device_id)
            operation = _Operation(device.device_name, deadline=time.monotonic() + self.limits.session_timeout,
                                   from_send_button=from_send_button)
            self._operation = operation
        self._spawn(self._send, operation, device, files, text)

    def cancel(self, transfer_id):
        with self._lock:
            self._ready()
            operation = self._operation
            if operation is None or operation.id != transfer_id:
                return
            operation.cancel.set()
            if operation.receiver is not None:
                operation.receiver.request_cancel()
            if operation.decision is not None:
                operation.decision(False)
            sock = operation.sock
        if sock is not None:
            sock.close()
            if operation.receiver is not None:
                self._spawn(operation.receiver.cancel)
        self._revoke_offers(operation)

    def _abort_operation(self, operation, detail, *, failed=False, timed_out=False):
        with self._lock:
            if self._operation is not operation or operation.done.is_set() or operation.cancel.is_set():
                return
            operation.cancel_failed, operation.cancel_detail = failed, detail
            operation.cancel.set()
            if operation.receiver is not None:
                operation.receiver.request_cancel(timed_out=timed_out)
            if operation.decision is not None:
                operation.decision(False)
            sock, receiver = operation.sock, operation.receiver
        if sock is not None:
            sock.close()
        if receiver is not None:
            self._spawn(receiver.cancel)
        self._revoke_offers(operation)

    def _revoke_decision(self, decision):
        with self._lock:
            if decision.revoked:
                return
            if not decision.event.is_set():
                decision(False)
            decision.revoked = True
        # A held callback must not delay socket closure or the caller thread.
        self._spawn(self._emit, OfferRevoked(decision.offer_id))

    def _revoke_offers(self, operation):
        with self._lock:
            decisions = tuple(operation.offers)
        for decision in decisions:
            self._revoke_decision(decision)

    def _watch_session(self, operation):
        while not operation.done.wait(.05):
            try:
                self._check(operation)
            except _Stopped:
                return
            except TimeoutError:
                self._abort_operation(operation, "Session timed out; connection closed. Already saved attachments are kept.", failed=True, timed_out=True)
                return
            except Exception:
                self._fail_network_closed()
                return

    def _watch_offer(self, operation, decision):
        if not decision.event.wait(max(0, decision.deadline - time.monotonic())):
            with self._lock:
                if operation.decision is not decision or decision.event.is_set():
                    return
            self._abort_operation(operation, "Consent timed out; connection closed. No further content was accepted.", timed_out=True)

    def _watch_incoming_consent(self, operation, decision, stop, finished):
        """Own reads only while ReceiveSession is parked in on_offer.

        Complete transport/cancel controls are consumed here. The offer worker
        joins this reader before returning approval/sending ACCEPT, so no second
        reader can steal approved content or race channel decrypt sequences.
        """
        from quickshare import framing, receive
        session = operation.receiver
        packets = 0
        try:
            while packets < 1024:
                if (stop.is_set() or decision.event.is_set()) and not session.pending_controls:
                    return
                self._check(operation)
                if time.monotonic() >= decision.deadline:
                    raise TimeoutError("pending consent deadline exceeded")
                readable, _, _ = select.select([operation.sock.raw], [], [], .02)
                if not readable:
                    continue
                packets += 1
                result = session.handle_pending_encrypted_frame(framing.recv_frame(operation.sock))
                if result == receive.SENDER_CANCELED:
                    raise _PeerCancelled()
            raise ValueError("Pending-consent control packet budget exceeded.")
        except _Stopped:
            pass
        except _NetworkChanged:
            self._network_changed()
        except TimeoutError:
            self._abort_operation(operation, "Consent timed out while receiving pending control.", timed_out=True)
        except _PeerError:
            self._abort_operation(operation, "The peer reported a transfer error.", failed=True)
        except (_PeerCancelled, _PeerDisconnected, framing.FrameError, OSError):
            self._abort_operation(operation, "The peer cancelled or disconnected while consent was pending.")
        except Exception:
            self._abort_operation(operation, "Invalid peer control while consent was pending.", failed=True)
        finally:
            finished.set()

    def _wait_readable(self, operation, deadline):
        while True:
            self._check(operation)
            if operation.content_sent.is_set():
                deadline = min(deadline, operation.ack_deadline)
            remaining = min(deadline, operation.deadline) - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("peer decision timed out")
            if select.select([operation.sock.raw], [], [], min(.05, remaining))[0]:
                return

    def _await_remote_approval(self, operation, channel):
        from quickshare import send
        from quickshare.proto import wire_format_pb2 as wf
        try:
            status = send.parse_connection_response(self._recv_sharing(operation, channel, wf.V1Frame.RESPONSE,
                time.monotonic() + self.limits.offer_timeout))
            if status == wf.ConnectionResponseFrame.ACCEPT:
                operation.remote_accepted.set()
                operation.remote_answer.set()
                self._read_receipts(operation, channel)
            else:
                self._abort_operation(operation, "The receiving device declined the offer.")
        except _PeerDisconnected:
            self._abort_disconnected(operation)
        except _PeerCancelled:
            self._abort_operation(operation, "The peer cancelled the transfer.")
        except _PeerError:
            self._abort_operation(operation, "The peer reported a transfer error.", failed=True)
        except _Stopped:
            pass
        except _NetworkChanged:
            self._network_changed()
        except Exception:
            detail = ("Connection closed; receipt unverified (no valid acknowledgement)."
                      if operation.remote_accepted.is_set() else "The receiving device failed to approve the offer.")
            self._abort_operation(operation, detail, failed=True)
        finally:
            operation.remote_answer.set()
            operation.receipts_done.set()

    def _abort_disconnected(self, operation):
        # A fast peer can disconnect before the final sendall returns. Observe
        # only LAST_CHUNK writes that returned successfully, under their lock;
        # content_sent is published later and is not this boundary.
        with operation.write_lock:
            finished = (bool(operation.expected_receipts)
                        and operation.payloads_ended == set(operation.expected_receipts))
            detail = (FINISHED_DISCONNECTED
                      if finished else "Peer connection closed before transmission finished.")
            self._abort_operation(operation, detail, failed=True)

    def _read_receipts(self, operation, channel):
        """The sole post-introduction reader, active during consent AND writes."""
        from quickshare import framing, receive
        from quickshare.proto import offline_wire_formats_pb2 as off
        assembly = _ControlAssembly()
        for _ in range(1024):
            self._wait_readable(operation, operation.deadline)
            frame = receive.parse_offline_frame(channel.decrypt(framing.recv_frame(operation.sock)))
            if self._handle_transport(operation, channel, frame):
                continue
            transfer = frame.v1.payload_transfer
            if transfer.packet_type == off.PayloadTransferFrame.CONTROL:
                if assembly.identifier is not None:
                    raise ValueError("Peer interleaved a receipt with a sharing control.")
                identifier, offset = _peer_control(transfer, operation.expected_receipts)
                # Serialize the ACK admission with writing/marking LAST_CHUNK.
                # An honest fast peer may ACK before sendall returns; acquiring
                # the same lock observes the final publication of that write.
                with operation.write_lock:
                    if identifier not in operation.payloads_ended or offset != operation.expected_receipts[identifier]:
                        raise ValueError("Premature or mismatched peer receipt.")
                    operation.received_receipts.add(identifier)
                if len(operation.received_receipts) == len(operation.expected_receipts):
                    return
            else:
                data = assembly.feed(transfer)
                if data is not None:
                    if _sharing_cancel(data):
                        raise _PeerCancelled()
                    raise ValueError("Unexpected sharing control after approval.")
        raise ValueError("Peer receipt/control packet budget exceeded.")

    def _recv_sharing(self, operation, channel, expected, deadline=None):
        from quickshare import framing, receive
        from quickshare.proto import offline_wire_formats_pb2 as off
        assembly = _ControlAssembly()
        deadline = min(operation.deadline, deadline or time.monotonic() + self.limits.io_timeout)
        previous_deadline = operation.sock.phase_deadline
        operation.sock.phase_deadline = min(previous_deadline, deadline)
        try:
            for _ in range(1024):
                # Keepalive must not turn a human-approval wait into an idle
                # recv timeout; partial frames still obey this absolute phase.
                self._wait_readable(operation, deadline)
                frame = receive.parse_offline_frame(channel.decrypt(framing.recv_frame(operation.sock)))
                if self._handle_transport(operation, channel, frame):
                    continue
                if frame.v1.type != off.V1Frame.PAYLOAD_TRANSFER:
                    raise ValueError("Peer disconnected during sharing control.")
                if frame.v1.payload_transfer.packet_type == off.PayloadTransferFrame.CONTROL:
                    _peer_control(frame.v1.payload_transfer)
                    raise ValueError("A receipt arrived before content was offered.")
                data = assembly.feed(frame.v1.payload_transfer)
                if data is not None:
                    if _sharing_cancel(data):
                        raise _PeerCancelled()
                    _validate_sharing(data, expected)
                    return data
            raise ValueError("Sharing control packet budget exceeded.")
        finally:
            operation.sock.phase_deadline = previous_deadline

    def _channel_send(self, operation, channel, payload, *, receiver=None):
        from quickshare import framing
        with operation.write_lock:
            # No event dispatch under write_lock (including reentrant callers).
            # Recheck after waiting AND after encryption, before a wire write.
            self._check_current(operation, receiver=receiver)
            encrypted = channel.encrypt(payload)
            self._check_current(operation, receiver=receiver)
            framing.send_frame(operation.sock, encrypted)

    def _handle_transport(self, operation, channel, frame):
        from quickshare.proto import offline_wire_formats_pb2 as off
        if frame.v1.type == off.V1Frame.DISCONNECTION:
            raise _PeerDisconnected()
        if frame.v1.type == off.V1Frame.BANDWIDTH_UPGRADE_RETRY:
            if frame.v1.bandwidth_upgrade_retry.is_request:
                # This LAN-only implementation offers no upgraded mediums.
                reply = off.BandwidthUpgradeRetryFrame(is_request=False)
                self._channel_send(operation, channel, off.OfflineFrame(version=off.OfflineFrame.V1,
                    v1=off.V1Frame(type=off.V1Frame.BANDWIDTH_UPGRADE_RETRY,
                                   bandwidth_upgrade_retry=reply)).SerializeToString())
            return True
        if frame.v1.type != off.V1Frame.KEEP_ALIVE:
            return False
        keepalive = frame.v1.keep_alive
        if not keepalive.ack:
            reply = off.KeepAliveFrame(ack=True)
            if keepalive.HasField("seq_num"):
                reply.seq_num = keepalive.seq_num
            self._channel_send(operation, channel, off.OfflineFrame(version=off.OfflineFrame.V1,
                v1=off.V1Frame(type=off.V1Frame.KEEP_ALIVE, keep_alive=reply)).SerializeToString())
        return True

    def _check(self, operation):
        try:
            self._check_current(operation)
        except _NetworkChanged:
            self._network_changed()
            raise _Stopped() from None

    def _check_current(self, operation, *, receiver=None):
        """Fresh transport admission without callbacks; caller reports failures.

        In particular, network-change dispatch must occur after any enclosing
        write/admission lock has unwound, including a reentrant send caller.
        Enumeration changes no host settings and never dispatches UI events.
        """
        with self._lock:
            self._check_state_locked(operation)
        self._select_address()
        with self._lock:
            self._check_state_locked(operation)
        # Check the receiver's nonblocking barrier AFTER enumeration as well:
        # request_cancel need not set operation.cancel or immediately enter the
        # policy. Do not invoke a callback to perform this final in-memory gate.
        if receiver is not None:
            from quickshare.receive import ReceiveError
            if receiver._aborted or receiver._cancel_requested.is_set():
                raise ReceiveError("receive session has ended")
            if (receiver._offer_accepted and receiver.control_policy is not None
                    and not receiver.control_policy.attachment_content_allowed()):
                raise ReceiveError("incoming content permission was revoked")

    def _check_state_locked(self, operation):
        """Only in-memory admission checks; NEVER enumerate or dispatch here."""
        if self._closed or self._operation is not operation or operation.cancel.is_set():
            raise _Stopped()
        if operation.incoming and (not self._visible or not self._desired_visible
                or operation.visibility_epoch != self._visibility_epoch):
            raise _Stopped()
        if time.monotonic() >= operation.deadline:
            raise TimeoutError("session deadline exceeded")

    def _fail_network_closed(self):
        """An unexpected monitor failure must not leave sharing enabled."""
        with self._lock:
            self._network_invalid.set()
            self._devices.clear()
        try:
            self._network_changed()
        except Exception:
            # Last resort revokes tracked sockets and visibility even if the
            # normal network-change reporting path itself fails.
            self.close()

    def _network_changed(self):
        with self._lock:
            operation = self._operation
            stop_visibility = self._desired_visible and not self._closed
        if operation is not None:
            self._abort_operation(operation, "Local interface/address/netmask changed; connection closed. Restart and browse again.", failed=True)
        if stop_visibility:
            try:
                self.set_visible(False)
            except BackendUnavailable:
                with self._lock:
                    if not self._closed:
                        raise
        with self._lock:
            report = not self._network_reported.is_set()
            if report:
                self._network_reported.set()
        if report:
            self._emit(Devices(()))
            self._emit(Error("Local interface/address/netmask changed. Restart the backend and browse again."))

    def _ask(self, operation, summary, pin):
        if not isinstance(pin, str) or not (1 <= len(pin) <= 32) or not pin.isascii() or not pin.isdigit():
            raise ValueError("Invalid verification PIN.")
        self._check(operation)
        with self._lock:
            self._check_state_locked(operation)
            decision = _Decision(self, operation, self.limits.offer_timeout)
            operation.decision = decision
            operation.offers.append(decision)
            self._spawn(self._watch_offer, operation, decision)
        consent_stop, consent_finished = threading.Event(), threading.Event()
        reader = None
        previous_deadline = None
        try:
            if operation.incoming:
                previous_deadline = operation.sock.phase_deadline
                operation.sock.phase_deadline = min(previous_deadline, decision.deadline)
                reader = self._spawn(self._watch_incoming_consent, operation, decision, consent_stop, consent_finished)
            if not self._emit(Offer(operation.peer, summary, pin, operation.incoming, decision, offer_id=decision.offer_id)):
                decision(False)
            decision.event.wait(max(0, decision.deadline - time.monotonic()))
            with self._lock:
                if not decision.event.is_set():
                    decision(False)
                accepted = decision.accepted is True
        finally:
            consent_stop.set()
            if reader is not None:
                reader.join(min(self.limits.io_timeout + .1,
                    max(0, min(operation.deadline, decision.deadline) - time.monotonic())))
                if reader.is_alive():
                    expired = time.monotonic() >= decision.deadline
                    self._abort_operation(operation, "Pending peer control could not be stopped before consent handoff.",
                        failed=not expired, timed_out=expired)
                    reader.join(.1)
            if previous_deadline is not None:
                operation.sock.phase_deadline = previous_deadline
        with self._lock:
            if operation.decision is decision:
                operation.decision = None
        self._revoke_decision(decision)
        if time.monotonic() >= decision.deadline:
            self._abort_operation(operation, "Consent timed out during peer control handoff.", timed_out=True)
        self._check(operation)
        with self._lock:
            self._check_state_locked(operation)
            if operation.incoming:
                operation.consent_deadline = decision.deadline if accepted else 0
        return accepted

    def _transfer(self, operation, status, detail, progress=None):
        if progress is not None:
            operation.progress = progress
        if status in ("complete", "failed", "cancelled"):
            self._revoke_offers(operation)
        self._emit(Transfer(operation.id, operation.peer, status, operation.progress, detail,
                            incoming=operation.incoming,
                            saved=operation.saved if status == 'complete' and operation.incoming else ()))

    def _connect_outgoing(self, operation, device):
        from quickshare import mdns, send
        raw = self._socket_factory(socket.AF_INET, socket.SOCK_STREAM)
        sock = _Socket(raw, operation, self.limits)
        with self._lock:
            operation.sock = sock
            self._check_state_locked(operation)
        self._check(operation)
        self._pin_socket(raw)
        raw.bind((self._select_address(), 0))
        sock.connect((device.address, device.port))
        endpoint_id = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(4)).encode("ascii")
        channel, pin = send._run_client_handshake(sock, endpoint_id,
            mdns.build_endpoint_info(self._device_name, mdns.ShareTargetType.LAPTOP))
        return sock, channel, pin, send.CHUNK_SIZE

    def _send(self, operation, device, paths, text):
        from quickshare import framing, receive, send
        from quickshare.proto import offline_wire_formats_pb2 as off
        from quickshare.proto import wire_format_pb2 as wf
        status, detail = "failed", "The sharing session failed."
        opened = []
        reply_reader = None
        try:
            self._spawn(self._watch_session, operation)
            metadata = []
            attachment_ids = set()
            total = 0
            for index, path in enumerate(paths):
                self._check(operation)
                path = Path(path)
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
                file = os.fdopen(fd, "rb")
                opened.append(file)
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_size > self.limits.max_file_bytes:
                    raise ValueError("Choose a regular file within the file size limit.")
                total += info.st_size
                if total > self.limits.max_total_bytes:
                    raise ValueError("The selected files exceed the session size limit.")
                metadata.append(wf.FileMetadata(name=path.name, size=info.st_size,
                    payload_id=_new_payload_id(attachment_ids), id=index,
                    type=send._guess_file_type(path), mime_type=send._guess_mime_type(path)))
            self._transfer(operation, "pending", "Connecting to the receiving device…")
            sock, channel, pin, chunk_size = self._connect_outgoing(operation, device)
            def channel_send(value):
                self._channel_send(operation, channel, value)

            for value in receive.build_paired_key_encryption_frame():
                channel_send(value)
            self._recv_sharing(operation, channel, wf.V1Frame.PAIRED_KEY_ENCRYPTION)
            for value in receive.build_paired_key_result_frame():
                channel_send(value)
            self._recv_sharing(operation, channel, wf.V1Frame.PAIRED_KEY_RESULT)
            if metadata:
                intro = wf.Frame(version=wf.Frame.V1, v1=wf.V1Frame(type=wf.V1Frame.INTRODUCTION,
                    introduction=wf.IntroductionFrame(file_metadata=metadata, start_transfer=True)))
                introduction = receive.wrap_offline_bytes_payload(intro.SerializeToString())
                receipts = {item.payload_id: item.size for item in metadata}
            else:
                payload_id = _new_payload_id(attachment_ids)
                is_link = _standalone_web_link(text)
                introduction = send.build_text_introduction(text, payload_id=payload_id, is_link=is_link)
                receipts = {payload_id: len(text.encode("utf-8"))}
            for value in introduction:
                channel_send(value)
            operation.expected_receipts = dict(receipts)
            # Metadata must reach the receiver before it can show its PIN.
            # The independent reply reader lets either peer reject promptly
            # while the local comparison dialog remains undecided.
            reply_reader = self._spawn(self._await_remote_approval, operation, channel)
            summary = (f"Send {len(metadata)} file(s), {total} bytes" if metadata
                       else "Send web link" if is_link else "Send text")
            if operation.from_send_button is True and not operation.incoming:
                self._check(operation)
                if not isinstance(pin, str) or not (1 <= len(pin) <= 32 and pin.isascii() and pin.isdigit()):
                    raise ValueError('Invalid verification code.')
                self._transfer(operation, 'pending', f'Code {pin} · Waiting for the other device to accept…')
            elif not self._ask(operation, summary, pin):
                self._abort_operation(operation,
                    "PIN comparison declined or timed out; no attachment content was sent.")
                return
            operation.remote_answer.wait(max(0, min(operation.deadline,
                time.monotonic() + self.limits.offer_timeout) - time.monotonic()))
            self._check(operation)
            if not operation.remote_accepted.is_set():
                raise TimeoutError("receiver approval timed out")
            self._transfer(operation, "active", "Sending content; receipt not yet acknowledged.")
            if metadata:
                sent = 0
                for meta, file in zip(metadata, opened):
                    offset = 0
                    while offset < meta.size:
                        self._check(operation)
                        chunk = file.read(min(chunk_size, meta.size - offset))
                        if not chunk:
                            raise ValueError("Selected file changed during transmission.")
                        channel_send(send.build_payload_chunk(meta.payload_id, offset, chunk,
                            total_size=meta.size, file_name=meta.name, is_last=False))
                        offset += len(chunk)
                        sent += len(chunk)
                        self._transfer(operation, "active", "Transmitting files; receipt not yet acknowledged.",
                            sent / total if total else 0)
                    with operation.write_lock:
                        channel_send(send.build_payload_chunk(meta.payload_id, offset, b"",
                            total_size=meta.size, file_name=meta.name, is_last=True))
                        operation.payloads_ended.add(meta.payload_id)
            else:
                payload_frames = send.build_text_payload(text, payload_id=payload_id, chunk_size=chunk_size)
                for index, value in enumerate(payload_frames):
                    with operation.write_lock:
                        channel_send(value)
                        if index == len(payload_frames) - 1:
                            operation.payloads_ended.add(payload_id)
            operation.ack_deadline = min(operation.deadline, time.monotonic() + self.limits.ack_timeout)
            sock.phase_deadline = operation.ack_deadline
            operation.content_sent.set()
            self._transfer(operation, "active", "Transmission finished; waiting for receipt.", 1.0)
            operation.receipts_done.wait(max(0, operation.ack_deadline - time.monotonic()))
            self._check(operation)
            if operation.received_receipts != set(operation.expected_receipts):
                raise _ReceiptMissing()
            status, detail = "complete", "Peer acknowledged receipt of every attachment."
        except _PeerDisconnected:
            self._abort_disconnected(operation)
        except _PeerCancelled:
            status, detail = "cancelled", "The peer cancelled the transfer."
        except _PeerError:
            status, detail = "failed", "The peer reported a transfer error."
        except _Stopped:
            status, detail = "cancelled", "Sharing was cancelled; the connection was closed."
        except _NetworkChanged:
            self._network_changed()
        except _ReceiptMissing:
            detail = FINISHED_NO_ACK
        except Exception:
            detail = "The sharing session failed or timed out."
        finally:
            for file in opened:
                file.close()
            if operation.sock is not None:
                operation.sock.close()
            if reply_reader is not None:
                # Closing the socket releases its sole reader. Let an already
                # authenticated disconnect/cancel settle before done prevents
                # _abort_operation from publishing its terminal reason.
                reply_reader.join(self.limits.io_timeout + .1)
            with self._lock:
                if operation.cancel.is_set():
                    status = "failed" if operation.cancel_failed else "cancelled"
                    detail = operation.cancel_detail
                if operation.decision is not None:
                    operation.decision(False)
                operation.done.set()
                if self._operation is operation:
                    self._operation = None
            self._transfer(operation, status, detail)

class ClassicSender(QuickShareBackend):
    """Single-use sender for an already approved, owned RFCOMM connection.

    Opening the transport does not decide the subsequent PIN prompt. No LAN
    equipment, resolver, or visibility workers are used on this route.
    """
    supports_radio_controls = False

    def __init__(self, stream, local_endpoint, *, limits=None):
        from .bluetooth_stream import BluetoothStream, build_connection_request
        if not isinstance(stream, BluetoothStream) or stream.fileno() < 0:
            raise ValueError('An open Bluetooth stream is required.')
        super().__init__(limits=limits)
        self._request_bytes = build_connection_request(local_endpoint)
        self._stream = stream
        self._claimed = False
        self.device = Device(uuid.uuid4().hex, 'Bluetooth device')

    def _claim_outgoing_locked(self, device_id):
        if self._claimed or device_id != self.device.id or self._stream.fileno() < 0:
            raise BackendUnavailable('Select and approve a new Bluetooth connection.')
        self._claimed = True
        return self

    @property
    def device_name(self):
        return self.device.name

    def browse(self):
        raise BackendUnavailable('This Bluetooth connection is already selected.')

    def set_visible(self, visible, *, persistent=False):
        if visible is not False or persistent:
            raise BackendUnavailable('This Bluetooth connection is send-only.')
        self.close()

    def _check_current(self, operation, *, receiver=None):
        with self._lock:
            self._check_state_locked(operation)
            if receiver is not None or operation.incoming:
                raise _Stopped()

    def _connect_outgoing(self, operation, device):
        from quickshare import send
        sock = _Socket(self._stream, operation, self.limits)
        with self._lock:
            operation.sock = sock
            self._check_state_locked(operation)
        channel, pin = send._handshake_with_request(sock, self._request_bytes)
        return sock, channel, pin, 1980

    def _send(self, operation, device, paths, text):
        try:
            super()._send(operation, device, paths, text)
        finally:
            self._stream.close()

    def close(self):
        try:
            super().close()
        finally:
            self._stream.close()
