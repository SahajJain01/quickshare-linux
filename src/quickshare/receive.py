"""Post-handshake receive flow: connection response, paired-key exchange,
file introduction/consent, payload transfer, and file writing to disk.

Frame layering: location.nearby.connections.OfflineFrame (transport control,
offline_wire_formats.proto) carries payload_transfer chunks whose bodies,
once reassembled, are sharing.nearby.Frame messages (wire_format.proto) --
the application-level protocol (introduction, accept/reject, paired-key).

Receiver policy: one explicitly approved offer per session, contiguous exact-
length payloads, and finite per-session budgets. auto_accept is retained only
for constructor compatibility and never grants consent. File output requires
an existing, owned directory with no symlink components or group/world write
permission. Staging is private; publication requires same-filesystem hard links
and never falls back to an overwriting rename. Unsupported input fails closed.
Text offers require an explicit delivery callback before consent is requested.

The opt-in desktop injects one InboundControl for the entire authenticated
session, including its parked-consent reader. All reservation/observation,
approval, content I/O and policy revocation share _admission_lock. The lock is
released before on_offer hands reads to the consent worker; that worker is
joined before on_offer returns. Cancellation first sets a nonblocking admission
barrier, then queues/defers teardown. Work already admitted may finish private
I/O, but active checks forbid success ACK/completion after observed revocation.
A publication-boundary race can leave a public link: the existing explicit
PublicationError/possible-publication contract still applies, never rollback.
No callback is invoked from inside a policy method and no cached permission is
used to authorize a later write. A signal handler must only queue cancellation.

control_policy=None intentionally retains legacy CLI/private-method behavior;
the CLI still separately handles sharing controls and does not acquire the
desktop's strict ordered policy merely by importing this module. It is not this
desktop integration path. No default/auto-accept mode enables consent.
"""

from __future__ import annotations

import os
import secrets
import stat
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable, Iterator, Optional

from google.protobuf.message import DecodeError

from quickshare import color, crypto, debug
from quickshare.inbound_control import Action, InboundControl, InboundControlError
from quickshare.proto import offline_wire_formats_pb2 as off_pb2
from quickshare.proto import wire_format_pb2 as wf_pb2
from quickshare.secure_frame import SecureChannel


class ReceiveError(Exception):
    pass


class PublicationError(ReceiveError):
    """An active-state or pathname check failed after link creation.

    published means a public link was created and may remain. Public-name
    rollback is not attempted: an inode snapshot cannot authorize a later
    unlink atomically. No usable path or successful receipt is implied.
    """

    def __init__(self, *, published: bool):
        self.published = published
        super().__init__(
            "post-link checks failed; a published file may remain"
            if published else "post-link checks failed; no publication reported"
        )


def build_connection_response_accept() -> bytes:
    """Plaintext OfflineFrame -- sent BEFORE the secure channel is used for reads."""
    frame = off_pb2.OfflineFrame(
        version=off_pb2.OfflineFrame.Version.V1,
        v1=off_pb2.V1Frame(
            type=off_pb2.V1Frame.FrameType.CONNECTION_RESPONSE,
            connection_response=off_pb2.ConnectionResponseFrame(
                response=off_pb2.ConnectionResponseFrame.ResponseStatus.ACCEPT,
                os_info=off_pb2.OsInfo(type=off_pb2.OsInfo.OsType.LINUX),
            ),
        ),
    )
    return frame.SerializeToString()


def parse_offline_frame(data: bytes) -> off_pb2.OfflineFrame:
    if len(data) > MAX_OFFLINE_FRAME_SIZE:
        raise ReceiveError("offline frame exceeds policy")
    frame = off_pb2.OfflineFrame()
    try:
        frame.ParseFromString(data)
    except DecodeError:
        raise ReceiveError("invalid offline frame encoding") from None
    if frame.version != off_pb2.OfflineFrame.V1 or not frame.HasField("v1"):
        raise ReceiveError("unsupported offline frame version")
    body = {
        off_pb2.V1Frame.PAYLOAD_TRANSFER: "payload_transfer",
        off_pb2.V1Frame.KEEP_ALIVE: "keep_alive",
        off_pb2.V1Frame.DISCONNECTION: "disconnection",
        off_pb2.V1Frame.BANDWIDTH_UPGRADE_RETRY: "bandwidth_upgrade_retry",
    }.get(frame.v1.type)
    if (body is None or not frame.v1.HasField(body)
            or {f.name for f, _ in frame.v1.ListFields()} != {"type", body}):
        raise ReceiveError("unsupported or inconsistent offline frame")
    return frame


def build_paired_key_encryption_frame() -> list[bytes]:
    """Random secret_id_hash/signed_data -- receiver doesn't verify these, and since
    we always report PairedKeyResult.UNABLE, our own random values are never checked either."""
    inner = wf_pb2.Frame(
        version=wf_pb2.Frame.Version.V1,
        v1=wf_pb2.V1Frame(
            type=wf_pb2.V1Frame.FrameType.PAIRED_KEY_ENCRYPTION,
            paired_key_encryption=wf_pb2.PairedKeyEncryptionFrame(
                secret_id_hash=crypto.random_bytes(6),
                signed_data=crypto.random_bytes(72),
            ),
        ),
    )
    return wrap_offline_bytes_payload(inner.SerializeToString())


def build_paired_key_result_frame() -> list[bytes]:
    inner = wf_pb2.Frame(
        version=wf_pb2.Frame.Version.V1,
        v1=wf_pb2.V1Frame(
            type=wf_pb2.V1Frame.FrameType.PAIRED_KEY_RESULT,
            paired_key_result=wf_pb2.PairedKeyResultFrame(
                status=wf_pb2.PairedKeyResultFrame.Status.UNABLE,
            ),
        ),
    )
    return wrap_offline_bytes_payload(inner.SerializeToString())


def build_payload_canceled(payload_id: int) -> bytes:
    """OfflineFrame carrying a PayloadTransferFrame CONTROL message with
    PAYLOAD_CANCELED, so the sender learns we aborted rather than just
    silently dropping the connection."""
    return off_pb2.OfflineFrame(
        version=off_pb2.OfflineFrame.Version.V1,
        v1=off_pb2.V1Frame(
            type=off_pb2.V1Frame.FrameType.PAYLOAD_TRANSFER,
            payload_transfer=off_pb2.PayloadTransferFrame(
                packet_type=off_pb2.PayloadTransferFrame.PacketType.CONTROL,
                payload_header=off_pb2.PayloadTransferFrame.PayloadHeader(id=payload_id),
                control_message=off_pb2.PayloadTransferFrame.ControlMessage(
                    event=off_pb2.PayloadTransferFrame.ControlMessage.EventType.PAYLOAD_CANCELED,
                ),
            ),
        ),
    ).SerializeToString()


def build_payload_received_ack(payload_id: int, offset: int) -> bytes:
    """OfflineFrame carrying a PayloadTransferFrame CONTROL message with
    PAYLOAD_RECEIVED_ACK -- sent once a FILE payload is fully written, so the
    sender knows the transfer genuinely completed rather than timing out and
    reporting it declined."""
    return off_pb2.OfflineFrame(
        version=off_pb2.OfflineFrame.Version.V1,
        v1=off_pb2.V1Frame(
            type=off_pb2.V1Frame.FrameType.PAYLOAD_TRANSFER,
            payload_transfer=off_pb2.PayloadTransferFrame(
                packet_type=off_pb2.PayloadTransferFrame.PacketType.CONTROL,
                payload_header=off_pb2.PayloadTransferFrame.PayloadHeader(id=payload_id),
                control_message=off_pb2.PayloadTransferFrame.ControlMessage(
                    event=off_pb2.PayloadTransferFrame.ControlMessage.EventType.PAYLOAD_RECEIVED_ACK,
                    offset=offset,
                ),
            ),
        ),
    ).SerializeToString()


def build_connection_response_frame(accept: bool) -> list[bytes]:
    """The sharing_nearby (application-level) accept/reject response -- distinct from
    build_connection_response_accept, which is the earlier transport-level ConnectionResponse."""
    status = wf_pb2.ConnectionResponseFrame.Status.ACCEPT if accept else wf_pb2.ConnectionResponseFrame.Status.REJECT
    inner = wf_pb2.Frame(
        version=wf_pb2.Frame.Version.V1,
        v1=wf_pb2.V1Frame(
            type=wf_pb2.V1Frame.FrameType.RESPONSE,
            connection_response=wf_pb2.ConnectionResponseFrame(status=status),
        ),
    )
    return wrap_offline_bytes_payload(inner.SerializeToString())


def _next_bytes_payload_id() -> int:
    """Random positive id, matching real devices' random positive payload ids.
    An earlier revision used a sequential counter starting at -1 "to avoid
    colliding with the sender's file payload ids" -- Android tolerated that,
    but the Windows Quick Share app rejects it outright: it answered our
    first frame (the paired-key encryption, wrapped as payload id -1) with
    CONTROL PAYLOAD_CANCELED payload_id=-1 and aborted the whole transfer,
    -1 being a common invalid-id sentinel in the C++ stack. Random 63-bit
    ids make sender collisions vanishingly unlikely without special-casing."""
    return int.from_bytes(crypto.random_bytes(8), "big") >> 1 or 1


def wrap_offline_bytes_payload(sharing_frame_bytes: bytes) -> list[bytes]:
    """Wrap a serialized sharing_nearby.Frame as a one-shot BYTES PayloadTransferFrame.

    Returns two separately-serialized OfflineFrame byte-strings -- a data chunk and an
    empty LAST_CHUNK terminator -- each of which the caller must encrypt (SecureChannel.encrypt)
    and send as its own framed message, matching how the sender emits two PayloadTransferFrames
    per logical control frame.
    """
    payload_id = _next_bytes_payload_id()

    data_frame = off_pb2.OfflineFrame(
        version=off_pb2.OfflineFrame.Version.V1,
        v1=off_pb2.V1Frame(
            type=off_pb2.V1Frame.FrameType.PAYLOAD_TRANSFER,
            payload_transfer=off_pb2.PayloadTransferFrame(
                packet_type=off_pb2.PayloadTransferFrame.PacketType.DATA,
                payload_header=off_pb2.PayloadTransferFrame.PayloadHeader(
                    id=payload_id,
                    type=off_pb2.PayloadTransferFrame.PayloadHeader.PayloadType.BYTES,
                    total_size=len(sharing_frame_bytes),
                ),
                payload_chunk=off_pb2.PayloadTransferFrame.PayloadChunk(
                    flags=0,
                    offset=0,
                    body=sharing_frame_bytes,
                ),
            ),
        ),
    )
    terminator = off_pb2.OfflineFrame(
        version=off_pb2.OfflineFrame.Version.V1,
        v1=off_pb2.V1Frame(
            type=off_pb2.V1Frame.FrameType.PAYLOAD_TRANSFER,
            payload_transfer=off_pb2.PayloadTransferFrame(
                packet_type=off_pb2.PayloadTransferFrame.PacketType.DATA,
                payload_header=off_pb2.PayloadTransferFrame.PayloadHeader(
                    id=payload_id,
                    type=off_pb2.PayloadTransferFrame.PayloadHeader.PayloadType.BYTES,
                    total_size=len(sharing_frame_bytes),
                ),
                payload_chunk=off_pb2.PayloadTransferFrame.PayloadChunk(
                    flags=off_pb2.PayloadTransferFrame.PayloadChunk.Flags.LAST_CHUNK,
                    offset=len(sharing_frame_bytes),
                    body=b"",
                ),
            ),
        ),
    )
    return [data_frame.SerializeToString(), terminator.SerializeToString()]


PARTIAL_SUFFIX = ".part"  # Legacy import compatibility; never used for staging.
MAX_DESTINATION_ATTEMPTS = 128
MAX_FILENAME_BYTES = 180  # Leave room for a collision suffix below NAME_MAX.

# Per-session policy, checked before asking for approval or allocating storage.
# Deliberately finite; larger offers need a separately reviewed policy change.
MAX_FILES = 128
MAX_TEXTS = 32
MAX_ATTACHMENTS = 128
MAX_FILE_SIZE = 8 * 1024**3
MAX_TOTAL_SIZE = 16 * 1024**3
MAX_TEXT_SIZE = 1024**2
MAX_TOTAL_TEXT_SIZE = 4 * 1024**2
MAX_METADATA_STRING_BYTES = 4096
MAX_CONTROL_PAYLOAD_SIZE = 256 * 1024
MAX_INFLIGHT_BYTES = 8
MAX_REASSEMBLY_BYTES = 4 * 1024**2
MAX_BYTES_PAYLOADS = 64
MAX_CHUNK_SIZE = 1024**2
# Admit ordinary 64KiB chunking across the entire aggregate byte quota, with
# per-attachment rounding/empty-data/LAST overhead and future control headroom.
# Smaller chunks remain legal, but may exhaust this finite session budget.
FRAME_BUDGET_CHUNK_SIZE = 64 * 1024
FRAME_CONTROL_RESERVE = 1024
MAX_PAYLOAD_FRAMES = (
    (MAX_TOTAL_SIZE + FRAME_BUDGET_CHUNK_SIZE - 1) // FRAME_BUDGET_CHUNK_SIZE
    + 2 * MAX_ATTACHMENTS + FRAME_CONTROL_RESERVE
)
MAX_OFFLINE_FRAME_SIZE = MAX_CHUNK_SIZE + 64 * 1024
MAX_SECURE_FRAME_SIZE = MAX_OFFLINE_FRAME_SIZE + 64 * 1024
MAX_SESSION_FRAMES = MAX_PAYLOAD_FRAMES + 4096


def _open_directory(path: Path) -> int:
    """Pin an existing directory without following any symlink component.

    Do not resolve() first: that would silently bless a redirected output path.
    Linux dir-fd operations keep subsequent writes bound to this directory.
    """
    path = Path(path).absolute()
    if ".." in path.parts:
        raise ReceiveError("output directory must not contain parent traversal")
    fd = -1
    try:
        fd = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ReceiveError("output directory must be owned and not writable by other users")
        return fd
    except OSError:
        if fd != -1:
            os.close(fd)
        raise ReceiveError("output directory is unavailable or unsafe") from None
    except BaseException:
        if fd != -1:
            os.close(fd)
        raise


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _validate_destination_leaf(name: str) -> None:
    # A generated collision suffix can exceed the offered-name byte budget,
    # but must still fit a Linux filename and remain a single safe component.
    if (not name or name.startswith(".") or name != name.strip(" .")
            or any(c in name for c in '/\\<>:"|?*\x00') or color.sanitize(name) != name
            or len(name.encode("utf-8")) > 240):
        raise ReceiveError("unsafe destination filename")


@dataclass
class IncomingFile:
    """An owned staged file; finalize returns only after path verification.

    On PublicationError, finalized and the error's published flag remain true:
    a public link was created, but its pathname may now be unusable. Do not
    present it as a saved-file location or retry publication after that error.
    """

    payload_id: int
    name: str
    size: int
    dest_path: Path
    _fh: Optional[BinaryIO] = field(default=None, repr=False)
    bytes_written: int = 0
    started_at: float = field(default=0.0, repr=False)
    finalized: bool = field(default=False, repr=False)
    _dir_fd: int = field(default=-1, init=False, repr=False)
    _stage_fd: int = field(default=-1, init=False, repr=False)
    _stage_name: Optional[str] = field(default=None, init=False, repr=False)
    _stage_identity: Optional[tuple] = field(default=None, init=False, repr=False)
    _file_identity: Optional[tuple] = field(default=None, init=False, repr=False)
    _partial_path: Optional[Path] = field(default=None, init=False, repr=False)
    _used: bool = field(default=False, init=False, repr=False)
    # Optional trusted adapter validation of the actual pinned writer FD,
    # before creating staging. No UI/event callbacks may run from this gate.
    check_directory: Optional[Callable[[IncomingFile], None]] = field(default=None, repr=False)

    @property
    def partial_path(self) -> Optional[Path]:
        """Private, unpredictable staging path; None until successfully opened."""
        return self._partial_path

    def open(self) -> None:
        if self._used:
            raise ReceiveError("file already opened")
        self._used = True
        _validate_destination_leaf(self.dest_path.name)
        if not 0 <= self.size <= MAX_FILE_SIZE:
            raise ReceiveError("file size exceeds policy")
        self.dest_path = self.dest_path.absolute()
        try:
            self._dir_fd = _open_directory(self.dest_path.parent)
            if self.check_directory is not None:
                self.check_directory(self)
            for _ in range(16):
                name = ".quickshare-" + secrets.token_hex(16)
                try:
                    os.mkdir(name, mode=0o700, dir_fd=self._dir_fd)
                    self._stage_name = name
                    self._stage_identity = _identity(os.stat(
                        name, dir_fd=self._dir_fd, follow_symlinks=False,
                    ))
                    break
                except FileExistsError:
                    continue
            else:
                raise ReceiveError("cannot allocate private staging directory")
            self._stage_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                     dir_fd=self._dir_fd)
            if _identity(os.fstat(self._stage_fd)) != self._stage_identity:
                raise ReceiveError("private staging directory changed")
            fd = os.open("payload", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=self._stage_fd)
            try:
                self._file_identity = _identity(os.fstat(fd))
                self._fh = os.fdopen(fd, "wb", buffering=0)
            except BaseException:
                os.close(fd)
                raise
            self._partial_path = self.dest_path.parent / name / "payload"
            self.started_at = time.monotonic()
        except BaseException:
            self.discard()
            raise

    def write_chunk(self, offset: int, data: bytes) -> None:
        if self._fh is None or self.finalized:
            raise ReceiveError("file is not open for receiving")
        if offset < 0 or offset != self.bytes_written:
            raise ReceiveError("file chunk is not contiguous")
        if len(data) > self.size - self.bytes_written:
            raise ReceiveError("file chunk exceeds offered size")
        remaining = memoryview(data)
        while remaining:
            written = self._fh.write(remaining)
            if written is None or written <= 0:
                raise ReceiveError("file write did not make progress")
            self.bytes_written += written
            remaining = remaining[written:]

    def close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None

    def finalize(self, before_publish: Optional[Callable[[], None]] = None) -> None:
        """Publish a complete regular file with an atomic, no-replace hard link.

        The private staging directory is on the destination filesystem. If
        hard links are unsupported, fail closed; never fall back to rename().
        Reverify the path after linking. On post-link failure leave the public
        namespace untouched and raise PublicationError(published=True): stat
        followed by unlink cannot safely distinguish a racing replacement.
        before_publish is an idempotent active-state gate: it runs before each
        link attempt and again immediately after a successful link.
        """
        try:
            if self.finalized or self._fh is None or self.bytes_written != self.size:
                raise ReceiveError("file is not ready for finalization")
            info = os.stat("payload", dir_fd=self._stage_fd, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or _identity(info) != self._file_identity
                    or info.st_size != self.size or info.st_nlink != 1):
                raise ReceiveError("staging file changed")
            self._fh.flush()
            os.fsync(self._fh.fileno())
            stem, ext = os.path.splitext(self.dest_path.name)
            for n in range(MAX_DESTINATION_ATTEMPTS):
                name = self.dest_path.name if n == 0 else f"{stem} ({n}){ext}"
                current_fd = _open_directory(self.dest_path.parent)
                try:
                    if _identity(os.fstat(current_fd)) != _identity(os.fstat(self._dir_fd)):
                        raise ReceiveError("output directory changed")
                finally:
                    os.close(current_fd)
                if before_publish is not None:
                    before_publish()
                try:
                    os.link("payload", name, src_dir_fd=self._stage_fd,
                            dst_dir_fd=self._dir_fd, follow_symlinks=False)
                except FileExistsError:
                    continue
                self.dest_path = self.dest_path.with_name(name)
                self.finalized = True
                try:
                    # cancel() may have signaled while os.link was in flight,
                    # after the pre-link gate passed. Check before verification
                    # or any receipt. Failure must not delete a public pathname:
                    # a same-UID writer could replace it before an unlink.
                    if before_publish is not None:
                        before_publish()
                    self._verify_published_path(name)
                except Exception:
                    raise PublicationError(published=True) from None
                break
            else:
                raise ReceiveError("no unused destination available")
        finally:
            self.discard()  # Private staging only; never remove a public name.

    def _verify_published_path(self, name: str) -> None:
        """Recheck after link: the pre-link directory check is not a lease."""
        fd = _open_directory(self.dest_path.parent)
        try:
            if _identity(os.fstat(fd)) != _identity(os.fstat(self._dir_fd)):
                raise ReceiveError("output directory changed")
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or _identity(info) != self._file_identity
                    or info.st_size != self.size):
                raise ReceiveError("published path changed")
        finally:
            os.close(fd)

    def discard(self) -> None:
        """Best-effort cleanup of recorded entries in private staging only.

        Detected replacements/extra entries are left intact, and I/O failures
        can leave staging behind. The private directory is not a sandbox
        against malicious processes running under the same UID.
        """
        self._used = True
        try:
            # Keep the open inode pinned until its name has been removed, so
            # an unlinked/replaced file cannot be confused with inode reuse.
            self._cleanup_staging()
        finally:
            self.close()

    def _cleanup_staging(self) -> None:
        try:
            if self._stage_fd != -1 and self._file_identity is not None:
                try:
                    info = os.stat("payload", dir_fd=self._stage_fd, follow_symlinks=False)
                    if _identity(info) == self._file_identity:
                        os.unlink("payload", dir_fd=self._stage_fd)
                except OSError:
                    pass
            if self._dir_fd != -1 and self._stage_name is not None and self._stage_identity is not None:
                try:
                    info = os.stat(self._stage_name, dir_fd=self._dir_fd, follow_symlinks=False)
                    if _identity(info) == self._stage_identity:
                        os.rmdir(self._stage_name, dir_fd=self._dir_fd)
                except OSError:
                    pass  # Never recursively delete unknown entries.
        finally:
            for attr in ("_stage_fd", "_dir_fd"):
                fd = getattr(self, attr)
                if fd != -1:
                    os.close(fd)
                    setattr(self, attr, -1)

    @property
    def complete(self) -> bool:
        return self.bytes_written == self.size

    @property
    def speed_bps(self) -> float:
        """Average transfer speed in bytes/sec since this file started."""
        elapsed = time.monotonic() - self.started_at
        return self.bytes_written / elapsed if elapsed > 0 else 0.0


def sanitize_offered_name(name: str) -> str:
    """Return a non-hidden, display-safe basename bounded in UTF-8 bytes.

    Treat both platforms' separators as separators; never interpret offered
    parent_folder or file_name fields as destination paths.
    """
    truncated = name.split("\x00", 1)[0]
    normalized = truncated.replace("\\", "/")
    base = color.sanitize(normalized.rsplit("/", 1)[-1])
    base = "".join("_" if c in '<>:"|?*' else c for c in base)
    base = base.strip(" .")
    base = base.encode("utf-8", "replace")[:MAX_FILENAME_BYTES].decode("utf-8", "ignore").rstrip(" .")
    return base or "unnamed_file"


def unique_destination(output_dir: Path, name: str) -> Path:
    """Bounded advisory selection; final publication must still be no-replace.

    lstat semantics count dangling symlinks as occupied. Never resolve a peer's
    candidate name or the configured output path through a symlink.
    """
    if name != sanitize_offered_name(name):
        raise ReceiveError("unsafe destination filename")
    output_dir = output_dir.absolute()
    fd = _open_directory(output_dir)
    try:
        stem, ext = os.path.splitext(name)
        for n in range(MAX_DESTINATION_ATTEMPTS):
            leaf = name if n == 0 else f"{stem} ({n}){ext}"
            try:
                os.stat(leaf, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                return output_dir / leaf
        raise ReceiveError("no unused destination available")
    finally:
        os.close(fd)


SENDER_CANCELED = "sender_canceled"


@dataclass
class IncomingText:
    """A text/URL/phone/address attachment. Unlike a file, the content arrives
    as a BYTES payload -- the same payload type the control frames
    (introduction, paired-key, response) use -- so it can only be told apart
    from those by its payload_id having been announced in the introduction's
    text_metadata."""

    payload_id: int
    title: str
    type: int
    size: int
    body: str = ""
    # Tracked separately from `body` being non-empty: a sender is free to
    # share a zero-length text, and testing truthiness would leave that
    # transfer hanging forever waiting for content that already arrived.
    received: bool = False

    @property
    def type_name(self) -> str:
        return wf_pb2.TextMetadata.Type.Name(self.type)


@dataclass(frozen=True)
class _ControlOffer:
    introduction: wf_pb2.IntroductionFrame


@dataclass
class ReceiveSession:
    """Synchronous receive state with cancellation safe from another thread.

    The trusted UI adapter must display the PIN and obtain fresh user approval
    before returning literal True from on_offer. on_offer receives sanitized
    metadata copies; received text remains plain data, never an instruction to
    open a URL or launch an application. A callback must eventually return for
    deferred cancellation cleanup to finish. Public links survive cancellation:
    a failed immediate post-link check reports a possible publication, cleans
    private staging only, and never acknowledges successful completion.
    A path-invalid publication is never returned as successful completion;
    PublicationError reports whether the published inode may remain instead.
    on_text receives plaintext before received/ACK; it must finish persistence
    before returning. Callback failure or cancellation cannot acknowledge text.
    Text offers without a callable on_text are rejected before prompting;
    delivery is checked again when the complete text payload arrives.
    check_file_directory optionally binds FILE I/O to a trusted adapter's
    approved directory policy: actual directory FD at open, after open, before
    content writes, at each pre/post-link gate, and after final cleanup before
    ACK. It runs under admission serialization, never under a backend/send
    lock, and must not dispatch external callbacks. None retains CLI policy.
    """

    channel: SecureChannel
    output_dir: Path
    pin: str
    auto_accept: bool = False
    on_offer: Optional[Callable[[list[wf_pb2.FileMetadata], str, list[wf_pb2.TextMetadata]], bool]] = None
    on_progress: Optional[Callable[[IncomingFile], None]] = None
    on_text: Optional[Callable[["IncomingText"], None]] = None
    # Desktop always injects one policy for the entire authenticated session.
    # None preserves the separately hardened legacy CLI/private unit-test flow.
    control_policy: InboundControl | None = field(default=None, repr=False)
    check_active: Optional[Callable[[], None]] = field(default=None, repr=False)
    check_consent: Optional[Callable[[], None]] = field(default=None, repr=False)
    # Trusted adapter gate only: no event dispatch or policy mutation. None
    # retains the legacy CLI output-directory policy rather than tightening it.
    check_file_directory: Optional[Callable[[IncomingFile | None], None]] = field(default=None, repr=False)

    files_by_payload_id: dict = field(default_factory=dict)
    texts_by_payload_id: dict = field(default_factory=dict)
    _bytes_reassembly: dict = field(default_factory=dict)  # payload_id -> bytearray
    _bytes_totals: dict = field(default_factory=dict, init=False, repr=False)
    _bytes_payload_ids: set = field(default_factory=set, init=False, repr=False)
    _reserved_text_payload_ids: set = field(default_factory=set, init=False, repr=False)
    _offer_accepted: bool = field(default=False, repr=False)
    _aborted: bool = field(default=False, init=False, repr=False)
    _offer_seen: bool = field(default=False, init=False, repr=False)
    _payload_frames: int = field(default=0, init=False, repr=False)
    _session_frames: int = field(default=0, init=False, repr=False)
    _state_lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)
    _cancel_requested: threading.Event = field(default_factory=threading.Event, init=False, repr=False)
    _cancel_notified: bool = field(default=False, init=False, repr=False)
    _sender_response_seen: bool = field(default=False, init=False, repr=False)
    _sender_response_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _admission_lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)
    _consent_pending: threading.Event = field(default_factory=threading.Event, init=False, repr=False)
    _timed_out: threading.Event = field(default_factory=threading.Event, init=False, repr=False)

    @contextmanager
    def _receiving(self) -> Iterator[None]:
        """Serialize session mutations; a GUI cancel never closes a live writer.

        cancel() can signal without blocking a consent/progress callback. The
        receive worker observes that signal before acceptance/publication and
        owns teardown when an operation is already in progress.
        """
        try:
            with self._state_lock:
                try:
                    self._check_active()
                    yield
                    if self._cancel_requested.is_set():
                        raise ReceiveError("receive session was canceled")
                except BaseException as error:
                    if isinstance(error, TimeoutError):
                        self.request_cancel(timed_out=True)
                    self.discard_incomplete()
                    raise
        finally:
            # Check after releasing the lock, not just before it. If cancel()
            # signals between the last in-lock check and unlock, its try-lock
            # fails; this owner must then drain the request. If another owner
            # has since acquired the lock, that owner's exit does the handoff.
            if self._cancel_requested.is_set():
                self.cancel()

    def _check_active(self) -> None:
        if self._aborted or self._cancel_requested.is_set():
            raise ReceiveError("receive session has ended")
        if self.check_active is not None:
            self.check_active()
        if (self._offer_accepted and self.control_policy is not None
                and not self.control_policy.attachment_content_allowed()):
            raise ReceiveError("incoming content permission was revoked")

    def _check_file_output(self, incoming: IncomingFile | None = None) -> None:
        """Revalidate the adapter's approved directory at content boundaries.

        The caller owns _admission_lock; the trusted gate must not dispatch
        external callbacks. A path check is not a lease against later local
        mutation. After finalize closes the writer FD, pass None to check the
        adapter's still-pinned offer FD and the current no-follow path.
        """
        self._check_active()
        if self.check_file_directory is not None:
            self.check_file_directory(incoming)
        self._check_active()

    def handle_encrypted_frame(self, secure_message_bytes: bytes) -> Optional[list[Path] | str]:
        """Feed one encrypted OfflineFrame off the wire. Returns a list of completed
        file paths once all offered files have been fully received, SENDER_CANCELED
        if the sender explicitly canceled a payload, or None if still in progress."""
        with self._receiving():
            with self._admission_lock:
                result = self._consume_encrypted_frame(secure_message_bytes)
            if isinstance(result, _ControlOffer):
                self._handle_introduction(result.introduction)
                return None
            if result == SENDER_CANCELED:
                self.discard_incomplete()
            return result

    def _consume_encrypted_frame(self, secure_message_bytes: bytes, *, controls_only=False):
        self._check_active()
        self._session_frames += 1
        if self._session_frames > MAX_SESSION_FRAMES:
            raise ReceiveError("session frame budget exceeded")
        if len(secure_message_bytes) > MAX_SECURE_FRAME_SIZE:
            raise ReceiveError("secure frame exceeds policy")
        frame = parse_offline_frame(self.channel.decrypt(secure_message_bytes))
        if frame.v1.type == off_pb2.V1Frame.DISCONNECTION:
            self._revoke_policy()
            return SENDER_CANCELED
        if frame.v1.type in (off_pb2.V1Frame.KEEP_ALIVE, off_pb2.V1Frame.BANDWIDTH_UPGRADE_RETRY):
            return None
        return self._process_payload_transfer(frame.v1.payload_transfer, controls_only=controls_only)

    @property
    def pending_controls(self) -> bool:
        with self._admission_lock:
            return bool(self._bytes_reassembly)

    def handle_pending_encrypted_frame(self, secure_message_bytes: bytes):
        """Sole reader while on_offer is parked, joined before it returns.

        Never take _state_lock: the parked offer owns it. The admission lock
        serializes policy transitions, assembly, decrypt and actual file I/O;
        it is released before an offer callback can hand reads to this worker.
        """
        try:
            with self._admission_lock:
                if self.control_policy is None or not self._consent_pending.is_set():
                    raise ReceiveError("pending reader has no active consent handoff")
                return self._consume_encrypted_frame(secure_message_bytes, controls_only=True)
        except BaseException as error:
            self.request_cancel(timed_out=isinstance(error, TimeoutError))
            self._try_revoke_policy()
            raise

    def _handle_payload_transfer(self, pt: off_pb2.PayloadTransferFrame) -> Optional[list[Path] | str]:
        with self._receiving():
            with self._admission_lock:
                result = self._process_payload_transfer(pt)
            if isinstance(result, _ControlOffer):
                self._handle_introduction(result.introduction)
                return None
            return result

    def _process_payload_transfer(self, pt: off_pb2.PayloadTransferFrame, *, controls_only=False):
        if pt.ByteSize() > MAX_OFFLINE_FRAME_SIZE:
            raise ReceiveError("payload frame exceeds policy")
        self._payload_frames += 1
        if self._payload_frames > MAX_PAYLOAD_FRAMES:
            raise ReceiveError("payload frame budget exceeded")
        if not pt.HasField("payload_header") or not pt.payload_header.HasField("id"):
            raise ReceiveError("payload header or identifier is missing")
        header = pt.payload_header
        chunk = pt.payload_chunk
        is_last = bool(chunk.flags & off_pb2.PayloadTransferFrame.PayloadChunk.Flags.LAST_CHUNK)
        if pt.packet_type == off_pb2.PayloadTransferFrame.PacketType.CONTROL:
            if (not pt.HasField("control_message") or pt.HasField("payload_chunk")
                    or pt.control_message.event not in (
                        off_pb2.PayloadTransferFrame.ControlMessage.PAYLOAD_CANCELED,
                        off_pb2.PayloadTransferFrame.ControlMessage.PAYLOAD_ERROR,
                        off_pb2.PayloadTransferFrame.ControlMessage.PAYLOAD_RECEIVED_ACK,
                    )):
                raise ReceiveError("invalid payload control message")
            event = pt.control_message.event
            if controls_only:
                if (self.control_policy is None
                        or header.id not in self.control_policy.attachment_payload_ids
                        or {f.name for f, _ in pt.ListFields()} != {
                            "packet_type", "payload_header", "control_message"}
                        or pt.control_message.HasField("offset") and pt.control_message.offset < 0):
                    raise ReceiveError("invalid pending peer payload control")
                self._revoke_policy()
                if event == off_pb2.PayloadTransferFrame.ControlMessage.PAYLOAD_CANCELED:
                    return SENDER_CANCELED
                if event == off_pb2.PayloadTransferFrame.ControlMessage.PAYLOAD_ERROR:
                    raise ReceiveError("peer reported an incoming payload error")
                raise ReceiveError("a receipt arrived before local approval")
            debug.log(
                "receive",
                f"<- CONTROL {off_pb2.PayloadTransferFrame.ControlMessage.EventType.Name(event)} payload_id={header.id}",
            )
            if event in (
                off_pb2.PayloadTransferFrame.ControlMessage.EventType.PAYLOAD_CANCELED,
                off_pb2.PayloadTransferFrame.ControlMessage.EventType.PAYLOAD_ERROR,
            ):
                self.discard_incomplete()
                return SENDER_CANCELED
            return None

        if (controls_only and self.control_policy is not None
                and header.id in self.control_policy.attachment_payload_ids):
            raise ReceiveError("attachment content arrived before local approval")
        if (pt.packet_type != off_pb2.PayloadTransferFrame.DATA
                or not pt.HasField("payload_chunk") or pt.HasField("control_message")
                or not header.HasField("type") or not header.HasField("total_size")
                or not chunk.HasField("offset") or chunk.offset < 0
                or chunk.flags not in (0, off_pb2.PayloadTransferFrame.PayloadChunk.LAST_CHUNK)
                or header.type not in (off_pb2.PayloadTransferFrame.PayloadHeader.BYTES,
                                       off_pb2.PayloadTransferFrame.PayloadHeader.FILE)):
            raise ReceiveError("invalid payload data message")
        if len(chunk.body) > MAX_CHUNK_SIZE:
            raise ReceiveError("payload chunk exceeds policy")

        if header.type == off_pb2.PayloadTransferFrame.PayloadHeader.PayloadType.BYTES:
            incoming_text = self.texts_by_payload_id.get(header.id)
            if header.id in self.files_by_payload_id:
                raise ReceiveError("attachment payload type changed")
            if incoming_text is not None:
                if not self._offer_accepted or incoming_text.received:
                    raise ReceiveError("text payload is not awaiting approved content")
                if header.total_size != incoming_text.size:
                    raise ReceiveError("text payload size changed")
            limit = MAX_TEXT_SIZE if incoming_text is not None else MAX_CONTROL_PAYLOAD_SIZE
            if not 0 <= header.total_size <= limit:
                raise ReceiveError("bytes payload size exceeds policy")
            buf = self._bytes_reassembly.get(header.id)
            if buf is None:
                reserved_text = (incoming_text is not None
                                 and header.id in self._reserved_text_payload_ids)
                if header.id in self._bytes_payload_ids and not reserved_text:
                    raise ReceiveError("bytes payload already ended")
                if (not reserved_text and len(self._bytes_payload_ids) >= MAX_BYTES_PAYLOADS
                        or len(self._bytes_reassembly) >= MAX_INFLIGHT_BYTES):
                    raise ReceiveError("too many bytes payloads")
                if incoming_text is None and self.control_policy is not None:
                    try:
                        self.control_policy.reserve_control_payload(header.id)
                    except InboundControlError:
                        raise ReceiveError("invalid control payload identifier") from None
                buf = bytearray()
                self._bytes_reassembly[header.id] = buf
                self._bytes_totals[header.id] = header.total_size
                self._bytes_payload_ids.add(header.id)
                self._reserved_text_payload_ids.discard(header.id)
            if (header.total_size != self._bytes_totals[header.id]
                    or chunk.offset < 0 or chunk.offset != len(buf)):
                raise ReceiveError("bytes chunk size or order changed")
            if len(chunk.body) > header.total_size - len(buf):
                raise ReceiveError("bytes chunk exceeds advertised size")
            if sum(map(len, self._bytes_reassembly.values())) + len(chunk.body) > MAX_REASSEMBLY_BYTES:
                raise ReceiveError("bytes reassembly budget exceeded")
            buf.extend(chunk.body)
            if is_last:
                if len(buf) != header.total_size:
                    raise ReceiveError("bytes payload ended before its advertised size")
                payload_bytes = bytes(self._bytes_reassembly.pop(header.id))
                self._bytes_totals.pop(header.id)
                if incoming_text is not None:
                    return self._handle_text_payload(incoming_text, payload_bytes)
                return self._handle_sharing_frame(payload_bytes, payload_id=header.id)
            return None

        if header.type == off_pb2.PayloadTransferFrame.PayloadHeader.PayloadType.FILE:
            if not self._offer_accepted:
                raise ReceiveError("file payload has not been approved")
            incoming = self.files_by_payload_id.get(header.id)
            if incoming is None:
                raise ReceiveError("file payload was not offered")
            if header.total_size != incoming.size:
                raise ReceiveError("file payload size changed")
            if incoming.finalized:
                raise ReceiveError("file payload already ended")
            self._check_file_output(incoming)
            incoming.write_chunk(chunk.offset, chunk.body)
            if chunk.body:
                debug.trace(
                    "receive",
                    f"<- FILE chunk payload_id={header.id} offset={chunk.offset} "
                    f"len={len(chunk.body)} ({incoming.bytes_written}/{incoming.size})",
                )
                if self.on_progress:
                    self.on_progress(incoming)
            self._check_active()
            if is_last:
                if not incoming.complete:
                    raise ReceiveError("file payload ended before its offered size")
                incoming.finalize(lambda: self._check_file_output(incoming))
                # Finalize performs private cleanup after its last active gate.
                # Recheck directory privacy/identity and cancellation after it
                # returns, before any receipt. The public link is irreversible.
                try:
                    self._check_file_output()
                except Exception:
                    raise PublicationError(published=True) from None
                self.channel_send(self.channel.encrypt(build_payload_received_ack(header.id, incoming.bytes_written)))
                return self._completion_result()
        return None

    def _handle_text_payload(self, incoming_text: "IncomingText", payload_bytes: bytes) -> Optional[list[Path]]:
        deliver = self.on_text
        if not callable(deliver):
            raise ReceiveError("text delivery callback is unavailable")
        if (self._aborted or not self._offer_accepted or incoming_text.received
                or self.texts_by_payload_id.get(incoming_text.payload_id) is not incoming_text
                or len(payload_bytes) != incoming_text.size):
            raise ReceiveError("text payload is not ready for delivery")
        try:
            incoming_text.body = payload_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise ReceiveError("text payload is not valid UTF-8") from None
        # A callback may persist the plaintext or fail/cancel while doing so.
        # Neither completion state nor a success receipt may precede its return.
        deliver(incoming_text)
        self._check_active()
        incoming_text.received = True
        debug.log(
            "receive",
            f"<- TEXT payload_id={incoming_text.payload_id} type={incoming_text.type_name} "
            f"({len(payload_bytes)} bytes)",
        )
        self.channel_send(self.channel.encrypt(build_payload_received_ack(incoming_text.payload_id, len(payload_bytes))))
        return self._completion_result()

    def _completion_result(self) -> Optional[list[Path]]:
        """Non-None once every accepted attachment -- files and texts alike --
        has arrived, which ends the connection. Texts contribute no paths, so a
        text-only transfer completes with an empty list (still not None)."""
        if not self._offer_accepted:
            return None
        if not all(f.finalized for f in self.files_by_payload_id.values()):
            return None
        if not all(t.received for t in self.texts_by_payload_id.values()):
            return None
        return [f.dest_path for f in self.files_by_payload_id.values()]

    def note_sender_response(self, sharing_bytes: bytes) -> None:
        """Validate one sender readiness response; it never grants local consent."""
        if len(sharing_bytes) > MAX_CONTROL_PAYLOAD_SIZE:
            raise ReceiveError("sender response exceeds policy")
        try:
            frame = wf_pb2.Frame.FromString(sharing_bytes)
        except DecodeError:
            raise ReceiveError("invalid sender response encoding") from None
        if (frame.version != wf_pb2.Frame.V1 or not frame.HasField("v1")
                or frame.v1.type != wf_pb2.V1Frame.RESPONSE
                or not frame.v1.HasField("connection_response")
                or {f.name for f, _ in frame.v1.ListFields()} != {"type", "connection_response"}
                or not frame.v1.connection_response.HasField("status")
                or frame.v1.connection_response.status != wf_pb2.ConnectionResponseFrame.ACCEPT):
            raise ReceiveError("invalid sender readiness response")
        with self._sender_response_lock:
            if self._sender_response_seen:
                raise ReceiveError("duplicate sender readiness response")
            self._sender_response_seen = True

    def _handle_sharing_frame(self, sharing_bytes: bytes, *, payload_id: int | None = None) -> str | _ControlOffer | None:
        if self.control_policy is not None:
            if payload_id is None:
                raise ReceiveError("policy controls require a reassembled payload identifier")
            try:
                observed = self.control_policy.observe(sharing_bytes, payload_id)
            except InboundControlError:
                raise ReceiveError("invalid inbound sharing control") from None
            if observed.action is Action.ENCRYPTION:
                self._send_frames(build_paired_key_result_frame())
            elif observed.action is Action.INTRODUCTION:
                introduction = self.control_policy.introduction
                if introduction is None:
                    raise ReceiveError("validated introduction is unavailable")
                return _ControlOffer(introduction)
            elif observed.action is Action.CANCEL:
                return SENDER_CANCELED
            # RESULT, READINESS and PROGRESS are never local consent.
            return None
        if len(sharing_bytes) > MAX_CONTROL_PAYLOAD_SIZE:
            raise ReceiveError("sharing frame exceeds policy")
        frame = wf_pb2.Frame()
        try:
            frame.ParseFromString(sharing_bytes)
        except DecodeError:
            raise ReceiveError("invalid sharing frame encoding") from None
        if frame.version != wf_pb2.Frame.V1 or not frame.HasField("v1"):
            raise ReceiveError("unsupported sharing frame version")
        if frame.v1.type == wf_pb2.V1Frame.CANCEL:
            if {f.name for f, _ in frame.v1.ListFields()} != {"type"}:
                raise ReceiveError("inconsistent sharing cancellation")
            self.discard_incomplete()
            return SENDER_CANCELED
        if frame.v1.type == wf_pb2.V1Frame.RESPONSE:
            # A sender readiness message is not local consent, and may arrive
            # before the introduction, while awaiting consent, or just after it.
            self.note_sender_response(sharing_bytes)
            return None
        body = {
            wf_pb2.V1Frame.INTRODUCTION: "introduction",
            wf_pb2.V1Frame.PAIRED_KEY_ENCRYPTION: "paired_key_encryption",
            wf_pb2.V1Frame.PAIRED_KEY_RESULT: "paired_key_result",
        }.get(frame.v1.type)
        if (body is None or not frame.v1.HasField(body)
                or {f.name for f, _ in frame.v1.ListFields()} != {"type", body}):
            raise ReceiveError("unsupported or inconsistent sharing frame")
        if frame.v1.type != wf_pb2.V1Frame.INTRODUCTION and self._offer_seen:
            raise ReceiveError("paired-key exchange after an offer is not permitted")

        debug.log_frame(
            "receive",
            "<-",
            wf_pb2.V1Frame.FrameType.Name(frame.v1.type),
            len(sharing_bytes),
        )

        if frame.v1.type == wf_pb2.V1Frame.FrameType.PAIRED_KEY_ENCRYPTION:
            self._send_frames(build_paired_key_result_frame())
        elif frame.v1.type == wf_pb2.V1Frame.PAIRED_KEY_RESULT:
            result = frame.v1.paired_key_result
            if (not result.HasField("status") or result.status not in (
                    wf_pb2.PairedKeyResultFrame.SUCCESS, wf_pb2.PairedKeyResultFrame.UNABLE)):
                self.discard_incomplete()
                raise ReceiveError("paired-key verification failed or is indeterminate")
            # UNABLE permits the manual PIN path, not automatic approval.
        elif frame.v1.type == wf_pb2.V1Frame.FrameType.INTRODUCTION:
            self._handle_introduction(frame.v1.introduction)

    def _handle_introduction(self, introduction: wf_pb2.IntroductionFrame) -> None:
        with self._receiving():
            if self._offer_seen:
                raise ReceiveError("only one offer is permitted per receive session")
            self._offer_seen = True
            if introduction.ByteSize() > MAX_CONTROL_PAYLOAD_SIZE:
                raise ReceiveError("introduction exceeds policy")
            snapshot = wf_pb2.IntroductionFrame()
            snapshot.CopyFrom(introduction)
            self._validate_introduction(snapshot)
            with self._admission_lock:
                # Claim every offered text's lifetime BYTES-ID slot before
                # on_offer can hand reads to the pending-consent worker. This
                # allocates no content buffer and never grants permission.
                self._reserved_text_payload_ids.update(meta.payload_id for meta in snapshot.text_metadata)
                self._bytes_payload_ids.update(self._reserved_text_payload_ids)
            for meta in snapshot.file_metadata:
                meta.name = sanitize_offered_name(meta.name) if meta.name else f"file-{meta.payload_id}"
            for meta in snapshot.text_metadata:
                meta.text_title = color.sanitize(meta.text_title)
            # Separate copies prevent a UI callback from changing what was
            # validated, or granting an approval to a later/different cohort.
            shown = wf_pb2.IntroductionFrame()
            shown.CopyFrom(snapshot)
            self._consent_pending.set()
            try:
                accept = (self.on_offer is not None and self.on_offer(
                    list(shown.file_metadata), self.pin, list(shown.text_metadata),
                ) is True)
            finally:
                self._consent_pending.clear()
            # auto_accept remains a constructor argument for compatibility,
            # but it deliberately cannot grant approval, even outside a GUI.
            with self._admission_lock:
                self._check_active()
                if accept and self.check_consent is not None:
                    self.check_consent()
                if self.control_policy is not None:
                    self.control_policy.grant_local_consent(accept)
                if accept:
                    self._check_active()
                    for meta in snapshot.file_metadata:
                        self._check_file_output()
                        dest = unique_destination(self.output_dir, meta.name)
                        incoming = IncomingFile(meta.payload_id, meta.name, meta.size, dest,
                            check_directory=self._check_file_output if self.check_file_directory is not None else None)
                        self.files_by_payload_id[meta.payload_id] = incoming
                        incoming.open()
                        self._check_file_output(incoming)
                    for meta in snapshot.text_metadata:
                        self.texts_by_payload_id[meta.payload_id] = IncomingText(
                            meta.payload_id, meta.text_title, meta.type, meta.size,
                        )
                    self._offer_accepted = True
                debug.log("receive", f"offer {'accepted' if accept else 'declined'}")
                self._send_frames(build_connection_response_frame(accept))
            if not accept:
                self.discard_incomplete()

    def _validate_introduction(self, introduction: wf_pb2.IntroductionFrame) -> None:
        if (introduction.wifi_credentials_metadata or introduction.app_metadata
                or introduction.stream_metadata or introduction.preview_payload_ids):
            raise ReceiveError("unsupported attachment kind")
        files, texts = introduction.file_metadata, introduction.text_metadata
        if (not files and not texts or len(files) > MAX_FILES or len(texts) > MAX_TEXTS
                or len(files) + len(texts) > MAX_ATTACHMENTS):
            raise ReceiveError("invalid attachment count")
        if texts and not callable(self.on_text):
            raise ReceiveError("cannot receive text without a delivery callback")
        seen = set()
        total = text_total = 0
        frame_requirement = FRAME_CONTROL_RESERVE
        quantum = min(FRAME_BUDGET_CHUNK_SIZE, MAX_CHUNK_SIZE)
        for group, limit, label in ((files, MAX_FILE_SIZE, "file"), (texts, MAX_TEXT_SIZE, "text")):
            for meta in group:
                if (not meta.HasField("payload_id") or not meta.HasField("size")
                        or meta.payload_id in seen or meta.payload_id in self._bytes_payload_ids):
                    raise ReceiveError("missing or duplicate attachment identifier or size")
                seen.add(meta.payload_id)
                if not 0 <= meta.size <= limit:
                    raise ReceiveError("attachment size exceeds policy")
                total += meta.size
                frame_requirement += max(1, (meta.size + quantum - 1) // quantum) + 1
                if label == "text":
                    text_total += meta.size
                name = meta.name if isinstance(meta, wf_pb2.FileMetadata) else meta.text_title
                if len(name.encode("utf-8")) > MAX_METADATA_STRING_BYTES:
                    raise ReceiveError("attachment label exceeds policy")
        if total > MAX_TOTAL_SIZE or text_total > MAX_TOTAL_TEXT_SIZE:
            raise ReceiveError("total attachment size exceeds policy")
        if (self._payload_frames + frame_requirement > MAX_PAYLOAD_FRAMES
                or self._session_frames + frame_requirement > MAX_SESSION_FRAMES):
            raise ReceiveError("offer cannot fit the remaining frame budget")
        if len(self._bytes_payload_ids) + len(texts) > MAX_BYTES_PAYLOADS:
            raise ReceiveError("offer cannot fit the remaining bytes payload-ID budget")

    def start(self) -> None:
        """Call once, right after the plaintext ConnectionResponse has been sent
        and the SecureChannel is ready, to kick off the paired-key exchange."""
        self._send_frames(build_paired_key_encryption_frame())

    def cancel(self) -> None:
        """Signal without waiting for an active callback or racing its writer.

        Idle teardown sends best-effort notices via channel_send; the adapter
        must bound transport writes and must not run blocking I/O on the UI.
        """
        self.request_cancel()
        self._try_revoke_policy()
        if self._state_lock.acquire(blocking=False):
            try:
                self._finish_cancel()
            finally:
                self._state_lock.release()

    def request_cancel(self, *, timed_out=False) -> None:
        """Nonblocking admission barrier; adapters queue cancel for teardown.

        No callbacks or policy re-entry occur here, even from a held callback.
        Already admitted work owns _admission_lock and drains this signal;
        every later admission checks the signal before policy or content I/O.
        """
        if timed_out:
            self._timed_out.set()
        self._cancel_requested.set()

    def _revoke_policy(self) -> None:
        if self.control_policy is not None:
            if self._timed_out.is_set():
                self.control_policy.timeout()
            else:
                self.control_policy.cancel()

    def _try_revoke_policy(self) -> None:
        if self._admission_lock.acquire(blocking=False):
            try:
                self._revoke_policy()
            finally:
                self._admission_lock.release()

    def _finish_cancel(self) -> None:
        pending = [i for i, f in self.files_by_payload_id.items() if not f.finalized]
        pending.extend(i for i, t in self.texts_by_payload_id.items() if not t.received)
        self.discard_incomplete()
        if self._cancel_notified:
            return
        self._cancel_notified = True
        for payload_id in pending:
            try:
                self.channel_send(self.channel.encrypt(build_payload_canceled(payload_id)))
            except Exception:
                pass  # Teardown must not depend on a writable connection.

    def discard_incomplete(self) -> None:
        """End the session, dropping buffers and only our unpublished staging."""
        with self._state_lock:
            with self._admission_lock:
                self._revoke_policy()
                self._aborted = True
                self._offer_accepted = False
                self._bytes_reassembly.clear()
                self._bytes_totals.clear()
                self._reserved_text_payload_ids.clear()
                for incoming in self.files_by_payload_id.values():
                    if not incoming.finalized:
                        try:
                            incoming.discard()
                        except OSError:
                            # Preserve the original failure and still tear down
                            # every file. No peer/path data in diagnostics.
                            debug.log("receive", "could not completely clean up private staging")

    def _send_frames(self, offline_frames: list[bytes]) -> None:
        for frame_bytes in offline_frames:
            self._check_active()
            self.channel_send(self.channel.encrypt(frame_bytes))

    # Set by the server glue: given a fully-encrypted SecureMessage, write it
    # framed (4-byte length prefix) to the socket.
    channel_send: Callable[[bytes], None] = field(default=None, repr=False)
