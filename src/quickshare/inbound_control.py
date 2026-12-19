"""Pure, fail-closed policy for one authenticated inbound sharing session.

Only complete sharing ``Frame`` bytes belong here, not OfflineFrames, attachment
content or transport controls (including bandwidth-upgrade retry). One owner
must call ``observe`` exactly once per reassembled control. When chunks can be
pending, reserve their IDs at the first chunk using ``reserve_control_payload``;
an eventual introduction must not reuse even an unfinished control's ID.

Ordered encryption/result precede one introduction. One optional peer ACCEPT
may occur on either side of the introduction, including after local approval;
it is readiness, not consent or authentication. SUCCESS and UNABLE paired-key
results both still require explicit local approval. This module does not verify
paired-key signatures or compare the verification PIN.

Progress is a finite fraction in [0, 1]; start-transfer-only updates are also
accepted after introduction. Both introduction/progress ``start_transfer``
fields are informational. Singleton controls and reused control IDs are
rejected; identical progress values with distinct IDs are permitted. All policy
errors revoke approval and permanently fail the session.
Reject, timeout and either cancellation are also irreversible. Create a new
instance for a new session, never for a phase or reassembly reset.

The API is linearizable under an instance lock; it performs no I/O, logging,
clock reads or callbacks. ``attachment_content_allowed`` is a snapshot, not a
transaction authorizing later disk I/O. The integrating receiver still owns
authenticated framing, bounded chunk reassembly, a sole reader, deadlines
(calling ``timeout``), explicit offer/PIN presentation, attachment-ID/type/size
checks and cancellation-safe content admission/persistence. Metadata returned
as a defensive protobuf copy is untrusted display/path data, not sanitized
filenames or instructions to launch a package/URL.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto
import math
import threading
from typing import cast

from google.protobuf.descriptor import Descriptor, FieldDescriptor
from google.protobuf.message import DecodeError

from quickshare.proto import wire_format_pb2 as wire


MAX_CONTROL_FRAME_BYTES = 256 * 1024
MAX_CONTROL_PAYLOADS = 64
MAX_PENDING_CONTROL_PAYLOADS = 8
MAX_METADATA_STRING_BYTES = 4096
MAX_KEY_FIELD_BYTES = 4096
MAX_WIRE_FIELDS = 4096
MAX_WIRE_DEPTH = 6
MAX_REPEATED_FIELDS = 128
MAX_FILES = 128
MAX_TEXTS = 32
MAX_ATTACHMENTS = 128
MAX_FILE_SIZE = 8 * 1024**3
MAX_TOTAL_SIZE = 16 * 1024**3
MAX_TEXT_SIZE = 1024**2
MAX_TOTAL_TEXT_SIZE = 4 * 1024**2
MAX_METADATA_BYTES = 64 * 1024


class InboundControlError(ValueError):
    """A policy violation; diagnostics never contain peer-provided values."""


class Phase(Enum):
    ENCRYPTION = auto()
    RESULT = auto()
    OFFER = auto()
    AWAITING_CONSENT = auto()
    APPROVED = auto()
    FAILED = auto()
    REJECTED = auto()
    TIMED_OUT = auto()
    CANCELED = auto()


class Action(Enum):
    ENCRYPTION = auto()
    RESULT = auto()
    INTRODUCTION = auto()
    READINESS = auto()
    PROGRESS = auto()
    CANCEL = auto()


@dataclass(frozen=True, slots=True)
class ProgressUpdate:
    """Presence-preserving data only; ``None`` means the field was absent."""

    progress: float | None
    start_transfer: bool | None


@dataclass(frozen=True, slots=True)
class Observation:
    """Immutable routing information, with no keys or raw peer payload bytes."""

    action: Action
    payload_id: int
    paired_key_status: int | None = None
    progress: ProgressUpdate | None = None


def _read_varint(data: memoryview, position: int) -> tuple[int, int]:
    value = 0
    start = position
    for shift in range(0, 70, 7):
        if position >= len(data):
            raise InboundControlError("truncated protobuf value")
        byte = data[position]
        position += 1
        if shift == 63 and byte > 1:
            raise InboundControlError("protobuf value exceeds policy")
        value |= (byte & 127) << shift
        if byte < 128:
            if position - start > 1 and byte == 0:
                raise InboundControlError("noncanonical protobuf value")
            return value, position
    raise InboundControlError("invalid protobuf value")


def _scan_wire(data: memoryview, schema: Descriptor, budget: list[int], depth: int = 0) -> None:
    """Reject wire ambiguities *before* protobuf merges/drops any fields.

    This is a closed, bounded subset, not a replacement protobuf decoder. The
    generated Google message remains the source of parsed values and types.
    """
    if depth > MAX_WIRE_DEPTH:
        raise InboundControlError("protobuf nesting exceeds policy")
    position = 0
    counts: dict[int, int] = {}
    while position < len(data):
        budget[0] -= 1
        if budget[0] < 0:
            raise InboundControlError("protobuf field count exceeds policy")
        tag, position = _read_varint(data, position)
        number, wire_type = tag >> 3, tag & 7
        field = schema.fields_by_number.get(number)
        if field is None:
            raise InboundControlError("unknown protobuf field")
        counts[number] = counts.get(number, 0) + 1
        if ((not field.is_repeated and counts[number] > 1)
                or counts[number] > MAX_REPEATED_FIELDS):
            raise InboundControlError("duplicate or excessive protobuf fields")
        kind = field.type
        if kind in (FieldDescriptor.TYPE_INT64, FieldDescriptor.TYPE_INT32,
                    FieldDescriptor.TYPE_BOOL, FieldDescriptor.TYPE_ENUM):
            expected_wire = 0
        elif kind == FieldDescriptor.TYPE_FLOAT:
            expected_wire = 5
        elif kind in (FieldDescriptor.TYPE_MESSAGE, FieldDescriptor.TYPE_STRING,
                      FieldDescriptor.TYPE_BYTES):
            expected_wire = 2
        else:
            raise InboundControlError("unsupported protobuf field type")
        if wire_type != expected_wire:
            raise InboundControlError("inconsistent protobuf wire type")
        if wire_type == 0:
            value, position = _read_varint(data, position)
            if kind == FieldDescriptor.TYPE_BOOL and value not in (0, 1):
                raise InboundControlError("invalid protobuf boolean")
            if kind == FieldDescriptor.TYPE_ENUM and value not in field.enum_type.values_by_number:
                raise InboundControlError("unknown protobuf enum value")
        elif wire_type == 5:
            position += 4
            if position > len(data):
                raise InboundControlError("truncated protobuf value")
        else:
            length, position = _read_varint(data, position)
            end = position + length
            if end > len(data):
                raise InboundControlError("truncated protobuf field")
            content = data[position:end]
            if kind == FieldDescriptor.TYPE_MESSAGE:
                _scan_wire(content, cast(Descriptor, field.message_type), budget, depth + 1)
            elif kind == FieldDescriptor.TYPE_STRING:
                if length > MAX_METADATA_STRING_BYTES:
                    raise InboundControlError("metadata string exceeds policy")
                try:
                    bytes(content).decode("utf-8")
                except UnicodeDecodeError:
                    raise InboundControlError("invalid metadata encoding") from None
            elif length > MAX_KEY_FIELD_BYTES:
                raise InboundControlError("key field exceeds policy")
            position = end


def _parse_frame(raw: bytes) -> wire.V1Frame:
    if type(raw) is not bytes:
        raise InboundControlError("control must be immutable bytes")
    if len(raw) > MAX_CONTROL_FRAME_BYTES:
        raise InboundControlError("control frame exceeds policy")
    _scan_wire(memoryview(raw), cast(Descriptor, wire.Frame.DESCRIPTOR), [MAX_WIRE_FIELDS])
    try:
        envelope = wire.Frame.FromString(raw)
    except DecodeError:
        raise InboundControlError("invalid sharing-control encoding") from None
    if ({field.name for field, _ in envelope.ListFields()} != {"version", "v1"}
            or envelope.version != wire.Frame.V1):
        raise InboundControlError("unsupported sharing-control envelope")
    message = envelope.v1
    if message.type == wire.V1Frame.CANCEL:
        expected = {"type"}
    else:
        body = {
            wire.V1Frame.PAIRED_KEY_ENCRYPTION: "paired_key_encryption",
            wire.V1Frame.PAIRED_KEY_RESULT: "paired_key_result",
            wire.V1Frame.INTRODUCTION: "introduction",
            wire.V1Frame.RESPONSE: "connection_response",
            wire.V1Frame.PROGRESS_UPDATE: "progress_update",
        }.get(message.type)
        if body is None:
            raise InboundControlError("unsupported sharing control")
        expected = {"type", body}
    if {field.name for field, _ in message.ListFields()} != expected:
        raise InboundControlError("inconsistent sharing-control body")
    return message


def _legal_id(value: int) -> bool:
    # Nearby payload IDs are signed int64s, not Python truthy numbers. Zero is
    # deliberately unsupported; negative IDs retain their exact wire identity.
    return type(value) is int and -(1 << 63) <= value < (1 << 63) and value != 0


def _validate_introduction(intro: wire.IntroductionFrame) -> frozenset[int]:
    if intro.ByteSize() > MAX_METADATA_BYTES:
        raise InboundControlError("introduction metadata exceeds policy")
    if (intro.wifi_credentials_metadata or intro.app_metadata or intro.stream_metadata
            or intro.preview_payload_ids):
        raise InboundControlError("unsupported attachment kind")
    files, texts = intro.file_metadata, intro.text_metadata
    if (not files and not texts or len(files) > MAX_FILES or len(texts) > MAX_TEXTS
            or len(files) + len(texts) > MAX_ATTACHMENTS):
        raise InboundControlError("invalid attachment count")
    payload_ids: set[int] = set()
    attachment_ids: set[int] = set()
    total = text_total = 0
    for group, size_limit, is_text in ((files, MAX_FILE_SIZE, False), (texts, MAX_TEXT_SIZE, True)):
        for metadata in group:
            if (not metadata.HasField("payload_id") or not metadata.HasField("size")
                    or not _legal_id(metadata.payload_id) or metadata.payload_id in payload_ids):
                raise InboundControlError("missing, invalid or duplicate attachment identifier")
            if not 0 <= metadata.size <= size_limit:
                raise InboundControlError("attachment size exceeds policy")
            if metadata.HasField("id"):
                # Metadata IDs are distinct from transport payload IDs; zero
                # is valid here, including for our sender's first attachment.
                if metadata.id in attachment_ids:
                    raise InboundControlError("invalid or duplicate attachment metadata identifier")
                attachment_ids.add(metadata.id)
            payload_ids.add(metadata.payload_id)
            total += metadata.size
            if is_text:
                text_total += metadata.size
    if total > MAX_TOTAL_SIZE or text_total > MAX_TOTAL_TEXT_SIZE:
        raise InboundControlError("total attachment size exceeds policy")
    return frozenset(payload_ids)


class InboundControl:
    """One bounded consent cohort; construction never permits content."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._phase = Phase.ENCRYPTION
        self._terminal_phase: Phase | None = None
        self._introduction: bytes | None = None
        self._readiness_seen = False
        self._attachment_payload_ids: frozenset[int] = frozenset()
        self._control_payload_ids: set[int] = set()
        self._pending_control_payload_ids: set[int] = set()
        self._latest_progress: ProgressUpdate | None = None


    @property
    def phase(self) -> Phase:
        with self._lock:
            return self._terminal_phase or self._phase

    @property
    def introduction(self) -> wire.IntroductionFrame | None:
        """Return a fresh copy of the single validated offer, or None."""
        with self._lock:
            if self._introduction is None:
                return None
            return wire.IntroductionFrame.FromString(self._introduction)

    @property
    def attachment_payload_ids(self) -> frozenset[int]:
        with self._lock:
            return self._attachment_payload_ids

    @property
    def control_payload_ids(self) -> frozenset[int]:
        with self._lock:
            return frozenset(self._control_payload_ids)

    @property
    def pending_control_payload_ids(self) -> frozenset[int]:
        with self._lock:
            return frozenset(self._pending_control_payload_ids)

    @property
    def latest_progress(self) -> ProgressUpdate | None:
        with self._lock:
            return self._latest_progress

    def attachment_content_allowed(self) -> bool:
        """True only while explicit local approval is still active."""
        with self._lock:
            return self._terminal_phase is None and self._phase is Phase.APPROVED

    def grant_local_consent(self, approved: bool) -> None:
        """Approve one pending intro only for literal True; anything else revokes.

        Premature/repeated approval is a terminal policy error. A negative
        decision is idempotent after any terminal outcome and cannot replace
        its reason. Never coerce an untrusted or UI result before this call.
        """
        with self._lock:
            try:
                if approved is not True:
                    self._terminate(Phase.REJECTED)
                    return
                self._require_active()
                if self._phase is not Phase.AWAITING_CONSENT or self._introduction is None:
                    self._terminate(Phase.FAILED)
                    raise InboundControlError("local consent requires one pending introduction")
                self._phase = Phase.APPROVED
                if self._terminal_phase is not None:
                    raise InboundControlError("session is terminal")
            except BaseException:
                self._terminate(Phase.FAILED)
                raise

    def timeout(self) -> None:
        """Irreversibly expire the session; scheduling is the caller's job."""
        with self._lock:
            self._terminate(Phase.TIMED_OUT)

    def cancel(self) -> None:
        """Irreversibly revoke for local cancellation or transport shutdown."""
        with self._lock:
            self._terminate(Phase.CANCELED)

    def _terminate(self, phase: Phase) -> None:
        if self._terminal_phase is None:
            self._terminal_phase = phase
            self._phase = phase

    def _require_active(self) -> None:
        if self._terminal_phase is not None:
            raise InboundControlError("session is terminal")

    def _add_control_id(self, payload_id: int) -> None:
        if not _legal_id(payload_id):
            raise InboundControlError("invalid control payload identifier")
        if payload_id in self._attachment_payload_ids:
            raise InboundControlError("control payload collides with an attachment")
        if payload_id in self._control_payload_ids:
            raise InboundControlError("control payload identifier already used")
        if len(self._control_payload_ids) >= MAX_CONTROL_PAYLOADS:
            raise InboundControlError("control payload count exceeds policy")
        self._control_payload_ids.add(payload_id)

    def reserve_control_payload(self, payload_id: int) -> None:
        """Reserve one new nonzero signed-int64 ID at the first control chunk.

        Reservations consume the same lifetime budget as completed controls.
        They are never evicted/released for reuse. The caller must separately
        bound and validate chunk bytes, sizes and offsets before buffering.
        """
        with self._lock:
            self._require_active()
            try:
                if len(self._pending_control_payload_ids) >= MAX_PENDING_CONTROL_PAYLOADS:
                    raise InboundControlError("pending control payload count exceeds policy")
                self._add_control_id(payload_id)
                self._pending_control_payload_ids.add(payload_id)
            except BaseException:
                self._terminate(Phase.FAILED)
                raise

    def observe(self, raw: bytes, payload_id: int) -> Observation:
        """Validate a complete control and atomically publish one action.

        ``raw`` must be bytes; ``payload_id`` must be a nonzero signed int64
        (not bool), either new or previously reserved but not yet observed.
        ``InboundControlError`` always has fixed, peer-data-free diagnostics.
        """
        with self._lock:
            self._require_active()
            try:
                return self._observe(raw, payload_id)
            except BaseException:
                self._terminate(Phase.FAILED)
                raise

    def _observe(self, raw: bytes, payload_id: int) -> Observation:
        if not _legal_id(payload_id):
            raise InboundControlError("invalid control payload identifier")
        if payload_id in self._pending_control_payload_ids:
            self._pending_control_payload_ids.remove(payload_id)
        else:
            self._add_control_id(payload_id)
        message = _parse_frame(raw)
        if message.type == wire.V1Frame.CANCEL:
            self._terminate(Phase.CANCELED)
            return Observation(Action.CANCEL, payload_id)
        if message.type == wire.V1Frame.PAIRED_KEY_ENCRYPTION:
            if self._phase is not Phase.ENCRYPTION:
                raise InboundControlError("unexpected paired-key encryption")
            key = message.paired_key_encryption
            if not key.signed_data or not key.secret_id_hash:
                raise InboundControlError("missing paired-key data")
            # supports_provisioning is ignored capability information, not trust,
            # PIN verification, provisioning support or local content consent.
            self._phase = Phase.RESULT
            return Observation(Action.ENCRYPTION, payload_id)
        if message.type == wire.V1Frame.PAIRED_KEY_RESULT:
            if self._phase is not Phase.RESULT:
                raise InboundControlError("unexpected paired-key result")
            status = message.paired_key_result.status
            if status not in (wire.PairedKeyResultFrame.SUCCESS, wire.PairedKeyResultFrame.UNABLE):
                raise InboundControlError("paired-key verification did not succeed")
            self._phase = Phase.OFFER
            return Observation(Action.RESULT, payload_id, status)
        if message.type == wire.V1Frame.INTRODUCTION:
            if self._phase is not Phase.OFFER:
                raise InboundControlError("unexpected introduction")
            attachment_ids = _validate_introduction(message.introduction)
            if attachment_ids.intersection(self._control_payload_ids):
                raise InboundControlError("attachment collides with a control payload")
            self._attachment_payload_ids = attachment_ids
            self._introduction = message.introduction.SerializeToString()
            self._phase = Phase.AWAITING_CONSENT
            return Observation(Action.INTRODUCTION, payload_id)
        if message.type == wire.V1Frame.RESPONSE:
            if (self._phase not in (Phase.OFFER, Phase.AWAITING_CONSENT, Phase.APPROVED)
                    or self._readiness_seen):
                raise InboundControlError("unexpected or repeated peer readiness")
            response = message.connection_response
            if ({field.name for field, _ in response.ListFields()} != {"status"}
                    or response.status != wire.ConnectionResponseFrame.ACCEPT):
                raise InboundControlError("peer did not report readiness")
            self._readiness_seen = True
            return Observation(Action.READINESS, payload_id)
        if message.type == wire.V1Frame.PROGRESS_UPDATE:
            if self._phase not in (Phase.AWAITING_CONSENT, Phase.APPROVED):
                raise InboundControlError("progress requires an introduction")
            update = message.progress_update
            value = update.progress if update.HasField("progress") else None
            start = update.start_transfer if update.HasField("start_transfer") else None
            if value is None and start is None:
                raise InboundControlError("empty progress update")
            if value is not None and (not math.isfinite(value) or not 0.0 <= value <= 1.0):
                raise InboundControlError("progress value exceeds policy")
            parsed = ProgressUpdate(value, start)
            self._latest_progress = parsed
            # Both start_transfer fields are peer hints, never consent.
            return Observation(Action.PROGRESS, payload_id, progress=parsed)
        raise InboundControlError("unsupported sharing control")
