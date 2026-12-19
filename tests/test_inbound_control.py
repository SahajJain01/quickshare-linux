"""Offline, generated-protobuf checks for the standalone inbound policy.

No sockets, user data, phone traffic, or running-backend changes are involved.
Run: PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p test_inbound_control.py -v
"""

from dataclasses import FrozenInstanceError
import io
import inspect
import sys
import threading
import traceback
import unittest
from unittest.mock import patch

from quickshare import inbound_control as control
from quickshare.proto import wire_format_pb2 as wire
from quickshare.proto.proto import sharing_enums_pb2 as sharing_enums


def frame(kind, body=None):
    value = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(type=kind))
    if body is not None:
        name, message = body
        getattr(value.v1, name).CopyFrom(message)
    return value.SerializeToString()


def encryption():
    return frame(wire.V1Frame.PAIRED_KEY_ENCRYPTION, (
        "paired_key_encryption", wire.PairedKeyEncryptionFrame(
            signed_data=b"generated-signature", secret_id_hash=b"123456")))


def result(status=wire.PairedKeyResultFrame.UNABLE):
    return frame(wire.V1Frame.PAIRED_KEY_RESULT, (
        "paired_key_result", wire.PairedKeyResultFrame(status=status)))


def introduction(payload_id=100, **kwargs):
    return frame(wire.V1Frame.INTRODUCTION, (
        "introduction", wire.IntroductionFrame(file_metadata=[wire.FileMetadata(
            payload_id=payload_id, size=7, name="generated.txt")], **kwargs)))


def readiness():
    return frame(wire.V1Frame.RESPONSE, ("connection_response",
        wire.ConnectionResponseFrame(status=wire.ConnectionResponseFrame.ACCEPT)))


def progress(**kwargs):
    return frame(wire.V1Frame.PROGRESS_UPDATE, ("progress_update", wire.ProgressUpdateFrame(**kwargs)))


def paired(session):
    session.observe(encryption(), 1)
    session.observe(result(), 2)


def offered(session):
    paired(session)
    session.observe(introduction(), 3)


def varint(value):
    encoded = bytearray()
    while value > 127:
        encoded.append((value & 127) | 128)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def length_field(number, data):
    return varint((number << 3) | 2) + varint(len(data)) + data


def envelope(v1):
    return b"\x08\x01" + length_field(2, v1)


class ContentionLock:
    """Instrument the actual RLock only after a nonblocking acquire fails."""

    def __init__(self):
        self.raw = threading.RLock()
        self.contended = threading.Event()

    def __enter__(self):
        if not self.raw.acquire(blocking=False):
            self.contended.set()
            self.raw.acquire()
        return self

    def __exit__(self, *_):
        self.raw.release()


class InboundControlTests(unittest.TestCase):
    def test_same_thread_reentrant_cancel_cannot_be_overwritten_by_approval(self):
        source, start = inspect.getsourcelines(control.InboundControl.grant_local_consent)
        assignment = next(start + index for index, line in enumerate(source)
                          if 'self._phase = Phase.APPROVED' in line)
        for method, phase in (('cancel', control.Phase.CANCELED), ('timeout', control.Phase.TIMED_OUT)):
            with self.subTest(method=method):
                session = control.InboundControl()
                offered(session)
                def trace(frame, event, arg):
                    if (event == 'line' and frame.f_code is control.InboundControl.grant_local_consent.__code__
                            and frame.f_lineno == assignment):
                        getattr(session, method)()
                    return trace
                old = sys.gettrace()
                try:
                    sys.settrace(trace)
                    with self.assertRaises(control.InboundControlError):
                        session.grant_local_consent(True)
                finally:
                    sys.settrace(old)
                self.assertFalse(session.attachment_content_allowed())
                self.assertEqual(session.phase, phase)

    def test_exception_immediately_after_approval_assignment_revokes_permission(self):
        session = control.InboundControl()
        offered(session)
        source, start = inspect.getsourcelines(control.InboundControl.grant_local_consent)
        check = next(start + index for index, line in enumerate(source)
                     if 'if self._terminal_phase is not None:' in line)
        def trace(frame, event, arg):
            if (event == 'line' and frame.f_code is control.InboundControl.grant_local_consent.__code__
                    and frame.f_lineno == check):
                raise KeyboardInterrupt('injected interruption')
            return trace
        old = sys.gettrace()
        try:
            sys.settrace(trace)
            with self.assertRaises(KeyboardInterrupt):
                session.grant_local_consent(True)
        finally:
            sys.settrace(old)
        self.assertFalse(session.attachment_content_allowed())
        self.assertEqual(session.phase, control.Phase.FAILED)

    def test_unexpected_parser_exception_revokes_prior_approval(self):
        session = control.InboundControl()
        offered(session)
        session.grant_local_consent(True)
        with patch.object(control, '_parse_frame', side_effect=RuntimeError('injected failure')):
            with self.assertRaises(RuntimeError):
                session.observe(progress(progress=0.5), 4)
        self.assertEqual(session.phase, control.Phase.FAILED)
        self.assertFalse(session.attachment_content_allowed())

    def test_unexpected_reservation_exception_revokes_prior_approval(self):
        session = control.InboundControl()
        offered(session)
        session.grant_local_consent(True)
        with patch.object(session, '_add_control_id', side_effect=RuntimeError('injected failure')):
            with self.assertRaises(RuntimeError):
                session.reserve_control_payload(4)
        self.assertEqual(session.phase, control.Phase.FAILED)
        self.assertFalse(session.attachment_content_allowed())

    def assert_rejected(self, session, raw, payload_id=20):
        try:
            with self.assertRaises(control.InboundControlError):
                session.observe(raw, payload_id)
        except (TypeError, ValueError):
            self.fail("control must reject with its safe policy exception")
        self.assertEqual(session.phase, control.Phase.FAILED)
        self.assertFalse(session.attachment_content_allowed())

    def test_new_session_has_no_content_permission(self):
        self.assertIsNotNone(control, "standalone inbound policy is missing")
        session = control.InboundControl()
        self.assertFalse(session.attachment_content_allowed())
        self.assertEqual(session.phase, control.Phase.ENCRYPTION)
        self.assertIsNone(session.introduction)

    def test_paired_exchange_introduction_and_explicit_approval(self):
        session = control.InboundControl()
        self.assertTrue(callable(getattr(session, "observe", None)), "control API missing")
        observed = session.observe(encryption(), 1)
        self.assertEqual(observed.action, control.Action.ENCRYPTION)
        self.assertEqual(observed.payload_id, 1)
        with self.assertRaises(FrozenInstanceError):
            setattr(observed, "payload_id", 4)
        self.assertEqual(session.phase, control.Phase.RESULT)
        observed = session.observe(result(), 2)
        self.assertEqual(observed.action, control.Action.RESULT)
        self.assertEqual(observed.paired_key_status, wire.PairedKeyResultFrame.UNABLE)
        self.assertEqual(session.phase, control.Phase.OFFER)
        self.assertEqual(session.observe(introduction(), 3).action, control.Action.INTRODUCTION)
        self.assertFalse(session.attachment_content_allowed())
        shown = session.introduction
        assert shown is not None
        self.assertEqual(shown.file_metadata[0].payload_id, 100)
        shown.file_metadata[0].payload_id = 999
        saved = session.introduction
        assert saved is not None
        self.assertEqual(saved.file_metadata[0].payload_id, 100)
        session.grant_local_consent(True)
        self.assertEqual(session.phase, control.Phase.APPROVED)
        self.assertTrue(session.attachment_content_allowed())

    def test_strict_paired_order_and_singleton_controls(self):
        cases = (
            ((), result()),
            ((), introduction()),
            ((encryption(),), encryption()),
            ((encryption(),), introduction()),
            ((encryption(), result()), encryption()),
            ((encryption(), result()), result()),
            ((encryption(), result(), introduction()), introduction()),
            ((encryption(), result(), introduction()), encryption()),
            ((encryption(), result(), introduction()), result()),
        )
        for index, (prefix, invalid) in enumerate(cases):
            with self.subTest(case=index):
                session = control.InboundControl()
                for payload_id, raw in enumerate(prefix, 1):
                    session.observe(raw, payload_id)
                with self.assertRaises(control.InboundControlError):
                    session.observe(invalid, 10)
                self.assertEqual(session.phase, control.Phase.FAILED)
                self.assertFalse(session.attachment_content_allowed())
                with self.assertRaises(control.InboundControlError):
                    session.observe(encryption(), 11)

    def test_failed_or_indeterminate_paired_result_is_terminal(self):
        for status in (wire.PairedKeyResultFrame.FAIL, wire.PairedKeyResultFrame.UNKNOWN):
            with self.subTest(status=status):
                session = control.InboundControl()
                session.observe(encryption(), 1)
                with self.assertRaises(control.InboundControlError):
                    session.observe(result(status), 2)
                self.assertEqual(session.phase, control.Phase.FAILED)
                with self.assertRaises(control.InboundControlError):
                    session.grant_local_consent(True)
                self.assertFalse(session.attachment_content_allowed())

    def test_one_readiness_in_either_offer_order_never_grants_consent(self):
        for placement in ("before_intro", "pending", "approved"):
            with self.subTest(placement=placement):
                session = control.InboundControl()
                paired(session)
                if placement != "before_intro":
                    session.observe(introduction(), 3)
                if placement == "approved":
                    session.grant_local_consent(True)
                before = session.attachment_content_allowed()
                try:
                    observed = session.observe(readiness(), 4)
                except control.InboundControlError:
                    self.fail("valid readiness must be supported")
                self.assertEqual(observed.action, control.Action.READINESS)
                self.assertEqual(session.attachment_content_allowed(), before)
                if placement == "before_intro":
                    session.observe(introduction(), 3)
                if placement != "approved":
                    self.assertFalse(session.attachment_content_allowed())
                    session.grant_local_consent(True)
                self.assertTrue(session.attachment_content_allowed())
                with self.assertRaises(control.InboundControlError):
                    session.observe(readiness(), 5)
                self.assertFalse(session.attachment_content_allowed())

    def test_readiness_before_paired_exchange_is_rejected(self):
        for prefix in ((), (encryption(),)):
            session = control.InboundControl()
            for payload_id, raw in enumerate(prefix, 1):
                session.observe(raw, payload_id)
            with self.assertRaises(control.InboundControlError):
                session.observe(readiness(), 4)
            self.assertEqual(session.phase, control.Phase.FAILED)

    def test_local_approval_requires_an_introduction(self):
        for count in range(3):
            session = control.InboundControl()
            for payload_id, raw in enumerate((encryption(), result())[:count], 1):
                session.observe(raw, payload_id)
            with self.assertRaises(control.InboundControlError):
                session.grant_local_consent(True)
            self.assertFalse(session.attachment_content_allowed())
            self.assertEqual(session.phase, control.Phase.FAILED)

    def test_only_literal_true_can_approve(self):
        class NotABoolean:
            def __bool__(self):
                raise AssertionError("approval must not evaluate truthiness")

        for index, answer in enumerate((False, None, 1, "yes", [], NotABoolean())):
            with self.subTest(case=index):
                session = control.InboundControl()
                offered(session)
                session.grant_local_consent(answer)
                self.assertFalse(session.attachment_content_allowed())
                self.assertEqual(session.phase, control.Phase.REJECTED)
                with self.assertRaises(control.InboundControlError):
                    session.grant_local_consent(True)

    def test_reject_timeout_and_local_cancel_revoke_irreversibly(self):
        for method in ("reject", "timeout", "cancel"):
            for approved in (False, True):
                with self.subTest(method=method, approved=approved):
                    session = control.InboundControl()
                    offered(session)
                    if approved:
                        session.grant_local_consent(True)
                    if method == "reject":
                        session.grant_local_consent(False)
                    else:
                        self.assertTrue(callable(getattr(session, method, None)), "revocation API missing")
                        getattr(session, method)()
                    expected = {"reject": control.Phase.REJECTED,
                                "timeout": control.Phase.TIMED_OUT,
                                "cancel": control.Phase.CANCELED}[method]
                    self.assertEqual(session.phase, expected)
                    self.assertFalse(session.attachment_content_allowed())
                    with self.assertRaises(control.InboundControlError):
                        session.grant_local_consent(True)
                    with self.assertRaises(control.InboundControlError):
                        session.observe(readiness(), 10)
                    session.grant_local_consent(False)
                    session.timeout()
                    session.cancel()
                    self.assertEqual(session.phase, expected)

    def test_peer_cancel_is_terminal_in_every_active_phase(self):
        for count in range(5):
            session = control.InboundControl()
            for payload_id, raw in enumerate((encryption(), result(), introduction())[:count], 1):
                session.observe(raw, payload_id)
            if count == 4:
                session.grant_local_consent(True)
            try:
                observed = session.observe(frame(wire.V1Frame.CANCEL), 10)
            except control.InboundControlError:
                self.fail("valid cancellation must be supported")
            self.assertEqual(observed.action, control.Action.CANCEL)
            self.assertEqual(session.phase, control.Phase.CANCELED)
            self.assertFalse(session.attachment_content_allowed())
            with self.assertRaises(control.InboundControlError):
                session.grant_local_consent(True)
            with self.assertRaises(control.InboundControlError):
                session.observe(frame(wire.V1Frame.CANCEL), 11)

    def test_envelope_requires_exact_version_type_and_matching_body(self):
        valid = wire.Frame.FromString(encryption())
        variants = []
        for field in ("version", "v1"):
            value = wire.Frame.FromString(encryption())
            value.ClearField(field)
            variants.append(value.SerializeToString())
        valid.version = wire.Frame.UNKNOWN_VERSION
        variants.append(valid.SerializeToString())
        valid = wire.Frame.FromString(encryption())
        valid.v1.ClearField("type")
        variants.append(valid.SerializeToString())
        valid.v1.type = wire.V1Frame.UNKNOWN_FRAME_TYPE
        variants.append(valid.SerializeToString())
        valid = wire.Frame.FromString(encryption())
        valid.v1.introduction.start_transfer = True
        variants.append(valid.SerializeToString())
        variants.extend((frame(wire.V1Frame.PAIRED_KEY_ENCRYPTION),
                         frame(wire.V1Frame.BINDINGS),
                         frame(wire.V1Frame.CERTIFICATE_INFO),
                         frame(wire.V1Frame.CANCEL, ("introduction", wire.IntroductionFrame()))))
        for index, raw in enumerate(variants):
            with self.subTest(case=index):
                self.assert_rejected(control.InboundControl(), raw)

    def test_missing_or_empty_required_key_fields_are_rejected(self):
        for signed, hashed in ((None, b"123456"), (b"", b"123456"),
                               (b"generated", None), (b"generated", b"")):
            message = wire.PairedKeyEncryptionFrame()
            if signed is not None:
                message.signed_data = signed
            if hashed is not None:
                message.secret_id_hash = hashed
            self.assert_rejected(control.InboundControl(), frame(
                wire.V1Frame.PAIRED_KEY_ENCRYPTION, ("paired_key_encryption", message)))

    def test_readiness_rejects_missing_status_rejection_or_extra_body_fields(self):
        messages = [wire.ConnectionResponseFrame()]
        messages.extend(wire.ConnectionResponseFrame(status=status) for status in (
            wire.ConnectionResponseFrame.UNKNOWN, wire.ConnectionResponseFrame.REJECT,
            wire.ConnectionResponseFrame.NOT_ENOUGH_SPACE,
            wire.ConnectionResponseFrame.UNSUPPORTED_ATTACHMENT_TYPE,
            wire.ConnectionResponseFrame.TIMED_OUT))
        details = wire.ConnectionResponseFrame(status=wire.ConnectionResponseFrame.ACCEPT)
        details.attachment_details[1].type = wire.AttachmentDetails.FILE
        messages.append(details)
        messages.append(wire.ConnectionResponseFrame(
            status=wire.ConnectionResponseFrame.ACCEPT,
            stream_metadata=[wire.StreamMetadata(payload_id=101)]))
        for index, message in enumerate(messages):
            with self.subTest(case=index):
                session = control.InboundControl()
                offered(session)
                session.grant_local_consent(True)
                self.assert_rejected(session, frame(wire.V1Frame.RESPONSE,
                    ("connection_response", message)))

    def test_malformed_or_nonbytes_control_is_safely_rejected(self):
        for index, raw in enumerate((b"", b"\x80", b"\x12\x80", b"\x00", None,
                                     "not-bytes", bytearray(encryption()), memoryview(encryption()), 1)):
            with self.subTest(case=index):
                self.assert_rejected(control.InboundControl(), raw)


    def test_unknown_duplicate_or_noncanonical_wire_fields_are_rejected(self):
        key = wire.Frame.FromString(encryption()).v1.paired_key_encryption.SerializeToString()
        v1 = wire.Frame.FromString(encryption()).v1.SerializeToString()
        unknown = varint(99 << 3) + b"\x01"
        variants = (
            encryption() + unknown,
            envelope(v1 + unknown),
            envelope(b"\x08\x03" + length_field(4, key + unknown)),
            encryption() + b"\x08\x01",
            encryption() + length_field(2, b""),
            envelope(v1 + b"\x08\x03"),
            envelope(b"\x08\x03" + length_field(4, key + length_field(1, b"second"))),
            b"\x08\x81\x00" + length_field(2, v1),
            b"\x88\x00\x01" + length_field(2, v1),
            envelope(b"\x08\x63\x08\x03" + length_field(4, key)),
            b"\x08" + b"\xff" * 9 + b"\x02" + length_field(2, v1),
            b"\x0b\x0c" + encryption(),
        )
        for index, raw in enumerate(variants):
            with self.subTest(case=index):
                self.assert_rejected(control.InboundControl(), raw)

    def test_unknown_metadata_fields_invalid_utf8_and_nonboolean_flags_are_rejected(self):
        metadata = wire.FileMetadata(payload_id=100, size=7).SerializeToString()
        unknown = varint(99 << 3) + b"\x01"
        introductions = (
            length_field(1, metadata + unknown),
            length_field(1, metadata + length_field(1, b"\xff")),
            length_field(1, metadata) + b"\x30\x02",
            length_field(1, metadata) + b"\x30\x01\x30\x00",
            length_field(1, metadata) + b"\x40\x63",
        )
        for index, raw_intro in enumerate(introductions):
            with self.subTest(case=index):
                session = control.InboundControl()
                paired(session)
                self.assert_rejected(session, envelope(b"\x08\x01" + length_field(2, raw_intro)))

    def test_control_frame_and_key_fields_are_bounded(self):
        oversized = introduction(required_package="a" * (256 * 1024))
        session = control.InboundControl()
        paired(session)
        with self.assertRaisesRegex(control.InboundControlError, "^control frame exceeds policy$"):
            session.observe(oversized, 3)
        self.assertEqual(session.phase, control.Phase.FAILED)
        for name in ("signed_data", "secret_id_hash", "optional_signed_data", "qr_code_handshake_data"):
            value = wire.Frame.FromString(encryption())
            setattr(value.v1.paired_key_encryption, name, b"a" * 4097)
            self.assert_rejected(control.InboundControl(), value.SerializeToString())


    def test_introduction_rejects_missing_duplicate_or_illegal_attachment_fields(self):
        good = wire.FileMetadata(payload_id=100, size=7, name="generated.txt")
        variants = [wire.IntroductionFrame()]
        for field in ("payload_id", "size"):
            value = wire.FileMetadata()
            value.CopyFrom(good)
            value.ClearField(field)
            variants.append(wire.IntroductionFrame(file_metadata=[value]))
        for payload_id, size in ((0, 7), (101, -1), (101, 8 * 1024**3 + 1)):
            variants.append(wire.IntroductionFrame(file_metadata=[wire.FileMetadata(
                payload_id=payload_id, size=size)]))
        variants.extend((
            wire.IntroductionFrame(file_metadata=[good, good]),
            wire.IntroductionFrame(file_metadata=[good], text_metadata=[wire.TextMetadata(
                payload_id=100, size=7)]),
            wire.IntroductionFrame(text_metadata=[wire.TextMetadata(payload_id=101)]),
            wire.IntroductionFrame(text_metadata=[wire.TextMetadata(size=7)]),
            wire.IntroductionFrame(text_metadata=[wire.TextMetadata(payload_id=0, size=7)]),
            wire.IntroductionFrame(text_metadata=[wire.TextMetadata(payload_id=101, size=-1)]),
            wire.IntroductionFrame(text_metadata=[wire.TextMetadata(payload_id=101, size=1024**2 + 1)]),
            wire.IntroductionFrame(file_metadata=[wire.FileMetadata(payload_id=100, size=7, id=1)],
                text_metadata=[wire.TextMetadata(payload_id=101, size=7, id=1)]),
            wire.IntroductionFrame(file_metadata=[wire.FileMetadata(payload_id=100, size=7, id=0)],
                text_metadata=[wire.TextMetadata(payload_id=101, size=7, id=0)]),
        ))
        for index, value in enumerate(variants):
            with self.subTest(case=index):
                session = control.InboundControl()
                paired(session)
                self.assert_rejected(session, frame(wire.V1Frame.INTRODUCTION, ("introduction", value)))
                self.assertIsNone(session.introduction)

    def test_unsupported_attachment_kinds_are_rejected(self):
        for name, value in (
            ("wifi_credentials_metadata", wire.WifiCredentialsMetadata(payload_id=101)),
            ("app_metadata", wire.AppMetadata(payload_id=[101])),
            ("stream_metadata", wire.StreamMetadata(payload_id=101)),
            ("preview_payload_ids", 101),
        ):
            message = wire.Frame.FromString(introduction())
            getattr(message.v1.introduction, name).append(value)
            session = control.InboundControl()
            paired(session)
            self.assert_rejected(session, message.SerializeToString())

    def test_attachment_counts_and_total_sizes_are_bounded(self):
        variants = (
            wire.IntroductionFrame(file_metadata=[wire.FileMetadata(payload_id=i, size=0)
                for i in range(100, 229)]),
            wire.IntroductionFrame(text_metadata=[wire.TextMetadata(payload_id=i, size=0)
                for i in range(100, 133)]),
            wire.IntroductionFrame(file_metadata=[wire.FileMetadata(payload_id=i, size=0)
                for i in range(100, 228)], text_metadata=[wire.TextMetadata(payload_id=300, size=0)]),
            wire.IntroductionFrame(file_metadata=[wire.FileMetadata(payload_id=i, size=8 * 1024**3)
                for i in range(100, 103)]),
            wire.IntroductionFrame(text_metadata=[wire.TextMetadata(payload_id=i, size=1024**2)
                for i in range(100, 105)]),
            wire.IntroductionFrame(file_metadata=[wire.FileMetadata(payload_id=i, size=0, name="a" * 4096)
                for i in range(100, 117)]),
        )
        for index, value in enumerate(variants):
            with self.subTest(case=index):
                session = control.InboundControl()
                paired(session)
                self.assert_rejected(session, frame(wire.V1Frame.INTRODUCTION, ("introduction", value)))

    def test_all_metadata_strings_have_utf8_byte_bounds(self):
        for kind, name in (("intro", "required_package"), ("intro", "transfer_id"),
                           ("file", "name"), ("file", "mime_type"), ("file", "parent_folder"),
                           ("text", "text_title")):
            message = wire.Frame.FromString(introduction())
            intro = message.v1.introduction
            if kind == "intro":
                target = intro
            elif kind == "file":
                target = intro.file_metadata[0]
            else:
                target = intro.text_metadata.add(payload_id=101, size=1)
            setattr(target, name, "é" * 2049)
            session = control.InboundControl()
            paired(session)
            self.assert_rejected(session, message.SerializeToString())

    def test_valid_mixed_metadata_and_boundary_ids_are_data_not_consent(self):
        session = control.InboundControl()
        paired(session)
        value = wire.IntroductionFrame(
            file_metadata=[wire.FileMetadata(payload_id=-(1 << 63), size=8 * 1024**3,
                name="é" * 2048, type=wire.FileMetadata.DOCUMENT, mime_type="text/plain",
                parent_folder="untrusted/parent", id=-1, attachment_hash=0,
                is_sensitive_content=True)],
            text_metadata=[wire.TextMetadata(payload_id=(1 << 63) - 1, size=0,
                type=wire.TextMetadata.URL, text_title="generated", id=2, is_sensitive_text=True)],
            required_package="untrusted.package", transfer_id="generated-transfer",
            use_case=wire.IntroductionFrame.NEARBY_SHARE, start_transfer=True)
        session.observe(frame(wire.V1Frame.INTRODUCTION, ("introduction", value)), 3)
        self.assertEqual(session.introduction, value)
        self.assertFalse(session.attachment_content_allowed())
        session.grant_local_consent(True)
        self.assertTrue(session.attachment_content_allowed())


    def test_control_payload_ids_cannot_be_reused_across_phases(self):
        session = control.InboundControl()
        session.observe(encryption(), 1)
        self.assert_rejected(session, result(), 1)
        session = control.InboundControl()
        paired(session)
        session.observe(readiness(), 4)
        self.assert_rejected(session, introduction(), 4)

    def test_offer_ids_cannot_collide_with_prior_or_own_control_ids(self):
        for collision in (1, 2, 3, 4):
            with self.subTest(collision=collision):
                session = control.InboundControl()
                paired(session)
                session.observe(readiness(), 4)
                self.assert_rejected(session, introduction(payload_id=collision), 3)
                self.assertIsNone(session.introduction)

    def test_control_ids_cannot_collide_with_attachments_pending_or_approved(self):
        for approved in (False, True):
            for reserve in (False, True):
                with self.subTest(approved=approved, reserve=reserve):
                    session = control.InboundControl()
                    offered(session)
                    if approved:
                        session.grant_local_consent(True)
                    if reserve:
                        self.assertTrue(callable(getattr(session, "reserve_control_payload", None)),
                            "in-flight reservation API missing")
                        with self.assertRaises(control.InboundControlError):
                            session.reserve_control_payload(100)
                        self.assertEqual(session.phase, control.Phase.FAILED)
                        self.assertFalse(session.attachment_content_allowed())
                    else:
                        self.assert_rejected(session, readiness(), 100)

    def test_pending_preintroduction_control_ids_cannot_be_offered(self):
        session = control.InboundControl()
        self.assertTrue(callable(getattr(session, "reserve_control_payload", None)),
            "in-flight reservation API missing")
        session.reserve_control_payload(50)
        paired(session)
        self.assert_rejected(session, introduction(payload_id=50), 3)

    def test_reserved_payload_is_consumed_exactly_once_with_readonly_snapshots(self):
        session = control.InboundControl()
        self.assertTrue(callable(getattr(session, "reserve_control_payload", None)),
            "in-flight reservation API missing")
        session.reserve_control_payload(-1)
        self.assertEqual(session.pending_control_payload_ids, frozenset({-1}))
        self.assertEqual(session.control_payload_ids, frozenset({-1}))
        session.observe(encryption(), -1)
        self.assertEqual(session.pending_control_payload_ids, frozenset())
        session.observe(result(), -(1 << 63))
        session.reserve_control_payload((1 << 63) - 1)
        session.observe(introduction(), (1 << 63) - 1)
        self.assertEqual(session.attachment_payload_ids, frozenset({100}))
        self.assertEqual(session.control_payload_ids, frozenset({-1, -(1 << 63), (1 << 63) - 1}))
        for name in ("phase", "introduction", "attachment_payload_ids", "control_payload_ids",
                     "pending_control_payload_ids"):
            with self.assertRaises(AttributeError):
                setattr(session, name, None)
        with self.assertRaises(control.InboundControlError):
            session.reserve_control_payload(-1)
        self.assertEqual(session.phase, control.Phase.FAILED)

    def test_noninteger_zero_and_out_of_range_control_ids_are_rejected(self):
        for index, payload_id in enumerate((0, True, False, None, "1", 1.0, -(1 << 63) - 1, 1 << 63)):
            with self.subTest(case=index):
                self.assert_rejected(control.InboundControl(), encryption(), payload_id)


    def test_type7_progress_is_immutable_and_never_changes_permission(self):
        for approved in (False, True):
            for fields in ({"progress": 0.0}, {"progress": 0.25, "start_transfer": True},
                           {"progress": 1.0, "start_transfer": False}, {"start_transfer": True},
                           {"start_transfer": False}):
                with self.subTest(approved=approved, fields=fields):
                    session = control.InboundControl()
                    offered(session)
                    if approved:
                        session.grant_local_consent(True)
                    try:
                        observed = session.observe(progress(**fields), 4)
                    except control.InboundControlError:
                        self.fail("valid type7 progress must be supported")
                    self.assertEqual(observed.action, control.Action.PROGRESS)
                    assert observed.progress is not None
                    self.assertEqual(observed.progress.progress, fields.get("progress"))
                    self.assertEqual(observed.progress.start_transfer, fields.get("start_transfer"))
                    self.assertEqual(session.latest_progress, observed.progress)
                    self.assertEqual(session.attachment_content_allowed(), approved)
                    with self.assertRaises(FrozenInstanceError):
                        setattr(observed.progress, "start_transfer", False)

    def test_type7_requires_an_introduction(self):
        for count in range(3):
            session = control.InboundControl()
            for payload_id, raw in enumerate((encryption(), result())[:count], 1):
                session.observe(raw, payload_id)
            self.assert_rejected(session, progress(start_transfer=True), 4)

    def test_type7_rejects_nonfinite_out_of_range_empty_and_inconsistent_values(self):
        variants = [progress(progress=value) for value in (
            float("nan"), float("inf"), -float("inf"), -0.01, 1.01)]
        variants.extend((progress(), frame(wire.V1Frame.PROGRESS_UPDATE),
            frame(wire.V1Frame.PROGRESS_UPDATE, ("connection_response",
                wire.ConnectionResponseFrame(status=wire.ConnectionResponseFrame.ACCEPT))),
            envelope(b"\x08\x07" + length_field(7, b"\x10\x02")),
            envelope(b"\x08\x07" + length_field(7, b"\x10\x01\x10\x00")),
            envelope(b"\x08\x07" + length_field(7, b"\x18\x01")),
            envelope(b"\x08\x07" + length_field(7, b"\x0d\x00")),
        ))
        for index, raw in enumerate(variants):
            with self.subTest(case=index):
                session = control.InboundControl()
                offered(session)
                session.grant_local_consent(True)
                self.assert_rejected(session, raw)

    def test_repeated_progress_values_are_allowed_with_fresh_ids_not_reused_ids(self):
        session = control.InboundControl()
        offered(session)
        try:
            session.observe(progress(start_transfer=True), 4)
            session.observe(progress(progress=0.25), 5)
            session.observe(progress(progress=0.5), 6)
        except control.InboundControlError:
            self.fail("distinct progress updates must be supported")
        self.assertFalse(session.attachment_content_allowed())
        self.assertEqual(session.observe(progress(progress=0.25), 7).action, control.Action.PROGRESS)
        self.assertFalse(session.attachment_content_allowed())
        self.assert_rejected(session, progress(progress=0.25), 7)


    def test_completed_control_budget_is_global_across_all_phases(self):
        for reserve in (False, True):
            with self.subTest(reserve=reserve):
                session = control.InboundControl()
                offered(session)
                session.grant_local_consent(True)
                for payload_id in range(4, 65):
                    if reserve:
                        session.reserve_control_payload(payload_id)
                    session.observe(progress(progress=payload_id / 64), payload_id)
                self.assertEqual(len(session.control_payload_ids), 64)
                self.assertEqual(session.pending_control_payload_ids, frozenset())
                self.assertTrue(session.attachment_content_allowed())
                self.assert_rejected(session, readiness(), 65)
                self.assertEqual(len(session.control_payload_ids), 64)

    def test_pending_control_budget_cannot_be_reset_or_grow_without_bound(self):
        session = control.InboundControl()
        for payload_id in range(1, 9):
            session.reserve_control_payload(payload_id)
        with self.assertRaises(control.InboundControlError):
            session.reserve_control_payload(9)
        self.assertEqual(session.phase, control.Phase.FAILED)
        self.assertEqual(len(session.pending_control_payload_ids), 8)
        self.assertEqual(len(session.control_payload_ids), 8)
        with self.assertRaises(control.InboundControlError):
            session.reserve_control_payload(10)
        self.assertEqual(len(session.control_payload_ids), 8)


    def test_waiting_approval_cannot_resurrect_a_canceled_session(self):
        session = control.InboundControl()
        offered(session)
        lock = ContentionLock()
        setattr(session, "_lock", lock)
        outcomes = []

        def approve():
            try:
                session.grant_local_consent(True)
            except control.InboundControlError:
                outcomes.append("refused")
            else:
                outcomes.append("approved")

        worker = threading.Thread(target=approve, daemon=True)
        try:
            with lock:
                worker.start()
                self.assertTrue(lock.contended.wait(2), "approval never contended on the session lock")
                session.cancel()
                self.assertFalse(session.attachment_content_allowed())
        finally:
            worker.join(2)
        self.assertFalse(worker.is_alive(), "approval did not terminate")
        self.assertEqual(outcomes, ["refused"])
        self.assertEqual(session.phase, control.Phase.CANCELED)
        self.assertFalse(session.attachment_content_allowed())

    def test_waiting_revocations_always_revoke_a_just_granted_approval(self):
        for method in ("cancel", "timeout", "reject", "malformed"):
            with self.subTest(method=method):
                session = control.InboundControl()
                offered(session)
                lock = ContentionLock()
                setattr(session, "_lock", lock)
                completed = threading.Event()
                outcomes = []

                def revoke():
                    try:
                        if method == "reject":
                            session.grant_local_consent(False)
                        elif method == "malformed":
                            session.observe(progress(progress=float("nan")), 4)
                        else:
                            getattr(session, method)()
                    except control.InboundControlError:
                        outcomes.append("rejected")
                    else:
                        outcomes.append("revoked")
                    finally:
                        completed.set()

                worker = threading.Thread(target=revoke, daemon=True)
                try:
                    with lock:
                        worker.start()
                        self.assertTrue(lock.contended.wait(2), "revocation never contended on the session lock")
                        session.grant_local_consent(True)
                        self.assertTrue(session.attachment_content_allowed())
                        self.assertFalse(completed.is_set())
                finally:
                    worker.join(2)
                self.assertFalse(worker.is_alive(), "revocation did not terminate")
                self.assertEqual(outcomes, ["rejected" if method == "malformed" else "revoked"])
                self.assertFalse(session.attachment_content_allowed())

    def test_concurrent_readiness_observations_cannot_both_succeed(self):
        session = control.InboundControl()
        offered(session)
        session.grant_local_consent(True)
        lock = ContentionLock()
        setattr(session, "_lock", lock)
        outcomes = []

        def observe(payload_id):
            try:
                session.observe(readiness(), payload_id)
            except control.InboundControlError:
                outcomes.append("rejected")
            else:
                outcomes.append("observed")

        workers = [threading.Thread(target=observe, args=(payload_id,), daemon=True) for payload_id in (4, 5)]
        try:
            with lock:
                workers[0].start()
                self.assertTrue(lock.contended.wait(2), "first observer never contended")
                lock.contended.clear()
                workers[1].start()
                self.assertTrue(lock.contended.wait(2), "second observer never contended")
                self.assertEqual(outcomes, [])
        finally:
            for worker in workers:
                if worker.ident is not None:
                    worker.join(2)
        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertEqual(sorted(outcomes), ["observed", "rejected"])
        self.assertEqual(session.phase, control.Phase.FAILED)
        self.assertFalse(session.attachment_content_allowed())

    def test_sessions_do_not_share_consent_identifiers_or_metadata(self):
        first, second = control.InboundControl(), control.InboundControl()
        offered(first)
        first.grant_local_consent(True)
        offered(second)
        self.assertFalse(second.attachment_content_allowed())
        self.assertIsNone(second.latest_progress)
        first.observe(progress(start_transfer=True), 4)
        second.observe(progress(start_transfer=True), 4)
        first.cancel()
        second.grant_local_consent(True)
        self.assertTrue(second.attachment_content_allowed())
        self.assertFalse(first.attachment_content_allowed())

    def test_invalid_controls_and_key_observations_do_not_disclose_peer_bytes(self):
        witness = b"generated-private-witness"
        raw = wire.Frame.FromString(encryption())
        raw.v1.paired_key_encryption.signed_data = witness
        session = control.InboundControl()
        observation = session.observe(raw.SerializeToString(), 1)
        self.assertFalse(witness.decode() in repr(observation), "observation exposes key material")
        output = io.StringIO()
        raw.v1.connection_response.status = wire.ConnectionResponseFrame.ACCEPT
        with patch("sys.stdout", output), patch("sys.stderr", output):
            try:
                control.InboundControl().observe(raw.SerializeToString(), 1)
            except control.InboundControlError as error:
                rendered = "".join(traceback.format_exception(error))
                self.assertFalse(witness.decode() in str(error), "error exposes peer bytes")
                self.assertFalse(witness.decode() in rendered, "traceback exposes peer bytes")
            else:
                self.fail("invalid witness-bearing control was accepted")
        self.assertEqual(output.getvalue(), "")


    def test_supported_paired_results_and_optional_key_fields_never_autoapprove(self):
        for status in (wire.PairedKeyResultFrame.SUCCESS, wire.PairedKeyResultFrame.UNABLE):
            session = control.InboundControl()
            key = wire.PairedKeyEncryptionFrame(signed_data=b"a" * 4096,
                secret_id_hash=b"h" * 4096, optional_signed_data=b"b" * 4096,
                qr_code_handshake_data=b"c" * 4096)
            session.observe(frame(wire.V1Frame.PAIRED_KEY_ENCRYPTION,
                ("paired_key_encryption", key)), 1)
            message = wire.PairedKeyResultFrame(status=status, os_type=sharing_enums.ANDROID)
            observed = session.observe(frame(wire.V1Frame.PAIRED_KEY_RESULT,
                ("paired_key_result", message)), 2)
            self.assertEqual(observed.paired_key_status, status)
            session.observe(introduction(start_transfer=True), 3)
            self.assertFalse(session.attachment_content_allowed())

    def test_attachment_count_and_size_boundaries_are_accepted_without_autoapproval(self):
        variants = (
            wire.IntroductionFrame(file_metadata=[wire.FileMetadata(payload_id=i, size=0)
                for i in range(100, 228)]),
            wire.IntroductionFrame(text_metadata=[wire.TextMetadata(payload_id=i, size=0)
                for i in range(100, 132)]),
            wire.IntroductionFrame(file_metadata=[wire.FileMetadata(payload_id=i, size=8 * 1024**3)
                for i in range(100, 102)]),
            wire.IntroductionFrame(text_metadata=[wire.TextMetadata(payload_id=i, size=1024**2)
                for i in range(100, 104)]),
        )
        for index, value in enumerate(variants):
            with self.subTest(case=index):
                session = control.InboundControl()
                paired(session)
                observed = session.observe(frame(wire.V1Frame.INTRODUCTION, ("introduction", value)), 3)
                self.assertEqual(observed.action, control.Action.INTRODUCTION)
                self.assertFalse(session.attachment_content_allowed())

    def test_duplicate_pending_reservation_and_reserved_intro_collision_are_rejected(self):
        session = control.InboundControl()
        session.reserve_control_payload(50)
        with self.assertRaises(control.InboundControlError):
            session.reserve_control_payload(50)
        self.assertEqual(session.phase, control.Phase.FAILED)
        self.assertEqual(session.control_payload_ids, frozenset({50}))
        session = control.InboundControl()
        paired(session)
        session.reserve_control_payload(3)
        self.assert_rejected(session, introduction(payload_id=3), 3)
        self.assertIsNone(session.introduction)

    def test_approved_offer_cannot_be_replaced_or_reapproved(self):
        session = control.InboundControl()
        offered(session)
        session.grant_local_consent(True)
        self.assert_rejected(session, introduction(payload_id=101), 4)
        saved = session.introduction
        assert saved is not None
        self.assertEqual(saved.file_metadata[0].payload_id, 100)
        session = control.InboundControl()
        offered(session)
        session.grant_local_consent(True)
        with self.assertRaises(control.InboundControlError):
            session.grant_local_consent(True)
        self.assertEqual(session.phase, control.Phase.FAILED)
        self.assertFalse(session.attachment_content_allowed())


if __name__ == "__main__":
    unittest.main()
