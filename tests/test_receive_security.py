"""Offline receiver regressions: generated metadata and temporary files only.

Run with Python 3.14, PYTHONPATH=src:src/quickshare/proto. No discovery,
listeners, phone traffic, installation, or real user data are involved.
"""

import os
from pathlib import Path
import stat
import tempfile
import threading
import unittest
from typing import BinaryIO, cast
from unittest.mock import patch

from quickshare import receive
from quickshare.proto import offline_wire_formats_pb2 as off
from quickshare.proto import wire_format_pb2 as wire


class MemoryChannel:
    """The protocol boundary, not a cryptographic-channel test."""

    def encrypt(self, value):
        return value

    def decrypt(self, value):
        return value


class LimitedWriter:
    """Fault-inject short writes while still writing a real fixture file."""

    def __init__(self, wrapped, maximum):
        self.wrapped = wrapped
        self.maximum = maximum
        self.calls = 0

    def write(self, data):
        self.calls += 1
        return self.wrapped.write(data[:self.maximum]) if self.maximum else 0

    def __getattr__(self, name):
        return getattr(self.wrapped, name)


class ReceiverSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="quickshare-receive-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root / "received"
        self.output.mkdir(mode=0o700)
        self.sent = []

    def session(self, **kwargs):
        session = receive.ReceiveSession(
            channel=cast(receive.SecureChannel, MemoryChannel()), output_dir=self.output, pin="1234",
            channel_send=self.sent.append, **kwargs,
        )
        self.addCleanup(session.discard_incomplete)
        return session

    def offer(self, files=((101, "photo.txt", 3),), texts=()):
        return wire.IntroductionFrame(
            file_metadata=[wire.FileMetadata(payload_id=i, name=n, size=s)
                           for i, n, s in files],
            text_metadata=[wire.TextMetadata(payload_id=i, text_title=t, size=s,
                                            type=wire.TextMetadata.TEXT)
                           for i, t, s in texts],
        )

    def transfer(self, payload_id, body=b"", *, offset=0, total=3,
                 kind=off.PayloadTransferFrame.PayloadHeader.FILE, last=False):
        return off.PayloadTransferFrame(
            packet_type=off.PayloadTransferFrame.DATA,
            payload_header=off.PayloadTransferFrame.PayloadHeader(
                id=payload_id, type=kind, total_size=total,
            ),
            payload_chunk=off.PayloadTransferFrame.PayloadChunk(
                offset=offset, body=body, flags=1 if last else 0,
            ),
        )

    def ack_count(self):
        return sum(
            off.OfflineFrame.FromString(raw).v1.payload_transfer.control_message.event
            == off.PayloadTransferFrame.ControlMessage.PAYLOAD_RECEIVED_ACK
            for raw in self.sent
        )

    def test_auto_accept_cannot_bypass_explicit_consent(self):
        session = self.session(auto_accept=True)
        session._handle_introduction(self.offer())
        self.assertFalse(session._offer_accepted)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(session.files_by_payload_id, {})
        response = b"".join(off.OfflineFrame.FromString(raw).v1.payload_transfer.payload_chunk.body
                            for raw in self.sent)
        self.assertEqual(wire.Frame.FromString(response).v1.connection_response.status,
                         wire.ConnectionResponseFrame.REJECT)

    def test_truthy_non_boolean_is_not_consent(self):
        session = self.session(on_offer=lambda *_: "accept", on_text=lambda _: None)
        session._handle_introduction(self.offer(texts=((102, "note", 3),)))
        self.assertFalse(session._offer_accepted)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(session.texts_by_payload_id, {})

    def incoming(self, name="photo.txt", size=3):
        incoming = receive.IncomingFile(101, name, size, self.output / name)
        self.addCleanup(incoming.discard)
        return incoming

    def test_staging_is_private_random_and_never_opens_planted_partial(self):
        victim = self.root / "unrelated"
        victim.write_bytes(b"keep")
        planted = self.output / "photo.txt.part"
        planted.symlink_to(victim)
        incoming = self.incoming()
        incoming.open()
        self.assertEqual(victim.read_bytes(), b"keep")
        self.assertNotEqual(incoming.partial_path, planted)
        self.assertEqual(stat.S_IMODE(incoming.partial_path.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(incoming.partial_path.stat().st_mode), 0o600)
        incoming.write_chunk(0, b"abc")
        incoming.discard()
        self.assertTrue(planted.is_symlink())
        self.assertEqual(victim.read_bytes(), b"keep")
        self.assertEqual(set(self.output.iterdir()), {planted})

    def test_discard_before_open_never_removes_unowned_partial(self):
        planted = self.output / "photo.txt.part"
        planted.write_bytes(b"not ours")
        self.incoming().discard()
        self.assertTrue(planted.is_file(), "discard removed a file it did not create")
        self.assertEqual(planted.read_bytes(), b"not ours")
    def test_finalization_never_replaces_racing_file_or_dangling_symlink(self):
        for replacement in ("file", "symlink"):
            with self.subTest(replacement=replacement):
                incoming = self.incoming(name=replacement + ".txt")
                incoming.open()
                incoming.write_chunk(0, b"abc")
                original = incoming.dest_path
                if replacement == "file":
                    original.write_bytes(b"racing owner")
                else:
                    original.symlink_to(self.root / "does-not-exist")
                incoming.finalize()
                self.assertNotEqual(incoming.dest_path, original)
                if replacement == "file":
                    self.assertEqual(original.read_bytes(), b"racing owner")
                else:
                    self.assertTrue(original.is_symlink())
                self.assertEqual(incoming.dest_path.read_bytes(), b"abc")
                self.assertTrue(incoming.finalized)
                incoming.discard()
                self.assertEqual(incoming.dest_path.read_bytes(), b"abc")

    def test_finalization_rejects_replaced_staging_entry(self):
        victim = self.root / "unrelated"
        victim.write_bytes(b"keep")
        incoming = self.incoming()
        incoming.open()
        incoming.write_chunk(0, b"abc")
        partial = incoming.partial_path
        partial.unlink()
        partial.symlink_to(victim)
        with self.assertRaises(receive.ReceiveError):
            incoming.finalize()
        incoming.discard()
        self.assertTrue(partial.is_symlink(), "foreign replacement must not be removed")
        self.assertFalse(incoming.dest_path.exists())
        self.assertEqual(victim.read_bytes(), b"keep")

    def test_two_receivers_with_same_destination_keep_both_files(self):
        first = self.incoming()
        second = self.incoming()
        first.open()
        second.open()
        self.assertNotEqual(first.partial_path, second.partial_path)
        first.write_chunk(0, b"one")
        second.write_chunk(0, b"two")
        first.finalize()
        second.finalize()
        self.assertNotEqual(first.dest_path, second.dest_path)
        self.assertEqual(first.dest_path.read_bytes(), b"one")
        self.assertEqual(second.dest_path.read_bytes(), b"two")
    def test_names_are_display_safe_and_byte_bounded(self):
        for offered in ("../../.hidden\x1b\n.txt", r"..\..\x.txt",
                        "\u202efake\x00ignored", "a" * 500, "é" * 500,
                        "..", "/", "  .  ", "bad:name?.txt"):
            with self.subTest(case=repr(offered[:20])):
                safe = receive.sanitize_offered_name(offered)
                self.assertTrue(safe)
                self.assertNotIn("/", safe)
                self.assertNotIn("\\", safe)
                self.assertNotIn(":", safe)
                self.assertNotIn("?", safe)
                self.assertEqual(safe, safe.strip(" ."))
                self.assertEqual(safe, receive.color.sanitize(safe))
                self.assertLessEqual(len(safe.encode("utf-8")), 180)

    def test_destination_selection_refuses_symlinked_output_component(self):
        outside = self.root / "outside"
        outside.mkdir()
        redirect = self.root / "redirect"
        redirect.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(receive.ReceiveError):
            receive.unique_destination(redirect, "photo.txt")
        self.assertEqual(list(outside.iterdir()), [])
    def test_file_chunks_must_be_contiguous_nonoverlapping_and_exact_size(self):
        for label, first, offset, body in (
            ("negative", b"", -1, b"a"), ("gap", b"", 1, b"a"),
            ("replay", b"ab", 0, b"ab"), ("overlap", b"ab", 1, b"c"),
            ("overflow", b"ab", 2, b"cd"),
        ):
            with self.subTest(case=label):
                incoming = self.incoming(label + ".txt")
                incoming.open()
                if first:
                    incoming.write_chunk(0, first)
                with self.assertRaises(receive.ReceiveError):
                    incoming.write_chunk(offset, body)
                self.assertEqual(incoming.bytes_written, len(first))
                self.assertEqual(incoming.partial_path.read_bytes(), first)
                self.assertFalse(incoming.complete)
                incoming.discard()
    def test_file_is_not_published_or_acked_until_exact_last_chunk(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer())
        incoming = session.files_by_payload_id[101]
        result = session._handle_payload_transfer(self.transfer(101, b"abc"))
        self.assertIsNone(result)
        self.assertFalse(incoming.finalized)
        self.assertFalse(incoming.dest_path.exists())
        self.assertEqual(self.ack_count(), 0)
        result = session._handle_payload_transfer(self.transfer(101, offset=3, last=True))
        self.assertEqual(result, [incoming.dest_path])
        self.assertEqual(incoming.dest_path.read_bytes(), b"abc")
        self.assertEqual(self.ack_count(), 1)
        self.assertEqual(list(self.output.iterdir()), [incoming.dest_path])

    def test_early_last_chunk_aborts_all_partials_without_success_ack(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer(files=((101, "a", 3), (102, "b", 3))))
        with self.assertRaises(receive.ReceiveError):
            session._handle_payload_transfer(self.transfer(101, b"ab", last=True))
        self.assertEqual(self.ack_count(), 0)
        self.assertEqual(list(self.output.iterdir()), [])
        with self.assertRaises(receive.ReceiveError):
            session._handle_payload_transfer(self.transfer(102, b"abc", last=True))

    def test_file_header_size_must_match_approved_offer(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer())
        with self.assertRaises(receive.ReceiveError):
            session._handle_payload_transfer(self.transfer(101, b"abc", total=4, last=True))
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(self.ack_count(), 0)
    def test_offer_metadata_is_validated_before_consent_or_staging(self):
        cases = [
            self.offer(files=()),
            self.offer(files=((101, "a", -1),)),
            self.offer(files=((101, "a", 5),)),
            self.offer(files=((101, "a", 4), (102, "b", 4))),
            self.offer(files=((101, "a", 1), (102, "b", 1), (103, "c", 1))),
            self.offer(files=((101, "a", 1), (101, "b", 1))),
            self.offer(texts=((101, "same-id", 1),)),
            self.offer(files=(), texts=((102, "large", 4),)),
            self.offer(files=(), texts=((102, "a", 3), (103, "b", 3))),
            self.offer(files=(), texts=((102, "a", 1), (103, "b", 1), (104, "c", 1))),
            wire.IntroductionFrame(file_metadata=[wire.FileMetadata(name="missing-fields")]),
            self.offer(files=((101, "x" * 20, 1),)),
        ]
        with patch.multiple(receive, MAX_FILES=2, MAX_TEXTS=2, MAX_ATTACHMENTS=3,
                            MAX_FILE_SIZE=4, MAX_TOTAL_SIZE=6, MAX_TEXT_SIZE=3,
                            MAX_TOTAL_TEXT_SIZE=4, MAX_METADATA_STRING_BYTES=16,
                            create=True):
            for index, offer in enumerate(cases):
                with self.subTest(case=index):
                    calls = []
                    session = self.session(on_offer=lambda *args: calls.append(args) or True,
                                           on_text=lambda _: None)
                    with self.assertRaises(receive.ReceiveError):
                        session._handle_introduction(offer)
                    self.assertEqual(calls, [])
                    self.assertEqual(list(self.output.iterdir()), [])
                    self.assertFalse(session._offer_accepted)
    def test_consent_is_bound_to_sanitized_immutable_offer_snapshot(self):
        original = self.offer(files=((101, "../.photo\x1b.txt", 3),),
                              texts=((102, "title\u202e\n", 2),))
        shown = []
        def approve(files, pin, texts):
            shown.append((files[0].name, texts[0].text_title, pin))
            files[0].payload_id = 999
            files[0].name = "other.txt"
            files[0].size = 100
            texts[0].payload_id = 998
            texts[0].size = 100
            original.file_metadata[0].size = 200
            return True
        session = self.session(on_offer=approve, on_text=lambda _: None)
        session._handle_introduction(original)
        self.assertEqual(shown, [("photo.txt", "title", "1234")])
        self.assertEqual(set(session.files_by_payload_id), {101})
        self.assertEqual(set(session.texts_by_payload_id), {102})
        self.assertEqual(session.files_by_payload_id[101].size, 3)
        self.assertEqual(session.texts_by_payload_id[102].size, 2)

    def test_repeated_introduction_is_rejected_without_reprompting(self):
        calls = []
        session = self.session(on_offer=lambda *args: calls.append(args) or True)
        session._handle_introduction(self.offer())
        with self.assertRaises(receive.ReceiveError):
            session._handle_introduction(self.offer(files=((103, "second", 1),)))
        self.assertEqual(len(calls), 1)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertFalse(session._offer_accepted)

    def test_cancel_during_prompt_prevents_late_approval(self):
        session = self.session()
        def approve(*_):
            session.cancel()
            return True
        session.on_offer = approve
        with self.assertRaises(receive.ReceiveError):
            session._handle_introduction(self.offer())
        self.assertFalse(session._offer_accepted)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_failed_staging_rolls_back_every_file_before_acceptance(self):
        session = self.session(on_offer=lambda *_: True)
        real_open = receive.IncomingFile.open
        opens = []
        def fail_second(incoming):
            opens.append(incoming.payload_id)
            if len(opens) == 2:
                raise OSError("synthetic staging failure")
            return real_open(incoming)
        with patch.object(receive.IncomingFile, "open", fail_second):
            with self.assertRaises(OSError):
                session._handle_introduction(self.offer(files=((101, "a", 3), (102, "b", 3))))
        self.assertEqual(opens, [101, 102])
        self.assertFalse(session._offer_accepted)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(self.sent, [])
    def test_text_chunks_must_follow_order_and_exact_approved_byte_length(self):
        cases = (
            (None, self.transfer(102, b"abc", offset=1, kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True)),
            (None, self.transfer(102, b"ab", kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True)),
            (None, self.transfer(102, b"abcd", kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True)),
            (None, self.transfer(102, b"abc", total=4, kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True)),
            (b"a", self.transfer(102, b"bc", offset=0, kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True)),
        )
        for index, (prefix, chunk) in enumerate(cases):
            with self.subTest(case=index):
                delivered = []
                session = self.session(on_offer=lambda *_: True, on_text=delivered.append)
                session._handle_introduction(self.offer(files=(), texts=((102, "note", 3),)))
                if prefix:
                    session._handle_payload_transfer(self.transfer(
                        102, prefix, kind=off.PayloadTransferFrame.PayloadHeader.BYTES))
                before = self.ack_count()
                with self.assertRaises(receive.ReceiveError):
                    session._handle_payload_transfer(chunk)
                self.assertEqual(delivered, [])
                self.assertEqual(self.ack_count(), before)
                self.assertEqual(session._bytes_reassembly, {})

    def test_bytes_reassembly_has_advertised_active_and_aggregate_limits(self):
        with patch.multiple(receive, MAX_CONTROL_PAYLOAD_SIZE=4, MAX_INFLIGHT_BYTES=2,
                            MAX_REASSEMBLY_BYTES=3, create=True):
            for case in ("advertised", "active", "aggregate"):
                with self.subTest(case=case):
                    session = self.session()
                    if case == "active":
                        for i in (201, 202):
                            session._handle_payload_transfer(self.transfer(
                                i, b"a", total=3, kind=off.PayloadTransferFrame.PayloadHeader.BYTES))
                    elif case == "aggregate":
                        session._handle_payload_transfer(self.transfer(
                            201, b"ab", total=3, kind=off.PayloadTransferFrame.PayloadHeader.BYTES))
                    offending = self.transfer(
                        203, b"ab", total=5 if case == "advertised" else 3,
                        kind=off.PayloadTransferFrame.PayloadHeader.BYTES,
                    )
                    with self.assertRaises(receive.ReceiveError):
                        session._handle_payload_transfer(offending)
                    self.assertEqual(session._bytes_reassembly, {})

    def test_bytes_payload_ids_cannot_be_replayed_or_grow_without_bound(self):
        payload = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
            type=wire.V1Frame.PAIRED_KEY_RESULT,
            paired_key_result=wire.PairedKeyResultFrame(status=wire.PairedKeyResultFrame.UNABLE),
        )).SerializeToString()
        with patch.object(receive, "MAX_BYTES_PAYLOADS", 2, create=True):
            for case in ("replay", "count"):
                with self.subTest(case=case):
                    session = self.session()
                    for i in (201, 202):
                        session._handle_payload_transfer(self.transfer(
                            i, payload, total=len(payload), kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))
                    with self.assertRaises(receive.ReceiveError):
                        session._handle_payload_transfer(self.transfer(
                            201 if case == "replay" else 203, payload, total=len(payload),
                            kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))
    def test_malformed_payload_envelopes_fail_closed_and_clean_staging(self):
        cases = ("packet", "stream", "header", "id", "size", "type", "chunk",
                 "offset", "flags", "mixed", "control-without-message")
        for case in cases:
            with self.subTest(case=case):
                session = self.session(on_offer=lambda *_: True)
                session._handle_introduction(self.offer())
                pt = self.transfer(101, b"a")
                if case == "packet":
                    pt.packet_type = off.PayloadTransferFrame.UNKNOWN_PACKET_TYPE
                elif case == "stream":
                    pt.payload_header.type = off.PayloadTransferFrame.PayloadHeader.STREAM
                elif case in ("header", "chunk"):
                    pt.ClearField("payload_" + case)
                elif case in ("id", "size", "type"):
                    pt.payload_header.ClearField("total_size" if case == "size" else case)
                elif case == "offset":
                    pt.payload_chunk.ClearField("offset")
                elif case == "flags":
                    pt.payload_chunk.flags = 2
                elif case == "mixed":
                    pt.control_message.event = off.PayloadTransferFrame.ControlMessage.PAYLOAD_RECEIVED_ACK
                else:
                    pt.packet_type = off.PayloadTransferFrame.CONTROL
                with self.assertRaises(receive.ReceiveError):
                    session._handle_payload_transfer(pt)
                self.assertEqual(list(self.output.iterdir()), [])
                self.assertEqual(self.ack_count(), 0)

    def test_chunk_size_and_payload_frame_counts_are_bounded(self):
        for case in ("chunk", "frames"):
            with self.subTest(case=case):
                session = self.session(on_offer=lambda *_: True)
                session._handle_introduction(self.offer())
                self.assertTrue(session._offer_accepted)
                # Exercise the streaming guards after valid admission. Tiny
                # budgets at introduction are now tested separately.
                with patch.multiple(receive, MAX_CHUNK_SIZE=2, MAX_PAYLOAD_FRAMES=2):
                    if case == "frames":
                        session._handle_payload_transfer(self.transfer(101, b"a"))
                        session._handle_payload_transfer(self.transfer(101, b"b", offset=1))
                    pt = (self.transfer(101, b"abc", last=True) if case == "chunk" else
                          self.transfer(101, b"c", offset=2, last=True))
                    with self.assertRaises(receive.ReceiveError):
                        session._handle_payload_transfer(pt)
                self.assertEqual(list(self.output.iterdir()), [])
                self.assertEqual(self.ack_count(), 0)
    def offline(self, pt):
        return off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
            type=off.V1Frame.PAYLOAD_TRANSFER, payload_transfer=pt,
        )).SerializeToString()

    def test_wire_parse_and_decrypt_errors_discard_all_staging(self):
        for case in ("malformed", "decrypt", "missing-version", "missing-body", "mixed-body"):
            with self.subTest(case=case):
                session = self.session(on_offer=lambda *_: True)
                session._handle_introduction(self.offer())
                raw = b"\xff"
                if case in ("missing-version", "missing-body", "mixed-body"):
                    frame = off.OfflineFrame.FromString(self.offline(self.transfer(101, b"a")))
                    if case == "missing-version":
                        frame.ClearField("version")
                    elif case == "missing-body":
                        frame.v1.ClearField("payload_transfer")
                    else:
                        frame.v1.keep_alive.SetInParent()
                    raw = frame.SerializeToString()
                if case == "decrypt":
                    failure = RuntimeError("synthetic decryption failure")
                    with patch.object(session.channel, "decrypt", side_effect=failure):
                        with self.assertRaises(RuntimeError) as raised:
                            session.handle_encrypted_frame(raw)
                    self.assertIs(raised.exception, failure)
                else:
                    with self.assertRaises(receive.ReceiveError):
                        session.handle_encrypted_frame(raw)
                self.assertEqual(list(self.output.iterdir()), [])
                self.assertEqual(self.ack_count(), 0)
            session.discard_incomplete()

    def test_secure_plaintext_and_session_frame_budgets(self):
        keepalive = off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
            type=off.V1Frame.KEEP_ALIVE, keep_alive=off.KeepAliveFrame(),
        )).SerializeToString()
        for case in ("encrypted", "plaintext", "count"):
            with self.subTest(case=case):
                session = self.session(on_offer=lambda *_: True)
                session._handle_introduction(self.offer())
                if case == "count":
                    with patch.object(receive, "MAX_SESSION_FRAMES", 1, create=True):
                        self.assertIsNone(session.handle_encrypted_frame(keepalive))
                        with self.assertRaises(receive.ReceiveError):
                            session.handle_encrypted_frame(keepalive)
                else:
                    limit = "MAX_SECURE_FRAME_SIZE" if case == "encrypted" else "MAX_OFFLINE_FRAME_SIZE"
                    with patch.object(receive, limit, 1, create=True):
                        with self.assertRaises(receive.ReceiveError):
                            session.handle_encrypted_frame(keepalive)
                self.assertEqual(list(self.output.iterdir()), [])
            session.discard_incomplete()
    def test_unsupported_and_oversized_offers_fail_before_prompt(self):
        for case in ("wifi", "app", "stream", "preview", "oversized", "reused-id"):
            with self.subTest(case=case):
                calls = []
                session = self.session(on_offer=lambda *args: calls.append(args) or True)
                intro = self.offer()
                if case == "wifi":
                    intro.wifi_credentials_metadata.add(payload_id=202)
                elif case == "app":
                    intro.app_metadata.add(app_name="unsupported")
                elif case == "stream":
                    intro.stream_metadata.add(payload_id=202)
                elif case == "preview":
                    intro.preview_payload_ids.append(202)
                elif case == "oversized":
                    intro.required_package = "x" * 100
                else:
                    payload = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
                        type=wire.V1Frame.PAIRED_KEY_RESULT,
                        paired_key_result=wire.PairedKeyResultFrame(status=wire.PairedKeyResultFrame.UNABLE),
                    )).SerializeToString()
                    session._handle_payload_transfer(self.transfer(
                        101, payload, total=len(payload), kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))
                with patch.object(receive, "MAX_CONTROL_PAYLOAD_SIZE", 64):
                    with self.assertRaises(receive.ReceiveError):
                        session._handle_introduction(intro)
                self.assertEqual(calls, [])
                self.assertEqual(list(self.output.iterdir()), [])
            session.discard_incomplete()

    def test_sharing_frames_require_valid_version_type_and_single_body(self):
        for case in ("encoding", "version", "unknown", "missing-body", "mixed", "late-pairing"):
            with self.subTest(case=case):
                session = self.session(on_offer=lambda *_: True)
                session._handle_introduction(self.offer())
                frame = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
                    type=wire.V1Frame.PAIRED_KEY_RESULT,
                    paired_key_result=wire.PairedKeyResultFrame(status=wire.PairedKeyResultFrame.UNABLE),
                ))
                if case == "version":
                    frame.ClearField("version")
                elif case == "unknown":
                    frame.v1.type = wire.V1Frame.UNKNOWN_FRAME_TYPE
                elif case == "missing-body":
                    frame.v1.ClearField("paired_key_result")
                elif case == "mixed":
                    frame.v1.introduction.CopyFrom(self.offer())
                raw = b"\xff" if case == "encoding" else frame.SerializeToString()
                with self.assertRaises(receive.ReceiveError):
                    session._handle_payload_transfer(self.transfer(
                        201, raw, total=len(raw), kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))
                self.assertEqual(list(self.output.iterdir()), [])
                self.assertEqual(self.ack_count(), 0)
            session.discard_incomplete()
    def test_invalid_utf8_text_is_rejected_without_delivery_or_ack(self):
        delivered = []
        session = self.session(on_offer=lambda *_: True, on_text=delivered.append)
        session._handle_introduction(self.offer(texts=((102, "note", 1),)))
        with self.assertRaises(receive.ReceiveError):
            session._handle_payload_transfer(self.transfer(
                102, b"\xff", total=1, kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))
        self.assertEqual(delivered, [])
        self.assertEqual(self.ack_count(), 0)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_sender_abort_cleans_all_pending_attachments_but_keeps_finalized_files(self):
        for case in ("file-control", "text-control", "unknown-control", "sharing-cancel", "disconnect"):
            with self.subTest(case=case):
                self.output = self.root / case
                self.output.mkdir(mode=0o700)
                session = self.session(on_offer=lambda *_: True, on_text=lambda _: None)
                session._handle_introduction(self.offer(
                    files=((101, "finished", 3), (103, "pending", 3)), texts=((102, "note", 3),)))
                session._handle_payload_transfer(self.transfer(101, b"abc", last=True))
                final = session.files_by_payload_id[101].dest_path
                session._handle_payload_transfer(self.transfer(
                    102, b"a", kind=off.PayloadTransferFrame.PayloadHeader.BYTES))
                if case.endswith("control"):
                    result = session._handle_payload_transfer(off.PayloadTransferFrame(
                        packet_type=off.PayloadTransferFrame.CONTROL,
                        payload_header=off.PayloadTransferFrame.PayloadHeader(
                            id={"file-control": 103, "text-control": 102, "unknown-control": 999}[case]),
                        control_message=off.PayloadTransferFrame.ControlMessage(
                            event=off.PayloadTransferFrame.ControlMessage.PAYLOAD_CANCELED),
                    ))
                elif case == "sharing-cancel":
                    payload = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
                        type=wire.V1Frame.CANCEL)).SerializeToString()
                    result = session._handle_payload_transfer(self.transfer(
                        201, payload, total=len(payload), kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))
                else:
                    result = session.handle_encrypted_frame(off.OfflineFrame(
                        version=off.OfflineFrame.V1, v1=off.V1Frame(
                            type=off.V1Frame.DISCONNECTION, disconnection=off.DisconnectionFrame(),
                        )).SerializeToString())
                self.assertEqual(result, receive.SENDER_CANCELED)
                self.assertEqual(set(self.output.iterdir()), {final})
                self.assertEqual(final.read_bytes(), b"abc")
                self.assertEqual(session._bytes_reassembly, {})
                with self.assertRaises(receive.ReceiveError):
                    session._handle_payload_transfer(self.transfer(103, b"abc", last=True))
            session.discard_incomplete()

    def test_normal_mixed_zero_length_and_split_utf8_transfer(self):
        delivered = []
        approvals = []
        progress = []
        session = self.session(on_offer=lambda *args: approvals.append(args) or True,
                               on_text=delivered.append, on_progress=progress.append)
        intro = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
            type=wire.V1Frame.INTRODUCTION,
            introduction=self.offer(files=((101, "empty", 0), (103, "file", 3)),
                                    texts=((102, "note", 2), (104, "empty note", 0))),
        )).SerializeToString()
        for chunk in receive.wrap_offline_bytes_payload(intro):
            self.assertIsNone(session.handle_encrypted_frame(chunk))
        self.assertEqual(len(approvals), 1)
        self.assertIsNone(session.handle_encrypted_frame(self.offline(self.transfer(101, total=0, last=True))))
        self.assertIsNone(session.handle_encrypted_frame(self.offline(self.transfer(
            102, b"\xc3", total=2, kind=off.PayloadTransferFrame.PayloadHeader.BYTES))))
        self.assertIsNone(session.handle_encrypted_frame(self.offline(self.transfer(
            102, b"\xa9", offset=1, total=2, kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))))
        self.assertIsNone(session.handle_encrypted_frame(self.offline(self.transfer(
            104, total=0, kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))))
        paths = session.handle_encrypted_frame(self.offline(self.transfer(103, b"abc", last=True)))
        self.assertEqual(set(paths), {self.output / "empty", self.output / "file"})
        self.assertEqual([text.body for text in delivered], ["é", ""])
        self.assertEqual(len(progress), 1)
        self.assertEqual(self.ack_count(), 4)
        self.assertEqual((self.output / "empty").read_bytes(), b"")
        self.assertEqual((self.output / "file").read_bytes(), b"abc")
        self.assertEqual(session._bytes_reassembly, {})
        self.assertEqual(set(self.output.iterdir()), set(paths))
    def test_group_writable_output_is_rejected_before_staging(self):
        self.output.chmod(0o777)
        incoming = self.incoming()
        with self.assertRaises(receive.ReceiveError):
            incoming.open()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_discarded_file_cannot_be_reopened_with_stale_byte_count(self):
        incoming = self.incoming()
        incoming.open()
        incoming.write_chunk(0, b"a")
        incoming.discard()
        with self.assertRaises(receive.ReceiveError):
            incoming.open()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_long_sanitized_filename_can_still_use_collision_suffix(self):
        name = "a" * 180
        original = self.output / name
        original.write_bytes(b"keep")
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer(files=((101, name, 3),)))
        paths = session._handle_payload_transfer(self.transfer(101, b"abc", last=True))
        self.assertEqual(len(paths), 1)
        self.assertNotEqual(paths[0], original)
        self.assertEqual(paths[0].read_bytes(), b"abc")
        self.assertEqual(original.read_bytes(), b"keep")

    def test_concurrent_cancel_while_staging_prevents_acceptance(self):
        session = self.session(on_offer=lambda *_: True)
        staged = threading.Event()
        release = threading.Event()
        errors = []
        real_open = receive.IncomingFile.open
        def held_open(incoming):
            real_open(incoming)
            staged.set()
            if not release.wait(5):
                raise RuntimeError("fixture release timed out")
        def introduce():
            try:
                session._handle_introduction(self.offer())
            except BaseException as error:
                errors.append(error)
        with patch.object(receive.IncomingFile, "open", held_open):
            worker = threading.Thread(target=introduce)
            worker.start()
            try:
                self.assertTrue(staged.wait(5), "staging boundary was not reached")
                self.assertTrue(session.files_by_payload_id[101].partial_path.is_file())
                session.cancel()
            finally:
                release.set()
                worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertFalse(session._offer_accepted)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], receive.ReceiveError)
        # Cancel notices are allowed, but no sharing ACCEPT may be sent.
        for raw in self.sent:
            body = off.OfflineFrame.FromString(raw).v1.payload_transfer.payload_chunk.body
            if body:
                self.assertNotEqual(wire.Frame.FromString(body).v1.connection_response.status,
                                    wire.ConnectionResponseFrame.ACCEPT)

    def test_cleanup_continues_for_other_files_after_a_close_error(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer(files=((101, "a", 3), (102, "b", 3))))
        first = session.files_by_payload_id[101]
        close = first.close
        calls = []
        def close_error():
            calls.append(True)
            close()
            raise OSError("synthetic close error")
        leaked_error = False
        with patch.object(first, "close", close_error):
            try:
                session.discard_incomplete()
            except OSError:
                leaked_error = True
        self.assertEqual(calls, [True])
        self.assertFalse(leaked_error, "cleanup must not stop at the first close error")
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertFalse(session._offer_accepted)

    def test_cancel_during_fsync_prevents_later_publication_and_ack(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer())
        session._handle_payload_transfer(self.transfer(101, b"abc"))
        syncing = threading.Event()
        release = threading.Event()
        errors = []
        fsync = os.fsync
        def held_fsync(fd):
            fsync(fd)
            syncing.set()
            if not release.wait(5):
                raise RuntimeError("fixture release timed out")
        def finish():
            try:
                session._handle_payload_transfer(self.transfer(101, offset=3, last=True))
            except BaseException as error:
                errors.append(error)
        with patch.object(receive.os, "fsync", held_fsync):
            worker = threading.Thread(target=finish)
            worker.start()
            try:
                self.assertTrue(syncing.wait(5), "fsync boundary was not reached")
                self.assertFalse((self.output / "photo.txt").exists())
                session.cancel()
            finally:
                release.set()
                worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(self.ack_count(), 0)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], receive.ReceiveError)

    def test_directory_swap_during_fsync_is_rejected_before_publication(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer())
        real_fsync = os.fsync
        moved = self.root / "original-output"
        redirected = self.root / "redirected-output"
        redirected.mkdir(mode=0o700)
        swaps = []
        def swap_output(fd):
            real_fsync(fd)
            self.output.rename(moved)
            self.output.symlink_to(redirected, target_is_directory=True)
            swaps.append(True)
        with patch.object(receive.os, "fsync", swap_output):
            with self.assertRaises(receive.ReceiveError):
                session._handle_payload_transfer(self.transfer(101, b"abc", last=True))
        self.assertEqual(swaps, [True])
        self.assertEqual(list(redirected.iterdir()), [])
        self.assertEqual(list(moved.iterdir()), [])
        self.assertEqual(self.ack_count(), 0)

    def test_text_only_transfer_completes_with_empty_path_list(self):
        delivered = []
        session = self.session(on_offer=lambda *_: True, on_text=delivered.append)
        session._handle_introduction(self.offer(files=(), texts=((102, "note", 3),)))
        result = session.handle_encrypted_frame(self.offline(self.transfer(
            102, b"abc", kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True)))
        self.assertEqual(result, [])
        self.assertEqual([text.body for text in delivered], ["abc"])
        self.assertEqual(self.ack_count(), 1)
        with self.assertRaises(receive.ReceiveError):
            session._handle_payload_transfer(self.transfer(
                102, b"abc", kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))
        self.assertEqual(len(delivered), 1)
        self.assertEqual(self.ack_count(), 1)

    def test_declined_text_offer_cannot_deliver_content_or_prompt_again(self):
        prompts = []
        delivered = []
        session = self.session(on_offer=lambda *args: prompts.append(args) or False,
                               auto_accept=True, on_text=delivered.append)
        session._handle_introduction(self.offer(files=(), texts=((102, "note", 3),)))
        with self.assertRaises(receive.ReceiveError):
            session._handle_payload_transfer(self.transfer(
                102, b"abc", kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))
        with self.assertRaises(receive.ReceiveError):
            session._handle_introduction(self.offer(files=(), texts=((102, "new note", 3),)))
        self.assertEqual(len(prompts), 1)
        self.assertEqual(delivered, [])
        self.assertEqual(self.ack_count(), 0)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_unapproved_unknown_and_type_confused_attachments_are_rejected(self):
        for case in ("before-consent", "unknown", "file-as-bytes", "text-as-file"):
            with self.subTest(case=case):
                session = self.session(on_offer=lambda *_: True, on_text=lambda _: None)
                if case != "before-consent":
                    session._handle_introduction(self.offer(texts=((102, "note", 3),)))
                pt = self.transfer(999 if case == "unknown" else 102 if case == "text-as-file" else 101,
                                   b"abc", last=True)
                if case == "file-as-bytes":
                    pt.payload_header.type = off.PayloadTransferFrame.PayloadHeader.BYTES
                with self.assertRaises(receive.ReceiveError):
                    session._handle_payload_transfer(pt)
                self.assertEqual(self.ack_count(), 0)
                self.assertEqual(list(self.output.iterdir()), [])
            session.discard_incomplete()

    def test_same_sanitized_names_in_one_offer_do_not_clobber_each_other(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer(files=((101, "../a.txt", 3), (102, "a.txt", 3))))
        self.assertIsNone(session._handle_payload_transfer(self.transfer(101, b"one", last=True)))
        paths = session._handle_payload_transfer(self.transfer(102, b"two", last=True))
        self.assertEqual(len(set(paths)), 2)
        self.assertEqual({p.read_bytes() for p in paths}, {b"one", b"two"})
        self.assertEqual(set(self.output.iterdir()), set(paths))

    def test_payload_path_fields_cannot_override_approved_destination(self):
        session = self.session(on_offer=lambda *_: True)
        intro = self.offer(files=((101, r"..\..\approved.txt", 3),))
        intro.file_metadata[0].parent_folder = "../../ignored"
        session._handle_introduction(intro)
        pt = self.transfer(101, b"abc", last=True)
        pt.payload_header.file_name = "../../not-approved"
        pt.payload_header.parent_folder = str(self.root)
        result = session._handle_payload_transfer(pt)
        self.assertEqual(result, [self.output / "approved.txt"])
        self.assertEqual((self.output / "approved.txt").read_bytes(), b"abc")
        self.assertFalse((self.root / "not-approved").exists())

    def test_limits_allow_exact_boundary_offers(self):
        delivered = []
        with patch.multiple(receive, MAX_FILES=2, MAX_TEXTS=1, MAX_ATTACHMENTS=3,
                            MAX_FILE_SIZE=1, MAX_TOTAL_SIZE=3, MAX_TEXT_SIZE=1,
                            MAX_TOTAL_TEXT_SIZE=1, MAX_METADATA_STRING_BYTES=16):
            session = self.session(on_offer=lambda *_: True, on_text=delivered.append)
            session._handle_introduction(self.offer(files=((101, "a", 1), (102, "b", 1)),
                                                   texts=((103, "note", 1),)))
            self.assertIsNone(session._handle_payload_transfer(self.transfer(101, b"a", total=1, last=True)))
            self.assertIsNone(session._handle_payload_transfer(self.transfer(102, b"b", total=1, last=True)))
            result = session._handle_payload_transfer(self.transfer(
                103, b"c", total=1, kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))
        self.assertEqual(len(result), 2)
        self.assertEqual([text.body for text in delivered], ["c"])
        self.assertEqual(self.ack_count(), 3)

    def test_no_replace_failure_has_no_unsafe_rename_fallback(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer())
        with patch.object(receive.os, "link", side_effect=OSError("hard links unsupported")) as link:
            with patch.object(receive.os, "rename", side_effect=AssertionError("unsafe fallback")) as rename:
                with self.assertRaises(OSError):
                    session._handle_payload_transfer(self.transfer(101, b"abc", last=True))
        self.assertEqual(link.call_count, 1)
        self.assertEqual(rename.call_count, 0)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(self.ack_count(), 0)

    def test_destination_collisions_are_bounded_without_overwriting(self):
        for name in ("photo.txt", "photo (1).txt"):
            (self.output / name).write_bytes(b"keep")
        incoming = self.incoming()
        incoming.open()
        incoming.write_chunk(0, b"abc")
        with patch.object(receive, "MAX_DESTINATION_ATTEMPTS", 2):
            with self.assertRaises(receive.ReceiveError):
                incoming.finalize()
            with self.assertRaises(receive.ReceiveError):
                receive.unique_destination(self.output, "photo.txt")
        self.assertEqual({p.name: p.read_bytes() for p in self.output.iterdir()},
                         {"photo.txt": b"keep", "photo (1).txt": b"keep"})

    def test_user_cancel_cleans_full_unterminated_file_and_survives_send_failure(self):
        planted = self.output / "photo.txt.part"
        planted.write_bytes(b"unrelated")
        session = self.session(on_offer=lambda *_: True, on_text=lambda _: None)
        session._handle_introduction(self.offer(texts=((102, "note", 3),)))
        session._handle_payload_transfer(self.transfer(101, b"abc"))
        incoming = session.files_by_payload_id[101]
        fds = (incoming._dir_fd, incoming._stage_fd, incoming._fh.fileno())
        session._handle_payload_transfer(self.transfer(
            102, b"a", kind=off.PayloadTransferFrame.PayloadHeader.BYTES))
        with patch.object(session, "channel_send", side_effect=OSError("disconnected")):
            session.cancel()
            session.cancel()
        self.assertEqual(list(self.output.iterdir()), [planted])
        self.assertEqual(planted.read_bytes(), b"unrelated")
        self.assertEqual(session._bytes_reassembly, {})
        self.assertEqual(self.ack_count(), 0)
        for fd in fds:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_concurrent_finalization_uses_atomic_no_replace(self):
        first, second = self.incoming(), self.incoming()
        first.open()
        second.open()
        first.write_chunk(0, b"one")
        second.write_chunk(0, b"two")
        barrier = threading.Barrier(2)
        lock = threading.Lock()
        calls = []
        errors = []
        real_link = os.link
        def contested_link(source, destination, **kwargs):
            with lock:
                calls.append(destination)
                initial_attempt = len(calls) <= 2
            if initial_attempt:
                barrier.wait(5)
            return real_link(source, destination, **kwargs)
        def finish(incoming):
            try:
                incoming.finalize()
            except BaseException as error:
                errors.append(error)
        with patch.object(receive.os, "link", contested_link):
            workers = [threading.Thread(target=finish, args=(incoming,)) for incoming in (first, second)]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(10)
        self.assertTrue(all(not worker.is_alive() for worker in workers))
        self.assertEqual(errors, [])
        self.assertEqual(calls[:2], ["photo.txt", "photo.txt"])
        self.assertEqual(len(calls), 3, "one contender must hit a real name collision")
        self.assertNotEqual(first.dest_path, second.dest_path)
        self.assertEqual(first.dest_path.read_bytes(), b"one")
        self.assertEqual(second.dest_path.read_bytes(), b"two")
        self.assertEqual(set(self.output.iterdir()), {first.dest_path, second.dest_path})

    def test_cleanup_keeps_inode_pinned_until_owned_partial_is_unlinked(self):
        incoming = self.incoming()
        incoming.open()
        real_unlink = os.unlink
        witnesses = []
        def observed_unlink(path, **kwargs):
            if path == "payload":
                witnesses.append(incoming._fh is not None and not incoming._fh.closed)
            return real_unlink(path, **kwargs)
        with patch.object(receive.os, "unlink", observed_unlink):
            incoming.discard()
        self.assertEqual(witnesses, [True], "inode ownership must remain pinned during removal")
        self.assertEqual(list(self.output.iterdir()), [])

    def test_stage_directory_open_failure_removes_only_just_created_directory(self):
        incoming = self.incoming()
        real_open = os.open
        attempts = []
        def no_stage_fd(path, flags, *args, **kwargs):
            if isinstance(path, str) and path.startswith(".quickshare-"):
                attempts.append(path)
                raise OSError("synthetic descriptor exhaustion")
            return real_open(path, flags, *args, **kwargs)
        with patch.object(receive.os, "open", no_stage_fd):
            with self.assertRaises(OSError):
                incoming.open()
        self.assertEqual(len(attempts), 1)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_fdopen_failure_closes_unwrapped_payload_descriptor(self):
        incoming = self.incoming()
        descriptors = []
        def fail_wrap(fd, *args, **kwargs):
            descriptors.append(fd)
            raise OSError("synthetic file wrapping failure")
        with patch.object(receive.os, "fdopen", fail_wrap):
            with self.assertRaises(OSError):
                incoming.open()
        self.assertEqual(len(descriptors), 1)
        try:
            with self.assertRaises(OSError):
                os.fstat(descriptors[0])
            self.assertEqual(list(self.output.iterdir()), [])
        finally:
            try:
                os.close(descriptors[0])
            except OSError:
                pass

    def test_short_writes_are_retried_and_count_only_bytes_actually_written(self):
        incoming = self.incoming()
        incoming.open()
        writer = LimitedWriter(incoming._fh, 1)
        incoming._fh = cast(BinaryIO, writer)
        incoming.write_chunk(0, b"abc")
        self.assertEqual(writer.calls, 3)
        self.assertEqual(incoming.bytes_written, 3)
        incoming.finalize()
        self.assertEqual(incoming.dest_path.read_bytes(), b"abc")

    def test_zero_progress_write_does_not_claim_received_bytes(self):
        incoming = self.incoming()
        incoming.open()
        writer = LimitedWriter(incoming._fh, 0)
        incoming._fh = cast(BinaryIO, writer)
        with self.assertRaises(receive.ReceiveError):
            incoming.write_chunk(0, b"abc")
        self.assertEqual(writer.calls, 1)
        self.assertEqual(incoming.bytes_written, 0)
        self.assertEqual(incoming.partial_path.read_bytes(), b"")
        self.assertFalse(incoming.complete)
        incoming.discard()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_cancel_handoff_cannot_be_lost_at_receive_lock_exit(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer())
        real_lock = session._state_lock
        at_exit = threading.Event()
        release_exit = threading.Event()
        failed_acquire = threading.Event()
        errors = []
        class ExitGate:
            armed = True
            def __enter__(self):
                real_lock.acquire()
                return self
            def __exit__(self, *exception):
                try:
                    if self.armed:
                        self.armed = False
                        at_exit.set()
                        if not release_exit.wait(5):
                            raise RuntimeError("fixture release timed out")
                finally:
                    real_lock.release()
            def acquire(self, blocking=True):
                acquired = real_lock.acquire(blocking=blocking)
                if not blocking and not acquired:
                    failed_acquire.set()
                return acquired
            def release(self):
                real_lock.release()
        session._state_lock = ExitGate()
        def receive_chunk():
            try:
                session._handle_payload_transfer(self.transfer(101, b"a"))
            except BaseException as error:
                errors.append(error)
        worker = threading.Thread(target=receive_chunk)
        worker.start()
        try:
            self.assertTrue(at_exit.wait(5), "worker did not reach the lock-release boundary")
            self.assertEqual(session.files_by_payload_id[101].bytes_written, 1)
            session.cancel()
            self.assertTrue(failed_acquire.is_set(), "cancel did not contend on the actual receive lock")
            self.assertTrue(session.files_by_payload_id[101].partial_path.is_file())
        finally:
            release_exit.set()
            worker.join(5)
        self.assertFalse(worker.is_alive(), "cancel handoff deadlocked")
        self.assertTrue(all(isinstance(error, receive.ReceiveError) for error in errors))
        self.assertTrue(session._aborted, "cancellation was never drained after lock release")
        self.assertFalse(session._offer_accepted)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(session._bytes_reassembly, {})
        self.assertEqual(self.ack_count(), 0)

    def test_publication_path_move_at_link_reports_uncertain_publication(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer())
        moved = self.root / "moved-output"
        real_link = os.link
        links = []
        def move_at_link(source, destination, **kwargs):
            self.output.rename(moved)
            result = real_link(source, destination, **kwargs)
            links.append(destination)
            return result
        error = None
        with patch.object(receive.os, "link", move_at_link):
            try:
                session._handle_payload_transfer(self.transfer(101, b"abc", last=True))
            except receive.ReceiveError as caught:
                error = caught
        self.assertEqual(links, ["photo.txt"], "fixture did not publish into the moved directory")
        self.assertIsNotNone(error, "receiver returned a nonexistent path after directory movement")
        self.assertIs(getattr(error, "published", None), True)
        self.assertTrue(session.files_by_payload_id[101].finalized)
        self.assertEqual({p.name for p in moved.iterdir()}, {"photo.txt"})
        self.assertEqual((moved / "photo.txt").read_bytes(), b"abc")
        self.assertEqual(self.ack_count(), 0)
        self.assertFalse(self.output.exists())

    def test_publication_path_move_never_attempts_publication_unlink(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer())
        moved = self.root / "moved-output"
        real_link, real_unlink = os.link, os.unlink
        links, rollbacks = [], []
        def move_at_link(source, destination, **kwargs):
            self.output.rename(moved)
            result = real_link(source, destination, **kwargs)
            links.append(destination)
            return result
        def refuse_final_unlink(path, **kwargs):
            if path == "photo.txt":
                rollbacks.append(path)
                raise PermissionError("synthetic publication rollback failure")
            return real_unlink(path, **kwargs)
        error = None
        with patch.object(receive.os, "link", move_at_link), patch.object(receive.os, "unlink", refuse_final_unlink):
            try:
                session._handle_payload_transfer(self.transfer(101, b"abc", last=True))
            except receive.ReceiveError as caught:
                error = caught
        self.assertEqual(links, ["photo.txt"])
        self.assertIsNotNone(error, "publication-path failure was reported as successful completion")
        self.assertEqual(rollbacks, [], "receiver must not attempt a public-name rollback")
        self.assertIs(getattr(error, "published", None), True)
        self.assertTrue(session.files_by_payload_id[101].finalized)
        self.assertEqual({p.name for p in moved.iterdir()}, {"photo.txt"})
        self.assertEqual((moved / "photo.txt").read_bytes(), b"abc")
        self.assertEqual(self.ack_count(), 0)

    def test_publication_path_rollback_never_deletes_a_foreign_replacement(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer())
        moved = self.root / "moved-output"
        real_link = os.link
        links = []
        def move_and_replace(source, destination, **kwargs):
            result = real_link(source, destination, **kwargs)
            self.output.rename(moved)
            (moved / destination).rename(moved / "retained-publication")
            (moved / destination).write_bytes(b"foreign replacement")
            links.append(destination)
            return result
        error = None
        with patch.object(receive.os, "link", move_and_replace):
            try:
                session._handle_payload_transfer(self.transfer(101, b"abc", last=True))
            except receive.ReceiveError as caught:
                error = caught
        self.assertEqual(links, ["photo.txt"])
        self.assertIsNotNone(error, "moved publication incorrectly returned a valid path")
        self.assertIs(getattr(error, "published", None), True)
        self.assertTrue(session.files_by_payload_id[101].finalized)
        self.assertEqual((moved / "photo.txt").read_bytes(), b"foreign replacement")
        self.assertEqual((moved / "retained-publication").read_bytes(), b"abc")
        self.assertEqual({p.name for p in moved.iterdir()}, {"photo.txt", "retained-publication"})
        self.assertEqual(self.ack_count(), 0)

    def test_publication_path_missing_stage_does_not_prove_rollback(self):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer())
        moved = self.root / "moved-output"
        real_link = os.link
        links = []
        def leave_only_public_link(source, destination, **kwargs):
            result = real_link(source, destination, **kwargs)
            self.output.rename(moved)
            (moved / destination).rename(moved / "retained-publication")
            os.unlink(source, dir_fd=kwargs["src_dir_fd"])
            (moved / destination).write_bytes(b"foreign replacement")
            links.append(destination)
            return result
        error = None
        with patch.object(receive.os, "link", leave_only_public_link):
            try:
                session._handle_payload_transfer(self.transfer(101, b"abc", last=True))
            except receive.ReceiveError as caught:
                error = caught
        self.assertEqual(links, ["photo.txt"])
        self.assertIsNotNone(error)
        self.assertIs(getattr(error, "published", None), True,
                      "a single remaining link need not be the private staging link")
        self.assertTrue(session.files_by_payload_id[101].finalized)
        self.assertEqual((moved / "retained-publication").read_bytes(), b"abc")
        self.assertEqual((moved / "photo.txt").read_bytes(), b"foreign replacement")
        self.assertEqual(self.ack_count(), 0)

    def test_frame_budget_covers_advertised_maximum_at_64kib_chunks(self):
        quantum = 64 * 1024
        setup = len(receive.build_paired_key_encryption_frame()) + len(receive.build_paired_key_result_frame())
        setup += len(receive.wrap_offline_bytes_payload(wire.Frame(
            version=wire.Frame.V1, v1=wire.V1Frame(
                type=wire.V1Frame.INTRODUCTION,
                introduction=self.offer(files=((101, "max-file", receive.MAX_FILE_SIZE),)),
            )).SerializeToString()))
        file_frames = (receive.MAX_FILE_SIZE + quantum - 1) // quantum + 1
        self.assertLessEqual(setup + file_frames, receive.MAX_PAYLOAD_FRAMES,
                             "an advertised maximum-size file cannot finish with normal 64KiB chunks and LAST")
        self.assertLessEqual(setup + file_frames, receive.MAX_SESSION_FRAMES)
        total_frames = (receive.MAX_TOTAL_SIZE + quantum - 1) // quantum + 2 * receive.MAX_ATTACHMENTS
        self.assertLessEqual(setup + total_frames, receive.MAX_PAYLOAD_FRAMES,
                             "aggregate advertised quota lacks rounding/terminator headroom")

    def test_frame_budget_impossible_introduction_is_rejected_before_prompt(self):
        payload = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
            type=wire.V1Frame.INTRODUCTION,
            introduction=self.offer(files=((101, "cannot-fit", 64 * 1024),)),
        )).SerializeToString()
        for limit in ("MAX_PAYLOAD_FRAMES", "MAX_SESSION_FRAMES"):
            with self.subTest(limit=limit):
                prompts = []
                session = self.session(on_offer=lambda *args: prompts.append(args) or True)
                error = None
                with patch.object(receive, limit, 2):
                    try:
                        for frame in receive.wrap_offline_bytes_payload(payload):
                            session.handle_encrypted_frame(frame)
                    except receive.ReceiveError as caught:
                        error = caught
                self.assertEqual(session._payload_frames, 2, "fixture did not finish the introduction")
                self.assertEqual(session._session_frames, 2)
                self.assertIsNotNone(error, "receiver approved content after all frame budget was consumed")
                self.assertEqual(prompts, [])
                self.assertEqual(list(self.output.iterdir()), [])
                self.assertFalse(session._offer_accepted)
            session.discard_incomplete()

    def test_frame_budget_boundary_completes_real_64kib_chunks_and_last(self):
        quantum = 64 * 1024
        size = 4 * quantum
        prompts = []
        session = self.session(on_offer=lambda *args: prompts.append(args) or True)
        intro = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
            type=wire.V1Frame.INTRODUCTION,
            introduction=self.offer(files=((101, "real-chunks", size),)),
        )).SerializeToString()
        with patch.multiple(receive, MAX_PAYLOAD_FRAMES=8, MAX_SESSION_FRAMES=8, FRAME_CONTROL_RESERVE=1):
            for frame in receive.wrap_offline_bytes_payload(intro):
                self.assertIsNone(session.handle_encrypted_frame(frame))
            self.assertEqual(len(prompts), 1)
            for index in range(4):
                self.assertIsNone(session.handle_encrypted_frame(self.offline(self.transfer(
                    101, b"x" * quantum, offset=index * quantum, total=size))))
            self.assertEqual(self.ack_count(), 0)
            self.assertFalse(session.files_by_payload_id[101].finalized)
            paths = session.handle_encrypted_frame(self.offline(self.transfer(
                101, offset=size, total=size, last=True)))
        self.assertEqual(paths, [self.output / "real-chunks"])
        self.assertEqual(session._payload_frames, 7)
        self.assertEqual(session._session_frames, 7)
        self.assertTrue(paths[0].read_bytes() == b"x" * size, "real chunk content did not match")
        self.assertEqual(self.ack_count(), 1)

    def test_paired_key_result_failure_aborts_before_any_offer_prompt(self):
        for status in (wire.PairedKeyResultFrame.FAIL, wire.PairedKeyResultFrame.UNKNOWN, None):
            with self.subTest(status=status):
                prompts = []
                session = self.session(on_offer=lambda *_: prompts.append(True) or True)
                result = wire.PairedKeyResultFrame()
                if status is not None:
                    result.status = status
                payload = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
                    type=wire.V1Frame.PAIRED_KEY_RESULT, paired_key_result=result,
                )).SerializeToString()
                frames = receive.wrap_offline_bytes_payload(payload)
                paired_id = off.OfflineFrame.FromString(frames[0]).v1.payload_transfer.payload_header.id
                failure = None
                try:
                    for frame in frames:
                        session.handle_encrypted_frame(frame)
                except receive.ReceiveError as caught:
                    failure = caught
                self.assertEqual(session._payload_frames, 2, "paired-key result was not fully consumed")
                self.assertIn(paired_id, session._bytes_payload_ids)
                intro = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
                    type=wire.V1Frame.INTRODUCTION, introduction=self.offer(),
                )).SerializeToString()
                late_error = None
                try:
                    for frame in receive.wrap_offline_bytes_payload(intro):
                        session.handle_encrypted_frame(frame)
                except receive.ReceiveError as caught:
                    late_error = caught
                self.assertEqual(prompts, [], "a failed/indeterminate paired-key result still allowed consent prompting")
                self.assertIsNotNone(failure)
                self.assertIsNotNone(late_error)
                self.assertTrue(session._aborted)
                self.assertFalse(session._offer_accepted)
                self.assertEqual(session._bytes_reassembly, {})
                self.assertEqual(list(self.output.iterdir()), [])
                self.assertEqual(self.ack_count(), 0)
            session.discard_incomplete()

    def test_paired_key_result_success_or_unable_still_requires_fresh_consent(self):
        for status in (wire.PairedKeyResultFrame.SUCCESS, wire.PairedKeyResultFrame.UNABLE):
            for decision in (False, True):
                with self.subTest(status=status, decision=decision):
                    prompts = []
                    session = self.session(on_offer=lambda *_: prompts.append(True) or decision,
                                           auto_accept=True)
                    payload = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
                        type=wire.V1Frame.PAIRED_KEY_RESULT,
                        paired_key_result=wire.PairedKeyResultFrame(status=status),
                    )).SerializeToString()
                    for frame in receive.wrap_offline_bytes_payload(payload):
                        self.assertIsNone(session.handle_encrypted_frame(frame))
                    self.assertEqual(prompts, [])
                    self.assertFalse(session._offer_accepted)
                    self.assertEqual(list(self.output.iterdir()), [])
                    intro = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
                        type=wire.V1Frame.INTRODUCTION, introduction=self.offer(),
                    )).SerializeToString()
                    for frame in receive.wrap_offline_bytes_payload(intro):
                        self.assertIsNone(session.handle_encrypted_frame(frame))
                    self.assertEqual(prompts, [True])
                    self.assertIs(session._offer_accepted, decision)
                    if decision:
                        before = self.ack_count()
                        paths = session.handle_encrypted_frame(self.offline(self.transfer(101, b"abc", last=True)))
                        self.assertEqual(paths, [self.output / "photo.txt"])
                        self.assertEqual(paths[0].read_bytes(), b"abc")
                        self.assertEqual(self.ack_count(), before + 1)
                        paths[0].unlink()
                    else:
                        self.assertTrue(session._aborted)
                        self.assertEqual(list(self.output.iterdir()), [])
                session.discard_incomplete()

    def test_admission_rejects_text_when_no_bytes_payload_ids_remain(self):
        prompts = []
        session = self.session(on_offer=lambda *_: prompts.append(True) or True,
                               on_text=lambda _: None)
        result = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
            type=wire.V1Frame.PAIRED_KEY_RESULT,
            paired_key_result=wire.PairedKeyResultFrame(status=wire.PairedKeyResultFrame.UNABLE),
        )).SerializeToString()
        intro = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
            type=wire.V1Frame.INTRODUCTION,
            introduction=self.offer(files=(), texts=((101, "cannot-fit", 3),)),
        )).SerializeToString()
        error = None
        with patch.object(receive, "MAX_BYTES_PAYLOADS", 3):
            for payload_id in (201, 202):
                session.handle_encrypted_frame(self.offline(self.transfer(
                    payload_id, result, total=len(result), kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True)))
            try:
                session.handle_encrypted_frame(self.offline(self.transfer(
                    203, intro, total=len(intro), kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True)))
            except receive.ReceiveError as caught:
                error = caught
        self.assertEqual(session._bytes_payload_ids, {201, 202, 203})
        self.assertEqual(prompts, [], "impossible text payload-ID admission still prompted")
        self.assertIsNotNone(error)
        self.assertFalse(session._offer_accepted)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_text_persistence_success_precedes_received_and_ack(self):
        plaintext = "héllo\n\t<plain text> https://example.invalid/note"
        payload = plaintext.encode("utf-8")
        saved = self.root / "saved-note.txt"
        entered, release = threading.Event(), threading.Event()
        observed, results, errors = [], [], []
        def persist(incoming):
            observed.append((incoming.body, incoming.received, self.ack_count()))
            entered.set()
            if not release.wait(5):
                raise RuntimeError("fixture release timed out")
            saved.write_text(incoming.body, encoding="utf-8")
        session = self.session(on_offer=lambda *_: True, on_text=persist)
        session._handle_introduction(self.offer(files=(), texts=((102, "note", len(payload)),)))
        incoming = session.texts_by_payload_id[102]
        def deliver():
            try:
                results.append(session.handle_encrypted_frame(self.offline(self.transfer(
                    102, payload, total=len(payload), kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))))
            except BaseException as error:
                errors.append(error)
        worker = threading.Thread(target=deliver)
        worker.start()
        try:
            self.assertTrue(entered.wait(5), "persistence callback was not reached")
            self.assertEqual(observed[0][0], plaintext)
            self.assertFalse(saved.exists(), "fixture saved before its persistence boundary")
            self.assertFalse(incoming.received, "text was marked received before persistence returned")
            self.assertEqual(self.ack_count(), 0, "text receipt preceded persistence")
            self.assertIsNone(session._completion_result())
        finally:
            release.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(observed, [(plaintext, False, 0)])
        self.assertEqual(saved.read_text(encoding="utf-8"), plaintext)
        self.assertTrue(incoming.received)
        self.assertEqual(self.ack_count(), 1)
        self.assertEqual(results, [[]])

    def test_text_persistence_failure_propagates_without_ack(self):
        plaintext = "plain text that cannot be saved"
        payload = plaintext.encode("utf-8")
        observed = []
        def cannot_persist(incoming):
            observed.append(incoming.body)
            (self.root / "missing-parent" / "note.txt").write_text(incoming.body, encoding="utf-8")
        session = self.session(on_offer=lambda *_: True, on_text=cannot_persist)
        session._handle_introduction(self.offer(texts=((102, "note", len(payload)),)))
        incoming = session.texts_by_payload_id[102]
        with self.assertRaises(FileNotFoundError):
            session.handle_encrypted_frame(self.offline(self.transfer(
                102, payload, total=len(payload), kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True)))
        self.assertEqual(observed, [plaintext])
        self.assertFalse(incoming.received, "failed persistence was marked received")
        self.assertEqual(self.ack_count(), 0, "failed persistence sent a success receipt")
        self.assertIsNone(session._completion_result())
        self.assertTrue(session._aborted)
        self.assertEqual(session._bytes_reassembly, {})
        self.assertEqual(list(self.output.iterdir()), [])

    def test_text_persistence_cross_thread_cancel_prevents_ack(self):
        plaintext = "saved locally, but canceled before callback return"
        payload = plaintext.encode("utf-8")
        saved = self.root / "saved-before-cancel.txt"
        entered, release = threading.Event(), threading.Event()
        results, errors = [], []
        def persist_then_wait(incoming):
            saved.write_text(incoming.body, encoding="utf-8")
            entered.set()
            if not release.wait(5):
                raise RuntimeError("fixture release timed out")
        session = self.session(on_offer=lambda *_: True, on_text=persist_then_wait)
        session._handle_introduction(self.offer(files=(), texts=((102, "note", len(payload)),)))
        incoming = session.texts_by_payload_id[102]
        def deliver():
            try:
                results.append(session.handle_encrypted_frame(self.offline(self.transfer(
                    102, payload, total=len(payload), kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True))))
            except BaseException as error:
                errors.append(error)
        worker = threading.Thread(target=deliver)
        worker.start()
        try:
            self.assertTrue(entered.wait(5), "persistence callback was not parked")
            self.assertEqual(saved.read_text(encoding="utf-8"), plaintext)
            session.cancel()
            self.assertTrue(session._cancel_requested.is_set())
        finally:
            release.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(results, [])
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], receive.ReceiveError)
        self.assertFalse(incoming.received, "canceled callback return committed text receipt state")
        self.assertEqual(self.ack_count(), 0)
        self.assertIsNone(session._completion_result())
        self.assertTrue(session._aborted)
        self.assertEqual(saved.read_text(encoding="utf-8"), plaintext)

    def test_text_persistence_self_cancel_prevents_ack(self):
        observed = []
        session = self.session(on_offer=lambda *_: True)
        def cancel_at_return(incoming):
            observed.append(incoming.body)
            session.cancel()
        session.on_text = cancel_at_return
        session._handle_introduction(self.offer(files=(), texts=((102, "note", 3),)))
        with self.assertRaises(receive.ReceiveError):
            session.handle_encrypted_frame(self.offline(self.transfer(
                102, b"abc", kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True)))
        self.assertEqual(observed, ["abc"])
        self.assertFalse(session.texts_by_payload_id[102].received)
        self.assertEqual(self.ack_count(), 0)
        self.assertIsNone(session._completion_result())
        self.assertTrue(session._aborted)

    def _post_link_cancel_fixture(self, *, forbid_public_unlink):
        session = self.session(on_offer=lambda *_: True)
        session._handle_introduction(self.offer())
        incoming = session.files_by_payload_id[101]
        entered, release = threading.Event(), threading.Event()
        checks, linked, rollbacks, verified, results, errors = [], [], [], [], [], []
        real_link, real_unlink = os.link, os.unlink
        real_check = session._check_active
        real_verify = incoming._verify_published_path
        def observe_check():
            checks.append(session._cancel_requested.is_set())
            real_check()
        def parked_link(source, destination, **kwargs):
            entered.set()
            if not release.wait(5):
                raise RuntimeError("fixture release timed out")
            result = real_link(source, destination, **kwargs)
            linked.append(receive._identity(os.stat(
                destination, dir_fd=kwargs["dst_dir_fd"], follow_symlinks=False)))
            return result
        def observe_unlink(path, **kwargs):
            if path == "photo.txt":
                rollbacks.append(path)
                if forbid_public_unlink:
                    raise PermissionError("public-name unlink is forbidden")
            return real_unlink(path, **kwargs)
        def observe_verify(name):
            verified.append(name)
            return real_verify(name)
        def deliver():
            try:
                results.append(session.handle_encrypted_frame(self.offline(self.transfer(101, b"abc", last=True))))
            except BaseException as error:
                errors.append(error)
        with patch.object(session, "_check_active", observe_check), \
                patch.object(receive.os, "link", parked_link), \
                patch.object(receive.os, "unlink", observe_unlink), \
                patch.object(incoming, "_verify_published_path", observe_verify):
            worker = threading.Thread(target=deliver)
            worker.start()
            try:
                self.assertTrue(entered.wait(5), "worker never reached the post-gate link boundary")
                self.assertTrue(checks)
                self.assertIs(checks[-1], False, "pre-publication gate did not run while active")
                self.assertEqual(incoming.partial_path.read_bytes(), b"abc")
                self.assertFalse(incoming.dest_path.exists())
                session.cancel()
                self.assertTrue(session._cancel_requested.is_set())
            finally:
                release.set()
                worker.join(5)
        self.assertFalse(worker.is_alive(), "post-link cancellation deadlocked")
        self.assertEqual(linked, [incoming._file_identity], "fixture never linked the owned inode after cancel")
        self.assertEqual(results, [])
        self.assertEqual(len(errors), 1)
        self.assertIsNone(incoming._fh)
        self.assertEqual((incoming._dir_fd, incoming._stage_fd), (-1, -1))
        return session, incoming, errors[0], checks, rollbacks, verified

    def test_post_link_cancel_retains_uncertain_publication_without_ack(self):
        session, incoming, error, checks, rollbacks, verified = self._post_link_cancel_fixture(forbid_public_unlink=False)
        self.assertEqual(self.ack_count(), 0, "cancel between the active check and link still received an ACK")
        self.assertIsInstance(error, receive.PublicationError)
        self.assertIs(error.published, True)
        self.assertIn(True, checks, "no post-link active check observed cancellation")
        self.assertEqual(rollbacks, [], "even a currently owned public name must not be unlinked")
        self.assertEqual(verified, [], "path verification ran before the post-link cancellation gate")
        self.assertTrue(incoming.finalized)
        self.assertEqual(list(self.output.iterdir()), [incoming.dest_path])
        self.assertEqual(incoming.dest_path.read_bytes(), b"abc")
        self.assertTrue(session._aborted)
        self.assertIsNone(session._completion_result())

    def test_post_link_cancel_never_attempts_publication_unlink(self):
        session, incoming, error, checks, rollbacks, verified = self._post_link_cancel_fixture(forbid_public_unlink=True)
        self.assertEqual(self.ack_count(), 0, "unconfirmed canceled publication still received an ACK")
        self.assertIsInstance(error, receive.PublicationError)
        self.assertIs(error.published, True)
        self.assertIn(True, checks)
        self.assertEqual(rollbacks, [])
        self.assertEqual(verified, [])
        self.assertTrue(incoming.finalized)
        self.assertEqual(list(self.output.iterdir()), [incoming.dest_path])
        self.assertEqual(incoming.dest_path.read_bytes(), b"abc")
        self.assertTrue(session._aborted)
        self.assertIsNone(session._completion_result())

    def test_post_link_gate_custom_exception_reports_uncertain_publication(self):
        incoming = self.incoming()
        incoming.open()
        incoming.write_chunk(0, b"abc")
        observations = []
        class CustomStop(Exception):
            pass
        def gate():
            observations.append(incoming.dest_path.exists())
            if len(observations) == 2:
                raise CustomStop("synthetic adapter cancellation")
        error = None
        try:
            incoming.finalize(gate)
        except Exception as caught:
            error = caught
        self.assertEqual(observations, [False, True], "gate was not repeated immediately after publication")
        self.assertIsInstance(error, receive.PublicationError)
        self.assertIs(getattr(error, "published", None), True)
        self.assertTrue(incoming.finalized)
        self.assertEqual(list(self.output.iterdir()), [incoming.dest_path])
        self.assertEqual(incoming.dest_path.read_bytes(), b"abc")
        self.assertIsNone(incoming._fh)
        self.assertEqual((incoming._dir_fd, incoming._stage_fd), (-1, -1))

    def test_publication_stat_unlink_replacement_survives_failure_cleanup(self):
        """Race a real writer against the old public stat-to-unlink boundary.

        Once public rollback is removed, inject at the private cleanup stat
        instead: the replacement must still be installed before cleanup ends,
        not after finalize returns, so a zero public-unlink count is not vacuous.
        """
        incoming = self.incoming()
        incoming.open()
        incoming.write_chunk(0, b"abc")
        retained = self.root / "retained-publication"
        foreign = b"unrelated local writer content"
        armed, read_ready, replaced, stop_writer = (threading.Event() for _ in range(4))
        snapshots, replacements, writer_errors, public_unlinks, private_unlinks, gates = [], [], [], [], [], []
        real_stat, real_unlink = os.stat, os.unlink
        def gate():
            gates.append(incoming.finalized)
            if incoming.finalized:
                armed.set()
                raise receive.ReceiveError("synthetic post-link failure")
        def race_stat(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            public_read = path == incoming.dest_path.name and kwargs.get("dir_fd") == incoming._dir_fd
            private_read = path == "payload" and kwargs.get("dir_fd") == incoming._stage_fd
            if armed.is_set() and not snapshots and (public_read or private_read):
                snapshots.append((path, receive._identity(info)))
                read_ready.set()
                if not replaced.wait(5):
                    raise RuntimeError("fixture writer timed out")
            return info
        def writer():
            try:
                if not read_ready.wait(5):
                    raise RuntimeError("fixture stat boundary timed out")
                if stop_writer.is_set():
                    return
                incoming.dest_path.rename(retained)
                incoming.dest_path.write_bytes(foreign)
                replacements.append(True)
            except BaseException as error:
                writer_errors.append(error)
            finally:
                replaced.set()
        def observe_unlink(path, **kwargs):
            if path == incoming.dest_path.name and kwargs.get("dir_fd") == incoming._dir_fd:
                public_unlinks.append(path)
            if path == "payload" and kwargs.get("dir_fd") == incoming._stage_fd:
                private_unlinks.append(path)
            return real_unlink(path, **kwargs)
        error = None
        attacker = threading.Thread(target=writer)
        with patch.object(receive.os, "stat", race_stat), patch.object(receive.os, "unlink", observe_unlink):
            attacker.start()
            try:
                incoming.finalize(gate)
            except receive.PublicationError as caught:
                error = caught
            finally:
                stop_writer.set()
                read_ready.set()
                attacker.join(5)
        self.assertFalse(attacker.is_alive())
        self.assertEqual(writer_errors, [])
        self.assertEqual(gates, [False, True])
        self.assertEqual(len(snapshots), 1, "owned inode was not sampled at the cleanup boundary")
        self.assertEqual(snapshots[0][1], incoming._file_identity)
        self.assertEqual(replacements, [True], "foreign entry was not installed while cleanup was held")
        self.assertEqual(retained.read_bytes(), b"abc")
        self.assertTrue(incoming.dest_path.is_file(), "failure cleanup deleted the foreign publication replacement")
        self.assertEqual(incoming.dest_path.read_bytes(), foreign)
        self.assertEqual(public_unlinks, [], "receiver attempted a non-atomic public-name deletion")
        self.assertEqual(private_unlinks, ["payload"])
        self.assertIsInstance(error, receive.PublicationError)
        self.assertIs(getattr(error, "published", None), True)
        self.assertTrue(incoming.finalized)
        self.assertEqual(list(self.output.iterdir()), [incoming.dest_path])
        self.assertIsNone(incoming._fh)
        self.assertEqual((incoming._dir_fd, incoming._stage_fd), (-1, -1))

    def test_text_offer_without_delivery_is_rejected_before_consent(self):
        cases = (("text-only", (), 3), ("mixed", ((101, "file", 3),), 3), ("empty", (), 0))
        for label, files, size in cases:
            with self.subTest(case=label):
                prompts = []
                session = self.session(on_offer=lambda *_: prompts.append(True) or True, on_text=None)
                intro = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
                    type=wire.V1Frame.INTRODUCTION,
                    introduction=self.offer(files=files, texts=((102, "undeliverable", size),)),
                )).SerializeToString()
                error = None
                try:
                    for frame in receive.wrap_offline_bytes_payload(intro):
                        session.handle_encrypted_frame(frame)
                except receive.ReceiveError as caught:
                    error = caught
                self.assertEqual(session._payload_frames, 2, "introduction did not reach the consent boundary")
                self.assertEqual(prompts, [], "text without a delivery callback still prompted for consent")
                self.assertIsNotNone(error)
                self.assertFalse(session._offer_accepted)
                self.assertTrue(session._aborted)
                self.assertEqual(session.files_by_payload_id, {})
                self.assertEqual(session.texts_by_payload_id, {})
                with self.assertRaises(receive.ReceiveError):
                    session.handle_encrypted_frame(self.offline(self.transfer(
                        102, b"abc" if size else b"", total=size,
                        kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True)))
                self.assertEqual(self.ack_count(), 0)
                self.assertIsNone(session._completion_result())
                self.assertEqual(list(self.output.iterdir()), [])
            session.discard_incomplete()

    def test_text_delivery_removed_after_approval_never_receives_ack(self):
        delivered = []
        session = self.session(on_offer=lambda *_: True, on_text=delivered.append)
        session._handle_introduction(self.offer(files=(), texts=((102, "note", 3),)))
        self.assertTrue(session._offer_accepted)
        incoming = session.texts_by_payload_id[102]
        session.on_text = None
        with self.assertRaises(receive.ReceiveError):
            session.handle_encrypted_frame(self.offline(self.transfer(
                102, b"abc", kind=off.PayloadTransferFrame.PayloadHeader.BYTES, last=True)))
        self.assertEqual(delivered, [])
        self.assertFalse(incoming.received)
        self.assertEqual(self.ack_count(), 0)
        self.assertIsNone(session._completion_result())
        self.assertTrue(session._aborted)


if __name__ == "__main__":
    unittest.main()
