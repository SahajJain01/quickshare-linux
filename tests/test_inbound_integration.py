"""Generated controls, private fixtures and loopback only; no existing tests edited.

Run: PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests .venv/bin/python -m unittest test_inbound_integration -v
Also run with PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION=python, and the full suite:
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests .venv/bin/python -m unittest discover -s tests -q

Observed author RED/GREEN slices: missing Receiver policy injection; missing
desktop/shared pending-control integration; offered payload cancellation
misclassified as failure; incomplete-control handoff expiry lost timeout state;
final consent check timeout lost timeout state before writer creation. Later
coverage characterizes successful integration and held actual-I/O/thread-exit
boundaries; those already-passing assertions are not claimed as pre-fix REDs.

First attachment metadata ID zero works; duplicate zero IDs in one cohort stay
rejected by the immutable policy. This suite does not claim Android numeric
progress compatibility beyond the policy's assumed finite [0, 1] interval.
"""

import inspect
import socket
import threading
import time
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from quickshare import framing, mdns, receive, send
from qsdesktop.interface import Offer, Transfer
from qsdesktop.interface import Devices
from qsdesktop import backend as desktop
import test_backend_receive as receiver_fixtures
from test_backend import Events
from quickshare.inbound_control import Action, InboundControl, Phase
from quickshare.proto import offline_wire_formats_pb2 as off
from quickshare.proto import wire_format_pb2 as wire


class RecordingPolicy(InboundControl):
    def __init__(self):
        super().__init__()
        self.reservations = []
        self.observations = []
        self.approvals = []

    def reserve_control_payload(self, payload_id):
        self.reservations.append(payload_id)
        return super().reserve_control_payload(payload_id)

    def observe(self, raw, payload_id):
        observed = super().observe(raw, payload_id)
        self.observations.append((payload_id, observed.action))
        return observed

    def grant_local_consent(self, approved):
        self.approvals.append(approved)
        return super().grant_local_consent(approved)


class PlainChannel:
    """Only receiver unit tests; the backend tests use actual SecureChannel."""
    def encrypt(self, value):
        return value

    def decrypt(self, value):
        return value


class AdmissionLock:
    """Witness a failed acquire on the actual admission lock, not a sleep."""
    def __init__(self):
        self.raw = threading.RLock()
        self.contended = threading.Event()

    def acquire(self, blocking=True, timeout=-1):
        if self.raw.acquire(blocking=False):
            return True
        self.contended.set()
        return self.raw.acquire(timeout=timeout) if blocking else False

    def release(self):
        self.raw.release()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *_):
        self.release()


def sharing(kind, name=None, body=None):
    value = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(type=kind))
    if name is not None:
        getattr(value.v1, name).CopyFrom(body)
    return value.SerializeToString()


def encryption():
    return sharing(wire.V1Frame.PAIRED_KEY_ENCRYPTION, "paired_key_encryption",
        wire.PairedKeyEncryptionFrame(signed_data=b"generated", secret_id_hash=b"123456"))


def paired_result():
    return sharing(wire.V1Frame.PAIRED_KEY_RESULT, "paired_key_result",
        wire.PairedKeyResultFrame(status=wire.PairedKeyResultFrame.UNABLE))


def offer(payload_id=100):
    return sharing(wire.V1Frame.INTRODUCTION, "introduction", wire.IntroductionFrame(
        file_metadata=[wire.FileMetadata(payload_id=payload_id, size=7, name="generated.txt", id=0)]))


def text_offer(size=7):
    return sharing(wire.V1Frame.INTRODUCTION, "introduction", wire.IntroductionFrame(
        text_metadata=[wire.TextMetadata(payload_id=100, size=size, id=0, type=wire.TextMetadata.TEXT)]))


def readiness():
    return sharing(wire.V1Frame.RESPONSE, "connection_response",
        wire.ConnectionResponseFrame(status=wire.ConnectionResponseFrame.ACCEPT))


def progress(**kwargs):
    return sharing(wire.V1Frame.PROGRESS_UPDATE, "progress_update", wire.ProgressUpdateFrame(**kwargs))


def packet(payload_id, body=b"", *, offset=0, total=None, last=False, kind=off.PayloadTransferFrame.PayloadHeader.BYTES):
    return off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
        type=off.V1Frame.PAYLOAD_TRANSFER, payload_transfer=off.PayloadTransferFrame(
            packet_type=off.PayloadTransferFrame.DATA,
            payload_header=off.PayloadTransferFrame.PayloadHeader(id=payload_id, type=kind,
                total_size=len(body) if total is None else total),
            payload_chunk=off.PayloadTransferFrame.PayloadChunk(offset=offset, body=body,
                flags=off.PayloadTransferFrame.PayloadChunk.LAST_CHUNK if last else 0)))).SerializeToString()


class ReceiverIntegrationTests(unittest.TestCase):
    def session(self, **kwargs):
        self.assertIn("control_policy", inspect.signature(receive.ReceiveSession).parameters,
            "ReceiveSession lacks explicit per-session policy injection")
        temp = tempfile.TemporaryDirectory(prefix="qs-inbound-integration-")
        self.addCleanup(temp.cleanup)
        output = Path(temp.name) / "received"
        output.mkdir(mode=0o700)
        policy = RecordingPolicy()
        sent = []
        session = receive.ReceiveSession(channel=PlainChannel(), output_dir=output, pin="1234",
            control_policy=policy, channel_send=sent.append, **kwargs)
        self.addCleanup(session.cancel)
        return session, policy, output, sent

    def control(self, session, raw, payload_id):
        session.handle_encrypted_frame(packet(payload_id, raw, total=len(raw)))
        return session.handle_encrypted_frame(packet(payload_id, offset=len(raw), total=len(raw), last=True))

    def test_policy_reserves_first_chunk_and_observes_once_before_explicit_approval(self):
        shown = []
        def approve(files, pin, texts):
            shown.append(pin)
            self.assertEqual(policy.phase, Phase.AWAITING_CONSENT)
            self.assertFalse(policy.attachment_content_allowed())
            return True
        session, policy, output, sent = self.session(on_offer=approve)
        raw = encryption()
        session.handle_encrypted_frame(packet(1, raw, total=len(raw)))
        self.assertEqual(policy.pending_control_payload_ids, frozenset({1}))
        self.assertEqual(policy.observations, [])
        session.handle_encrypted_frame(packet(1, offset=len(raw), total=len(raw), last=True))
        self.control(session, paired_result(), 2)
        self.control(session, offer(), 3)
        self.assertEqual(shown, ["1234"])
        self.assertEqual(policy.reservations, [1, 2, 3])
        self.assertEqual(policy.observations, [(1, Action.ENCRYPTION), (2, Action.RESULT), (3, Action.INTRODUCTION)])
        self.assertEqual(policy.approvals, [True])
        self.assertTrue(policy.attachment_content_allowed())
        completed = session.handle_encrypted_frame(packet(100, b"fixture", last=True,
            kind=off.PayloadTransferFrame.PayloadHeader.FILE))
        self.assertEqual([path.read_bytes() for path in completed], [b"fixture"])
        self.assertEqual(policy.reservations, [1, 2, 3])


    def test_consent_deadline_is_rechecked_before_policy_grant_or_writer_creation(self):
        def expired():
            raise TimeoutError("fixture deadline expired")
        session, policy, output, sent = self.session(on_offer=lambda *_: True, check_consent=expired)
        self.control(session, encryption(), 1)
        self.control(session, paired_result(), 2)
        with self.assertRaises(TimeoutError):
            self.control(session, offer(), 3)
        self.assertEqual(policy.phase, Phase.TIMED_OUT)
        self.assertEqual(policy.approvals, [])
        self.assertEqual(list(output.iterdir()), [])

    def test_only_literal_local_true_may_authorize_policy_and_create_writers(self):
        for answer in (False, 1, "yes", None):
            with self.subTest(answer=answer):
                session, policy, output, sent = self.session(on_offer=lambda *_: answer, auto_accept=True)
                self.control(session, encryption(), 1)
                self.control(session, paired_result(), 2)
                self.control(session, offer(), 3)
                self.assertEqual(policy.approvals, [False])
                self.assertEqual(policy.phase, Phase.REJECTED)
                self.assertEqual(list(output.iterdir()), [])
                self.assertEqual(session.files_by_payload_id, {})

    def test_revoked_policy_snapshot_cannot_admit_a_new_file_write(self):
        session, policy, output, sent = self.session(on_offer=lambda *_: True)
        self.control(session, encryption(), 1)
        self.control(session, paired_result(), 2)
        self.control(session, offer(), 3)
        self.assertTrue(policy.attachment_content_allowed())
        policy.cancel()
        with patch.object(receive.IncomingFile, "write_chunk") as write:
            with self.assertRaises(receive.ReceiveError):
                session.handle_encrypted_frame(packet(100, b"fixture", last=True,
                    kind=off.PayloadTransferFrame.PayloadHeader.FILE))
            write.assert_not_called()
        self.assertEqual(list(output.iterdir()), [])

    def test_actual_file_admission_serializes_cancel_and_suppresses_ack_and_publication(self):
        session, policy, output, sent = self.session(on_offer=lambda *_: True)
        self.control(session, encryption(), 1)
        self.control(session, paired_result(), 2)
        self.control(session, offer(), 3)
        lock = AdmissionLock()
        setattr(session, "_admission_lock", lock)
        entered, release = threading.Event(), threading.Event()
        outcomes = []
        real_write = receive.IncomingFile.write_chunk
        def held_write(incoming, offset, data):
            entered.set()
            if not release.wait(2):
                raise AssertionError("held admitted write was not released")
            return real_write(incoming, offset, data)
        def transfer():
            try:
                session.handle_encrypted_frame(packet(100, b"fixture", last=True,
                    kind=off.PayloadTransferFrame.PayloadHeader.FILE))
            except receive.ReceiveError:
                outcomes.append("revoked")
            else:
                outcomes.append("unexpected completion")
        worker = threading.Thread(target=transfer, daemon=True)
        with patch.object(receive.IncomingFile, "write_chunk", held_write):
            try:
                worker.start()
                self.assertTrue(entered.wait(1), "actual file write never reached admission")
                before = len(sent)
                session.cancel()
                self.assertTrue(lock.contended.is_set(), "revocation did not contend with admitted file I/O")
                self.assertTrue(session._cancel_requested.is_set())
                self.assertEqual(len(sent), before)
            finally:
                release.set()
                worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(outcomes, ["revoked"])
        self.assertEqual(policy.phase, Phase.CANCELED)
        self.assertFalse(policy.attachment_content_allowed())
        self.assertEqual(list(output.iterdir()), [])
        events = [off.OfflineFrame.FromString(raw).v1.payload_transfer for raw in sent]
        self.assertFalse(any(frame.packet_type == off.PayloadTransferFrame.CONTROL
            and frame.control_message.event == off.PayloadTransferFrame.ControlMessage.PAYLOAD_RECEIVED_ACK
            for frame in events))


class BackendIntegrationTests(unittest.TestCase):
    def visible(self, **kwargs):
        kwargs.setdefault("limits", desktop.Limits(io_timeout=.5, offer_timeout=2, session_timeout=5))
        return receiver_fixtures.ReceiveBackendTests.visible(self, **kwargs)

    def client(self, advert):
        sock = socket.create_connection((advert.address, advert.port), timeout=2)
        self.addCleanup(sock.close)
        channel, pin = send._run_client_handshake(sock, b"TEST",
            mdns.build_endpoint_info("Integration fixture", mdns.ShareTargetType.LAPTOP))
        def writer(data):
            framing.send_frame(sock, channel.encrypt(data))
        self.control(writer, encryption(), 1)
        send._recv_sharing_frame(sock, channel)
        self.control(writer, paired_result(), 2)
        send._recv_sharing_frame(sock, channel)
        return sock, channel, pin, writer

    def control(self, writer, raw, payload_id):
        writer(packet(payload_id, raw, total=len(raw)))
        writer(packet(payload_id, offset=len(raw), total=len(raw), last=True))

    def barrier(self, sock, channel, writer):
        writer(off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
            type=off.V1Frame.KEEP_ALIVE, keep_alive=off.KeepAliveFrame(seq_num=41))).SerializeToString())
        reply = receive.parse_offline_frame(channel.decrypt(framing.recv_frame(sock)))
        self.assertEqual(reply.v1.type, off.V1Frame.KEEP_ALIVE)
        self.assertTrue(reply.v1.keep_alive.ack)
        self.assertEqual(reply.v1.keep_alive.seq_num, 41)

    def test_pending_transport_cancel_of_offered_attachment_revokes_without_failure(self):
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        self.control(writer, offer(), 3)
        shown = events.wait(Offer)
        policy = backend._operation.receiver.control_policy
        writer(receive.build_payload_canceled(100))
        terminal = events.wait(Transfer, lambda event: event.status in ("failed", "cancelled"))
        self.assertEqual(terminal.status, "cancelled")
        shown.decide(True)
        self.assertFalse(policy.attachment_content_allowed())
        self.assertEqual(list(output.iterdir()), [])

    def test_partial_control_handoff_expiry_cannot_grant_late_consent(self):
        backend, events, output, advert = self.visible(limits=desktop.Limits(
            io_timeout=.7, offer_timeout=.35, session_timeout=3))
        sock, channel, pin, writer = self.client(advert)
        self.control(writer, offer(), 3)
        shown = events.wait(Offer)
        policy = backend._operation.receiver.control_policy
        raw = sharing(wire.V1Frame.PROGRESS_UPDATE, "progress_update",
            wire.ProgressUpdateFrame(start_transfer=True))
        writer(packet(4, raw[:1], total=len(raw)))
        self.barrier(sock, channel, writer)
        self.assertEqual(policy.pending_control_payload_ids, frozenset({4}))
        shown.decide(True)
        terminal = events.wait(Transfer, lambda event: event.status in ("failed", "cancelled"), timeout=1.5)
        self.assertNotEqual(terminal.status, "complete")
        self.assertEqual(policy.phase, Phase.TIMED_OUT)
        self.assertFalse(policy.attachment_content_allowed())
        shown.decide(True)
        self.assertEqual(list(output.iterdir()), [])

    def test_desktop_shared_policy_observes_pending_and_approved_type7_once(self):
        with patch("quickshare.inbound_control.InboundControl", RecordingPolicy):
            backend, events, output, advert = self.visible()
            sock, channel, pin, writer = self.client(advert)
            self.control(writer, sharing(wire.V1Frame.INTRODUCTION, "introduction",
                wire.IntroductionFrame(text_metadata=[wire.TextMetadata(payload_id=100,
                    size=7, id=0, type=wire.TextMetadata.TEXT)], start_transfer=True)), 3)
            shown = events.wait(Offer)
            self.assertEqual(shown.pin, pin)
            policy = backend._operation.receiver.control_policy
            self.assertIsNotNone(policy, "production desktop did not inject the session policy")
            self.control(writer, sharing(wire.V1Frame.PROGRESS_UPDATE, "progress_update",
                wire.ProgressUpdateFrame(start_transfer=True)), 4)
            self.barrier(sock, channel, writer)
            self.assertFalse(policy.attachment_content_allowed())
            self.assertEqual(list(output.iterdir()), [])
            shown.decide(True)
            self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)),
                wire.ConnectionResponseFrame.ACCEPT)
            self.assertTrue(policy.attachment_content_allowed())
            self.control(writer, sharing(wire.V1Frame.PROGRESS_UPDATE, "progress_update",
                wire.ProgressUpdateFrame(progress=0.25, start_transfer=True)), 5)
            self.barrier(sock, channel, writer)
            writer(packet(100, b"fixture", last=True))
            events.wait(Transfer, lambda event: event.status == "complete")
            self.assertEqual([path.read_bytes() for path in output.iterdir()], [b"fixture"])
            self.assertEqual(policy.reservations, [1, 2, 3, 4, 5])
            self.assertEqual(policy.observations, [(1, Action.ENCRYPTION), (2, Action.RESULT),
                (3, Action.INTRODUCTION), (4, Action.PROGRESS), (5, Action.PROGRESS)])
            self.assertEqual(policy.approvals, [True])


    def test_readiness_before_intro_pending_and_after_approval_never_autoapproves(self):
        for placement in ("before", "pending", "approved"):
            with self.subTest(placement=placement), patch("quickshare.inbound_control.InboundControl", RecordingPolicy):
                backend, events, output, advert = self.visible()
                sock, channel, pin, writer = self.client(advert)
                policy = backend._operation.receiver.control_policy
                if placement == "before":
                    self.control(writer, readiness(), 4)
                    self.barrier(sock, channel, writer)
                    self.assertEqual(policy.phase, Phase.OFFER)
                self.control(writer, text_offer(), 3)
                shown = events.wait(Offer)
                self.assertEqual(shown.pin, pin)
                if placement == "pending":
                    self.control(writer, readiness(), 4)
                    self.barrier(sock, channel, writer)
                self.assertFalse(policy.attachment_content_allowed())
                self.assertEqual(list(output.iterdir()), [])
                shown.decide(True)
                self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)),
                    wire.ConnectionResponseFrame.ACCEPT)
                if placement == "approved":
                    self.control(writer, readiness(), 4)
                    self.barrier(sock, channel, writer)
                session = backend._operation.receiver
                self.assertEqual(session.channel.channel.recv_seq, channel.server_seq)
                writer(packet(100, b"fixture", last=True))
                events.wait(Transfer, lambda event: event.status == "complete")
                self.assertEqual(policy.observations.count((4, Action.READINESS)), 1)
                self.assertEqual(policy.approvals, [True])

    def test_retry_during_pending_consent_does_not_reset_or_approve_policy(self):
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        self.control(writer, text_offer(), 3)
        shown = events.wait(Offer)
        session = backend._operation.receiver
        policy = session.control_policy
        before = policy.control_payload_ids
        writer(off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
            type=off.V1Frame.BANDWIDTH_UPGRADE_RETRY,
            bandwidth_upgrade_retry=off.BandwidthUpgradeRetryFrame(is_request=True))).SerializeToString())
        response = receive.parse_offline_frame(channel.decrypt(framing.recv_frame(sock)))
        self.assertEqual(response.v1.type, off.V1Frame.BANDWIDTH_UPGRADE_RETRY)
        self.assertFalse(response.v1.bandwidth_upgrade_retry.is_request)
        self.assertEqual(list(response.v1.bandwidth_upgrade_retry.supported_medium), [])
        self.assertIs(session.control_policy, policy)
        self.assertEqual(policy.control_payload_ids, before)
        self.assertFalse(policy.attachment_content_allowed())
        self.assertEqual(list(output.iterdir()), [])
        shown.decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)),
            wire.ConnectionResponseFrame.ACCEPT)
        writer(packet(100, b"fixture", last=True))
        events.wait(Transfer, lambda event: event.status == "complete")

    def test_interleaved_fragmented_controls_survive_intro_and_reader_handoff(self):
        with patch("quickshare.inbound_control.InboundControl", RecordingPolicy):
            backend, events, output, advert = self.visible()
            sock, channel, pin, writer = self.client(advert)
            ready, update = readiness(), progress(start_transfer=True)
            writer(packet(4, ready[:1], total=len(ready)))
            self.barrier(sock, channel, writer)
            self.control(writer, text_offer(), 3)
            shown = events.wait(Offer)
            session = backend._operation.receiver
            policy = session.control_policy
            self.assertEqual(policy.pending_control_payload_ids, frozenset({4}))
            writer(packet(5, update[:1], total=len(update)))
            writer(packet(4, ready[1:], offset=1, total=len(ready), last=True))
            writer(packet(5, update[1:], offset=1, total=len(update), last=True))
            self.barrier(sock, channel, writer)
            self.assertEqual(policy.pending_control_payload_ids, frozenset())
            self.assertFalse(policy.attachment_content_allowed())
            shown.decide(True)
            send._recv_sharing_frame(sock, channel)
            writer(packet(100, b"fixture", last=True))
            events.wait(Transfer, lambda event: event.status == "complete")
            self.assertEqual(policy.reservations, [1, 2, 4, 3, 5])
            self.assertEqual(policy.observations, [(1, Action.ENCRYPTION), (2, Action.RESULT),
                (3, Action.INTRODUCTION), (4, Action.READINESS), (5, Action.PROGRESS)])
            self.assertEqual(session.channel.channel.recv_seq, channel.server_seq)

    def test_reader_thread_must_exit_not_merely_publish_finished_before_local_accept(self):
        real_watch = desktop.QuickShareBackend._watch_incoming_consent
        loop_finished, release = threading.Event(), threading.Event()
        readers = []
        def held_watch(backend, *args):
            readers.append(threading.current_thread())
            real_watch(backend, *args)
            loop_finished.set()
            release.wait(2)
        with patch.object(desktop.QuickShareBackend, "_watch_incoming_consent", held_watch), \
                patch("quickshare.inbound_control.InboundControl", RecordingPolicy):
            backend, events, output, advert = self.visible()
            sock, channel, pin, writer = self.client(advert)
            self.control(writer, text_offer(), 3)
            shown = events.wait(Offer)
            policy = backend._operation.receiver.control_policy
            try:
                shown.decide(True)
                self.assertTrue(loop_finished.wait(.5), "reader did not reach the held exit boundary")
                self.assertTrue(readers[0].is_alive())
                self.assertEqual(policy.approvals, [])
                self.assertFalse(policy.attachment_content_allowed())
                self.assertEqual(list(output.iterdir()), [])
                sock.settimeout(.05)
                with self.assertRaises(TimeoutError):
                    sock.recv(1)
            finally:
                sock.settimeout(2)
                release.set()
            self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)),
                wire.ConnectionResponseFrame.ACCEPT)
            self.assertFalse(readers[0].is_alive(), "main receiver resumed before reader exit")
            writer(packet(100, b"fixture", last=True))
            events.wait(Transfer, lambda event: event.status == "complete")

    def test_preconsent_declared_text_and_file_cannot_masquerade_as_cancel_controls(self):
        raw = sharing(wire.V1Frame.CANCEL)
        for kind in (off.PayloadTransferFrame.PayloadHeader.BYTES, off.PayloadTransferFrame.PayloadHeader.FILE):
            with self.subTest(kind=kind), patch("quickshare.inbound_control.InboundControl", RecordingPolicy):
                backend, events, output, advert = self.visible()
                sock, channel, pin, writer = self.client(advert)
                intro = text_offer(len(raw)) if kind == off.PayloadTransferFrame.PayloadHeader.BYTES else sharing(
                    wire.V1Frame.INTRODUCTION, "introduction", wire.IntroductionFrame(file_metadata=[
                        wire.FileMetadata(payload_id=100, size=len(raw), name="generated.txt", id=0)]))
                self.control(writer, intro, 3)
                shown = events.wait(Offer)
                policy = backend._operation.receiver.control_policy
                writer(packet(100, raw, last=True, kind=kind))
                terminal = events.wait(Transfer, lambda event: event.status in ("failed", "cancelled"))
                self.assertEqual(terminal.status, "failed")
                shown.decide(True)
                self.assertNotIn(100, policy.reservations)
                self.assertEqual([action for _, action in policy.observations],
                    [Action.ENCRYPTION, Action.RESULT, Action.INTRODUCTION])
                self.assertFalse(policy.attachment_content_allowed())
                self.assertEqual(list(output.iterdir()), [])

    def test_approved_text_bytes_that_encode_cancel_remain_attachment_content(self):
        raw = sharing(wire.V1Frame.CANCEL)
        with patch("quickshare.inbound_control.InboundControl", RecordingPolicy):
            backend, events, output, advert = self.visible()
            sock, channel, pin, writer = self.client(advert)
            self.control(writer, text_offer(len(raw)), 3)
            shown = events.wait(Offer)
            policy = backend._operation.receiver.control_policy
            shown.decide(True)
            send._recv_sharing_frame(sock, channel)
            writer(packet(100, raw, last=True))
            events.wait(Transfer, lambda event: event.status == "complete")
            self.assertEqual([path.read_bytes() for path in output.iterdir()], [raw])
            self.assertEqual(policy.reservations, [1, 2, 3])
            ack = receive.parse_offline_frame(channel.decrypt(framing.recv_frame(sock)))
            self.assertEqual(ack.v1.payload_transfer.payload_header.id, 100)
            self.assertEqual(ack.v1.payload_transfer.control_message.event,
                off.PayloadTransferFrame.ControlMessage.PAYLOAD_RECEIVED_ACK)

    def test_progress_flood_exhausts_lifetime_budget_without_approval_or_writes(self):
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        self.control(writer, text_offer(), 3)
        shown = events.wait(Offer)
        policy = backend._operation.receiver.control_policy
        # The shared BYTES budget includes promised, not-yet-started text.
        control_budget = receive.MAX_BYTES_PAYLOADS - len(policy.introduction.text_metadata)
        for payload_id in range(4, control_budget + 1):
            self.control(writer, progress(start_transfer=True), payload_id)
        self.barrier(sock, channel, writer)
        self.assertEqual(len(policy.control_payload_ids), control_budget)
        self.assertFalse(policy.attachment_content_allowed())
        try:
            self.control(writer, progress(start_transfer=True), control_budget + 1)
        except OSError:
            pass  # Closing after the first invalid chunk is allowed.
        terminal = events.wait(Transfer, lambda event: event.status in ("failed", "cancelled"))
        self.assertEqual(terminal.status, "failed")
        shown.decide(True)
        self.assertEqual(len(policy.control_payload_ids), control_budget)
        self.assertFalse(policy.attachment_content_allowed())
        self.assertEqual(list(output.iterdir()), [])

    def test_truncated_or_reordered_pending_control_never_reaches_observation(self):
        for invalid in ("early-last", "repeated-offset", "changed-total"):
            with self.subTest(invalid=invalid), patch("quickshare.inbound_control.InboundControl", RecordingPolicy):
                backend, events, output, advert = self.visible()
                sock, channel, pin, writer = self.client(advert)
                self.control(writer, text_offer(), 3)
                shown = events.wait(Offer)
                policy = backend._operation.receiver.control_policy
                raw = progress(start_transfer=True)
                writer(packet(4, raw[:1], total=len(raw)))
                self.barrier(sock, channel, writer)
                self.assertEqual(policy.pending_control_payload_ids, frozenset({4}))
                if invalid == "early-last":
                    writer(packet(4, offset=1, total=len(raw), last=True))
                elif invalid == "repeated-offset":
                    writer(packet(4, raw[:1], offset=0, total=len(raw)))
                else:
                    writer(packet(4, raw[1:], offset=1, total=len(raw) + 1, last=True))
                events.wait(Transfer, lambda event: event.status in ("failed", "cancelled"))
                shown.decide(True)
                self.assertNotIn((4, Action.PROGRESS), policy.observations)
                self.assertFalse(policy.attachment_content_allowed())
                self.assertEqual(list(output.iterdir()), [])

    def test_invalid_type7_and_duplicate_controls_revoke_before_or_after_approval(self):
        for approved in (False, True):
            for raw in (progress(), progress(progress=float("nan")), progress(progress=1.5),
                        b"\x80", offer()):
                with self.subTest(approved=approved, case=raw[:2]):
                    backend, events, output, advert = self.visible()
                    sock, channel, pin, writer = self.client(advert)
                    self.control(writer, text_offer(), 3)
                    shown = events.wait(Offer)
                    policy = backend._operation.receiver.control_policy
                    if approved:
                        shown.decide(True)
                        send._recv_sharing_frame(sock, channel)
                    self.control(writer, raw, 4)
                    events.wait(Transfer, lambda event: event.status in ("failed", "cancelled"))
                    shown.decide(True)
                    self.assertFalse(policy.attachment_content_allowed())
                    self.assertEqual(list(output.iterdir()), [])

    def test_prior_pending_own_and_reused_control_ids_cannot_collide_with_offers(self):
        for case in ("prior", "own", "unfinished", "reused"):
            with self.subTest(case=case):
                backend, events, output, advert = self.visible()
                sock, channel, pin, writer = self.client(advert)
                policy = backend._operation.receiver.control_policy
                if case == "unfinished":
                    raw = readiness()
                    writer(packet(4, raw[:1], total=len(raw)))
                    self.barrier(sock, channel, writer)
                    self.assertEqual(policy.pending_control_payload_ids, frozenset({4}))
                payload_id = {"prior": 1, "own": 3, "unfinished": 4, "reused": 100}[case]
                self.control(writer, offer(payload_id), 3)
                if case == "reused":
                    shown = events.wait(Offer)
                    self.control(writer, progress(start_transfer=True), 4)
                    self.barrier(sock, channel, writer)
                    try:
                        self.control(writer, readiness(), 4)
                    except OSError:
                        pass
                events.wait(Transfer, lambda event: event.status in ("failed", "cancelled"))
                self.assertFalse(policy.attachment_content_allowed())
                self.assertEqual(list(output.iterdir()), [])
                if case != "reused":
                    self.assertFalse(any(isinstance(item, Offer) for item in events.items))

    def test_cancel_timeout_hide_and_shutdown_reject_late_decisions(self):
        for action in ("cancel", "timeout", "hide", "close"):
            with self.subTest(action=action):
                backend, events, output, advert = self.visible(limits=desktop.Limits(
                    io_timeout=.3, offer_timeout=.15 if action == "timeout" else 2, session_timeout=4))
                sock, channel, pin, writer = self.client(advert)
                self.control(writer, text_offer(), 3)
                shown = events.wait(Offer)
                operation = backend._operation
                policy = operation.receiver.control_policy
                if action == "cancel":
                    backend.cancel(operation.id)
                elif action == "hide":
                    backend.set_visible(False)
                elif action == "close":
                    backend.close()
                if action == "close":
                    self.assertTrue(backend.wait_closed(3))
                else:
                    events.wait(Transfer, lambda event: event.status in ("failed", "cancelled"))
                shown.decide(True)
                self.assertFalse(policy.attachment_content_allowed())
                self.assertEqual(policy.phase, Phase.TIMED_OUT if action == "timeout" else Phase.CANCELED)
                self.assertEqual(list(output.iterdir()), [])

    def test_two_actual_backends_match_pin_before_decisions_and_accept_first_metadata_id_zero(self):
        receiver, received, output, advert = self.visible()
        temp = tempfile.TemporaryDirectory(prefix="qs-integration-sender-")
        self.addCleanup(temp.cleanup)
        paths = tuple(Path(temp.name) / name for name in ("one.txt", "two.txt"))
        for path in paths:
            path.write_bytes(b"generated-file-fixture")
        sent = Events()
        sender = desktop.QuickShareBackend(address="127.0.0.1", limits=desktop.Limits(
            io_timeout=.5, offer_timeout=2, session_timeout=5), discover_fn=lambda *args, **kwargs: [SimpleNamespace(
                endpoint_id=advert.endpoint_id, device_name="fixture receiver", address=advert.address, port=advert.port)])
        self.addCleanup(lambda: (sender.close(), self.assertTrue(sender.wait_closed(3))))
        sender.subscribe(sent)
        sender.browse()
        sender.send(sent.wait(Devices).items[0].id, paths, "")
        local, remote = sent.wait(Offer), received.wait(Offer)
        self.assertEqual(local.pin, remote.pin)
        self.assertFalse(local.decide.event.is_set())
        self.assertFalse(remote.decide.event.is_set())
        policy = receiver._operation.receiver.control_policy
        self.assertEqual([item.id for item in policy.introduction.file_metadata], [0, 1])
        self.assertFalse(policy.attachment_content_allowed())
        self.assertEqual(list(output.iterdir()), [])
        local.decide(True)
        self.assertFalse(policy.attachment_content_allowed())
        remote.decide(True)
        sent.wait(Transfer, lambda event: event.status == "complete")
        received.wait(Transfer, lambda event: event.status == "complete")
        self.assertEqual({path.name: path.read_bytes() for path in output.iterdir()},
            {path.name: path.read_bytes() for path in paths})

    def test_duplicate_metadata_id_zero_is_rejected_by_current_immutable_policy(self):
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        policy = backend._operation.receiver.control_policy
        self.control(writer, sharing(wire.V1Frame.INTRODUCTION, "introduction", wire.IntroductionFrame(
            file_metadata=[wire.FileMetadata(payload_id=payload_id, size=7, name="fixture", id=0)
                for payload_id in (100, 101)])), 3)
        events.wait(Transfer, lambda event: event.status in ("failed", "cancelled"))
        self.assertFalse(any(isinstance(item, Offer) for item in events.items))
        self.assertFalse(policy.attachment_content_allowed())
        self.assertEqual(list(output.iterdir()), [])

    def test_mixed_file_and_text_keep_exact_ack_and_completion_semantics(self):
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        self.control(writer, sharing(wire.V1Frame.INTRODUCTION, "introduction", wire.IntroductionFrame(
            file_metadata=[wire.FileMetadata(payload_id=100, size=7, name="fixture.txt", id=0)],
            text_metadata=[wire.TextMetadata(payload_id=101, size=7, type=wire.TextMetadata.TEXT, id=1)])), 3)
        shown = events.wait(Offer)
        shown.decide(True)
        send._recv_sharing_frame(sock, channel)
        writer(packet(100, b"fixture", kind=off.PayloadTransferFrame.PayloadHeader.FILE))
        writer(packet(101, b"example", last=True))
        first = receive.parse_offline_frame(channel.decrypt(framing.recv_frame(sock))).v1.payload_transfer
        self.assertEqual((first.payload_header.id, first.control_message.offset), (101, 7))
        self.assertFalse(any(isinstance(event, Transfer) and event.status == "complete" for event in events.items))
        writer(packet(100, offset=7, total=7, last=True, kind=off.PayloadTransferFrame.PayloadHeader.FILE))
        second = receive.parse_offline_frame(channel.decrypt(framing.recv_frame(sock))).v1.payload_transfer
        self.assertEqual((second.payload_header.id, second.control_message.offset), (100, 7))
        events.wait(Transfer, lambda event: event.status == "complete")
        self.assertEqual(sorted(path.read_bytes() for path in output.iterdir()), [b"example", b"fixture"])


if __name__ == "__main__":
    unittest.main()
