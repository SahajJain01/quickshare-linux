"""Shared BYTES-ID reservations and loopback publication/receipt boundaries.

Run: PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests .venv/bin/python -m unittest test_text_budget_reservation -v

Author RED/GREEN: unreserved text let the next control spend its slot, and
claimed-ID count was 63 rather than 64 at the one-text boundary. Separately,
real verified publication cleanup was held while ReceiveSession.cancel ran;
the original file path sent a decoded authenticated ACK (100, 7) anyway.

One justified inherited-test adjustment: only BackendIntegrationTests.
test_progress_flood_exhausts_lifetime_budget_without_approval_or_writes now
computes its control boundary as MAX_BYTES_PAYLOADS minus offered text count.
The first full run proved its old 64-controls-plus-one-text expectation was
incompatible with reserving the shared quota; revocation/no-write checks stay.

These are synthetic private-data/loopback tests, not device interoperability or
security approval. The standalone policy and backend sources are not modified.
"""

from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from quickshare import framing, receive, send
from quickshare.proto import offline_wire_formats_pb2 as off
from quickshare.proto import wire_format_pb2 as wire
from qsdesktop.interface import Offer, Transfer
import test_inbound_integration as fixture


class TextBudgetReservationTests(unittest.TestCase):
    def session(self, *, approve=None, legacy=False, pair=True):
        temporary = tempfile.TemporaryDirectory(prefix="qs-text-budget-")
        self.addCleanup(temporary.cleanup)
        output = Path(temporary.name) / "received"
        output.mkdir(mode=0o700)
        policy = None if legacy else fixture.RecordingPolicy()
        sent, delivered = [], []
        session = receive.ReceiveSession(channel=fixture.PlainChannel(), output_dir=output, pin="1234",
            on_offer=(lambda *_: True) if approve is None else approve,
            on_text=lambda item: delivered.append((item.payload_id, item.body.encode("utf-8"))),
            channel_send=sent.append, control_policy=policy)
        self.addCleanup(session.cancel)
        if pair:
            self.control(session, fixture.encryption(), 1)
            self.control(session, fixture.paired_result(), 2)
        return session, policy, output, sent, delivered

    def introduction(self, count=1, *, files=False, size=7):
        return fixture.sharing(wire.V1Frame.INTRODUCTION, "introduction", wire.IntroductionFrame(
            text_metadata=[wire.TextMetadata(payload_id=100 + index, id=1 + index,
                type=wire.TextMetadata.TEXT, size=size) for index in range(count)],
            file_metadata=[wire.FileMetadata(payload_id=200, id=0, name="fixture.txt", size=7)] if files else []))

    def control(self, session, raw, payload_id, *, pending=False):
        handler = session.handle_pending_encrypted_frame if pending else session.handle_encrypted_frame
        handler(fixture.packet(payload_id, raw, total=len(raw)))
        return handler(fixture.packet(payload_id, offset=len(raw), total=len(raw), last=True))

    def fill_controls(self, session, texts, *, pending=False):
        # Pairing and introduction consumed IDs 1..3. Files cost no BYTES slot.
        for payload_id in range(4, receive.MAX_BYTES_PAYLOADS - texts + 1):
            self.control(session, fixture.progress(start_transfer=True), payload_id, pending=pending)

    def test_new_control_cannot_spend_the_unseen_approved_text_slot(self):
        session, policy, output, sent, delivered = self.session()
        self.control(session, self.introduction(), 3)
        self.fill_controls(session, 1)
        self.assertTrue(policy.attachment_content_allowed())
        self.assertEqual(delivered, [])
        with self.assertRaisesRegex(receive.ReceiveError, "^too many bytes payloads$"):
            self.control(session, fixture.progress(start_transfer=True), receive.MAX_BYTES_PAYLOADS)
        self.assertFalse(policy.attachment_content_allowed())
        self.assertEqual(delivered, [])
        self.assertEqual(list(output.iterdir()), [])

    def test_reserved_text_starts_and_finishes_at_full_budget_without_double_counting(self):
        session, policy, output, sent, delivered = self.session()
        self.control(session, self.introduction(), 3)
        self.fill_controls(session, 1)
        self.assertEqual(len(session._bytes_payload_ids), receive.MAX_BYTES_PAYLOADS,
            "the offered text must already own its lifetime BYTES-ID slot")
        session.handle_encrypted_frame(fixture.packet(100, b"fi", total=7))
        self.assertEqual(len(session._bytes_payload_ids), receive.MAX_BYTES_PAYLOADS)
        self.assertEqual(delivered, [])
        completed = session.handle_encrypted_frame(fixture.packet(100, b"xture", offset=2, total=7, last=True))
        self.assertEqual(completed, [])
        self.assertEqual(delivered, [(100, b"fixture")])
        self.assertEqual(len(session._bytes_payload_ids), receive.MAX_BYTES_PAYLOADS)
        self.assertNotIn(100, policy.reservations)
        self.assertEqual(session._bytes_reassembly, {})


    def test_zero_one_many_and_maximum_text_offers_fit_the_shared_boundary(self):
        for count in (0, 1, 3, receive.MAX_TEXTS):
            with self.subTest(texts=count):
                session, policy, output, sent, delivered = self.session()
                self.control(session, self.introduction(count, files=True), 3)
                self.fill_controls(session, count)
                self.assertEqual(len(session._bytes_payload_ids), receive.MAX_BYTES_PAYLOADS)
                self.assertEqual(session._reserved_text_payload_ids, set(range(100, 100 + count)))
                self.assertEqual(len(policy.control_payload_ids), receive.MAX_BYTES_PAYLOADS - count)
                self.assertEqual(session._bytes_reassembly, {})
                self.assertFalse(session.pending_controls, "text reservations must not look like unfinished controls")
                for index in range(count):
                    payload_id = 100 + index
                    session.handle_encrypted_frame(fixture.packet(payload_id, b"fi", total=7))
                    self.assertEqual(len(session._bytes_payload_ids), receive.MAX_BYTES_PAYLOADS)
                    self.assertIsNone(session.handle_encrypted_frame(
                        fixture.packet(payload_id, b"xture", offset=2, total=7, last=True)))
                result = session.handle_encrypted_frame(fixture.packet(200, b"fixture", last=True,
                    kind=off.PayloadTransferFrame.PayloadHeader.FILE))
                self.assertEqual([path.read_bytes() for path in result], [b"fixture"])
                self.assertEqual(delivered, [(100 + index, b"fixture") for index in range(count)])
                self.assertEqual(session._reserved_text_payload_ids, set())
                self.assertEqual(len(session._bytes_payload_ids), receive.MAX_BYTES_PAYLOADS)
                self.assertNotIn(200, session._bytes_payload_ids)
                self.assertFalse(set(range(100, 100 + count)).intersection(policy.reservations))

    def test_text_reservations_exist_before_actual_pending_reader_handoff(self):
        for count in (0, 1, 3):
            with self.subTest(texts=count):
                entered, release = threading.Event(), threading.Event()
                pending_done = threading.Event()
                errors, results = [], []
                def approve(*_):
                    entered.set()
                    if not release.wait(3):
                        raise AssertionError("offer handoff fixture was not released")
                    return True
                session, policy, output, sent, delivered = self.session(approve=approve)
                def introduce():
                    try:
                        results.append(self.control(session, self.introduction(count, files=True), 3))
                    except BaseException as error:
                        errors.append(type(error))
                def pending_reader():
                    try:
                        self.fill_controls(session, count, pending=True)
                    except BaseException as error:
                        errors.append(type(error))
                    finally:
                        pending_done.set()
                main = threading.Thread(target=introduce, daemon=True)
                pending = threading.Thread(target=pending_reader, daemon=True)
                try:
                    main.start()
                    self.assertTrue(entered.wait(1), "main receiver never handed off consent reads")
                    self.assertTrue(session._consent_pending.is_set())
                    self.assertEqual(session._reserved_text_payload_ids, set(range(100, 100 + count)))
                    self.assertEqual(len(session._bytes_payload_ids), 3 + count)
                    self.assertEqual(session._bytes_reassembly, {})
                    pending.start()
                    self.assertTrue(pending_done.wait(2), "pending reader did not reach the shared budget boundary")
                    pending.join(1)
                    self.assertFalse(pending.is_alive())
                    self.assertEqual(errors, [])
                    self.assertEqual(len(session._bytes_payload_ids), receive.MAX_BYTES_PAYLOADS)
                    self.assertFalse(session.pending_controls)
                    self.assertFalse(policy.attachment_content_allowed())
                    self.assertEqual(session.texts_by_payload_id, {})
                    self.assertEqual(delivered, [])
                    self.assertEqual(list(output.iterdir()), [])
                finally:
                    release.set()
                    main.join(2)
                    if pending.ident is not None:
                        pending.join(2)
                self.assertFalse(main.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(results, [None])
                self.assertTrue(policy.attachment_content_allowed())
                for index in range(count):
                    session.handle_encrypted_frame(fixture.packet(100 + index, b"fixture", last=True))
                result = session.handle_encrypted_frame(fixture.packet(200, b"fixture", last=True,
                    kind=off.PayloadTransferFrame.PayloadHeader.FILE))
                self.assertEqual([path.read_bytes() for path in result], [b"fixture"])
                self.assertEqual(len(delivered), count)
                self.assertEqual(len(session._bytes_payload_ids), receive.MAX_BYTES_PAYLOADS)

    def test_pending_text_cannot_consume_its_reservation_before_local_approval(self):
        entered, release = threading.Event(), threading.Event()
        errors = []
        raw = fixture.readiness()
        def approve(*_):
            entered.set()
            if not release.wait(2):
                raise AssertionError("preconsent fixture was not released")
            return True
        session, policy, output, sent, delivered = self.session(approve=approve)
        def introduce():
            try:
                self.control(session, self.introduction(size=len(raw)), 3)
            except receive.ReceiveError:
                errors.append("revoked")
        main = threading.Thread(target=introduce, daemon=True)
        try:
            main.start()
            self.assertTrue(entered.wait(1))
            self.assertEqual(session._reserved_text_payload_ids, {100})
            self.assertFalse(policy.attachment_content_allowed())
            with self.assertRaises(receive.ReceiveError):
                session.handle_pending_encrypted_frame(fixture.packet(100, raw, last=True))
            self.assertNotIn(100, policy.reservations)
        finally:
            release.set()
            main.join(2)
        self.assertFalse(main.is_alive())
        self.assertEqual(errors, ["revoked"])
        self.assertEqual(policy.approvals, [])
        self.assertEqual(delivered, [])
        self.assertEqual(session._bytes_reassembly, {})
        self.assertEqual(session._reserved_text_payload_ids, set())
        self.assertEqual(list(output.iterdir()), [])

    def test_zero_length_text_consumes_one_slot_and_cannot_replay_as_control(self):
        with patch.object(receive, "MAX_BYTES_PAYLOADS", 4):
            session, policy, output, sent, delivered = self.session()
            self.control(session, self.introduction(size=0), 3)
            self.assertEqual(session._bytes_payload_ids, {1, 2, 3, 100})
            self.assertEqual(session.handle_encrypted_frame(fixture.packet(100, last=True)), [])
            self.assertEqual(delivered, [(100, b"")])
            self.assertEqual(session._reserved_text_payload_ids, set())
            with self.assertRaises(receive.ReceiveError):
                self.control(session, fixture.readiness(), 100)
            self.assertEqual(delivered, [(100, b"")])
            self.assertNotIn(100, policy.reservations)

    def test_finished_text_does_not_release_a_lifetime_slot_for_later_controls(self):
        session, policy, output, sent, delivered = self.session()
        self.control(session, self.introduction(), 3)
        self.fill_controls(session, 1)
        self.assertEqual(session.handle_encrypted_frame(fixture.packet(100, b"fixture", last=True)), [])
        self.assertEqual(delivered, [(100, b"fixture")])
        with self.assertRaisesRegex(receive.ReceiveError, "^too many bytes payloads$"):
            self.control(session, fixture.readiness(), receive.MAX_BYTES_PAYLOADS)
        self.assertEqual(len(session._bytes_payload_ids), receive.MAX_BYTES_PAYLOADS)
        self.assertEqual(delivered, [(100, b"fixture")])

    def test_reservations_do_not_bypass_inflight_or_total_reassembly_memory_bounds(self):
        for setting, limit in (("MAX_INFLIGHT_BYTES", 1), ("MAX_REASSEMBLY_BYTES", 3)):
            with self.subTest(setting=setting):
                session, policy, output, sent, delivered = self.session()
                self.control(session, self.introduction(2), 3)
                with patch.object(receive, setting, limit):
                    session.handle_encrypted_frame(fixture.packet(100, b"fi", total=7))
                    self.assertEqual(sum(map(len, session._bytes_reassembly.values())), 2)
                    with self.assertRaises(receive.ReceiveError):
                        session.handle_encrypted_frame(fixture.packet(101, b"fi", total=7))
                self.assertFalse(policy.attachment_content_allowed())
                self.assertEqual(delivered, [])
                self.assertEqual(session._bytes_reassembly, {})
                self.assertEqual(session._reserved_text_payload_ids, set())
                self.assertLessEqual(len(session._bytes_payload_ids), receive.MAX_BYTES_PAYLOADS)

    def test_invalid_colliding_text_offers_reserve_no_attachment_slots_or_prompt(self):
        for case in ("prior-control", "own-intro", "unfinished-control", "duplicate-text", "file-text"):
            with self.subTest(case=case):
                prompts = []
                session, policy, output, sent, delivered = self.session(
                    approve=lambda *_: prompts.append(True) or True)
                value = wire.Frame.FromString(self.introduction()).v1.introduction
                if case == "prior-control":
                    value.text_metadata[0].payload_id = 1
                elif case == "own-intro":
                    value.text_metadata[0].payload_id = 3
                elif case == "unfinished-control":
                    raw = fixture.readiness()
                    session.handle_encrypted_frame(fixture.packet(4, raw[:1], total=len(raw)))
                    self.assertIn(4, policy.pending_control_payload_ids)
                    value.text_metadata[0].payload_id = 4
                elif case == "duplicate-text":
                    value.text_metadata.add(payload_id=100, id=2, size=7)
                else:
                    value.file_metadata.add(payload_id=100, id=0, size=7, name="fixture.txt")
                with self.assertRaises(receive.ReceiveError):
                    self.control(session, fixture.sharing(wire.V1Frame.INTRODUCTION, "introduction", value), 3)
                self.assertEqual(prompts, [])
                self.assertEqual(delivered, [])
                self.assertEqual(session._reserved_text_payload_ids, set())
                self.assertNotIn(100, session._bytes_payload_ids)
                self.assertEqual(list(output.iterdir()), [])

    def test_only_the_corresponding_declared_text_can_consume_a_reserved_slot(self):
        raw = fixture.sharing(wire.V1Frame.CANCEL)
        for kind in ("text-control-shaped", "text-as-file", "file-as-bytes", "unoffered-control"):
            with self.subTest(kind=kind):
                session, policy, output, sent, delivered = self.session()
                self.control(session, self.introduction(files=True, size=len(raw)), 3)
                self.fill_controls(session, 1)
                self.assertEqual(len(session._bytes_payload_ids), receive.MAX_BYTES_PAYLOADS)
                if kind == "text-control-shaped":
                    session.handle_encrypted_frame(fixture.packet(100, raw, last=True))
                    self.assertEqual(delivered, [(100, raw)])
                    self.assertNotIn(100, policy.reservations)
                    continue
                if kind == "text-as-file":
                    invalid = fixture.packet(100, raw, last=True, kind=off.PayloadTransferFrame.PayloadHeader.FILE)
                elif kind == "file-as-bytes":
                    invalid = fixture.packet(200, b"fixture", last=True)
                else:
                    invalid = fixture.packet(201, fixture.readiness(), last=True)
                with self.assertRaises(receive.ReceiveError):
                    session.handle_encrypted_frame(invalid)
                self.assertFalse(policy.attachment_content_allowed())
                self.assertEqual(delivered, [])
                self.assertEqual(list(output.iterdir()), [])
                self.assertLessEqual(len(session._bytes_payload_ids), receive.MAX_BYTES_PAYLOADS)

    def test_legacy_unpaired_private_intro_keeps_approval_and_reserved_text_semantics(self):
        with patch.object(receive, "MAX_BYTES_PAYLOADS", 3):
            session, policy, output, sent, delivered = self.session(legacy=True, pair=False)
            session._handle_introduction(wire.Frame.FromString(self.introduction(2)).v1.introduction)
            self.assertIsNone(policy)
            self.assertEqual(session._bytes_payload_ids, {100, 101})
            self.control(session, fixture.readiness(), 1)
            self.assertEqual(session._bytes_payload_ids, {1, 100, 101})
            session.handle_encrypted_frame(fixture.packet(100, b"fixture", last=True))
            self.assertEqual(session.handle_encrypted_frame(fixture.packet(101, b"fixture", last=True)), [])
            self.assertEqual(delivered, [(100, b"fixture"), (101, b"fixture")])
            self.assertEqual(session._bytes_payload_ids, {1, 100, 101})

    def test_legacy_pending_callback_cannot_reinterpret_reserved_text_id_as_control(self):
        attempts = []
        session = None
        def approve(*_):
            with self.assertRaises(receive.ReceiveError):
                self.control(session, fixture.readiness(), 100)
            attempts.append("rejected")
            return True
        session, policy, output, sent, delivered = self.session(legacy=True, pair=False, approve=approve)
        with self.assertRaises(receive.ReceiveError):
            session._handle_introduction(wire.Frame.FromString(self.introduction()).v1.introduction)
        self.assertEqual(attempts, ["rejected"])
        self.assertFalse(session._offer_accepted)
        self.assertEqual(delivered, [])
        self.assertEqual(list(output.iterdir()), [])

    def test_offer_overcommit_fails_before_prompt_or_partial_text_reservations(self):
        for budget, count in ((3, 1), (4, 2), (5, 3)):
            with self.subTest(budget=budget, texts=count), patch.object(receive, "MAX_BYTES_PAYLOADS", budget):
                prompts = []
                session, policy, output, sent, delivered = self.session(
                    approve=lambda *_: prompts.append(True) or True)
                with self.assertRaisesRegex(receive.ReceiveError, "bytes payload-ID budget"):
                    self.control(session, self.introduction(count), 3)
                self.assertEqual(prompts, [])
                self.assertEqual(session._bytes_payload_ids, {1, 2, 3})
                self.assertEqual(session._reserved_text_payload_ids, set())
                self.assertEqual(delivered, [])
                self.assertFalse(policy.attachment_content_allowed())


class PublicationReceiptBoundaryTests(unittest.TestCase):
    # Reuse only the generated loopback fixture plumbing, not inherited tests.
    visible = fixture.BackendIntegrationTests.visible
    client = fixture.BackendIntegrationTests.client
    control = fixture.BackendIntegrationTests.control

    def publication_cleanup_case(self, *, role, revoke, replace_public=False):
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        self.control(writer, fixture.offer() if role == "file" else fixture.text_offer(), 3)
        shown = events.wait(Offer)
        operation = backend._operation
        session = operation.receiver
        self.assertEqual(shown.pin, pin)
        shown.decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)),
            wire.ConnectionResponseFrame.ACCEPT)

        entered, release = threading.Event(), threading.Event()
        verified, publishers, forbidden_unlinks = [], [], set()
        real_verify = receive.IncomingFile._verify_published_path
        real_cleanup = receive.IncomingFile._cleanup_staging
        real_unlink = receive.os.unlink

        def verify(incoming, name):
            real_verify(incoming, name)
            if incoming.payload_id == 100:
                verified.append(id(incoming))

        def cleanup(incoming):
            if incoming.payload_id == 100 and incoming.finalized and not entered.is_set():
                # This boundary is inside real finalize's finally/discard,
                # after real link, post-link active gate and path verification.
                if id(incoming) not in verified:
                    raise AssertionError("cleanup fixture did not follow successful path verification")
                publishers.append(incoming)
                entered.set()
                if not release.wait(3):
                    raise AssertionError("publication cleanup fixture was not released")
            return real_cleanup(incoming)

        def unlink(path, *args, **kwargs):
            if Path(path).name in forbidden_unlinks:
                raise AssertionError("public pathname unlink attempted after publication")
            return real_unlink(path, *args, **kwargs)

        with patch.object(receive.IncomingFile, "_verify_published_path", verify), \
                patch.object(receive.IncomingFile, "_cleanup_staging", cleanup), \
                patch.object(receive.os, "unlink", unlink):
            try:
                writer(fixture.packet(100, b"fixture", last=True, kind=(
                    off.PayloadTransferFrame.PayloadHeader.FILE if role == "file"
                    else off.PayloadTransferFrame.PayloadHeader.BYTES)))
                self.assertTrue(entered.wait(1), "real finalize never reached its verified cleanup boundary")
                self.assertEqual(len(publishers), 1)
                incoming = publishers[0]
                self.assertTrue(incoming.finalized)
                self.assertEqual(verified, [id(incoming)])
                published = incoming.dest_path
                self.assertEqual(receive._identity(published.stat()), incoming._file_identity)
                self.assertEqual(published.read_bytes(), b"fixture")
                retained = output / "retained-publication"
                forbidden_unlinks.update((published.name, retained.name))
                if replace_public:
                    published.rename(retained)
                    published.write_bytes(b"foreign replacement")
                    self.assertNotEqual(receive._identity(published.stat()), incoming._file_identity)
                if revoke:
                    # Exercise ReceiveSession's public thread-safe cancel API.
                    # Do not rely on the backend Socket's separate cancel gate.
                    session.cancel()
                    self.assertTrue(session._cancel_requested.is_set())
                    self.assertFalse(operation.cancel.is_set())
            finally:
                release.set()
            terminal = events.wait(Transfer,
                lambda event: event.status in ("failed", "cancelled", "complete"), timeout=2)

        # Decode actual authenticated TCP replies, rather than counting a
        # mocked send or inferring ACK behavior from the terminal UI event.
        acknowledgements, closed = [], False
        sock.settimeout(.5)
        for _ in range(8):
            try:
                frame = receive.parse_offline_frame(channel.decrypt(framing.recv_frame(sock)))
            except (framing.ConnectionClosedImmediately, ConnectionResetError):
                closed = True
                break
            transfer = frame.v1.payload_transfer
            if (frame.v1.type == off.V1Frame.PAYLOAD_TRANSFER
                    and transfer.packet_type == off.PayloadTransferFrame.CONTROL
                    and transfer.control_message.event == off.PayloadTransferFrame.ControlMessage.PAYLOAD_RECEIVED_ACK):
                acknowledgements.append((transfer.payload_header.id, transfer.control_message.offset))
        self.assertTrue(closed, "fixture did not observe bounded connection teardown")
        self.assertEqual(acknowledgements, [] if revoke else [(100, 7)],
            "a revoked verified publication must not produce a success ACK")
        self.assertTrue(incoming.finalized)
        if revoke:
            self.assertNotEqual(terminal.status, "complete")
            self.assertIn("may remain", terminal.detail)
        else:
            self.assertEqual(terminal.status, "complete")
        if replace_public:
            self.assertEqual(published.read_bytes(), b"foreign replacement")
            self.assertEqual(retained.read_bytes(), b"fixture")
            self.assertEqual(receive._identity(retained.stat()), incoming._file_identity)
            self.assertEqual(set(output.iterdir()), {published, retained})
        else:
            self.assertEqual(published.read_bytes(), b"fixture")
            self.assertEqual(set(output.iterdir()), {published})
        if role == "text":
            self.assertEqual(session.texts_by_payload_id[100].received, not revoke)

    def test_file_cancel_during_real_postverification_cleanup_cannot_ack(self):
        for replacement in (False, True):
            with self.subTest(foreign_replacement=replacement):
                self.publication_cleanup_case(role="file", revoke=True, replace_public=replacement)

    def test_normal_file_and_text_ack_follow_real_publication_cleanup(self):
        for role in ("file", "text"):
            with self.subTest(role=role):
                self.publication_cleanup_case(role=role, revoke=False)

    def test_text_cancel_during_real_postverification_cleanup_keeps_no_ack_guard(self):
        for replacement in (False, True):
            with self.subTest(foreign_replacement=replacement):
                self.publication_cleanup_case(role="text", revoke=True, replace_public=replacement)


if __name__ == "__main__":
    unittest.main()
