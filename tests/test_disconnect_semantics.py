"""Sender disconnect regressions using real crypto and local socketpairs only."""
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from qsdesktop import backend as module
from qsdesktop.interface import Devices, Offer, Transfer
from test_backend import Events, PairSocket


AFTER_TRANSMISSION = "Transmission finished; device disconnected before receipt could be verified."
BEFORE_TRANSMISSION = "Peer connection closed before transmission finished."


class ContendedRLock:
    """Witness a real competing acquisition, preserving recursive ownership."""
    def __init__(self):
        self.lock = threading.RLock()
        self.contended = threading.Event()
        self.acquired = threading.Event()
        self.hold_contender = False
        self.release_contender = threading.Event()

    def __enter__(self):
        if not self.lock.acquire(blocking=False):
            self.contended.set()
            self.lock.acquire()
            self.acquired.set()
            if self.hold_contender and not self.release_contender.wait(3):
                self.lock.release()
                raise TimeoutError("fixture disconnect admission gate was not released")
        return self

    def __exit__(self, *args):
        self.lock.release()


class HeldWriteSocket(PairSocket):
    """Real sendall, held after delivery but before its caller sees return."""
    def __init__(self, raw):
        super().__init__(raw)
        self.remaining = 0
        self.held = threading.Event()
        self.release = threading.Event()
        self.returned = threading.Event()
        self.closing = threading.Event()
        self.fail = False

    def sendall(self, data):
        self.raw.sendall(data)
        if self.remaining:
            self.remaining -= 1
            if not self.remaining:
                self.held.set()
                if not self.release.wait(3):
                    raise TimeoutError("fixture final-write gate was not released")
                if self.fail:
                    raise OSError("fixture final write did not return successfully")
                self.returned.set()

    def close(self):
        self.closing.set()
        self.raw.close()


class HeldPublication(threading.Event):
    """Park publication of content_sent after the successful final-write mark."""
    def __init__(self):
        super().__init__()
        self.entered = threading.Event()
        self.release = threading.Event()

    def set(self):
        self.entered.set()
        if not self.release.wait(3):
            raise TimeoutError("fixture content_sent gate was not released")
        super().set()


class DisconnectSemanticsTests(unittest.TestCase):
    def sender(self, callback=None, routed_factory=PairSocket):
        raw, peer = socket.socketpair()
        self.addCleanup(raw.close)
        self.addCleanup(peer.close)
        peer.settimeout(2)
        routed = routed_factory(raw)
        backend = module.QuickShareBackend(address="127.0.0.1",
            socket_factory=lambda *args: routed,
            limits=module.Limits(io_timeout=1, offer_timeout=2, session_timeout=8, ack_timeout=2),
            discover_fn=lambda *args, **kw: [SimpleNamespace(endpoint_id=b"TEST",
                device_name="Fixture", address="127.0.0.1", port=1234)])
        events = Events()
        def handler(event):
            events(event)
            if callback is not None:
                callback(event)
        backend.subscribe(handler)
        self.addCleanup(lambda: (backend.close(), self.assertTrue(backend.wait_closed(3))))
        backend.browse()
        device = events.wait(Devices).items[0]
        return backend, events, device, peer, routed

    def disconnecting_peer(self, peer, *, when="all", kind="disconnect", before_control=None):
        from quickshare import framing, receive, send, server
        from quickshare.proto import offline_wire_formats_pb2 as off
        from quickshare.proto import wire_format_pb2 as wf
        transcript = SimpleNamespace(bodies={}, ended=set(), expected={}, faults=[], controls=[])
        control_sent = threading.Event()
        def work():
            try:
                channel, _ = server._run_handshake(peer)
                def writer(value):
                    framing.send_frame(peer, channel.encrypt(value))
                def control():
                    if before_control is not None:
                        self.assertTrue(before_control.wait(2), "peer control gate never opened")
                    if kind in ("all-ack", "partial-ack"):
                        identifiers = list(transcript.expected)
                        if kind == "partial-ack":
                            identifiers = identifiers[:1]
                        for item in identifiers:
                            writer(receive.build_payload_received_ack(item, transcript.expected[item]))
                            transcript.controls.append("ack")
                    if kind in ("disconnect", "partial-ack"):
                        writer(off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
                            type=off.V1Frame.DISCONNECTION, disconnection=off.DisconnectionFrame())).SerializeToString())
                    elif kind in ("cancel", "error"):
                        identifier = next(iter(transcript.expected))
                        frame = off.OfflineFrame.FromString(receive.build_payload_canceled(identifier))
                        if kind == "error":
                            frame.v1.payload_transfer.control_message.event = off.PayloadTransferFrame.ControlMessage.PAYLOAD_ERROR
                        writer(frame.SerializeToString())
                    elif kind == "sharing-cancel":
                        for value in receive.wrap_offline_bytes_payload(wf.Frame(version=wf.Frame.V1,
                                v1=wf.V1Frame(type=wf.V1Frame.CANCEL)).SerializeToString()):
                            writer(value)
                    elif kind != "all-ack":
                        raise AssertionError("unknown fixture control")
                    transcript.controls.append(kind)
                    control_sent.set()
                    # DISCONNECTION is itself the authenticated close signal.
                    # Keep the raw socket alive until the backend handles it,
                    # rather than replacing the scenario with a send-side EOF.
                    while peer.recv(65536):
                        pass
                if when == "before-paired":
                    control()
                    return
                for value in receive.build_paired_key_encryption_frame():
                    writer(value)
                send._recv_sharing_frame(peer, channel)
                for value in receive.build_paired_key_result_frame():
                    writer(value)
                send._recv_sharing_frame(peer, channel)
                intro = wf.Frame.FromString(send._recv_sharing_frame(peer, channel)).v1.introduction
                transcript.expected = {item.payload_id: item.size
                    for item in list(intro.file_metadata) + list(intro.text_metadata)}
                if when == "before-approval":
                    control()
                    return
                for value in receive.build_connection_response_frame(True):
                    writer(value)
                if when == "before-content":
                    control()
                    return
                while transcript.ended != set(transcript.expected):
                    frame = receive.parse_offline_frame(channel.decrypt(framing.recv_frame(peer)))
                    self.assertEqual(frame.v1.type, off.V1Frame.PAYLOAD_TRANSFER)
                    transfer = frame.v1.payload_transfer
                    self.assertEqual(transfer.packet_type, off.PayloadTransferFrame.DATA)
                    identifier = transfer.payload_header.id
                    body = transcript.bodies.setdefault(identifier, bytearray())
                    self.assertEqual(transfer.payload_chunk.offset, len(body))
                    body.extend(transfer.payload_chunk.body)
                    if transfer.payload_chunk.flags & off.PayloadTransferFrame.PayloadChunk.LAST_CHUNK:
                        self.assertEqual(len(body), transcript.expected[identifier])
                        transcript.ended.add(identifier)
                    if when == "first-body" and transfer.payload_chunk.body:
                        break
                    if when == "first-last" and transcript.ended:
                        break
                control()
            except Exception as error:
                transcript.faults.append(error)
            finally:
                peer.close()
        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 3)
        return transcript, control_sent, worker

    def terminal(self, events, operation):
        event = events.wait(Transfer, lambda event: event.status in ("failed", "cancelled", "complete"))
        self.assertTrue(operation.done.wait(1))
        self.assertEqual([item for item in events.items if isinstance(item, Transfer)
            and item.status in ("failed", "cancelled", "complete")], [event])
        return event

    def test_authenticated_disconnect_after_last_chunk_is_failed_unverified(self):
        backend, events, device, peer, _ = self.sender()
        transcript, control_sent, worker = self.disconnecting_peer(peer)
        backend.send(device.id, (), "fixture")
        operation = backend._operation
        events.wait(Offer).decide(True)
        self.assertTrue(control_sent.wait(2), "peer never sent an authenticated disconnect")
        terminal = self.terminal(events, operation)
        worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(transcript.faults, [])
        self.assertEqual(b"".join(transcript.bodies.values()), b"fixture")
        self.assertEqual(transcript.ended, set(transcript.expected))
        self.assertEqual(operation.received_receipts, set())
        self.assertEqual(terminal.status, "failed")
        self.assertEqual(terminal.detail, AFTER_TRANSMISSION)

    def test_disconnect_before_paired_exchange_cannot_be_mistaken_for_finished_empty_set(self):
        backend, events, device, peer, _ = self.sender()
        transcript, control_sent, worker = self.disconnecting_peer(peer, when="before-paired")
        backend.send(device.id, (), "fixture")
        operation = backend._operation
        self.assertTrue(control_sent.wait(2))
        terminal = self.terminal(events, operation)
        worker.join(2)
        self.assertEqual(transcript.faults, [])
        self.assertEqual(operation.expected_receipts, {})
        self.assertEqual(operation.payloads_ended, set())
        self.assertEqual(terminal.status, "failed")
        self.assertEqual(terminal.detail, BEFORE_TRANSMISSION)

    def test_disconnect_during_stream_is_not_explicit_cancel(self):
        held, release = threading.Event(), threading.Event()
        def callback(event):
            if isinstance(event, Transfer) and event.status == "active" and event.progress > 0:
                held.set()
                release.wait(2)
        with tempfile.TemporaryDirectory(prefix="qs-disconnect-stream-") as root:
            path = Path(root) / "fixture.bin"
            path.write_bytes(b"x" * (1024 * 1024))
            backend, events, device, peer, _ = self.sender(callback)
            transcript, control_sent, worker = self.disconnecting_peer(peer, when="first-body")
            backend.send(device.id, (str(path),), "")
            operation = backend._operation
            events.wait(Offer).decide(True)
            try:
                self.assertTrue(held.wait(2), "sender never reached real stream progress")
                self.assertTrue(control_sent.wait(2))
                self.assertTrue(operation.cancel.wait(1), "reader did not abort the held sender")
                self.assertEqual(operation.payloads_ended, set())
            finally:
                release.set()
            terminal = self.terminal(events, operation)
            worker.join(2)
            self.assertEqual(transcript.faults, [])
            received = sum(map(len, transcript.bodies.values()))
            self.assertGreater(received, 0)
            self.assertLess(received, path.stat().st_size)
            self.assertEqual(terminal.status, "failed")
            self.assertEqual(terminal.detail, BEFORE_TRANSMISSION)

    def test_zero_length_and_multiple_files_after_all_last_chunks_are_unverified(self):
        for contents in ((b"",), (b"one", b"", b"three")):
            with self.subTest(sizes=tuple(map(len, contents))), tempfile.TemporaryDirectory(prefix="qs-disconnect-files-") as root:
                paths = [Path(root) / str(index) for index in range(len(contents))]
                for path, data in zip(paths, contents):
                    path.write_bytes(data)
                backend, events, device, peer, _ = self.sender()
                transcript, control_sent, worker = self.disconnecting_peer(peer)
                backend.send(device.id, tuple(map(str, paths)), "")
                operation = backend._operation
                events.wait(Offer).decide(True)
                self.assertTrue(control_sent.wait(2))
                terminal = self.terminal(events, operation)
                worker.join(2)
                self.assertEqual(transcript.faults, [])
                self.assertEqual(list(map(bytes, transcript.bodies.values())), list(contents))
                self.assertEqual(transcript.ended, set(transcript.expected))
                self.assertEqual(operation.payloads_ended, set(operation.expected_receipts))
                self.assertEqual(operation.received_receipts, set())
                self.assertEqual(terminal.status, "failed")
                self.assertEqual(terminal.detail, AFTER_TRANSMISSION)

    def test_duplicate_random_attachment_ids_are_retried_before_sending(self):
        with tempfile.TemporaryDirectory(prefix="qs-id-collision-") as root:
            paths = [Path(root) / 'one', Path(root) / 'two']
            paths[0].write_bytes(b'first')
            paths[1].write_bytes(b'second')
            backend, events, device, peer, _ = self.sender()
            transcript, control_sent, worker = self.disconnecting_peer(peer, kind='all-ack')
            with mock.patch.object(module.secrets, 'randbits', side_effect=[7, 7, 8]):
                backend.send(device.id, tuple(map(str, paths)), '')
                operation = backend._operation
                events.wait(Offer).decide(True)
                self.assertTrue(control_sent.wait(2))
                terminal = self.terminal(events, operation)
            worker.join(2)
            self.assertEqual(transcript.faults, [])
            self.assertEqual(transcript.expected, {7: 5, 8: 6})
            self.assertEqual(terminal.status, 'complete')

    def test_explicit_cancel_error_and_authenticated_ack_keep_their_meanings(self):
        for kind, expected in (("cancel", "cancelled"), ("sharing-cancel", "cancelled"),
                               ("error", "failed"), ("all-ack", "complete")):
            with self.subTest(control=kind):
                backend, events, device, peer, _ = self.sender()
                transcript, control_sent, worker = self.disconnecting_peer(peer, kind=kind)
                backend.send(device.id, (), "fixture")
                operation = backend._operation
                events.wait(Offer).decide(True)
                self.assertTrue(control_sent.wait(2))
                terminal = self.terminal(events, operation)
                worker.join(2)
                self.assertEqual(transcript.faults, [])
                self.assertEqual(transcript.ended, set(transcript.expected))
                self.assertEqual(terminal.status, expected)
                if expected == "complete":
                    self.assertEqual(operation.received_receipts, set(operation.expected_receipts))
                elif kind == "error":
                    self.assertIn("transfer error", terminal.detail)
                else:
                    self.assertIn("peer cancelled", terminal.detail)

    def test_zero_length_file_is_not_finished_until_its_last_chunk_returns(self):
        held, release = threading.Event(), threading.Event()
        def callback(event):
            if isinstance(event, Transfer) and event.detail == "Sending content; receipt not yet acknowledged.":
                held.set()
                release.wait(3)
        with tempfile.TemporaryDirectory(prefix="qs-disconnect-zero-") as root:
            path = Path(root) / "empty"
            path.write_bytes(b"")
            backend, events, device, peer, _ = self.sender(callback)
            transcript, control_sent, worker = self.disconnecting_peer(peer,
                when="before-content", before_control=held)
            backend.send(device.id, (str(path),), "")
            operation = backend._operation
            events.wait(Offer).decide(True)
            try:
                self.assertTrue(held.wait(2))
                self.assertTrue(control_sent.wait(2))
                self.assertTrue(operation.cancel.wait(1))
                self.assertEqual(list(operation.expected_receipts.values()), [0])
                self.assertEqual(operation.payloads_ended, set())
            finally:
                release.set()
            terminal = self.terminal(events, operation)
            worker.join(2)
            self.assertEqual(transcript.faults, [])
            self.assertEqual(transcript.bodies, {})
            self.assertEqual(terminal.status, "failed")
            self.assertEqual(terminal.detail, BEFORE_TRANSMISSION)

    def test_one_finished_file_does_not_make_multi_file_disconnect_post_transmission(self):
        held, release = threading.Event(), threading.Event()
        def callback(event):
            if (isinstance(event, Transfer) and event.status == "active" and event.progress > 0
                    and len(operation.payloads_ended) == 1):
                held.set()
                release.wait(3)
        with tempfile.TemporaryDirectory(prefix="qs-disconnect-partial-files-") as root:
            paths = [Path(root) / "one", Path(root) / "two"]
            paths[0].write_bytes(b"one")
            paths[1].write_bytes(b"x" * (1024 * 1024))
            backend, events, device, peer, _ = self.sender(callback)
            transcript, control_sent, worker = self.disconnecting_peer(peer,
                when="first-last", before_control=held)
            backend.send(device.id, tuple(map(str, paths)), "")
            operation = backend._operation
            events.wait(Offer).decide(True)
            try:
                self.assertTrue(held.wait(2), "sender never held the unfinished second file")
                self.assertTrue(control_sent.wait(2))
                self.assertTrue(operation.cancel.wait(1))
                self.assertEqual(len(operation.payloads_ended), 1)
                self.assertEqual(len(operation.expected_receipts), 2)
            finally:
                release.set()
            terminal = self.terminal(events, operation)
            worker.join(2)
            self.assertEqual(transcript.faults, [])
            self.assertEqual(len(transcript.ended), 1)
            self.assertEqual(terminal.status, "failed")
            self.assertEqual(terminal.detail, BEFORE_TRANSMISSION)

    def test_multi_file_partial_ack_disconnect_is_failed_but_all_matching_acks_complete(self):
        for kind in ("partial-ack", "all-ack"):
            with self.subTest(control=kind), tempfile.TemporaryDirectory(prefix="qs-disconnect-acks-") as root:
                paths = [Path(root) / "one", Path(root) / "empty", Path(root) / "three"]
                for path, data in zip(paths, (b"one", b"", b"three")):
                    path.write_bytes(data)
                backend, events, device, peer, _ = self.sender()
                transcript, control_sent, worker = self.disconnecting_peer(peer, kind=kind)
                backend.send(device.id, tuple(map(str, paths)), "")
                operation = backend._operation
                events.wait(Offer).decide(True)
                self.assertTrue(control_sent.wait(2))
                terminal = self.terminal(events, operation)
                worker.join(2)
                self.assertEqual(transcript.faults, [])
                self.assertEqual(operation.payloads_ended, set(operation.expected_receipts))
                if kind == "partial-ack":
                    self.assertEqual(len(operation.received_receipts), 1)
                    self.assertEqual(terminal.status, "failed")
                    self.assertEqual(terminal.detail, AFTER_TRANSMISSION)
                else:
                    self.assertEqual(operation.received_receipts, set(operation.expected_receipts))
                    self.assertEqual(terminal.status, "complete")
                    self.assertIn("acknowledged", terminal.detail)

    def final_write_race(self, contents, *, fail=False, hold_reader=False):
        from quickshare import send
        text = "fixture" if contents is None else ""
        with tempfile.TemporaryDirectory(prefix="qs-disconnect-race-") as root:
            paths = []
            for index, data in enumerate(contents or ()):
                path = Path(root) / str(index)
                path.write_bytes(data)
                paths.append(str(path))
            count = (len(send.build_text_payload(text, payload_id=1)) if contents is None
                     else sum((len(data) + send.CHUNK_SIZE - 1) // send.CHUNK_SIZE + 1 for data in contents))
            def callback(event):
                if isinstance(event, Transfer) and event.detail == "Sending content; receipt not yet acknowledged.":
                    routed.remaining = count
            backend, events, device, peer, routed = self.sender(callback, HeldWriteSocket)
            routed.fail = fail
            transcript, control_sent, worker = self.disconnecting_peer(peer)
            backend.send(device.id, tuple(paths), text)
            operation = backend._operation
            offer = events.wait(Offer)
            operation.write_lock = lock = ContendedRLock()
            lock.hold_contender = hold_reader
            operation.content_sent = publication = HeldPublication()
            offer.decide(True)
            try:
                self.assertTrue(routed.held.wait(2), "final sendall was never actually held")
                self.assertTrue(control_sent.wait(2), "peer never saw LAST_CHUNK and sent DISCONNECTION")
                self.assertTrue(lock.contended.wait(1), "disconnect reader never contended with the final write")
                self.assertFalse(routed.returned.is_set())
                self.assertNotEqual(operation.payloads_ended, set(operation.expected_receipts))
                self.assertFalse(operation.content_sent.is_set())
                self.assertFalse(operation.cancel.is_set(), "reader classified an unresolved final write")
                routed.release.set()
                if not fail:
                    self.assertTrue(publication.entered.wait(1))
                if hold_reader:
                    self.assertTrue(lock.acquired.wait(1), "disconnect reader never acquired the final-write lock")
                    self.assertTrue(routed.closing.wait(1), "sender never reached its finally socket close")
                    self.assertFalse(operation.done.wait(.05), "sender finalized before its observed disconnect was classified")
                    lock.release_contender.set()
                self.assertTrue(operation.cancel.wait(1), "disconnect was lost to sender finalization")
                expected = BEFORE_TRANSMISSION if fail else AFTER_TRANSMISSION
                self.assertEqual(operation.cancel_detail, expected)
                self.assertFalse(publication.is_set(), "test did not hold the later content_sent publication")
            finally:
                routed.release.set()
                lock.release_contender.set()
                publication.release.set()
            terminal = self.terminal(events, operation)
            worker.join(2)
            self.assertFalse(worker.is_alive())
            self.assertEqual(transcript.faults, [])
            self.assertEqual(transcript.ended, set(transcript.expected))
            self.assertEqual(list(map(bytes, transcript.bodies.values())),
                             [text.encode()] if contents is None else list(contents))
            self.assertEqual(operation.received_receipts, set())
            self.assertEqual(routed.returned.is_set(), not fail)
            self.assertEqual(terminal.status, "failed")
            self.assertEqual(terminal.detail, expected)
            if fail:
                self.assertNotEqual(operation.payloads_ended, set(operation.expected_receipts))
            else:
                self.assertEqual(operation.payloads_ended, set(operation.expected_receipts))

    def test_final_write_race_waits_for_return_not_content_sent_publication(self):
        for repetition in range(10):
            for contents in (None, (b"",), (b"one", b"", b"three")):
                with self.subTest(repetition=repetition, contents=contents):
                    self.final_write_race(contents)

    def test_failed_final_write_is_not_transmission_finished(self):
        for repetition in range(10):
            for contents in (None, (b"",)):
                with self.subTest(repetition=repetition, contents=contents):
                    self.final_write_race(contents, fail=True)

    def test_sender_finalization_waits_for_observed_disconnect_after_failed_write(self):
        self.final_write_race(None, fail=True, hold_reader=True)

    def test_sender_fix_preserves_legacy_incoming_pending_consent_policy(self):
        # Scope guard: do not silently change receiver status policy merely
        # because the shared transport helper now has a distinct exception.
        from quickshare import send
        from quickshare.proto import offline_wire_formats_pb2 as off
        from test_backend_receive import ReceiveBackendTests
        fixture = ReceiveBackendTests()
        self.addCleanup(lambda: self.assertTrue(fixture.doCleanups()))
        backend, events, output, advert = fixture.visible(
            limits=module.Limits(io_timeout=1, offer_timeout=2))
        _, _, _, writer = fixture.client(advert)
        for value in send.build_text_introduction("not sent", payload_id=101, is_link=False):
            writer(value)
        offer = events.wait(Offer)
        operation = backend._operation
        writer(off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
            type=off.V1Frame.DISCONNECTION, disconnection=off.DisconnectionFrame())).SerializeToString())
        terminal = self.terminal(events, operation)
        self.assertEqual(terminal.status, "cancelled")
        self.assertIn("peer cancelled or disconnected", terminal.detail)
        offer.decide(True)
        self.assertEqual(list(output.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
