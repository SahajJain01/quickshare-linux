"""Backend adapter tests. Only fixture files, socketpairs and loopback peers.

No mDNS is started by these tests; discovery and advertisement are injected.
"""
import importlib
import importlib.util
import queue
import select
import socket
import tempfile
from pathlib import Path
import threading
import time
import unittest
from types import SimpleNamespace

from qsdesktop.interface import Devices, Error, Offer, Transfer, Visibility


def eventually(predicate, timeout=3):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(.005)
    raise AssertionError("bounded wait expired")


class Events:
    def __init__(self):
        self.items = []
        self.cv = threading.Condition()

    def __call__(self, event):
        with self.cv:
            self.items.append(event)
            self.cv.notify_all()

    def wait(self, kind, predicate=lambda _: True, timeout=3):
        end = time.monotonic() + timeout
        with self.cv:
            while True:
                for item in self.items:
                    if isinstance(item, kind) and predicate(item):
                        return item
                remaining = end - time.monotonic()
                if remaining <= 0:
                    raise AssertionError("expected backend event was not emitted")
                self.cv.wait(remaining)


class PairSocket:
    """A real socketpair transport, replacing only LAN bind/connect routing."""
    def __init__(self, raw):
        self.raw = raw
        self.bound = None
        self.connected = None

    def bind(self, address):
        self.bound = address

    def connect(self, address):
        self.connected = address

    def __getattr__(self, name):
        return getattr(self.raw, name)


class BackendTests(unittest.TestCase):
    def module(self):
        self.assertIsNotNone(importlib.util.find_spec("qsdesktop.backend"),
                             "the real backend adapter is not implemented")
        return importlib.import_module("qsdesktop.backend")

    def test_passive_until_explicit_browse_and_browse_returns_promptly(self):
        module = self.module()
        entered, release = threading.Event(), threading.Event()
        calls = []

        def discover(seconds, *, address, cancel):
            calls.append((seconds, address))
            entered.set()
            while not release.wait(.01):
                if cancel.is_set():
                    return []
            return [SimpleNamespace(endpoint_id=b"TEST", device_name="Peer", address="127.0.0.1", port=1234)]

        def forbidden(*args, **kwargs):
            self.fail("invisible backend opened a socket or advertiser")

        backend = module.QuickShareBackend(address="127.0.0.1", discover_fn=discover,
                                           socket_factory=forbidden, advertiser_factory=forbidden)
        self.addCleanup(backend.close)
        events = Events()
        self.assertEqual(calls, [])
        backend.subscribe(events)
        self.assertEqual(events.items, [])
        started = time.monotonic()
        backend.browse()
        self.assertLess(time.monotonic() - started, .2)
        self.assertTrue(entered.wait(1))
        self.assertEqual(events.items, [])
        release.set()
        found = events.wait(Devices)
        self.assertEqual([(d.name) for d in found.items], ["Peer"])
        self.assertEqual(calls, [(2.0, "127.0.0.1")])
        self.assertFalse(any(isinstance(e, Visibility) for e in events.items))


    def outgoing(self, **overrides):
        module = self.module()
        event_handler = overrides.pop("event_handler", None)
        client, peer = socket.socketpair()
        self.addCleanup(peer.close)
        self.addCleanup(client.close)
        peer.settimeout(2)
        routed = PairSocket(client)
        options = dict(address="127.0.0.1", socket_factory=lambda *_: routed,
                       discover_fn=lambda *_, **__: [SimpleNamespace(
                           endpoint_id=b"TEST", device_name="Peer", address="127.0.0.1", port=1234)])
        options.update(overrides)
        backend = module.QuickShareBackend(**options)
        self.addCleanup(backend.close)
        events = Events()
        def callback(event):
            events(event)
            if event_handler is not None:
                event_handler(event)
        backend.subscribe(callback)
        backend.browse()
        device = events.wait(Devices).items[0]
        return backend, events, device, peer, routed

    def peer_receiver(self, peer, *, seen_types=None, **options):
        from quickshare import framing, receive, server
        directory = tempfile.TemporaryDirectory(prefix="qs-backend-peer-")
        self.addCleanup(directory.cleanup)
        results, faults = [], []
        handshake = threading.Event()

        def approve(files, pin, texts):
            if seen_types is not None:
                seen_types.extend(item.type for item in texts)
            handshake.set()
            return True

        def work():
            session = None
            try:
                channel, pin = server._run_handshake(peer)
                session = receive.ReceiveSession(channel=channel, pin=pin,
                    output_dir=Path(directory.name), on_offer=approve,
                    on_text=lambda item: results.append(item.body),
                    channel_send=lambda payload: framing.send_frame(peer, payload), **options)
                session.start()
                while True:
                    result = session.handle_encrypted_frame(framing.recv_frame(peer))
                    if result is not None:
                        results.append(result)
                        break
            except Exception as exc:
                faults.append(exc)
            finally:
                if session is not None:
                    session.discard_incomplete()
        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 3)
        return handshake, results, faults, worker

    def test_standalone_web_links_have_url_metadata_without_changing_content(self):
        from quickshare.proto.wire_format_pb2 import TextMetadata as T
        for value, kind in [('https://example.org/a?q=2#b', T.URL), ('HTTP://example.org', T.URL),
                            ('see https://example.org', T.TEXT), ('https://example.org\nnext', T.TEXT),
                            ('https://user:pass@example.org', T.TEXT), ('https://[', T.TEXT),
                            ('https://example.org:99999', T.TEXT), ('file:///tmp/x', T.TEXT)]:
            with self.subTest(value=value):
                backend, events, device, peer, _ = self.outgoing()
                seen = []
                ready, results, faults, worker = self.peer_receiver(peer, seen_types=seen)
                backend.send(device.id, (), value)
                offer = events.wait(Offer)
                self.assertTrue(ready.wait(2))
                self.assertEqual(results, [])
                offer.decide(True)
                events.wait(Transfer, lambda e: e.status == 'complete')
                worker.join(2)
                self.assertEqual(faults, [])
                self.assertEqual(results, [value, []])
                self.assertEqual(seen, [kind])
                self.assertIn('link' if kind == T.URL else 'text', offer.summary.lower())

    def test_outgoing_text_waits_for_explicit_one_shot_pin_then_real_ack(self):
        backend, events, device, peer, routed = self.outgoing()
        handshake, results, faults, worker = self.peer_receiver(peer)
        self.assertTrue(callable(getattr(backend, "send", None)), "sending is not implemented")
        started = time.monotonic()
        backend.send(device.id, (), "fixture 🌍")
        self.assertLess(time.monotonic() - started, .2)
        offer = events.wait(Offer)
        self.assertFalse(offer.incoming)
        self.assertTrue(offer.pin.isascii() and offer.pin.isdigit())
        self.assertTrue(handshake.wait(1))
        # The authenticated introduction is intentionally sent before local
        # comparison so the receiver can display the same PIN. Content is not.
        self.assertEqual(results, [])
        offer.decide(True)
        offer.decide(False)
        completed = events.wait(Transfer, lambda e: e.status == "complete")
        worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(faults, [])
        self.assertEqual(results, ["fixture 🌍", []])
        self.assertEqual(routed.bound, ("127.0.0.1", 0))
        self.assertEqual(routed.connected, ("127.0.0.1", 1234))
        self.assertIn("acknowledged", completed.detail.lower())
        self.assertEqual(completed.progress, 1.0)


    def test_cancel_pending_pin_closes_socket_and_late_choice_cannot_send(self):
        backend, events, device, peer, routed = self.outgoing()
        handshake_done = threading.Event()
        _, bodies, faults, worker = self.scripted_peer(peer, accept="hold", intro_seen=handshake_done)
        backend.send(device.id, (), "must not send")
        offer = events.wait(Offer)
        self.assertTrue(handshake_done.wait(1))
        pending = events.wait(Transfer, lambda e: e.status == "pending")
        backend.cancel("not-the-session")
        self.assertEqual(select.select([peer], [], [], .03)[0], [])
        backend.cancel(pending.id)
        offer.decide(True)
        terminal = events.wait(Transfer, lambda e: e.status == "cancelled")
        worker.join(2)
        self.assertEqual(terminal.id, pending.id)
        self.assertEqual(peer.recv(1), b"")
        self.assertEqual(routed.fileno(), -1)
        self.assertEqual(faults, [])
        self.assertEqual(bodies, [])
        self.assertFalse(any(isinstance(e, Transfer) and e.status == "complete" for e in events.items))

    def test_mixed_files_and_text_rejected_explicitly_before_connect(self):
        backend, events, device, peer, routed = self.outgoing()
        with self.assertRaisesRegex(ValueError, "[Mm]ixed.*separate"):
            backend.send(device.id, ("fixture.txt",), "text")
        self.assertIsNone(routed.connected)


    def test_outgoing_files_use_one_consent_and_require_all_payload_receipts(self):
        with tempfile.TemporaryDirectory(prefix="qs-backend-send-") as root:
            paths = [Path(root) / "one.bin", Path(root) / "empty.txt"]
            paths[0].write_bytes(b"A" * (128 * 1024 + 7))
            paths[1].write_bytes(b"")
            backend, events, device, peer, _ = self.outgoing()
            _, results, faults, worker = self.peer_receiver(peer)
            try:
                backend.send(device.id, tuple(str(p) for p in paths), "")
            except ValueError:
                self.fail("backend rejected a supported files-only session")
            offer = events.wait(Offer)
            self.assertIn("2 file", offer.summary)
            self.assertNotIn(str(root), offer.summary)
            offer.decide(True)
            complete = events.wait(Transfer, lambda e: e.status == "complete")
            worker.join(2)
            self.assertEqual(faults, [])
            self.assertEqual(len(results), 1)
            self.assertEqual([p.read_bytes() for p in results[0]], [p.read_bytes() for p in paths])
            self.assertEqual(complete.progress, 1.0)
            self.assertEqual(sum(isinstance(e, Offer) for e in events.items), 1)


    def scripted_peer(self, peer, *, ack="valid", accept=True, intro_seen=None, control_sent=None, response_delay=0):
        """Real encrypted peer; lets us vary receipts without monkeypatching globals."""
        from quickshare import framing, receive, send, server
        from quickshare.proto import offline_wire_formats_pb2 as off
        from quickshare.proto import wire_format_pb2 as wf
        bodies, faults = [], []
        arrived = threading.Event()

        def work():
            try:
                channel, _ = server._run_handshake(peer)
                def writer(value):
                    framing.send_frame(peer, channel.encrypt(value))
                for value in receive.build_paired_key_encryption_frame():
                    writer(value)
                send._recv_sharing_frame(peer, channel)
                for value in receive.build_paired_key_result_frame():
                    writer(value)
                send._recv_sharing_frame(peer, channel)
                intro = wf.Frame.FromString(send._recv_sharing_frame(peer, channel)).v1.introduction
                if intro_seen is not None:
                    intro_seen.set()
                if accept == "hold":
                    data = peer.recv(1)
                    if data:
                        raise AssertionError("content before remote approval")
                    return
                if response_delay:
                    writer(off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
                        type=off.V1Frame.KEEP_ALIVE, keep_alive=off.KeepAliveFrame(ack=False, seq_num=55))).SerializeToString())
                    reply = off.OfflineFrame.FromString(channel.decrypt(framing.recv_frame(peer)))
                    if reply.v1.type != off.V1Frame.KEEP_ALIVE or not reply.v1.keep_alive.ack:
                        raise AssertionError("missing pending-approval keepalive acknowledgement")
                    if control_sent is not None:
                        control_sent.set()
                    time.sleep(response_delay)
                for value in receive.build_connection_response_frame(accept):
                    writer(value)
                if not accept:
                    return
                pending = {m.payload_id: m.size for m in list(intro.file_metadata) + list(intro.text_metadata)}
                receipts = pending.copy()
                while pending:
                    frame = off.OfflineFrame.FromString(channel.decrypt(framing.recv_frame(peer)))
                    pt = frame.v1.payload_transfer
                    bodies.append(pt.payload_chunk.body)
                    if pt.payload_chunk.flags & off.PayloadTransferFrame.PayloadChunk.LAST_CHUNK:
                        pending.pop(pt.payload_header.id)
                arrived.set()
                if ack == "keepalive-then-valid":
                    writer(off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
                        type=off.V1Frame.KEEP_ALIVE, keep_alive=off.KeepAliveFrame(ack=False, seq_num=7))).SerializeToString())
                    if control_sent is not None:
                        control_sent.set()
                    reply = off.OfflineFrame.FromString(channel.decrypt(framing.recv_frame(peer)))
                    if reply.v1.type != off.V1Frame.KEEP_ALIVE or not reply.v1.keep_alive.ack or reply.v1.keep_alive.seq_num != 7:
                        raise AssertionError("missing authenticated keepalive acknowledgement")
                elif ack in ("cancel-then-valid", "error-then-valid"):
                    control = off.OfflineFrame.FromString(receive.build_payload_canceled(next(iter(receipts))))
                    if ack == "error-then-valid":
                        control.v1.payload_transfer.control_message.event = off.PayloadTransferFrame.ControlMessage.PAYLOAD_ERROR
                    writer(control.SerializeToString())
                    if control_sent is not None:
                        control_sent.set()
                if ack != "none":
                    for index, (payload_id, size) in enumerate(receipts.items()):
                        if ack == "last-only" and index != len(receipts) - 1:
                            continue
                        frame = off.OfflineFrame.FromString(receive.build_payload_received_ack(payload_id, size))
                        if ack == "invalid-version":
                            frame.ClearField("version")
                        elif ack == "wrong-offset":
                            frame.v1.payload_transfer.control_message.offset += 1
                        elif ack == "data-plus-control":
                            frame.v1.payload_transfer.payload_chunk.body = b"not a control frame"
                        writer(frame.SerializeToString())
            except Exception as exc:
                if not (ack in ("cancel-then-valid", "error-then-valid") and isinstance(exc, OSError)):
                    faults.append(exc)
            finally:
                if accept != "hold":
                    peer.close()
        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 3)
        return arrived, bodies, faults, worker

    def test_malformed_authenticated_ack_is_not_a_receipt(self):
        backend, events, device, peer, _ = self.outgoing()
        arrived, bodies, faults, worker = self.scripted_peer(peer, ack="invalid-version")
        backend.send(device.id, (), "witness")
        events.wait(Offer).decide(True)
        self.assertTrue(arrived.wait(2), "negative receipt test never received the actual payload")
        terminal = events.wait(Transfer, lambda e: e.status in ("complete", "failed"))
        worker.join(2)
        self.assertEqual(faults, [])
        self.assertEqual(b"".join(bodies), b"witness")
        self.assertEqual(terminal.status, "failed", "invalid ACK envelope was treated as confirmed receipt")
        self.assertIn("receipt unverified", terminal.detail.lower())


    def test_discovery_only_admits_valid_same_interface_peers(self):
        module = self.module()
        def item(endpoint=b"TEST", address="127.0.0.1", port=1234):
            return SimpleNamespace(endpoint_id=endpoint, device_name="Peer", address=address, port=port)
        supplied = [item(), item(), item(b"OTHR", "192.0.2.1"), item(b"THRD", "224.0.0.1"),
                    item(b"PORT", port=0), item(b"BOOL", port=True), item(b"bad")]
        backend = module.QuickShareBackend(address="127.0.0.1", discover_fn=lambda *a, **kw: supplied)
        self.addCleanup(backend.close)
        events = Events()
        backend.subscribe(events)
        backend.browse()
        found = events.wait(Devices)
        self.assertEqual(len(found.items), 1, "untrusted discovery escaped address/identity/port/deduplication checks")


    def test_nonfinite_unbounded_or_disabled_limits_are_rejected(self):
        module = self.module()
        for key in ("browse_seconds", "connect_timeout", "io_timeout", "offer_timeout",
                    "session_timeout", "ack_timeout", "visibility_seconds", "device_ttl"):
            for value in (0, -1, True, float("nan"), float("inf")):
                with self.subTest(key=key, case=str(value)), self.assertRaises(ValueError):
                    module.Limits(**{key: value})
        for key, value in (("visibility_seconds", 601), ("max_files", 10000),
                           ("max_text_bytes", 0), ("max_discovered", -1)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                module.Limits(**{key: value})
        self.assertEqual(module.Limits().visibility_seconds, 600)


    def test_offer_deadline_closes_socket_even_while_ui_callback_is_held(self):
        module = self.module()
        entered, release = threading.Event(), threading.Event()
        def hold_offer(event):
            if isinstance(event, Offer):
                entered.set()
                release.wait(2)
        backend, events, device, peer, _ = self.outgoing(
            limits=module.Limits(offer_timeout=.1), event_handler=hold_offer)
        _, _, faults, worker = self.scripted_peer(peer, accept="hold")
        backend.send(device.id, (), "never transmitted")
        try:
            self.assertTrue(entered.wait(2), "deadline test never reached a held consent callback")
            worker.join(1)
            self.assertEqual(faults, [])
            peer.settimeout(.5)
            try:
                self.assertEqual(peer.recv(1), b"")
            except TimeoutError:
                self.fail("consent deadline left a live socket while callback was held")
        finally:
            release.set()
            backend.close()
            self.assertTrue(backend.wait_closed(2))
            worker.join(2)


    def test_transmission_without_valid_receipt_is_not_complete(self):
        for mode in ("none", "wrong-offset", "data-plus-control"):
            with self.subTest(mode=mode):
                backend, events, device, peer, _ = self.outgoing()
                arrived, bodies, faults, worker = self.scripted_peer(peer, ack=mode)
                backend.send(device.id, (), "fixture")
                events.wait(Offer).decide(True)
                self.assertTrue(arrived.wait(2))
                terminal = events.wait(Transfer, lambda e: e.status in ("complete", "failed"))
                worker.join(2)
                self.assertEqual(faults, [])
                self.assertEqual(b"".join(bodies), b"fixture")
                self.assertEqual(terminal.status, "failed")
                self.assertIn("receipt unverified", terminal.detail.lower())

    def test_only_last_file_receipt_cannot_confirm_the_whole_session(self):
        with tempfile.TemporaryDirectory(prefix="qs-backend-receipts-") as root:
            paths = [Path(root) / "one", Path(root) / "two"]
            for path in paths:
                path.write_bytes(b"fixture")
            backend, events, device, peer, _ = self.outgoing()
            arrived, bodies, faults, worker = self.scripted_peer(peer, ack="last-only")
            backend.send(device.id, tuple(str(p) for p in paths), "")
            events.wait(Offer).decide(True)
            self.assertTrue(arrived.wait(2))
            terminal = events.wait(Transfer, lambda e: e.status in ("complete", "failed"))
            worker.join(2)
            self.assertEqual(faults, [])
            self.assertEqual(b"".join(bodies), b"fixturefixture")
            self.assertEqual(terminal.status, "failed")
            self.assertIn("receipt unverified", terminal.detail.lower())

    def test_receiver_decline_prevents_content_transmission(self):
        backend, events, device, peer, _ = self.outgoing()
        _, bodies, faults, worker = self.scripted_peer(peer, accept=False)
        backend.send(device.id, (), "must never be transmitted")
        events.wait(Offer).decide(True)
        events.wait(Transfer, lambda e: e.status == "cancelled")
        worker.join(2)
        self.assertEqual(faults, [])
        self.assertEqual(bodies, [])
        self.assertFalse(any(isinstance(e, Transfer) and e.status == "complete" for e in events.items))

    def test_outgoing_file_quotas_and_symlink_are_rejected_before_connect(self):
        module = self.module()
        with tempfile.TemporaryDirectory(prefix="qs-backend-quota-") as root:
            path = Path(root) / "file"
            path.write_bytes(b"three")
            link = Path(root) / "redirect"
            link.symlink_to(path)
            for chosen in (path, link):
                with self.subTest(kind=chosen.name):
                    backend, events, device, _, routed = self.outgoing(limits=module.Limits(max_file_bytes=2))
                    backend.send(device.id, (str(chosen),), "")
                    events.wait(Transfer, lambda e: e.status == "failed")
                    self.assertIsNone(routed.connected)
                    self.assertFalse(any(isinstance(e, Offer) for e in events.items))

    def test_discovery_cancellation_ignores_late_results_and_duplicate_browse(self):
        module = self.module()
        entered, ended = threading.Event(), threading.Event()
        calls = []
        def discover(seconds, *, address, cancel):
            calls.append(True)
            entered.set()
            cancel.wait(2)
            ended.set()
            return [SimpleNamespace(endpoint_id=b"TEST", device_name="Late", address=address, port=1234)]
        backend = module.QuickShareBackend(address="127.0.0.1", discover_fn=discover)
        events = Events()
        backend.subscribe(events)
        backend.browse()
        self.assertTrue(entered.wait(1))
        backend.browse()
        backend.close()
        self.assertTrue(backend.wait_closed(2))
        self.assertTrue(ended.is_set())
        self.assertEqual(calls, [True])
        self.assertEqual(events.items, [])

    def test_discovery_records_are_snapshotted_before_send(self):
        supplied = SimpleNamespace(endpoint_id=b"TEST", device_name="Original", address="127.0.0.1", port=1234)
        backend, events, device, peer, routed = self.outgoing(discover_fn=lambda *a, **kw: [supplied])
        supplied.address, supplied.port, supplied.device_name = "192.0.2.1", 9999, "Changed"
        _, _, faults, worker = self.scripted_peer(peer)
        backend.send(device.id, (), "fixture")
        offer = events.wait(Offer)
        self.assertEqual(offer.peer, "Original")
        offer.decide(True)
        events.wait(Transfer, lambda e: e.status == "complete")
        worker.join(2)
        self.assertEqual(faults, [])
        self.assertEqual(routed.connected, ("127.0.0.1", 1234))

    def test_stale_device_needs_fresh_browse_before_connect(self):
        module = self.module()
        backend, _, device, _, routed = self.outgoing(limits=module.Limits(device_ttl=.02))
        threading.Event().wait(.04)
        with self.assertRaisesRegex(ValueError, "Find and select"):
            backend.send(device.id, (), "fixture")
        self.assertIsNone(routed.connected)

    def test_session_absolute_deadline_stops_a_trickling_handshake(self):
        module = self.module()
        backend, events, device, peer, routed = self.outgoing(
            limits=module.Limits(session_timeout=.2, io_timeout=.1))
        sent = threading.Event()
        stop = threading.Event()
        def trickle():
            try:
                peer.sendall((200).to_bytes(4, "big"))
                while not stop.wait(.02):
                    peer.sendall(b"x")
                    sent.set()
            except OSError:
                pass
        worker = threading.Thread(target=trickle, daemon=True)
        worker.start()
        try:
            backend.send(device.id, (), "fixture")
            self.assertTrue(sent.wait(1), "timeout test never delivered real trickle bytes")
            terminal = events.wait(Transfer, lambda e: e.status == "failed", timeout=1)
            self.assertEqual(routed.fileno(), -1)
            self.assertIn("timed out", terminal.detail.lower())
            self.assertFalse(any(isinstance(e, Offer) for e in events.items))
        finally:
            stop.set()
            worker.join(2)
            backend.close()
            self.assertTrue(backend.wait_closed(2))

    def test_methods_require_subscription_and_close_is_idempotent(self):
        from qsdesktop.interface import BackendUnavailable
        module = self.module()
        backend = module.QuickShareBackend(address="127.0.0.1")
        for action in (backend.browse, lambda: backend.send("x", (), "fixture"),
                       lambda: backend.set_visible(True), lambda: backend.cancel("x")):
            with self.assertRaises(BackendUnavailable):
                action()
        backend.close()
        backend.close()
        with self.assertRaises(BackendUnavailable):
            backend.subscribe(lambda _: None)
        self.assertTrue(backend.wait_closed(1))


    def test_explicit_off_revokes_pending_offer_even_if_already_invisible(self):
        backend, events, device, peer, _ = self.outgoing()
        _, _, faults, worker = self.scripted_peer(peer, accept="hold")
        backend.send(device.id, (), "do not send")
        offer = events.wait(Offer)
        self.assertEqual(faults, [])
        try:
            backend.set_visible(False)
            events.wait(Transfer, lambda e: e.status == "cancelled", timeout=.5)
            offer.decide(True)
            self.assertEqual(peer.recv(1), b"")
        finally:
            backend.close()
            self.assertTrue(backend.wait_closed(2))
            worker.join(2)


    def test_oversize_text_is_rejected_before_utf8_allocation(self):
        module = self.module()
        encoded = []
        class Oversize(str):
            def encode(self, *args, **kwargs):
                encoded.append(True)
                return super().encode(*args, **kwargs)
        backend, _, device, _, routed = self.outgoing(limits=module.Limits(max_text_bytes=8))
        with self.assertRaises(ValueError):
            backend.send(device.id, (), Oversize("x" * 9))
        self.assertEqual(encoded, [], "an over-quota UI request performed an unbounded encoding allocation")
        self.assertIsNone(routed.connected)


if __name__ == "__main__":
    unittest.main()
