"""Audit regressions: real two-ended backends and adversarial local peers only."""
import importlib
from pathlib import Path
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest

from qsdesktop.interface import Devices, Offer, Transfer, Visibility
from test_backend import Events, eventually
from test_backend_receive import Advertisements


class CountingSocket:
    def __init__(self, raw):
        self.raw = raw
        self.writes = []

    def sendall(self, data):
        self.raw.sendall(data)
        self.writes.append(len(data))

    def __getattr__(self, name):
        return getattr(self.raw, name)


class DeniedDeviceSocket:
    """Exercise real rootless IP_UNICAST_IF fallback, not synthetic routing."""
    def __init__(self, raw):
        self.raw = raw

    def setsockopt(self, level, option, value):
        if level == socket.SOL_SOCKET and option == socket.SO_BINDTODEVICE:
            raise PermissionError("fixture denies device pinning")
        self.raw.setsockopt(level, option, value)

    def accept(self):
        child, address = self.raw.accept()
        return DeniedDeviceSocket(child), address

    def __getattr__(self, name):
        return getattr(self.raw, name)


class AuditBackendTests(unittest.TestCase):
    def two_backends(self, socket_factory=socket.socket):
        module = importlib.import_module("qsdesktop.backend")
        directory = tempfile.TemporaryDirectory(prefix="qs-audit-two-ended-")
        self.addCleanup(directory.cleanup)
        output = Path(directory.name) / "received"
        advertisements, received, sent = Advertisements(), Events(), Events()
        limits = module.Limits(offer_timeout=2, session_timeout=5, io_timeout=1)
        receiver = module.QuickShareBackend(address="127.0.0.1", output_dir=output,
            advertiser_factory=advertisements, limits=limits, socket_factory=socket_factory)
        receiver.subscribe(received)
        self.addCleanup(lambda: (receiver.close(), self.assertTrue(receiver.wait_closed(3))))
        receiver.set_visible(True)
        received.wait(Visibility, lambda event: event.visible)
        advert = advertisements.instances[0]
        sockets = []
        def counted_socket(*args):
            item = CountingSocket(socket_factory(*args))
            sockets.append(item)
            return item
        sender = module.QuickShareBackend(address="127.0.0.1", limits=limits,
            socket_factory=counted_socket, discover_fn=lambda *args, **kw: [SimpleNamespace(
                endpoint_id=advert.endpoint_id, device_name="Fixture receiver", address=advert.address, port=advert.port)])
        sender.subscribe(sent)
        self.addCleanup(lambda: (sender.close(), self.assertTrue(sender.wait_closed(3))))
        sender.browse()
        device = sent.wait(Devices).items[0]
        sender.send(device.id, (), "two-ended fixture")
        local = sent.wait(Offer, timeout=.8)
        remote = received.wait(Offer, timeout=.8)
        self.assertEqual(local.pin, remote.pin)
        self.assertFalse(local.incoming)
        self.assertTrue(remote.incoming)
        self.assertEqual(list(output.iterdir()), [])
        return sender, receiver, sent, received, local, remote, output, sockets[0]

    def assert_no_content(self, output, wire, count):
        # Both prompts were positively witnessed before sampling wire activity.
        threading.Event().wait(.08)
        self.assertEqual(len(wire.writes), count, "content was transmitted before both approvals")
        self.assertEqual(list(output.iterdir()), [])

    def test_two_backend_sender_approval_alone_cannot_transmit_content(self):
        sender, receiver, sent, received, local, remote, output, wire = self.two_backends()
        count = len(wire.writes)
        self.assert_no_content(output, wire, count)
        local.decide(True)
        self.assert_no_content(output, wire, count)
        remote.decide(True)
        sent.wait(Transfer, lambda event: event.status == "complete")
        received.wait(Transfer, lambda event: event.status == "complete")
        self.assertEqual([p.read_text() for p in output.iterdir()], ["two-ended fixture"])

    def test_two_backend_receiver_approval_alone_cannot_transmit_content(self):
        sender, receiver, sent, received, local, remote, output, wire = self.two_backends()
        count = len(wire.writes)
        remote.decide(True)
        self.assertTrue(sender._operation.remote_accepted.wait(.5), "remote approval was never actually received")
        self.assert_no_content(output, wire, count)
        local.decide(True)
        sent.wait(Transfer, lambda event: event.status == "complete")
        received.wait(Transfer, lambda event: event.status == "complete")

    def test_two_backend_sender_reject_revokes_peer_prompt_without_content(self):
        sender, receiver, sent, received, local, remote, output, wire = self.two_backends()
        count = len(wire.writes)
        local.decide(False)
        sent.wait(Transfer, lambda event: event.status == "cancelled", timeout=.6)
        received.wait(Transfer, lambda event: event.status == "cancelled", timeout=.6)
        remote.decide(True)  # A queued UI decision cannot resurrect this session.
        self.assert_no_content(output, wire, count)

    def test_two_backend_receiver_reject_revokes_sender_prompt_without_content(self):
        sender, receiver, sent, received, local, remote, output, wire = self.two_backends()
        count = len(wire.writes)
        remote.decide(False)
        received.wait(Transfer, lambda event: event.status == "cancelled", timeout=.6)
        sent.wait(Transfer, lambda event: event.status == "cancelled", timeout=.6)
        local.decide(True)
        self.assert_no_content(output, wire, count)


    @staticmethod
    def adapters(prefix=8, address="127.0.0.1", name="lo"):
        return [SimpleNamespace(nice_name=name, index=socket.if_nametoindex("lo"),
            ips=[SimpleNamespace(is_IPv4=True, ip=address, network_prefix=prefix)])]

    def test_same_ip_changed_netmask_is_rejected_before_connect(self):
        from unittest import mock
        from test_backend import PairSocket
        module = importlib.import_module("qsdesktop.backend")
        client, peer = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(peer.close)
        routed = PairSocket(client)
        state = self.adapters()
        observations = []
        def interfaces():
            observations.append(state[0].ips[0].network_prefix)
            return state
        with mock.patch("ifaddr.get_adapters", side_effect=interfaces):
            backend = module.QuickShareBackend(address="127.0.0.1", socket_factory=lambda *args: routed,
                limits=module.Limits(io_timeout=.1), discover_fn=lambda *args, **kw: [SimpleNamespace(
                    endpoint_id=b"TEST", device_name="Fixture", address="127.0.0.1", port=1234)])
            events = Events()
            backend.subscribe(events)
            try:
                backend.browse()
                device = events.wait(Devices).items[0]
                self.assertIn(8, observations)
                state[:] = self.adapters(prefix=16)
                backend.send(device.id, (), "must not connect on a changed network")
                events.wait(Transfer, lambda event: event.status == "failed")
                self.assertIsNone(routed.connected, "a stale cached netmask authorized a connection")
                self.assertIn(16, observations, "network state was never re-read for this operation")
            finally:
                backend.close()
                self.assertTrue(backend.wait_closed(2))

    def test_network_change_after_both_prompts_revokes_before_content(self):
        from unittest import mock
        state = self.adapters()
        with mock.patch("ifaddr.get_adapters", side_effect=lambda: state):
            sender, receiver, sent, received, local, remote, output, wire = self.two_backends()
            count = len(wire.writes)
            state[:] = self.adapters(prefix=16)
            local.decide(True)
            remote.decide(True)
            result = sent.wait(Transfer, lambda event: event.status in ("failed", "complete"))
            self.assertEqual(result.status, "failed", "a changed network retained old consent/discovery authority")
            self.assert_no_content(output, wire, count)


    def test_real_tcp_sockets_are_pinned_to_selected_output_interface(self):
        sender, receiver, sent, received, local, remote, output, wire = self.two_backends()
        index = socket.if_nametoindex("lo")
        for raw in (wire.raw, receiver._listener, receiver._operation.sock.raw):
            device = raw.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 64).rstrip(b"\0")
            unicast_index = raw.getsockopt(socket.IPPROTO_IP, getattr(socket, "IP_UNICAST_IF", 50))
            self.assertTrue(device == b"lo" or unicast_index == socket.htonl(index),
                            "source-address bind alone did not pin routing to the selected interface")
        local.decide(False)
        sent.wait(Transfer, lambda event: event.status == "cancelled")


    def pair_sender(self, callback=None):
        from test_backend import PairSocket
        module = importlib.import_module("qsdesktop.backend")
        raw, peer = socket.socketpair()
        self.addCleanup(raw.close)
        self.addCleanup(peer.close)
        peer.settimeout(2)
        routed = PairSocket(raw)
        backend = module.QuickShareBackend(address="127.0.0.1", socket_factory=lambda *args: routed,
            limits=module.Limits(io_timeout=.4, offer_timeout=1),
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

    def malformed_paired_peer(self, peer, mutation):
        from quickshare import framing, receive, send, server
        from quickshare.proto import wire_format_pb2 as wf
        stage, introductions, faults = threading.Event(), [], []
        def worker():
            try:
                channel, _ = server._run_handshake(peer)
                outer_mutated = False
                def writer(value):
                    nonlocal outer_mutated
                    if mutation == "wrong-outer-version" and not outer_mutated:
                        from quickshare.proto import offline_wire_formats_pb2 as off
                        outer = off.OfflineFrame.FromString(value)
                        outer.ClearField("version")
                        value = outer.SerializeToString()
                        outer_mutated = True
                    framing.send_frame(peer, channel.encrypt(value))
                encryption = wf.Frame(version=wf.Frame.V1, v1=wf.V1Frame(type=wf.V1Frame.PAIRED_KEY_ENCRYPTION,
                    paired_key_encryption=wf.PairedKeyEncryptionFrame(signed_data=b"fixture", secret_id_hash=b"hash")))
                result = wf.Frame(version=wf.Frame.V1, v1=wf.V1Frame(type=wf.V1Frame.PAIRED_KEY_RESULT,
                    paired_key_result=wf.PairedKeyResultFrame(status=wf.PairedKeyResultFrame.UNABLE)))
                if mutation == "wrong-first-type":
                    encryption.CopyFrom(result)
                elif mutation == "wrong-first-version":
                    encryption.ClearField("version")
                elif mutation == "explicit-fail":
                    result.v1.paired_key_result.status = wf.PairedKeyResultFrame.FAIL
                elif mutation == "wrong-result-type":
                    result.CopyFrom(encryption)
                elif mutation == "wrong-result-version":
                    result.ClearField("version")
                for value in receive.wrap_offline_bytes_payload(encryption.SerializeToString()):
                    writer(value)
                stage.set()
                send._recv_sharing_frame(peer, channel)
                send._recv_sharing_frame(peer, channel)
                for value in receive.wrap_offline_bytes_payload(result.SerializeToString()):
                    writer(value)
                introductions.append(send._recv_sharing_frame(peer, channel))
                for value in receive.build_connection_response_frame(False):
                    writer(value)
            except (framing.FrameError, OSError):
                pass  # A fail-closed sender is expected to close this real peer.
            except Exception as exc:
                faults.append(exc)
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        return stage, introductions, faults, thread

    def test_sender_rejects_paired_key_type_version_order_and_explicit_fail(self):
        for mutation in ("wrong-first-type", "wrong-first-version", "explicit-fail",
                         "wrong-result-type", "wrong-result-version", "wrong-outer-version"):
            with self.subTest(mutation=mutation):
                backend, events, device, peer, routed = self.pair_sender(
                    lambda event: event.decide(True) if isinstance(event, Offer) else None)
                reached, introductions, faults, worker = self.malformed_paired_peer(peer, mutation)
                backend.send(device.id, (), "never introduced")
                self.assertTrue(reached.wait(1), "malformed paired-key test never reached the actual encrypted exchange")
                terminal = events.wait(Transfer, lambda event: event.status in ("failed", "cancelled", "complete"))
                worker.join(2)
                self.assertEqual(faults, [])
                self.assertEqual(introductions, [], "invalid paired-key exchange authorized an introduction")
                self.assertEqual(terminal.status, "failed")
                self.assertFalse(any(isinstance(event, Offer) for event in events.items))


    def visible_receiver(self, callback=None):
        module = importlib.import_module("qsdesktop.backend")
        directory = tempfile.TemporaryDirectory(prefix="qs-audit-receiver-")
        self.addCleanup(directory.cleanup)
        output = Path(directory.name) / "received"
        ads, events = Advertisements(), Events()
        backend = module.QuickShareBackend(address="127.0.0.1", output_dir=output,
            advertiser_factory=ads, limits=module.Limits(io_timeout=.2, offer_timeout=1))
        def handler(event):
            events(event)
            if callback is not None:
                callback(event)
        backend.subscribe(handler)
        self.addCleanup(lambda: (backend.close(), self.assertTrue(backend.wait_closed(3))))
        backend.set_visible(True)
        events.wait(Visibility, lambda event: event.visible)
        return backend, events, output, ads.instances[0]

    def test_incoming_intro_requires_complete_ordered_paired_exchange(self):
        from quickshare import framing, mdns, receive, send
        for mutation in ("skip-both", "omit-result", "result-before-encryption"):
            with self.subTest(mutation=mutation):
                backend, events, output, advert = self.visible_receiver(
                    lambda event: event.decide(True) if isinstance(event, Offer) else None)
                sock = socket.create_connection((advert.address, advert.port), timeout=1)
                self.addCleanup(sock.close)
                channel, _ = send._run_client_handshake(sock, b"TEST",
                    mdns.build_endpoint_info("Fixture", mdns.ShareTargetType.LAPTOP))
                def writer(value):
                    framing.send_frame(sock, channel.encrypt(value))
                if mutation == "result-before-encryption":
                    for value in receive.build_paired_key_result_frame():
                        writer(value)
                if mutation != "skip-both":
                    for value in receive.build_paired_key_encryption_frame():
                        writer(value)
                try:
                    for value in send.build_text_introduction("not sent", payload_id=101, is_link=False):
                        writer(value)
                except OSError:
                    pass  # Earlier protocol rejection may already have closed TCP.
                events.wait(Transfer, lambda event: event.status == "failed")
                self.assertFalse(any(isinstance(event, Offer) for event in events.items),
                                 "an unordered/incomplete paired-key exchange reached incoming consent")
                self.assertEqual(list(output.iterdir()), [])


    def test_keepalive_before_receipt_is_acknowledged_and_does_not_hide_real_ack(self):
        from test_backend import BackendTests
        backend, events, device, peer, routed = self.pair_sender()
        control_sent = threading.Event()
        arrived, bodies, faults, worker = BackendTests.scripted_peer(self, peer,
            ack="keepalive-then-valid", control_sent=control_sent)
        backend.send(device.id, (), "fixture")
        events.wait(Offer).decide(True)
        self.assertTrue(arrived.wait(1))
        self.assertTrue(control_sent.wait(1), "keepalive test never sent the real encrypted request")
        terminal = events.wait(Transfer, lambda event: event.status in ("failed", "complete"))
        worker.join(2)
        self.assertEqual(terminal.status, "complete", "valid keepalive before an ACK was treated as missing receipt")
        self.assertEqual(faults, [])
        self.assertEqual(b"".join(bodies), b"fixture")

    def test_explicit_peer_cancel_or_error_cannot_be_overridden_by_later_receipt(self):
        from test_backend import BackendTests
        for mode, expected in (("cancel-then-valid", "cancelled"), ("error-then-valid", "failed")):
            with self.subTest(mode=mode):
                backend, events, device, peer, routed = self.pair_sender()
                control_sent = threading.Event()
                arrived, bodies, faults, worker = BackendTests.scripted_peer(self, peer,
                    ack=mode, control_sent=control_sent)
                backend.send(device.id, (), "fixture")
                events.wait(Offer).decide(True)
                self.assertTrue(arrived.wait(1))
                self.assertTrue(control_sent.wait(1), "cancellation test never sent the real encrypted control")
                terminal = events.wait(Transfer, lambda event: event.status in ("failed", "cancelled", "complete"))
                worker.join(2)
                self.assertEqual(terminal.status, expected, "a later ACK overrode an explicit peer failure/cancellation")
                self.assertEqual(b"".join(bodies), b"fixture")
                self.assertEqual(faults, [])


    def streaming_control_peer(self, peer, kind):
        from quickshare import framing, receive, send, server
        from quickshare.proto import offline_wire_formats_pb2 as off
        from quickshare.proto import wire_format_pb2 as wf
        payload_seen, control_sent = threading.Event(), threading.Event()
        counts, faults = [], []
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
                identifier = intro.file_metadata[0].payload_id
                for value in receive.build_connection_response_frame(True):
                    writer(value)
                while True:
                    frame = off.OfflineFrame.FromString(channel.decrypt(framing.recv_frame(peer)))
                    body = frame.v1.payload_transfer.payload_chunk.body
                    if body:
                        counts.append(len(body))
                        if not payload_seen.is_set():
                            payload_seen.set()
                            if kind in ("cancel", "error"):
                                control = off.OfflineFrame.FromString(receive.build_payload_canceled(identifier))
                                if kind == "error":
                                    control.v1.payload_transfer.control_message.event = off.PayloadTransferFrame.ControlMessage.PAYLOAD_ERROR
                                writer(control.SerializeToString())
                            elif kind == "sharing-cancel":
                                for value in receive.wrap_offline_bytes_payload(wf.Frame(version=wf.Frame.V1,
                                        v1=wf.V1Frame(type=wf.V1Frame.CANCEL)).SerializeToString()):
                                    writer(value)
                            elif kind == "disconnect":
                                writer(off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
                                    type=off.V1Frame.DISCONNECTION, disconnection=off.DisconnectionFrame())).SerializeToString())
                            control_sent.set()
            except (framing.FrameError, OSError):
                pass
            except Exception as exc:
                faults.append(exc)
        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 3)
        return payload_seen, control_sent, counts, faults, worker

    def test_peer_abort_is_processed_while_real_stream_progress_callback_is_held(self):
        for kind in ("cancel", "error", "sharing-cancel", "disconnect"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix="qs-audit-stream-") as root:
                path = Path(root) / "fixture.bin"
                path.write_bytes(b"x" * (1024 * 1024))
                entered, release = threading.Event(), threading.Event()
                def callback(event):
                    if isinstance(event, Offer):
                        event.decide(True)
                    elif isinstance(event, Transfer) and event.status == "active" and event.progress > 0:
                        entered.set()
                        release.wait(2)
                backend, events, device, peer, routed = self.pair_sender(callback)
                seen, control, counts, faults, worker = self.streaming_control_peer(peer, kind)
                backend.send(device.id, (str(path),), "")
                try:
                    self.assertTrue(entered.wait(1), "stream test never held a real sent-content progress callback")
                    self.assertTrue(seen.wait(1), "stream test never received actual attachment bytes")
                    self.assertTrue(control.wait(1), "stream test never sent the authenticated peer abort")
                    operation = backend._operation
                    self.assertTrue(operation.cancel.wait(.4), "peer control was not read while transmission was in progress")
                    self.assertIn("peer", operation.cancel_detail.lower())
                    eventually(lambda: routed.fileno() == -1, timeout=.2)
                finally:
                    release.set()
                expected = "failed" if kind in ("error", "disconnect") else "cancelled"
                terminal = events.wait(Transfer, lambda event: event.status in ("failed", "cancelled", "complete"))
                worker.join(2)
                self.assertEqual(terminal.status, expected)
                self.assertGreater(sum(counts), 0)
                self.assertLess(sum(counts), path.stat().st_size)
                self.assertEqual(faults, [])


    def test_peer_cancel_behind_keepalive_revokes_pending_incoming_consent(self):
        from test_backend_receive import ReceiveBackendTests
        from quickshare import framing, receive, send
        from quickshare.proto import offline_wire_formats_pb2 as off
        backend, events, output, advert = self.visible_receiver()
        sock, channel, pin, writer = ReceiveBackendTests.client(self, advert)
        for value in send.build_text_introduction("no content", payload_id=101, is_link=False):
            writer(value)
        offer = events.wait(Offer)
        writer(off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
            type=off.V1Frame.KEEP_ALIVE, keep_alive=off.KeepAliveFrame(ack=False, seq_num=9))).SerializeToString())
        writer(receive.build_payload_canceled(101))
        terminal = events.wait(Transfer, lambda event: event.status in ("cancelled", "failed"), timeout=.5)
        self.assertEqual(terminal.status, "cancelled")
        offer.decide(True)
        acknowledgement = off.OfflineFrame.FromString(channel.decrypt(framing.recv_frame(sock)))
        self.assertEqual(acknowledgement.v1.type, off.V1Frame.KEEP_ALIVE)
        self.assertTrue(acknowledgement.v1.keep_alive.ack)
        self.assertEqual(acknowledgement.v1.keep_alive.seq_num, 9)
        self.assertEqual(list(output.iterdir()), [])
        self.assertEqual(sock.recv(1), b"")


    def test_offer_revocation_reaches_ui_while_original_offer_callback_is_held(self):
        from qsdesktop.interface import OfferRevoked
        from test_backend import BackendTests
        for action in ("cancel", "close", "timeout"):
            with self.subTest(action=action):
                entered, release = threading.Event(), threading.Event()
                def callback(event):
                    if isinstance(event, Offer):
                        entered.set()
                        release.wait(3)
                backend, events, device, peer, routed = self.pair_sender(callback)
                _, _, faults, worker = BackendTests.scripted_peer(self, peer, accept="hold")
                backend.send(device.id, (), "not delivered")
                try:
                    offer = events.wait(Offer)
                    self.assertTrue(entered.wait(1))
                    pending = events.wait(Transfer, lambda event: event.status == "pending")
                    if action == "cancel":
                        backend.cancel(pending.id)
                    elif action == "close":
                        backend.close()
                    revoked = events.wait(OfferRevoked, lambda event: event.offer_id == offer.offer_id, timeout=1.4)
                    self.assertTrue(offer.offer_id, "backend emitted an anonymous, non-revocable offer")
                    self.assertTrue(offer.offer_id.startswith(pending.id + ":"))
                    offer.decide(True)
                    eventually(lambda: routed.fileno() == -1, timeout=.3)
                    self.assertEqual(revoked.offer_id, offer.offer_id)
                finally:
                    release.set()
                    backend.close()
                    self.assertTrue(backend.wait_closed(3))
                    worker.join(2)
                self.assertEqual(faults, [])
                self.assertEqual(sum(isinstance(event, OfferRevoked) and event.offer_id == offer.offer_id
                                     for event in events.items), 1, "offer revocation was not one-shot")

    def test_successful_two_ended_session_retires_both_unique_offer_ids(self):
        from qsdesktop.interface import OfferRevoked
        sender, receiver, sent, received, local, remote, output, wire = self.two_backends()
        self.assertNotEqual(local.offer_id, remote.offer_id, "offers lack distinct, session-bound identities")
        local.decide(True)
        remote.decide(True)
        sent.wait(Transfer, lambda event: event.status == "complete")
        received.wait(Transfer, lambda event: event.status == "complete")
        sent.wait(OfferRevoked, lambda event: event.offer_id == local.offer_id)
        received.wait(OfferRevoked, lambda event: event.offer_id == remote.offer_id)


    def test_off_cancels_owned_advertiser_before_held_startup_can_announce(self):
        import functools
        import multiprocessing
        from test_backend_process import fixture_held_advertise
        module = importlib.import_module("qsdesktop.backend")
        context = multiprocessing.get_context("spawn")
        entered, release = context.Event(), context.Event()
        announced = context.Value("i", 0)
        workers, events = [], Events()
        def factory(**options):
            worker = module._LanAdvertiser(**options, timeout=2, worker=functools.partial(
                fixture_held_advertise, entered=entered, release=release, announced=announced))
            workers.append(worker)
            return worker
        with tempfile.TemporaryDirectory(prefix="qs-audit-owned-advertiser-") as root:
            backend = module.QuickShareBackend(address="127.0.0.1", output_dir=Path(root) / "out",
                                               advertiser_factory=factory)
            backend.subscribe(events)
            backend.set_visible(True)
            try:
                self.assertTrue(entered.wait(2), "startup cancellation never reached the real owned child")
                self.assertTrue(workers[0].process.is_alive())
                backend.set_visible(False)
                release.set()  # Adversarially release immediately after OFF returns.
                events.wait(Visibility, lambda event: not event.visible)
                self.assertEqual(announced.value, 0, "an owned worker advertised after OFF cancelled startup")
                self.assertFalse(workers[0].process.is_alive())
                self.assertFalse(any(isinstance(event, Visibility) and event.visible for event in events.items))
            finally:
                release.set()
                backend.close()
                self.assertTrue(backend.wait_closed(3))


    def test_visibility_failures_report_known_off_or_unknown_instead_of_only_error(self):
        from qsdesktop.interface import VisibilityFailed
        module = importlib.import_module("qsdesktop.backend")
        for failure, expected in (("start", False), ("stop", None)):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory(prefix="qs-audit-visibility-fault-") as root:
                ads, events = Advertisements(), Events()
                def factory(**options):
                    advert = ads(**options)
                    if failure == "start":
                        advert.start = lambda: (_ for _ in ()).throw(OSError("fixture startup failure"))
                    return advert
                backend = module.QuickShareBackend(address="127.0.0.1", output_dir=Path(root) / "out",
                                                   advertiser_factory=factory)
                backend.subscribe(events)
                backend.set_visible(True)
                try:
                    if failure == "stop":
                        events.wait(Visibility, lambda event: event.visible)
                        ads.instances[0].stop = lambda: (_ for _ in ()).throw(OSError("fixture shutdown failure"))
                        backend.set_visible(False)
                    report = events.wait(VisibilityFailed, timeout=1)
                    self.assertIs(report.visible, expected)
                    self.assertTrue(report.message)
                    if failure == "stop":
                        self.assertFalse(any(isinstance(event, Visibility) and not event.visible for event in events.items))
                    else:
                        self.assertFalse(any(isinstance(event, Visibility) and event.visible for event in events.items))
                finally:
                    backend.close()
                    backend.wait_closed(3)


    def test_post_link_publication_error_warns_file_may_remain_and_sends_no_ack(self):
        from unittest import mock
        from test_backend_receive import ReceiveBackendTests
        from quickshare import framing, receive, send
        from quickshare.proto import offline_wire_formats_pb2 as off
        from quickshare.proto import wire_format_pb2 as wf
        for kind in ("file", "text"):
            with self.subTest(kind=kind):
                backend, events, output, advert = self.visible_receiver()
                sock, channel, pin, writer = ReceiveBackendTests.client(self, advert)
                if kind == "file":
                    intro = wf.Frame(version=wf.Frame.V1, v1=wf.V1Frame(type=wf.V1Frame.INTRODUCTION,
                        introduction=wf.IntroductionFrame(file_metadata=[wf.FileMetadata(
                            payload_id=201, name="fixture.bin", size=3, id=1)])))
                    introduction = receive.wrap_offline_bytes_payload(intro.SerializeToString())
                    payload = [send.build_payload_chunk(201, 0, b"abc", total_size=3, file_name="fixture.bin", is_last=True)]
                else:
                    introduction = send.build_text_introduction("abc", payload_id=201, is_link=False)
                    payload = send.build_text_payload("abc", payload_id=201)
                for value in introduction:
                    writer(value)
                events.wait(Offer).decide(True)
                self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)), wf.ConnectionResponseFrame.ACCEPT)
                linked = []
                def fail_after_real_link(incoming, name):
                    linked.append(incoming.dest_path.read_bytes() == b"abc")
                    raise receive.ReceiveError("fixture post-link verification failure")
                with mock.patch.object(receive.IncomingFile, "_verify_published_path", new=fail_after_real_link):
                    for value in payload:
                        writer(value)
                    terminal = events.wait(Transfer, lambda event: event.status in ("failed", "cancelled", "complete"))
                self.assertEqual(linked, [True], "post-link test never witnessed an actual published fixture file")
                self.assertEqual(terminal.status, "failed")
                self.assertIn("file may remain", terminal.detail.lower(), "PublicationError.published was hidden by generic discard reporting")
                self.assertNotIn("discarded", terminal.detail.lower())
                acknowledgements = []
                try:
                    while True:
                        frame = off.OfflineFrame.FromString(channel.decrypt(framing.recv_frame(sock)))
                        if frame.v1.payload_transfer.control_message.event == off.PayloadTransferFrame.ControlMessage.PAYLOAD_RECEIVED_ACK:
                            acknowledgements.append(True)
                except (framing.FrameError, OSError):
                    pass
                self.assertEqual(acknowledgements, [])
                self.assertEqual([p.read_bytes() for p in output.iterdir()], [b"abc"])


    def test_cancel_after_actual_link_reports_file_may_remain_without_receipt(self):
        from unittest import mock
        from test_backend_receive import ReceiveBackendTests
        from quickshare import framing, receive, send
        from quickshare.proto import offline_wire_formats_pb2 as off
        from quickshare.proto import wire_format_pb2 as wf
        for kind in ("file", "text"):
            with self.subTest(kind=kind):
                backend, events, output, advert = self.visible_receiver()
                sock, channel, _, writer = ReceiveBackendTests.client(self, advert)
                if kind == "file":
                    intro = wf.Frame(version=wf.Frame.V1, v1=wf.V1Frame(type=wf.V1Frame.INTRODUCTION,
                        introduction=wf.IntroductionFrame(file_metadata=[wf.FileMetadata(
                            payload_id=201, name="fixture.bin", size=3, id=1)])))
                    introduction = receive.wrap_offline_bytes_payload(intro.SerializeToString())
                    payload = [send.build_payload_chunk(201, 0, b"abc", total_size=3, file_name="fixture.bin", is_last=True)]
                else:
                    introduction = send.build_text_introduction("abc", payload_id=201, is_link=False)
                    payload = send.build_text_payload("abc", payload_id=201)
                for value in introduction:
                    writer(value)
                events.wait(Offer).decide(True)
                send._recv_sharing_frame(sock, channel)
                operation = backend._operation
                original_link = receive.os.link
                cancellations = []
                def cancel_after_link(*args, **kwargs):
                    result = original_link(*args, **kwargs)
                    backend.cancel(operation.id)
                    cancellations.append(operation.receiver._cancel_requested.wait(.4))
                    return result
                with mock.patch.object(receive.os, "link", side_effect=cancel_after_link):
                    for value in payload:
                        writer(value)
                    terminal = events.wait(Transfer, lambda event: event.status in ("failed", "cancelled", "complete"))
                self.assertEqual(cancellations, [True], "cancellation never reached the receiver after real link creation")
                self.assertEqual(terminal.status, "cancelled")
                self.assertIn("file may remain", terminal.detail.lower())
                self.assertNotIn("discarded", terminal.detail.lower())
                self.assertEqual([p.read_bytes() for p in output.iterdir()], [b"abc"])
                acknowledgements = []
                try:
                    while True:
                        frame = off.OfflineFrame.FromString(channel.decrypt(framing.recv_frame(sock)))
                        if frame.v1.payload_transfer.control_message.event == off.PayloadTransferFrame.ControlMessage.PAYLOAD_RECEIVED_ACK:
                            acknowledgements.append(True)
                except (framing.FrameError, OSError):
                    pass
                self.assertEqual(acknowledgements, [])


    def test_real_rootless_fallback_pins_egress_and_reports_ingress_limitation(self):
        from qsdesktop.interface import Error
        sender, receiver, sent, received, local, remote, output, wire = self.two_backends(
            socket_factory=lambda *args: DeniedDeviceSocket(socket.socket(*args)))
        index = socket.htonl(socket.if_nametoindex("lo"))
        for raw in (wire.raw, receiver._listener, receiver._operation.sock.raw):
            self.assertEqual(raw.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 64), b"")
            self.assertEqual(raw.getsockopt(socket.IPPROTO_IP, getattr(socket, "IP_UNICAST_IF", 50)), index)
        self.assertTrue(any(isinstance(event, Error) and "ingress" in event.message.lower() for event in sent.items))
        self.assertTrue(any(isinstance(event, Error) and "ingress" in event.message.lower() for event in received.items))
        local.decide(True)
        remote.decide(True)
        sent.wait(Transfer, lambda event: event.status == "complete")
        received.wait(Transfer, lambda event: event.status == "complete")

    def test_failed_network_revalidation_disables_actual_visible_listener(self):
        from unittest import mock
        state = self.adapters()
        broken = threading.Event()
        def interfaces():
            if broken.is_set():
                raise OSError("fixture network enumeration unavailable")
            return state
        with mock.patch("ifaddr.get_adapters", side_effect=interfaces):
            backend, events, output, advert = self.visible_receiver()
            broken.set()
            events.wait(Visibility, lambda event: not event.visible, timeout=.5)
            self.assertTrue(advert.stopped.is_set())
            with self.assertRaises(OSError):
                socket.create_connection((advert.address, advert.port), timeout=.1)


    def test_keepalive_during_remote_human_comparison_preserves_offer_deadline(self):
        from test_backend import BackendTests
        backend, events, device, peer, _ = self.pair_sender(lambda event: event.decide(True) if isinstance(event, Offer) else None)
        witnessed = threading.Event()
        arrived, bodies, faults, worker = BackendTests.scripted_peer(
            self, peer, control_sent=witnessed, response_delay=.55)
        backend.send(device.id, (), "bounded human comparison")
        self.assertTrue(witnessed.wait(1), "peer did not actually receive an authenticated keepalive ACK")
        terminal = events.wait(Transfer, lambda event: event.status in ("complete", "failed", "cancelled"))
        worker.join(2)
        self.assertEqual(terminal.status, "complete", "keepalive shortened human approval to the idle I/O timeout")
        self.assertTrue(arrived.is_set())
        self.assertEqual(b"".join(bodies), b"bounded human comparison")
        self.assertEqual(faults, [])

    def test_incoming_keepalive_after_approval_gets_authenticated_ack(self):
        from test_backend_receive import ReceiveBackendTests
        from quickshare import framing, send
        from quickshare.proto import offline_wire_formats_pb2 as off
        backend, events, output, advert = self.visible_receiver()
        sock, channel, _, writer = ReceiveBackendTests.client(self, advert)
        for value in send.build_text_introduction("abc", payload_id=201, is_link=False):
            writer(value)
        events.wait(Offer).decide(True)
        send._recv_sharing_frame(sock, channel)
        sock.settimeout(.3)
        writer(off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
            type=off.V1Frame.KEEP_ALIVE, keep_alive=off.KeepAliveFrame(ack=False, seq_num=11))).SerializeToString())
        reply = off.OfflineFrame.FromString(channel.decrypt(framing.recv_frame(sock)))
        self.assertEqual(reply.v1.type, off.V1Frame.KEEP_ALIVE)
        self.assertTrue(reply.v1.keep_alive.ack)
        self.assertEqual(reply.v1.keep_alive.seq_num, 11)
        self.assertEqual(list(output.iterdir()), [])


    def test_network_error_callback_cannot_hold_lifecycle_lock_against_close(self):
        from unittest import mock
        from qsdesktop.interface import Error
        stable = self.adapters(prefix=8)
        changed = self.adapters(prefix=16)
        sender_thread = []
        entered, release, closed = threading.Event(), threading.Event(), threading.Event()
        def interfaces():
            return changed if sender_thread and threading.get_ident() == sender_thread[0] else stable
        def callback(event):
            if isinstance(event, Error) and "netmask changed" in event.message:
                entered.set()
                release.wait(3)
        with mock.patch("ifaddr.get_adapters", side_effect=interfaces):
            backend, events, device, peer, routed = self.pair_sender(callback)
            def socket_factory(*args):
                sender_thread.append(threading.get_ident())
                return routed
            backend._socket_factory = socket_factory
            backend.send(device.id, (), "never transmitted")
            closer = None
            try:
                self.assertTrue(entered.wait(1), "network error callback never reached the real transition")
                self.assertTrue(backend._network_invalid.is_set())
                self.assertEqual(routed.fileno(), -1)
                def close():
                    backend.close()
                    closed.set()
                closer = threading.Thread(target=close, daemon=True)
                closer.start()
                self.assertTrue(closed.wait(.2), "a network callback held the lifecycle lock and blocked close")
            finally:
                release.set()
                if closer is not None:
                    closer.join(2)
                backend.close()
                self.assertTrue(backend.wait_closed(3))


    def test_close_racing_detected_network_change_does_not_escape_worker(self):
        from unittest import mock
        state = self.adapters(prefix=8)
        entered, release = threading.Event(), threading.Event()
        errors = []
        with mock.patch("ifaddr.get_adapters", side_effect=lambda: state), mock.patch(
                "threading.excepthook", side_effect=lambda args: errors.append(args.exc_type.__name__)):
            backend, events, output, advert = self.visible_receiver()
            original_off = backend.set_visible
            def held_off(visible):
                if visible is False:
                    entered.set()
                    release.wait(2)
                return original_off(visible)
            backend.set_visible = held_off
            state[:] = self.adapters(prefix=16)
            try:
                self.assertTrue(entered.wait(1), "visibility watchdog did not reach the changed-network OFF boundary")
                backend.close()
            finally:
                release.set()
            self.assertTrue(backend.wait_closed(3))
            self.assertEqual(errors, [], "a legitimate concurrent close escaped the owned worker")
            self.assertTrue(advert.stopped.is_set())


if __name__ == "__main__":
    unittest.main()
