"""Real loopback listener/handshake tests; advertisements stay in memory."""
import importlib
import os
from pathlib import Path
import socket
import stat
import tempfile
import threading
import time
import unittest

from qsdesktop.interface import Devices, Error, Offer, Transfer, Visibility
from test_backend import Events, eventually


class Advertisements:
    def __init__(self):
        self.instances = []

    def __call__(self, *, device_name, port, address, endpoint_id, cancel):
        item = self.Instance(device_name, port, address, endpoint_id)
        self.instances.append(item)
        return item

    class Instance:
        def __init__(self, name, port, address, endpoint_id):
            self.name, self.port, self.address, self.endpoint_id = name, port, address, endpoint_id
            self.started = threading.Event()
            self.stopped = threading.Event()
            self.alive = False

        def start(self):
            self.alive = True
            self.started.set()

        def stop(self):
            self.alive = False
            self.stopped.set()

        def is_alive(self):
            return self.alive


class ReceiveBackendTests(unittest.TestCase):
    def visible(self, **options):
        module = importlib.import_module("qsdesktop.backend")
        event_handler = options.pop("event_handler", None)
        temp = tempfile.TemporaryDirectory(prefix="qs-backend-receive-")
        self.addCleanup(temp.cleanup)
        output = Path(temp.name) / "received"
        ads, events = Advertisements(), Events()
        options.setdefault("output_dir", output)
        backend = module.QuickShareBackend(address="127.0.0.1", advertiser_factory=ads, **options)
        self.addCleanup(backend.close)
        self.addCleanup(lambda: (backend.close(), self.assertTrue(backend.wait_closed(3))))
        def callback(event):
            events(event)
            if event_handler is not None:
                event_handler(event)
        backend.subscribe(callback)
        self.assertTrue(callable(getattr(backend, "set_visible", None)), "visibility listener is not implemented")
        started = time.monotonic()
        backend.set_visible(True)
        self.assertLess(time.monotonic() - started, .2)
        events.wait(Visibility, lambda e: e.visible)
        self.assertEqual(len(ads.instances), 1)
        advert = ads.instances[0]
        self.assertEqual(advert.address, "127.0.0.1")
        self.assertTrue(advert.started.is_set())
        return backend, events, output, advert

    def client(self, advert):
        from quickshare import mdns, receive, send
        sock = socket.create_connection((advert.address, advert.port), timeout=2)
        self.addCleanup(sock.close)
        channel, pin = send._run_client_handshake(sock, b"TEST",
            mdns.build_endpoint_info("Fixture sender", mdns.ShareTargetType.LAPTOP))
        from quickshare import framing
        def writer(value):
            framing.send_frame(sock, channel.encrypt(value))
        for value in receive.build_paired_key_encryption_frame():
            writer(value)
        send._recv_sharing_frame(sock, channel)
        for value in receive.build_paired_key_result_frame():
            writer(value)
        send._recv_sharing_frame(sock, channel)
        return sock, channel, pin, writer

    def test_android_upgrade_retry_during_consent_stays_on_lan(self):
        from quickshare import framing, receive, send
        from quickshare.proto import offline_wire_formats_pb2 as off
        from quickshare.proto import wire_format_pb2 as wf
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        for value in send.build_text_introduction('synthetic', payload_id=105, is_link=False):
            writer(value)
        offer = events.wait(Offer)
        retry = off.OfflineFrame(version=off.OfflineFrame.V1, v1=off.V1Frame(
            type=off.V1Frame.BANDWIDTH_UPGRADE_RETRY,
            bandwidth_upgrade_retry=off.BandwidthUpgradeRetryFrame(is_request=True)))
        writer(retry.SerializeToString())
        reply = receive.parse_offline_frame(channel.decrypt(framing.recv_frame(sock)))
        self.assertEqual(reply.v1.type, off.V1Frame.BANDWIDTH_UPGRADE_RETRY)
        self.assertFalse(reply.v1.bandwidth_upgrade_retry.is_request)
        self.assertEqual(list(reply.v1.bandwidth_upgrade_retry.supported_medium), [])
        self.assertEqual(list(output.iterdir()), [])
        offer.decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)), wf.ConnectionResponseFrame.ACCEPT)
        for value in send.build_text_payload('synthetic', payload_id=105): writer(value)
        events.wait(Transfer, lambda e: e.status == 'complete')
        self.assertEqual([p.read_text() for p in output.iterdir()], ['synthetic'])

    def test_android_sender_accept_control_never_bypasses_local_consent(self):
        from quickshare import receive, send
        from quickshare.proto import wire_format_pb2 as wf
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        for value in send.build_text_introduction('synthetic', payload_id=101, is_link=False):
            writer(value)
        offer = events.wait(Offer)
        self.assertEqual(offer.pin, pin)
        for value in receive.build_connection_response_frame(True):
            writer(value)
        sock.settimeout(.1)
        with self.assertRaises(TimeoutError):
            sock.recv(1)
        self.assertEqual(list(output.iterdir()), [])
        sock.settimeout(2)
        offer.decide(True)
        response = send.parse_connection_response(send._recv_sharing_frame(sock, channel))
        self.assertEqual(response, wf.ConnectionResponseFrame.ACCEPT)
        for value in send.build_text_payload('synthetic', payload_id=101):
            writer(value)
        events.wait(Transfer, lambda e: e.status == 'complete')
        self.assertEqual([p.read_text() for p in output.iterdir()], ['synthetic'])

    def test_android_sender_accept_control_before_intro_is_harmless(self):
        from quickshare import receive, send
        from quickshare.proto import wire_format_pb2 as wf
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        for value in receive.build_connection_response_frame(True):
            writer(value)
        for value in send.build_text_introduction('synthetic', payload_id=104, is_link=False):
            writer(value)
        offer = events.wait(Offer)
        self.assertEqual(list(output.iterdir()), [])
        offer.decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)), wf.ConnectionResponseFrame.ACCEPT)
        for value in send.build_text_payload('synthetic', payload_id=104):
            writer(value)
        events.wait(Transfer, lambda e: e.status == 'complete')
        self.assertEqual([p.read_text() for p in output.iterdir()], ['synthetic'])

    def test_android_sender_accept_control_after_local_consent_is_harmless(self):
        from quickshare import receive, send
        from quickshare.proto import wire_format_pb2 as wf
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        for value in send.build_text_introduction('synthetic', payload_id=102, is_link=False):
            writer(value)
        offer = events.wait(Offer)
        offer.decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)), wf.ConnectionResponseFrame.ACCEPT)
        for value in receive.build_connection_response_frame(True):
            writer(value)
        for value in send.build_text_payload('synthetic', payload_id=102):
            writer(value)
        events.wait(Transfer, lambda e: e.status == 'complete')
        self.assertEqual([p.read_text() for p in output.iterdir()], ['synthetic'])

    def test_sender_bad_or_duplicate_readiness_never_grants_consent(self):
        from quickshare import receive, send
        for case in ('rejected', 'duplicate'):
            with self.subTest(case=case):
                backend, events, output, advert = self.visible()
                sock, channel, pin, writer = self.client(advert)
                for value in send.build_text_introduction('synthetic', payload_id=103, is_link=False):
                    writer(value)
                offer = events.wait(Offer)
                controls = receive.build_connection_response_frame(case == 'duplicate')
                for value in controls: writer(value)
                if case == 'duplicate':
                    for value in controls: writer(value)
                events.wait(Transfer, lambda e: e.status == 'failed')
                offer.decide(True)
                self.assertEqual(list(output.iterdir()), [])
                backend.close()
                self.assertTrue(backend.wait_closed(3))

    def test_opt_in_listener_receives_text_only_after_one_shot_consent(self):
        from quickshare import send
        from quickshare.proto import wire_format_pb2 as wf
        backend, events, output, advert = self.visible()
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        sock, channel, pin, writer = self.client(advert)
        for value in send.build_text_introduction("https://fixture.invalid/not-opened", payload_id=101, is_link=True):
            writer(value)
        offer = events.wait(Offer)
        self.assertTrue(offer.incoming)
        self.assertEqual(offer.pin, pin)
        self.assertEqual(list(output.iterdir()), [])
        sock.settimeout(.05)
        with self.assertRaises(TimeoutError):
            sock.recv(1)
        sock.settimeout(2)
        offer.decide(True)
        offer.decide(False)
        response = send.parse_connection_response(send._recv_sharing_frame(sock, channel))
        self.assertEqual(response, wf.ConnectionResponseFrame.ACCEPT)
        for value in send.build_text_payload("https://fixture.invalid/not-opened", payload_id=101):
            writer(value)
        complete = events.wait(Transfer, lambda e: e.status == "complete")
        self.assertEqual(complete.progress, 1.0)
        files = list(output.iterdir())
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].read_text(), "https://fixture.invalid/not-opened")
        self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o600)
        backend.set_visible(False)
        events.wait(Visibility, lambda e: not e.visible)
        self.assertTrue(advert.stopped.is_set())
        with self.assertRaises(OSError):
            socket.create_connection((advert.address, advert.port), timeout=.1)


    def test_visibility_callback_cannot_hold_close_or_leave_live_listener(self):
        module = importlib.import_module("qsdesktop.backend")
        entered, release, closed = threading.Event(), threading.Event(), threading.Event()
        ads = Advertisements()
        with tempfile.TemporaryDirectory(prefix="qs-backend-callback-") as root:
            def callback(event):
                if isinstance(event, Visibility) and event.visible:
                    entered.set()
                    release.wait(2)
            backend = module.QuickShareBackend(address="127.0.0.1", output_dir=Path(root) / "out",
                                               advertiser_factory=ads)
            backend.subscribe(callback)
            backend.set_visible(True)
            self.assertTrue(entered.wait(2), "callback race never reached the publication boundary")
            def closer():
                backend.close()
                closed.set()
            worker = threading.Thread(target=closer, daemon=True)
            worker.start()
            try:
                self.assertTrue(closed.wait(.2), "close blocked behind an untrusted event callback")
                self.assertTrue(ads.instances[0].stopped.wait(.2), "a held callback kept the actual advertiser alive after close")
                with self.assertRaises(OSError):
                    socket.create_connection((ads.instances[0].address, ads.instances[0].port), timeout=.1)
            finally:
                release.set()
                worker.join(2)
                backend.close()
                self.assertTrue(backend.wait_closed(2))
            self.assertTrue(ads.instances[0].stopped.is_set())

    def file_offer(self, writer, *, payload_id=201, name="fixture.bin", size=10):
        from quickshare import receive
        from quickshare.proto import wire_format_pb2 as wf
        intro = wf.Frame(version=wf.Frame.V1, v1=wf.V1Frame(type=wf.V1Frame.INTRODUCTION,
            introduction=wf.IntroductionFrame(file_metadata=[wf.FileMetadata(
                payload_id=payload_id, name=name, size=size, id=1)])))
        for value in receive.wrap_offline_bytes_payload(intro.SerializeToString()):
            writer(value)

    def test_cancel_closes_actual_incoming_socket_and_removes_written_partials(self):
        from quickshare import send
        from quickshare.proto import wire_format_pb2 as wf
        backend, events, output, advert = self.visible()
        sock, channel, _, writer = self.client(advert)
        self.file_offer(writer)
        events.wait(Offer).decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)), wf.ConnectionResponseFrame.ACCEPT)
        writer(send.build_payload_chunk(201, 0, b"abc", total_size=10, file_name="fixture.bin", is_last=False))
        active = events.wait(Transfer, lambda e: e.status == "active" and e.progress > 0)
        staged = list(output.iterdir())
        self.assertEqual(len(staged), 1, "cancel test never allocated real private staging")
        self.assertTrue(staged[0].is_dir())
        self.assertEqual((staged[0] / "payload").read_bytes(), b"abc")
        started = time.monotonic()
        backend.cancel(active.id)
        self.assertLess(time.monotonic() - started, .2)
        events.wait(Transfer, lambda e: e.id == active.id and e.status == "cancelled")
        self.assertEqual(sock.recv(1), b"")
        self.assertEqual(list(output.iterdir()), [])
        self.assertFalse(any(isinstance(e, Transfer) and e.status == "complete" for e in events.items))

    def test_decline_and_truthy_nonboolean_never_accept_incoming_content(self):
        from quickshare import send
        from quickshare.proto import wire_format_pb2 as wf
        backend, events, output, advert = self.visible()
        sock, channel, _, writer = self.client(advert)
        self.file_offer(writer)
        offer = events.wait(Offer)
        offer.decide("yes")
        offer.decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)), wf.ConnectionResponseFrame.REJECT)
        events.wait(Transfer, lambda e: e.status == "cancelled")
        self.assertEqual(list(output.iterdir()), [])
        self.assertEqual(sock.recv(1), b"")

    def test_visibility_expiry_revokes_pending_offer_and_listener(self):
        module = importlib.import_module("qsdesktop.backend")
        backend, events, output, advert = self.visible(limits=module.Limits(visibility_seconds=.3))
        sock, _, _, writer = self.client(advert)
        self.file_offer(writer)
        offer = events.wait(Offer)
        events.wait(Visibility, lambda e: not e.visible)
        offer.decide(True)
        events.wait(Transfer, lambda e: e.status == "cancelled")
        self.assertEqual(sock.recv(1), b"")
        self.assertEqual(list(output.iterdir()), [])
        self.assertTrue(advert.stopped.is_set())
        with self.assertRaises(OSError):
            socket.create_connection((advert.address, advert.port), timeout=.1)

    def test_second_incoming_session_is_closed_while_consent_is_pending(self):
        from qsdesktop.interface import BackendUnavailable
        backend, events, output, advert = self.visible()
        first, _, _, writer = self.client(advert)
        self.file_offer(writer)
        offer = events.wait(Offer)
        with socket.create_connection((advert.address, advert.port), timeout=1) as second:
            self.assertEqual(second.recv(1), b"")
        with self.assertRaises(BackendUnavailable):
            backend.send("any-id", (), "another session")
        offer.decide(False)
        events.wait(Transfer, lambda e: e.status == "cancelled")
        self.assertEqual(sum(isinstance(e, Offer) for e in events.items), 1)

    def test_incoming_quota_failure_precedes_offer_and_storage(self):
        module = importlib.import_module("qsdesktop.backend")
        backend, events, output, advert = self.visible(limits=module.Limits(max_file_bytes=2))
        sock, _, _, writer = self.client(advert)
        self.file_offer(writer, size=3)
        events.wait(Transfer, lambda e: e.status == "failed")
        self.assertFalse(any(isinstance(e, Offer) for e in events.items))
        self.assertEqual(list(output.iterdir()), [])
        self.assertEqual(sock.recv(1), b"")

    def test_existing_nonprivate_directory_is_rejected_without_chmod(self):
        module = importlib.import_module("qsdesktop.backend")
        with tempfile.TemporaryDirectory(prefix="qs-backend-mode-") as root:
            output = Path(root) / "public"
            output.mkdir(mode=0o755)
            mode = output.stat().st_mode
            self.assertNotEqual(mode & 0o077, 0, "permission fixture was not nonprivate")
            ads, events = Advertisements(), Events()
            backend = module.QuickShareBackend(address="127.0.0.1", output_dir=output, advertiser_factory=ads)
            backend.subscribe(events)
            try:
                backend.set_visible(True)
                events.wait(Error)
                self.assertEqual(output.stat().st_mode, mode)
                self.assertEqual(ads.instances, [])
                self.assertFalse(any(isinstance(e, Visibility) and e.visible for e in events.items))
            finally:
                backend.close()
                self.assertTrue(backend.wait_closed(2))

    def test_output_symlink_components_are_not_followed_or_modified(self):
        module = importlib.import_module("qsdesktop.backend")
        with tempfile.TemporaryDirectory(prefix="qs-backend-links-") as root:
            root = Path(root)
            target = root / "target"
            target.mkdir(mode=0o700)
            (root / "redirect").symlink_to(target, target_is_directory=True)
            for output in (root / "redirect", root / "redirect/new-child"):
                with self.subTest(leaf=output.name):
                    ads, events = Advertisements(), Events()
                    backend = module.QuickShareBackend(address="127.0.0.1", output_dir=output, advertiser_factory=ads)
                    backend.subscribe(events)
                    try:
                        backend.set_visible(True)
                        events.wait(Error)
                        self.assertEqual(list(target.iterdir()), [])
                        self.assertEqual(ads.instances, [])
                        self.assertTrue((root / "redirect").is_symlink())
                    finally:
                        backend.close()
                        self.assertTrue(backend.wait_closed(2))


    def test_cleanup_failure_is_reported_not_claimed_discarded(self):
        from unittest import mock
        from quickshare import send
        backend, events, output, advert = self.visible()
        sock, channel, _, writer = self.client(advert)
        self.file_offer(writer)
        events.wait(Offer).decide(True)
        send._recv_sharing_frame(sock, channel)
        writer(send.build_payload_chunk(201, 0, b"abc", total_size=10, file_name="fixture.bin", is_last=False))
        active = events.wait(Transfer, lambda e: e.status == "active" and e.progress > 0)
        staged = list(output.iterdir())
        self.assertEqual(len(staged), 1)
        unlink = os.unlink
        attempts = []
        def refuse_owned_staging(name, *args, **kwargs):
            if name == "payload" and kwargs.get("dir_fd") is not None:
                attempts.append(True)
                raise PermissionError("fixture cleanup failure")
            return unlink(name, *args, **kwargs)
        with mock.patch("quickshare.receive.os.unlink", side_effect=refuse_owned_staging):
            backend.cancel(active.id)
            terminal = events.wait(Transfer, lambda e: e.status == "cancelled")
        self.assertTrue(attempts, "cleanup-failure test never hit the real owned staging unlink")
        self.assertEqual((staged[0] / "payload").read_bytes(), b"abc")
        self.assertIn("cleanup incomplete", terminal.detail.lower(), "backend falsely claimed partials were discarded")
        self.assertNotIn("content discarded", terminal.detail.lower())

    def test_advertisement_loss_is_reported_and_listener_fails_closed(self):
        backend, events, output, advert = self.visible()
        advert.alive = False
        events.wait(Error, timeout=.8)
        events.wait(Visibility, lambda e: not e.visible)
        self.assertTrue(advert.stopped.is_set())
        with self.assertRaises(OSError):
            socket.create_connection((advert.address, advert.port), timeout=.1)


    def test_visibility_expiry_is_not_delayed_by_a_held_callback(self):
        module = importlib.import_module("qsdesktop.backend")
        entered, release = threading.Event(), threading.Event()
        ads = Advertisements()
        with tempfile.TemporaryDirectory(prefix="qs-backend-expiry-") as root:
            def callback(event):
                if isinstance(event, Visibility) and event.visible:
                    entered.set()
                    release.wait(2)
            backend = module.QuickShareBackend(address="127.0.0.1", output_dir=Path(root) / "out",
                advertiser_factory=ads, limits=module.Limits(visibility_seconds=.1))
            backend.subscribe(callback)
            backend.set_visible(True)
            try:
                self.assertTrue(entered.wait(2))
                self.assertTrue(ads.instances[0].stopped.wait(.5), "visibility deadline depended on UI callback return")
                with self.assertRaises(OSError):
                    socket.create_connection((ads.instances[0].address, ads.instances[0].port), timeout=.1)
            finally:
                release.set()
                backend.close()
                self.assertTrue(backend.wait_closed(2))


    def test_cancel_during_real_progress_callback_defers_cleanup_not_socket_close(self):
        from quickshare import send
        entered, release = threading.Event(), threading.Event()
        def hold_progress(event):
            if isinstance(event, Transfer) and event.status == "active" and event.progress > 0:
                entered.set()
                release.wait(2)
        backend, events, output, advert = self.visible(event_handler=hold_progress)
        sock, channel, _, writer = self.client(advert)
        self.file_offer(writer)
        events.wait(Offer).decide(True)
        send._recv_sharing_frame(sock, channel)
        writer(send.build_payload_chunk(201, 0, b"abc", total_size=10, file_name="fixture.bin", is_last=False))
        try:
            self.assertTrue(entered.wait(1), "cancel race did not reach the actual progress callback")
            active = events.wait(Transfer, lambda e: e.status == "active" and e.progress > 0)
            started = time.monotonic()
            backend.cancel(active.id)
            self.assertLess(time.monotonic() - started, .2)
            self.assertEqual(sock.recv(1), b"")
            self.assertFalse(any(isinstance(e, Transfer) and e.status == "cancelled" for e in events.items),
                             "cancellation was reported before the held receive worker cleaned up")
        finally:
            release.set()
        events.wait(Transfer, lambda e: e.status == "cancelled")
        self.assertEqual(list(output.iterdir()), [])

    def test_old_offer_cannot_accept_a_new_session(self):
        from quickshare import send
        from quickshare.proto import wire_format_pb2 as wf
        backend, events, output, advert = self.visible()
        sock, _, _, writer = self.client(advert)
        self.file_offer(writer)
        old = events.wait(Offer)
        first = events.wait(Transfer, lambda e: e.status == "pending")
        backend.cancel(first.id)
        events.wait(Transfer, lambda e: e.id == first.id and e.status == "cancelled")
        self.assertEqual(sock.recv(1), b"")
        new_sock, channel, _, new_writer = self.client(advert)
        self.file_offer(new_writer, payload_id=202, size=3)
        fresh = events.wait(Offer, lambda e: e is not old)
        old.decide(True)
        new_sock.settimeout(.05)
        with self.assertRaises(TimeoutError):
            new_sock.recv(1)
        new_sock.settimeout(2)
        fresh.decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(new_sock, channel)), wf.ConnectionResponseFrame.ACCEPT)
        new_writer(send.build_payload_chunk(202, 0, b"abc", total_size=3, file_name="fixture.bin", is_last=False))
        new_writer(send.build_payload_chunk(202, 3, b"", total_size=3, file_name="fixture.bin", is_last=True))
        complete = events.wait(Transfer, lambda e: e.status == "complete")
        self.assertNotEqual(complete.id, first.id)
        self.assertEqual((output / "fixture.bin").read_bytes(), b"abc")
        self.assertEqual(stat.S_IMODE((output / "fixture.bin").stat().st_mode), 0o600)


    def test_failed_advertisement_shutdown_is_not_reported_as_off_or_clean(self):
        module = importlib.import_module("qsdesktop.backend")
        with tempfile.TemporaryDirectory(prefix="qs-backend-stop-fault-") as root:
            ads, events = Advertisements(), Events()
            backend = module.QuickShareBackend(address="127.0.0.1", output_dir=Path(root) / "out",
                                               advertiser_factory=ads)
            backend.subscribe(events)
            backend.set_visible(True)
            events.wait(Visibility, lambda e: e.visible)
            attempts = []
            def fail_stop():
                attempts.append(True)
                raise OSError("fixture shutdown failure")
            ads.instances[0].stop = fail_stop
            try:
                backend.set_visible(False)
                events.wait(Error, timeout=1)
                self.assertTrue(attempts, "shutdown failure test never attempted actual resource teardown")
                self.assertFalse(any(isinstance(e, Visibility) and not e.visible for e in events.items))
                backend.close()
                self.assertFalse(backend.wait_closed(2), "failed teardown was advertised as a clean close")
            finally:
                backend.close()
                backend.wait_closed(2)


    def test_visibility_off_during_advertiser_start_never_publishes_late_on(self):
        module = importlib.import_module("qsdesktop.backend")
        entered, release = threading.Event(), threading.Event()
        ads = Advertisements()
        def held_factory(**kwargs):
            advert = ads(**kwargs)
            start = advert.start
            def held_start():
                entered.set()
                release.wait(2)
                start()
            advert.start = held_start
            return advert
        with tempfile.TemporaryDirectory(prefix="qs-backend-start-race-") as root:
            events = Events()
            backend = module.QuickShareBackend(address="127.0.0.1", output_dir=Path(root) / "out",
                                               advertiser_factory=held_factory)
            backend.subscribe(events)
            backend.set_visible(True)
            try:
                self.assertTrue(entered.wait(1), "startup race did not reach the actual advertiser start")
                advert = ads.instances[0]
                backend.set_visible(False)
                with self.assertRaises(OSError):
                    socket.create_connection((advert.address, advert.port), timeout=.1)
                release.set()
                events.wait(Visibility, lambda e: not e.visible)
                self.assertTrue(advert.stopped.is_set())
                self.assertFalse(any(isinstance(e, Visibility) and e.visible for e in events.items))
            finally:
                release.set()
                backend.close()
                self.assertTrue(backend.wait_closed(2))

    def test_close_invalidates_incoming_offer_queued_for_later_ui_dispatch(self):
        from qsdesktop.interface import OfferRevoked
        backend, events, output, advert = self.visible()
        sock, _, _, writer = self.client(advert)
        self.file_offer(writer)
        offer = events.wait(Offer)
        before = len(events.items)
        backend.close()
        offer.decide(True)
        self.assertTrue(backend.wait_closed(2))
        self.assertEqual(sock.recv(1), b"")
        self.assertEqual(list(output.iterdir()), [])
        self.assertTrue(all(isinstance(event, OfferRevoked) and event.offer_id == offer.offer_id
                            for event in events.items[before:]), "close dispatched a new non-revocation event")
        self.assertEqual(sum(isinstance(event, OfferRevoked) and event.offer_id == offer.offer_id
                             for event in events.items), 1)
        self.assertTrue(advert.stopped.is_set())

    def test_incoming_mixed_offer_is_one_session_and_saves_every_attachment(self):
        from quickshare import receive, send
        from quickshare.proto import wire_format_pb2 as wf
        backend, events, output, advert = self.visible()
        sock, channel, _, writer = self.client(advert)
        intro = wf.Frame(version=wf.Frame.V1, v1=wf.V1Frame(type=wf.V1Frame.INTRODUCTION,
            introduction=wf.IntroductionFrame(
                file_metadata=[wf.FileMetadata(payload_id=201, name="fixture.bin", size=3, id=1)],
                text_metadata=[wf.TextMetadata(payload_id=202, text_title="Fixture", size=4, type=wf.TextMetadata.TEXT)])))
        for value in receive.wrap_offline_bytes_payload(intro.SerializeToString()):
            writer(value)
        offer = events.wait(Offer)
        self.assertIn("1 file(s) and 1 text", offer.summary)
        self.assertEqual(list(output.iterdir()), [])
        offer.decide(True)
        send._recv_sharing_frame(sock, channel)
        writer(send.build_payload_chunk(201, 0, b"abc", total_size=3, file_name="fixture.bin", is_last=False))
        writer(send.build_payload_chunk(201, 3, b"", total_size=3, file_name="fixture.bin", is_last=True))
        for value in send.build_text_payload("note", payload_id=202):
            writer(value)
        complete = events.wait(Transfer, lambda e: e.status == "complete")
        files = list(output.iterdir())
        self.assertEqual(len(files), 2)
        self.assertEqual(sorted(p.read_bytes() for p in files), [b"abc", b"note"])
        self.assertEqual(sum(isinstance(e, Offer) for e in events.items), 1)
        self.assertIn("1 file(s) and 1 text", complete.detail)


if __name__ == "__main__":
    unittest.main()
