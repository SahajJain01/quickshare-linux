"""Offline Bluetooth Classic transport tests; never open a radio or bus."""
import base64
import errno
import importlib
import importlib.util
import select
import socket
import threading
import time
import unittest
from array import array
from dataclasses import FrozenInstanceError
from unittest import mock

LOCAL = "02:00:00:00:00:01"
PEER = "02:00:00:00:00:02"


def target(module, **changes):
    values = dict(local_address=LOCAL, peer_address=PEER, channel=7,
                  service_uuid=module.NEARBY_SERVICE_UUID,
                  endpoint=module.NearbyEndpoint(b"TEST", b"info", 3, False))
    values.update(changes)
    return module.RfcommTarget(**values)


def bluetooth():
    assert importlib.util.find_spec("qsdesktop.bluetooth_stream") is not None, (
        "Bluetooth Classic stream component is missing"
    )
    return importlib.import_module("qsdesktop.bluetooth_stream")


class PairSocket:
    """Only the Bluetooth address/option syscalls are replaced; I/O is AF_UNIX."""

    def __init__(self, raw):
        self.raw = raw
        self.calls = []

    def __getattr__(self, name):
        return getattr(self.raw, name)

    def setsockopt(self, *args):
        self.calls.append(("setsockopt", args))

    def bind(self, address):
        self.calls.append(("bind", address))

    def connect_ex(self, address):
        self.calls.append(("connect_ex", address))
        return 0

    def getsockname(self):
        return LOCAL, 0

    def getpeername(self):
        return PEER, 7

    def send(self, data):
        return self.raw.send(data[:3])

    def recv(self, count):
        return self.raw.recv(min(count, 3))


def socket_fixture(case, **adapter_options):
    module = bluetooth()
    raw, peer = socket.socketpair()
    peer.settimeout(1)
    wrapped = PairSocket(raw)
    case.addCleanup(peer.close)
    case.addCleanup(raw.close)
    factory = mock.Mock(return_value=wrapped)
    adapter = module.BluetoothStreamAdapter(enabled=True, socket_factory=factory, **adapter_options)
    case.addCleanup(adapter.close)
    return module, adapter, wrapped, peer, factory


class ServiceIdentityTests(unittest.TestCase):
    def test_request_builder_rejects_nonlocal_protocol_identity_safely(self):
        module = bluetooth()
        for endpoint in (None, object(), module.NearbyEndpoint(b"TEST", b"info", 1, False),
                         module.NearbyEndpoint(b"\xffAAA", b"info", 3, False)):
            with self.subTest(kind=type(endpoint).__name__):
                with self.assertRaises(ValueError) as caught:
                    module.build_connection_request(endpoint)
                self.assertEqual(str(caught.exception), "a local ASCII point-to-point endpoint is required")

    def test_plaintext_request_advertises_bluetooth_not_wifi_lan(self):
        from quickshare.proto import offline_wire_formats_pb2 as off_pb2
        module = bluetooth()
        self.assertTrue(hasattr(module, "build_connection_request"), "Bluetooth request handoff is missing")
        local = module.NearbyEndpoint(b"SELF", b"\x01\xffinfo", 3, False)
        wire = module.build_connection_request(local)
        frame = off_pb2.OfflineFrame.FromString(wire)
        self.assertEqual(frame.v1.type, off_pb2.V1Frame.CONNECTION_REQUEST)
        self.assertEqual(frame.v1.connection_request.endpoint_id, "SELF")
        self.assertEqual(frame.v1.connection_request.endpoint_info, local.endpoint_info)
        self.assertEqual(list(frame.v1.connection_request.mediums), [off_pb2.ConnectionRequestFrame.BLUETOOTH])

    def test_endpoint_hints_cannot_retain_mutable_or_unbounded_fields(self):
        module = bluetooth()
        values = dict(endpoint_id=b"TEST", endpoint_info=b"info", pcp=3,
                      webrtc_connectable=False, uwb_address=b"")
        for key, value in (("endpoint_id", bytearray(b"TEST")), ("endpoint_id", b"bad"),
                           ("endpoint_info", bytearray(b"info")), ("endpoint_info", b"x" * 132),
                           ("pcp", True), ("pcp", 4), ("webrtc_connectable", 1),
                           ("uwb_address", b"abc"), ("uwb_address", bytearray())):
            with self.subTest(field=key), self.assertRaises(ValueError):
                module.NearbyEndpoint(**(values | {key: value}))
        endpoint = module.NearbyEndpoint(**values)
        with self.assertRaises(FrozenInstanceError):
            endpoint.endpoint_id = b"LATE"

    def test_service_uuid_is_java_name_uuid_without_a_namespace(self):
        module = bluetooth()
        self.assertEqual(module.nearby_service_uuid(), "a82efa21-ae5c-3dde-9bbc-f16da7b16c5a")
        self.assertEqual(module.NEARBY_SERVICE_ID, "NearbySharing")
        self.assertEqual(module.NEARBY_SERVICE_UUID, module.nearby_service_uuid())

    def test_classic_name_preserves_endpoint_identity_without_using_the_alias(self):
        module = bluetooth()
        self.assertTrue(hasattr(module, "parse_classic_name"), "Classic endpoint decoder is missing")
        endpoint = module.parse_classic_name("IVRFU1T8n14BAAAAAAAABGluZm8")
        self.assertEqual(endpoint.endpoint_id, b"TEST")
        self.assertEqual(endpoint.endpoint_info, b"info")
        self.assertEqual(endpoint.pcp, 1)
        self.assertTrue(endpoint.webrtc_connectable)
        self.assertEqual(endpoint.uwb_address, b"")

    def test_classic_discovery_rejects_malformed_or_other_service_names(self):
        module = bluetooth()
        raw = base64.urlsafe_b64decode("IVRFU1T8n14BAAAAAAAABGluZm8=")
        invalid = [b"", raw[:15], bytes([0x41]) + raw[1:],
                   bytes([0x20]) + raw[1:], raw[:5] + b"bad" + raw[8:],
                   raw[:15] + b"\x05" + raw[16:], raw + b"\x02\x01",
                   raw + b"\x03abc", raw + b"\x00trailing",
                   raw[:15] + b"\x84" + b"a" * 132]
        for index, value in enumerate(invalid):
            with self.subTest(case=index):
                with self.assertRaises(ValueError):
                    module.parse_classic_name(base64.urlsafe_b64encode(value).decode())
        for value in ["ordinary phone", "IVRFU1T8n14BAAAAAAAABGluZm8\n", "!" * 208,
                      "A" * 209, None, b"test"]:
            with self.subTest(kind=type(value).__name__):
                with self.assertRaises(ValueError):
                    module.parse_classic_name(value)

    def test_classic_discovery_preserves_optional_uwb_and_binary_info(self):
        module = bluetooth()
        raw = bytes([0x23]) + b"ABCD\xfc\x9f\x5e\0" + b"\0" * 6 + b"\x02\xff\0\x02\x12\x34"
        endpoint = module.parse_classic_name(base64.urlsafe_b64encode(raw).decode())
        self.assertEqual(endpoint.endpoint_info, b"\xff\0")
        self.assertEqual(endpoint.pcp, 3)
        self.assertFalse(endpoint.webrtc_connectable)
        self.assertEqual(endpoint.uwb_address, b"\x12\x34")


class AdapterApprovalTests(unittest.TestCase):
    def test_falsy_injected_factory_cannot_fall_back_to_a_real_radio_socket(self):
        module = bluetooth()
        calls = []

        class FixtureFactory:
            def __bool__(self):
                return False

            def __call__(self):
                calls.append(True)
                raise OSError("synthetic factory unavailable")

        adapter = module.BluetoothStreamAdapter(enabled=True, socket_factory=FixtureFactory())
        self.addCleanup(adapter.close)
        with mock.patch.object(module.socket, "socket", side_effect=AssertionError("native socket fallback")):
            with self.assertRaisesRegex(OSError, "synthetic factory unavailable"):
                adapter.open(adapter.prepare(target(module)), approved=True)
        self.assertEqual(calls, [True])

    def test_oversized_integer_timeouts_are_static_validation_errors(self):
        module = bluetooth()
        adapter = module.BluetoothStreamAdapter(enabled=True)
        self.addCleanup(adapter.close)
        for name in ("lifetime", "connect_timeout", "io_timeout"):
            with self.subTest(policy=name), self.assertRaises(ValueError):
                adapter.prepare(target(module), **{name: 10 ** 1000})

    def test_cancel_during_bind_cannot_start_a_late_connect(self):
        module, adapter, raw, peer, _ = socket_fixture(self)
        original_bind = raw.bind

        def cancel_at_bind(address):
            original_bind(address)
            adapter.cancel()

        raw.bind = cancel_at_bind
        with self.assertRaises(ConnectionAbortedError):
            adapter.open(adapter.prepare(target(module)), approved=True)
        self.assertEqual([call[0] for call in raw.calls], ["setsockopt", "bind"])
        self.assertEqual(peer.recv(1), b"")

    def test_an_active_stream_reserves_one_slot_until_socket_cleanup(self):
        module, adapter, raw, peer, factory = socket_fixture(self)
        stream = adapter.open(adapter.prepare(target(module)), approved=True)
        self.addCleanup(stream.close)
        with self.assertRaises(RuntimeError):
            adapter.prepare(target(module))
        factory.assert_called_once_with()
        stream.close()
        self.assertEqual(peer.recv(1), b"")
        self.assertIsInstance(adapter.prepare(target(module)), module.ConnectionRequest)

    def test_missing_or_cross_adapter_approval_is_never_an_intent(self):
        module = bluetooth()
        adapter = module.BluetoothStreamAdapter(enabled=True)
        other = module.BluetoothStreamAdapter(enabled=True)
        self.addCleanup(adapter.close)
        self.addCleanup(other.close)
        with self.assertRaises(PermissionError):
            adapter.open(None, approved=True)
        request = adapter.prepare(target(module))
        with self.assertRaises(PermissionError):
            other.open(request, approved=True)
        replacement = adapter.prepare(target(module, channel=8))
        with self.assertRaises(PermissionError):
            adapter.open(request, approved=True)
        with self.assertRaises(PermissionError):
            adapter.open(replacement, approved=False)
        with self.assertRaises(PermissionError):
            adapter.open(replacement, approved=True)

    def test_cancel_revokes_pending_approval_without_creating_a_socket(self):
        module = bluetooth()
        factory = mock.Mock(side_effect=AssertionError("revoked socket"))
        adapter = module.BluetoothStreamAdapter(enabled=True, socket_factory=factory)
        self.addCleanup(adapter.close)
        self.assertTrue(hasattr(adapter, "cancel"), "pending approvals cannot be revoked")
        request = adapter.prepare(target(module))
        adapter.cancel()
        with self.assertRaises(PermissionError):
            adapter.open(request, approved=True)
        factory.assert_not_called()

    def test_close_during_socket_creation_closes_late_socket_without_connecting(self):
        module, adapter, raw, peer, factory = socket_fixture(self)
        entered, release = threading.Event(), threading.Event()
        outcomes = []

        def held_factory():
            entered.set()
            if not release.wait(2):
                raise AssertionError("fixture factory was not released")
            return raw

        factory.side_effect = held_factory
        request = adapter.prepare(target(module))

        def open_stream():
            try:
                outcomes.append(adapter.open(request, approved=True))
            except Exception as exc:
                outcomes.append(exc)

        worker = threading.Thread(target=open_stream, daemon=True)
        worker.start()
        try:
            self.assertTrue(entered.wait(1), "factory race was not reached")
            adapter.close()
        finally:
            release.set()
            worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(outcomes), 1)
        self.assertIsInstance(outcomes[0], ConnectionAbortedError)
        self.assertEqual(raw.calls, [], "a closed request performed Bluetooth effects")
        self.assertEqual(raw.fileno(), -1)
        self.assertEqual(peer.recv(1), b"")

    def test_expired_approval_is_rejected_before_socket_creation(self):
        module = bluetooth()
        factory = mock.Mock(side_effect=AssertionError("expired socket"))
        adapter = module.BluetoothStreamAdapter(enabled=True, socket_factory=factory)
        self.addCleanup(adapter.close)
        request = adapter.prepare(target(module))
        with mock.patch.object(module.time, "monotonic", return_value=request.expires_at):
            with self.assertRaises(TimeoutError):
                adapter.open(request, approved=True)
        factory.assert_not_called()
        with self.assertRaises(PermissionError):
            adapter.open(request, approved=True)

    def test_selected_target_and_finite_policy_are_validated_before_io(self):
        module = bluetooth()
        invalid = [dict(local_address="00:00:00:00:00:00"), dict(peer_address="FF:FF:FF:FF:FF:FF"),
                   dict(local_address=PEER), dict(peer_address="02:00:00:00:00:02\n"),
                   dict(peer_address="phone"), dict(channel=True), dict(channel=0), dict(channel=31),
                   dict(service_uuid="00001101-0000-1000-8000-00805f9b34fb"),
                   dict(endpoint=None),
                   dict(endpoint=module.NearbyEndpoint(b"TEST", b"info", 1, False))]
        for index, changes in enumerate(invalid):
            with self.subTest(case=index), self.assertRaises(ValueError):
                target(module, **changes)
        adapter = module.BluetoothStreamAdapter(enabled=True)
        self.addCleanup(adapter.close)
        for key, values in (("lifetime", [0, -1, 301, float("nan"), float("inf"), True]),
                            ("connect_timeout", [0, 16, None, True]),
                            ("io_timeout", [0, 31, None, True])):
            for value in values:
                with self.subTest(policy=key, value=value), self.assertRaises(ValueError):
                    adapter.prepare(target(module), **{key: value})
        with self.assertRaises(ValueError):
            adapter.prepare(object())

    def test_construction_and_unapproved_open_cannot_create_a_socket(self):
        module = bluetooth()
        self.assertTrue(hasattr(module, "BluetoothStreamAdapter"), "opt-in adapter is missing")
        factory = mock.Mock(side_effect=AssertionError("unapproved socket"))
        adapter = module.BluetoothStreamAdapter(socket_factory=factory)
        request = adapter.prepare(target(module))
        with self.assertRaises(PermissionError):
            adapter.open(request, approved=True)
        enabled = module.BluetoothStreamAdapter(enabled=True, socket_factory=factory)
        for decision in (False, None, 1, "yes", object()):
            request = enabled.prepare(target(module))
            with self.assertRaises(PermissionError):
                enabled.open(request, approved=decision)
        enabled.close()
        adapter.close()
        factory.assert_not_called()


class StreamTests(unittest.TestCase):
    def test_short_writes_advance_by_bytes_for_a_wide_buffer(self):
        module, adapter, raw, peer, _ = socket_fixture(self)
        stream = adapter.open(adapter.prepare(target(module)), approved=True)
        self.addCleanup(stream.close)
        data = array("I", [0x01020304, 0x05060708])
        raw.send = lambda value: raw.raw.send(memoryview(value).cast("B")[:3])
        stream.sendall(memoryview(data))
        self.assertEqual(peer.recv(64), data.tobytes())

    def test_socket_security_failure_closes_without_a_fallback_or_connect(self):
        module, adapter, raw, peer, factory = socket_fixture(self)
        raw.setsockopt = mock.Mock(side_effect=OSError(errno.ENOPROTOOPT, "synthetic unsupported option"))
        with self.assertRaises(OSError):
            adapter.open(adapter.prepare(target(module)), approved=True)
        factory.assert_called_once_with()
        raw.setsockopt.assert_called_once_with(274, 4, b"\x01\x00")
        self.assertEqual(raw.calls, [], "security failure attempted bind/connect")
        self.assertEqual(raw.fileno(), -1)
        self.assertEqual(peer.recv(1), b"")
        self.assertIsInstance(adapter.prepare(target(module)), module.ConnectionRequest)

    def test_connection_error_closes_without_retrying_or_sending_protocol_bytes(self):
        for pending in (False, True):
            with self.subTest(pending=pending):
                module, adapter, raw, peer, factory = socket_fixture(self)
                raw.connect_ex = mock.Mock(return_value=errno.EINPROGRESS if pending else errno.ECONNREFUSED)
                raw.getsockopt = mock.Mock(return_value=errno.ECONNREFUSED)
                with self.assertRaises(OSError):
                    adapter.open(adapter.prepare(target(module)), approved=True)
                raw.connect_ex.assert_called_once_with((PEER, 7))
                factory.assert_called_once_with()
                self.assertEqual(raw.fileno(), -1)
                self.assertEqual(peer.recv(1), b"")

    def test_cancel_during_pending_connect_closes_before_waiter_is_released(self):
        module, adapter, raw, peer, _ = socket_fixture(self)
        raw.connect_ex = mock.Mock(return_value=errno.EINPROGRESS)
        entered, release, errors = threading.Event(), threading.Event(), []

        def held_wait(readers, writers, error_sockets, timeout):
            entered.set()
            if not release.wait(2):
                raise AssertionError("pending-connect fixture not released")
            return [], [], []

        request = adapter.prepare(target(module))

        def connect():
            try:
                adapter.open(request, approved=True)
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=connect, daemon=True)
        with mock.patch.object(module.select, "select", side_effect=held_wait):
            worker.start()
            try:
                self.assertTrue(entered.wait(1), "pending connect never reached its wait")
                with self.assertRaises(RuntimeError):
                    adapter.prepare(target(module))
                adapter.cancel()
                self.assertEqual(raw.fileno(), -1)
                self.assertEqual(peer.recv(1), b"")
            finally:
                adapter.cancel()
                release.set()
                worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ConnectionAbortedError)

    def test_a_stolen_readiness_hint_retries_eagain_on_the_same_socket(self):
        module, adapter, raw, peer, factory = socket_fixture(self)
        stream = adapter.open(adapter.prepare(target(module)), approved=True)
        self.addCleanup(stream.close)
        peer.sendall(b"ok")
        original_recv, calls = raw.recv, []

        def transient_recv(size):
            calls.append(True)
            if len(calls) == 1:
                raise BlockingIOError(errno.EAGAIN, "synthetic lost readiness")
            return original_recv(size)

        raw.recv = transient_recv
        self.assertEqual(stream.recv(2), b"ok")
        self.assertEqual(len(calls), 2)
        factory.assert_called_once_with()

    def test_readiness_reported_after_the_io_deadline_cannot_admit_a_read(self):
        module, adapter, raw, peer, _ = socket_fixture(self)
        stream = adapter.open(adapter.prepare(target(module), io_timeout=.01), approved=True)
        self.addCleanup(stream.close)
        peer.sendall(b"ready")
        now = [time.monotonic()]
        raw.recv = mock.Mock(wraps=raw.recv)

        def late_ready(readers, writers, errors, timeout):
            now[0] += .02
            return readers, writers, []

        with mock.patch.object(module.time, "monotonic", side_effect=lambda: now[0]), \
                mock.patch.object(module.select, "select", side_effect=late_ready):
            with self.assertRaises(TimeoutError):
                stream.recv(1)
        raw.recv.assert_not_called()
        self.assertEqual(raw.fileno(), -1)

    def test_existing_ukey2_and_authenticated_frames_use_the_stream_unchanged(self):
        from quickshare import framing, send, server, ukey2
        from quickshare.secure_frame import SecureChannel
        module, adapter, raw, peer, _ = socket_fixture(self)
        stream = adapter.open(adapter.prepare(target(module), lifetime=3, io_timeout=1), approved=True)
        self.addCleanup(stream.close)
        results, errors = [], []

        def responder():
            try:
                channel, pin = server._run_handshake(peer)
                clear = channel.decrypt(framing.recv_frame(peer))
                results.append((pin, clear))
                framing.send_frame(peer, channel.encrypt(b"authenticated reply"))
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=responder, daemon=True)
        worker.start()
        try:
            framing.send_frame(stream, module.build_connection_request(
                module.NearbyEndpoint(b"SELF", b"synthetic identity", 3, False)))
            result = ukey2.run_client_handshake(
                lambda value: framing.send_frame(stream, value),
                lambda: framing.recv_frame(stream),
                lambda value: framing.send_frame(stream, value))
            framing.send_frame(stream, send.build_connection_response_accept())
            self.assertTrue(framing.connection_response_accepted(
                send.parse_offline_frame(framing.recv_frame(stream))))
            keys = result.keys
            channel = SecureChannel(keys.encrypt_key, keys.decrypt_key, keys.send_hmac_key, keys.recv_hmac_key)
            framing.send_frame(stream, channel.encrypt(b"authenticated request"))
            self.assertEqual(channel.decrypt(framing.recv_frame(stream)), b"authenticated reply")
        finally:
            stream.close()
            worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0][0] == keys.pin, "synthetic UKEY2 PINs differ")
        self.assertEqual(results[0][1], b"authenticated request")

    def test_cancel_interrupts_a_reader_and_releases_the_actual_socket(self):
        module, adapter, raw, peer, _ = socket_fixture(self)
        stream = adapter.open(adapter.prepare(target(module)), approved=True)
        self.addCleanup(stream.close)
        entered, errors = threading.Event(), []
        original_select = select.select

        def observed_select(readers, writers, errors, timeout):
            if threading.current_thread() is worker and readers:
                entered.set()
            return original_select(readers, writers, errors, timeout)

        def read():
            try:
                stream.recv(1)
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=read, daemon=True)
        with mock.patch.object(module.select, "select", side_effect=observed_select):
            worker.start()
            try:
                self.assertTrue(entered.wait(1), "reader never reached the actual wait")
                adapter.cancel()
                self.assertEqual(raw.fileno(), -1)
                self.assertEqual(peer.recv(1), b"")
            finally:
                adapter.cancel()
                worker.join(1)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ConnectionAbortedError)
        self.assertIsInstance(adapter.prepare(target(module)), module.ConnectionRequest)

    def test_pending_connect_timeout_closes_the_owned_socket(self):
        module, adapter, raw, peer, _ = socket_fixture(self)
        raw.connect_ex = mock.Mock(return_value=errno.EINPROGRESS)
        waits = []

        def not_ready(readers, writers, errors, timeout):
            waits.append(timeout)
            time.sleep(timeout)
            return [], [], []

        with mock.patch.object(module.select, "select", side_effect=not_ready):
            with self.assertRaises(TimeoutError):
                adapter.open(adapter.prepare(target(module), connect_timeout=.04), approved=True)
        self.assertGreater(len(waits), 0, "pending-connect wait was never reached")
        self.assertEqual(raw.fileno(), -1)
        self.assertEqual(peer.recv(1), b"")

    def test_default_factory_requests_only_an_rfcomm_stream_socket(self):
        module, unused, raw, peer, _ = socket_fixture(self)
        adapter = module.BluetoothStreamAdapter(enabled=True)
        self.addCleanup(adapter.close)
        with mock.patch.object(module.socket, "socket", return_value=raw) as create:
            stream = adapter.open(adapter.prepare(target(module)), approved=True)
        self.addCleanup(stream.close)
        create.assert_called_once_with(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
        stream.close()
        self.assertEqual(peer.recv(1), b"")

    def test_socket_api_keeps_finite_timeouts_and_context_owned_cleanup(self):
        module, adapter, raw, peer, _ = socket_fixture(self)
        stream = adapter.open(adapter.prepare(target(module), io_timeout=.2), approved=True)
        self.addCleanup(stream.close)
        self.assertTrue(hasattr(stream, "settimeout"), "socket-compatible finite timeout API is missing")
        self.assertEqual(stream.gettimeout(), .2)
        stream.settimeout(.1)
        self.assertEqual(stream.gettimeout(), .1)
        for value in (None, 0, -1, 31, float("nan"), float("inf"), True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                stream.settimeout(value)
        with stream as current:
            self.assertIs(current, stream)
            self.assertEqual(stream.recv(0), b"")
            stream.sendall(b"")
        self.assertEqual(raw.fileno(), -1)
        self.assertEqual(peer.recv(1), b"")
        stream.shutdown(socket.SHUT_RDWR)

    def test_connected_socket_must_match_both_selected_addresses_and_channel(self):
        for method, address in (("getpeername", (LOCAL, 7)), ("getpeername", (PEER, 8)),
                                ("getsockname", (PEER, 0))):
            with self.subTest(method=method, address=address):
                module, adapter, raw, peer, _ = socket_fixture(self)
                setattr(raw, method, lambda: address)
                with self.assertRaises(PermissionError):
                    adapter.open(adapter.prepare(target(module)), approved=True)
                self.assertEqual(raw.fileno(), -1)
                self.assertEqual(peer.recv(1), b"", "wrong-device connection received bytes")

    def test_backpressured_write_is_bounded_after_real_partial_delivery(self):
        module, adapter, raw, peer, _ = socket_fixture(self)
        raw.raw.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        stream = adapter.open(adapter.prepare(target(module), io_timeout=.04), approved=True)
        self.addCleanup(stream.close)
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            stream.sendall(b"x" * (1024 * 1024))
        self.assertLess(time.monotonic() - started, .8)
        self.assertEqual(raw.fileno(), -1)
        received = bytearray()
        while data := peer.recv(8192):
            received.extend(data)
        self.assertGreater(len(received), 0, "test never sent any bytes")
        self.assertLess(len(received), 1024 * 1024)

    def test_idle_read_has_a_finite_deadline_and_closes_the_stream(self):
        module, adapter, raw, peer, _ = socket_fixture(self)
        request = adapter.prepare(target(module), io_timeout=.04)
        stream = adapter.open(request, approved=True)
        self.addCleanup(stream.close)
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            stream.recv(1)
        self.assertLess(time.monotonic() - started, .8)
        self.assertEqual(raw.fileno(), -1)
        self.assertEqual(peer.recv(1), b"")

    def test_pending_nonblocking_connect_completes_on_writable_socket(self):
        module, adapter, raw, peer, _ = socket_fixture(self)
        raw.connect_ex = mock.Mock(return_value=errno.EINPROGRESS)
        request = adapter.prepare(target(module))
        stream = adapter.open(request, approved=True)
        self.addCleanup(stream.close)
        raw.connect_ex.assert_called_once_with((PEER, 7))
        self.assertFalse(raw.getblocking(), "connect could block past its deadline")
        stream.sendall(b"ok")
        self.assertEqual(peer.recv(2), b"ok")

    def test_total_lifetime_closes_the_actual_socket_even_without_io(self):
        module, adapter, raw, peer, _ = socket_fixture(self)
        request = adapter.prepare(target(module), lifetime=.08)
        stream = adapter.open(request, approved=True)
        self.addCleanup(stream.close)
        self.assertTrue(select.select([peer], [], [], .8)[0], "lifetime left the peer connected")
        self.assertEqual(peer.recv(1), b"")
        self.assertEqual(raw.fileno(), -1)
        with self.assertRaises(TimeoutError):
            stream.recv(1)
        with self.assertRaises(TimeoutError):
            stream.sendall(b"late bytes")

    def test_approved_open_is_a_full_duplex_framing_compatible_stream(self):
        from quickshare import framing
        module, adapter, raw, peer, factory = socket_fixture(self)
        request = adapter.prepare(target(module))
        stream = adapter.open(request, approved=True)
        self.assertIsNotNone(stream, "approved open did not produce a stream")
        self.addCleanup(stream.close)
        factory.assert_called_once_with()
        self.assertEqual(raw.calls, [("setsockopt", (274, 4, b"\x01\x00")),
                                     ("bind", (LOCAL, 0)), ("connect_ex", (PEER, 7))])
        framing.send_frame(stream, b"synthetic client bytes")
        self.assertEqual(framing.recv_frame(peer), b"synthetic client bytes")
        framing.send_frame(peer, b"synthetic server bytes")
        self.assertEqual(select.select([stream], [], [], 1)[0], [stream])
        self.assertEqual(framing.recv_frame(stream), b"synthetic server bytes")
        self.assertEqual(stream.target, request.target)
        stream.close()
        stream.close()
        self.assertEqual(stream.fileno(), -1)
        self.assertEqual(peer.recv(1), b"")


if __name__ == "__main__":
    unittest.main()
