"""Offline process-bound lifecycle tests. Child fixtures never open a network."""
import importlib
import threading
import time
import unittest


def fixture_wait_forever():
    time.sleep(60)


def fixture_answer():
    return ["real child result"]


def fixture_advertise(options, pipe, cancel=None):
    pipe.send(True)
    pipe.recv()
    pipe.close()


def fixture_advertise_blocked(options, pipe, cancel=None):
    time.sleep(60)


def fixture_held_advertise(options, pipe, cancel=None, *, entered, release, announced):
    """Model registration after a held startup boundary, without multicast."""
    entered.set()
    release.wait(3)
    if cancel is not None and cancel.is_set():
        pipe.close()
        return
    with announced.get_lock():
        announced.value += 1
    pipe.send(True)
    pipe.recv()
    pipe.close()


class ProcessBoundaryTests(unittest.TestCase):
    def test_blocked_discovery_worker_is_killed_on_cancel(self):
        module = importlib.import_module("qsdesktop.backend")
        self.assertTrue(hasattr(module, "_ProcessCall"), "discovery has no killable ownership boundary")
        call = module._ProcessCall(fixture_wait_forever)
        cancel = threading.Event()
        errors = []
        def run():
            try:
                call.run(cancel=cancel, timeout=2)
            except Exception as exc:
                errors.append(exc)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 2
            while (call.process is None or not call.process.is_alive()) and time.monotonic() < deadline:
                time.sleep(.01)
            self.assertIsNotNone(call.process)
            self.assertTrue(call.process.is_alive(), "cancellation test never started a child")
            cancel.set()
            thread.join(2)
            self.assertFalse(thread.is_alive())
            self.assertFalse(call.process.is_alive())
            self.assertEqual(len(errors), 1)
        finally:
            cancel.set()
            thread.join(3)

    def test_child_result_is_real_and_worker_has_exited(self):
        module = importlib.import_module("qsdesktop.backend")
        self.assertTrue(hasattr(module, "_ProcessCall"), "discovery has no killable ownership boundary")
        call = module._ProcessCall(fixture_answer)
        result = call.run(cancel=threading.Event(), timeout=3)
        self.assertEqual(result, ["real child result"])
        self.assertFalse(call.process.is_alive())


    def test_advertiser_has_cancellable_bounded_start_and_actual_stop(self):
        module = importlib.import_module("qsdesktop.backend")
        self.assertTrue(hasattr(module, "_advertise_process"), "advertiser still has unbounded in-process network ownership")
        cancel = threading.Event()
        advert = module._LanAdvertiser(device_name="Quick Share", port=1234, address="127.0.0.1",
            endpoint_id=b"TEST", cancel=cancel, timeout=2, worker=fixture_advertise)
        advert.start()
        self.assertTrue(advert.process.is_alive())
        advert.stop()
        advert.stop()
        self.assertFalse(advert.process.is_alive())
        self.assertTrue(cancel.is_set())
        held = module._LanAdvertiser(device_name="Quick Share", port=1234, address="127.0.0.1",
            endpoint_id=b"TEST", cancel=threading.Event(), timeout=.1, worker=fixture_advertise_blocked)
        with self.assertRaises(TimeoutError):
            held.start()
        self.assertFalse(held.process.is_alive())


    def test_default_advertisement_builds_real_protocol_record_without_hostname(self):
        from types import SimpleNamespace
        from unittest import mock
        from quickshare import discover, mdns
        import socket
        module = importlib.import_module("qsdesktop.backend")
        receipts = []
        pipe = SimpleNamespace(send=receipts.append, poll=lambda _: True,
                               recv=lambda: "stop", close=lambda: None)
        with mock.patch("zeroconf.Zeroconf", autospec=True) as zeroconf:
            module._advertise_process(("Quick Share", 1234, "127.0.0.1", b"TEST"), pipe)
        self.assertEqual(receipts, [True], "the real Zeroconf API did not accept advertisement construction")
        zc = zeroconf.return_value
        zc.close.assert_called_once_with()
        info = zc.register_service.call_args.args[0]
        self.assertEqual(info.port, 1234)
        self.assertEqual(info.parsed_addresses(), ["127.0.0.1"])
        self.assertRegex(info.server, r"^qs-[a-f0-9]{16}\.local\.$")
        self.assertNotEqual(info.server, socket.gethostname() + ".local.")
        peer = discover.parse_discovered_service(info.name[:-len("." + mdns.SERVICE_TYPE)],
                                                 info.properties, "127.0.0.1", info.port)
        self.assertEqual(peer.endpoint_id, b"TEST")
        self.assertEqual(peer.device_name, "Quick Share")

    def test_default_discovery_calls_existing_browse_via_owned_process(self):
        from unittest import mock
        from quickshare import discover
        module = importlib.import_module("qsdesktop.backend")
        cancel = threading.Event()
        with mock.patch.object(module, "_ProcessCall", autospec=True) as process:
            process.return_value.run.return_value = ["fixture"]
            result = module._discover(2, address="127.0.0.1", cancel=cancel, timeout=8)
        self.assertEqual(result, ["fixture"])
        process.assert_called_once_with(discover.browse, (2,), dict(address="127.0.0.1"))
        process.return_value.run.assert_called_once_with(cancel=cancel, timeout=8)

    def test_discovery_absolute_timeout_stops_child_not_just_waiter(self):
        module = importlib.import_module("qsdesktop.backend")
        call = module._ProcessCall(fixture_wait_forever)
        with self.assertRaises(TimeoutError):
            call.run(cancel=threading.Event(), timeout=.1)
        self.assertFalse(call.process.is_alive())
        self.assertIsNotNone(call.process.exitcode)


if __name__ == "__main__":
    unittest.main()
