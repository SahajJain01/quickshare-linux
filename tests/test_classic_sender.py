"""Exercise the real desktop transfer flow over the offline Classic stream fixture."""
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from test_bluetooth_stream import socket_fixture, target
from test_backend import Events
from qsdesktop.interface import Offer, Transfer, BackendUnavailable
from quickshare import server, framing, receive, mdns
from quickshare.proto import offline_wire_formats_pb2 as off


class ClassicSenderTests(unittest.TestCase):
    def exercise(self, kind, decision):
        from qsdesktop import backend
        self.assertTrue(hasattr(backend, 'ClassicSender'))
        mod, adapter, wrapped, peer, factory = socket_fixture(self)
        local = mod.NearbyEndpoint(b'LOCL', mdns.build_endpoint_info('Computer', mdns.ShareTargetType.LAPTOP), 3, False)
        request = adapter.prepare(target(mod))
        stream = adapter.open(request, approved=True)
        client = backend.ClassicSender(stream, local)
        self.addCleanup(client.close)
        events = Events()
        client.subscribe(events)
        with self.assertRaises(BackendUnavailable): client.browse()
        with self.assertRaises(BackendUnavailable): client.set_visible(True)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        destination = Path(temp.name) / 'received'
        destination.mkdir(mode=0o700)
        path = Path(temp.name) / 'check.txt'
        content = ('https://example.org/check' if kind == 'url' else 'Synthetic data. ' * 360)
        path.write_text(content)
        transcript, texts, faults, sizes = [], [], [], []
        reached = threading.Event()
        def offer(files, pin, metadata):
            transcript.append(pin)
            reached.set()
            return True
        def receiver():
            session = None
            try:
                read_plain = server._read_offline_frame_plaintext
                def observe(sock):
                    frame = read_plain(sock)
                    if not transcript:
                        data = frame.v1.connection_request
                        transcript.append((data.endpoint_id, list(data.mediums)))
                    return frame
                with patch.object(server, '_read_offline_frame_plaintext', observe):
                    channel, pin = server._run_handshake(peer)
                session = receive.ReceiveSession(channel=channel, pin=pin, output_dir=destination,
                    on_offer=offer, on_text=lambda item: texts.append(item.body),
                    channel_send=lambda value: framing.send_frame(peer, value))
                session.start()
                while True:
                    try: value = framing.recv_frame(peer)
                    except framing.FrameError:
                        if decision != 'accept' and reached.is_set(): break
                        raise
                    if session.handle_encrypted_frame(value) is not None: break
            except Exception as exc: faults.append(exc)
            finally:
                if session: session.discard_incomplete()
        thread = threading.Thread(target=receiver, daemon=True)
        thread.start()
        with patch('ifaddr.get_adapters', side_effect=AssertionError('LAN used')):
            orig = receive.ReceiveSession.handle_encrypted_frame
            def record(obj, value):
                sizes.append(len(value))
                return orig(obj, value)
            with patch.object(receive.ReceiveSession, 'handle_encrypted_frame', record):
                client.send(client.device.id, (str(path),) if kind == 'file' else (), '' if kind == 'file' else content)
                prompt = events.wait(Offer)
                self.assertTrue(reached.wait(1))
                # Witness the response being read before revoking. Otherwise the
                # fixture may still be writing ACCEPT into a just-closed socket.
                operation = client._operation
                assert operation is not None
                self.assertTrue(operation.remote_accepted.wait(1))
                self.assertEqual(transcript, [('LOCL', [off.ConnectionRequestFrame.BLUETOOTH]), prompt.pin])
                # The peer has approved and may have allocated an empty private
                # stage; the local sender has not yet approved any content.
                self.assertFalse(texts)
                for staged in destination.iterdir():
                    self.assertTrue(staged.name.startswith('.quickshare-'))
                    self.assertTrue(staged.is_dir())
                    for entry in staged.iterdir():
                        self.assertEqual(entry.stat().st_size, 0)
                self.assertFalse(operation.content_sent.is_set())
                if decision == 'cancel': client.cancel(events.wait(Transfer).id)
                prompt.decide(decision != 'decline')
                result = events.wait(Transfer, lambda e: e.status in ('complete','failed','cancelled'))
                thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(faults, [])
        self.assertEqual(result.status, 'complete' if decision == 'accept' else 'cancelled')
        if decision == 'accept':
            self.assertLess(max(sizes), 3000)
            if kind == 'file': self.assertEqual((destination / path.name).read_bytes(), path.read_bytes())
            else: self.assertEqual(texts, [content])
        else: self.assertFalse(list(destination.iterdir()) or texts)
        with self.assertRaises((BackendUnavailable,ValueError)): client.send(client.device.id, (), 'again')
        client.close()
        self.assertTrue(client.wait_closed(3))
        self.assertEqual(stream.fileno(), -1)

    def test_text(self): self.exercise('text','accept')
    def test_link(self): self.exercise('url','accept')
    def test_file(self): self.exercise('file','accept')
    def test_decline(self): self.exercise('file','decline')
    def test_cancel_rejects_late_approval(self): self.exercise('text','cancel')