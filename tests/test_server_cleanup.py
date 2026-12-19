import unittest
import tempfile
import socket
import threading
import os
import time
from pathlib import Path
from unittest import mock
from quickshare import server, receive

class LegacyServerCleanupTests(unittest.TestCase):
    def test_reused_yes_cannot_approve_new_offer(self):
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, b'yes\n')
            self.assertFalse(server._read_confirmation(read_fd, 0.1, 'new-offer'))
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_late_old_challenge_cannot_approve_a_new_offer(self):
        read_fd, write_fd = os.pipe()
        try:
            self.assertFalse(server._read_confirmation(read_fd, 0.01, 'first-offer'))
            os.write(write_fd, b'accept first-offer\n')
            self.assertFalse(server._read_confirmation(read_fd, 0.1, 'second-offer'))
            os.write(write_fd, b'accept second-offer\n')
            self.assertTrue(server._read_confirmation(read_fd, 0.1, 'second-offer'))
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_partial_terminal_consent_input_times_out(self):
        self.assertTrue(hasattr(server, '_read_confirmation'))
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, b'y')  # writer stays open: a partial line must not block
            start = time.monotonic()
            self.assertFalse(server._read_confirmation(read_fd, 0.05, 'current-token'))
            self.assertLess(time.monotonic() - start, 0.5)
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_complete_affirmative_and_negative_consent_input(self):
        self.assertTrue(hasattr(server, '_read_confirmation'))
        for line, expected in ((b'accept current-token\n', True), (b'accept previous-token\n', False), (b'yes\n', False), (b'no\n', False)):
            read_fd, write_fd = os.pipe()
            try:
                os.write(write_fd, line)
                self.assertEqual(server._read_confirmation(read_fd, 0.1, 'current-token'), expected)
            finally:
                os.close(read_fd)
                os.close(write_fd)

    def test_auto_accept_is_explicitly_rejected(self):
        with mock.patch.object(server.socket, 'socket') as socket_factory:
            with self.assertRaises(ValueError):
                server.run_receiver('/unused', 'test', None, True)
            socket_factory.assert_not_called()

    def test_drip_fed_handshake_has_absolute_deadline(self):
        server_sock, client_sock = socket.socketpair()
        done = threading.Event()
        def work():
            try:
                server._handle_connection(server_sock, '127.0.0.1', Path('/unused'), False, None, None, None)
            except Exception:
                pass
            finally:
                done.set()
        try:
            with mock.patch.object(server, 'LEGACY_SOCKET_IDLE_SECONDS', 1), mock.patch.object(server, 'LEGACY_SESSION_SECONDS', 0.12):
                worker = threading.Thread(target=work, daemon=True)
                worker.start()
                client_sock.sendall((100).to_bytes(4, 'big'))
                for _ in range(8):
                    if done.wait(0.03):
                        break
                    try:
                        client_sock.sendall(b'x')
                    except OSError:
                        break
                self.assertTrue(done.wait(0.5), 'drip-fed handshake evaded absolute deadline')
        finally:
            client_sock.close()
            server_sock.close()

    def test_idle_prehandshake_connection_is_time_limited(self):
        server_sock, client_sock = socket.socketpair()
        done = threading.Event()
        def work():
            try:
                server._handle_connection(server_sock, '127.0.0.1', Path('/unused'), False, None, None, None)
            except Exception:
                pass
            finally:
                done.set()
        try:
            with mock.patch.object(server, 'LEGACY_SOCKET_IDLE_SECONDS', 0.05, create=True), mock.patch.object(server, 'LEGACY_SESSION_SECONDS', 0.3, create=True):
                thread = threading.Thread(target=work, daemon=True)
                thread.start()
                self.assertTrue(done.wait(0.5), 'idle unauthenticated peer held server indefinitely')
        finally:
            client_sock.close()
            server_sock.close()

    def test_rejects_symlink_destination_before_opening_listener(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            (base/'real').mkdir(mode=0o700)
            (base/'alias').symlink_to(base/'real', target_is_directory=True)
            with mock.patch.object(server.socket, 'socket') as socket_factory, mock.patch.object(server, 'pick_ipv4_address', return_value='127.0.0.1'), mock.patch.object(server, '_Advertiser'):
                socket_factory.return_value.accept.side_effect = KeyboardInterrupt
                with self.assertRaises(receive.ReceiveError):
                    server.run_receiver(str(base/'alias'), 'test', None, False)
                socket_factory.assert_not_called()

    def make_session(self):
        session = mock.Mock()
        session.files_by_payload_id = {1: object()}
        session.texts_by_payload_id = {}
        session._aborted = False
        return session

    def test_connection_reset_always_cleans_staging(self):
        session = self.make_session()
        with mock.patch.object(server, '_run_handshake', return_value=(mock.Mock(), '1234')), mock.patch.object(server, 'ReceiveSession', return_value=session), mock.patch.object(server.framing, 'recv_frame', side_effect=ConnectionResetError('reset')):
            with self.assertRaises(ConnectionResetError):
                server._handle_connection(mock.MagicMock(), '127.0.0.1', Path('/unused'), False, None, None, None)
        session.discard_incomplete.assert_called()

    def test_exception_during_session_start_cleans_staging(self):
        session = self.make_session()
        session.start.side_effect = OSError('write failed')
        with mock.patch.object(server, '_run_handshake', return_value=(mock.Mock(), '1234')), mock.patch.object(server, 'ReceiveSession', return_value=session):
            with self.assertRaises(OSError):
                server._handle_connection(mock.MagicMock(), '127.0.0.1', Path('/unused'), False, None, None, None)
        session.discard_incomplete.assert_called()

    def test_declined_offer_does_not_wait_for_more_input(self):
        session = self.make_session()
        def decline(_frame): session._aborted = True; return None
        session.handle_encrypted_frame.side_effect = decline
        with mock.patch.object(server, '_run_handshake', return_value=(mock.Mock(), '1234')), mock.patch.object(server, 'ReceiveSession', return_value=session), mock.patch.object(server.framing, 'recv_frame', side_effect=[b'frame', AssertionError('unexpected additional read')]):
            result, _ = server._handle_connection(mock.MagicMock(), '127.0.0.1', Path('/unused'), False, None, None, None)
        self.assertEqual(result, server.TransferOutcome.DECLINED)
        session.discard_incomplete.assert_called()

if __name__ == '__main__': unittest.main()
