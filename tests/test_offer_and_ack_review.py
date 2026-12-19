"""Inbound review regressions: generated content and loopback only.

Run: PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests .venv/bin/python -m unittest test_offer_and_ack_review -v
No discovery, live advertisement, phone or host settings are used.

Author REDs observed before their fixes: missing offer labels/types; markup and
unbounded preview; session-only/policy-only revocation at real private fsync;
revocation after real ACK encryption; ACK bypassing the held write lock; direct
session cancellation inside the final interface lookup. Later immutable-offer,
post-link, NIC-fingerprint and synthetic concurrent-writer tests characterize
those shared fixes rather than claiming additional pre-fix RED history.

Normal desktop cancel revokes both operation and receiver; its socket wrapper
already guards operation cancellation. Incoming production readers hand off and
join: no spontaneous crypto-sequence race is claimed from those paths. The
concurrent-writer test is deliberately synthetic and verifies deferred-send
ordering with actual authenticated frames, not a plaintext/mock channel.
"""

import threading
import unicodedata
from types import SimpleNamespace
from typing import Any, Callable
import unittest
from unittest.mock import patch

from quickshare import framing, receive, send
from quickshare.proto import offline_wire_formats_pb2 as off
from quickshare.proto import wire_format_pb2 as wire
from qsdesktop.interface import Offer, Transfer
import test_backend_receive as fixture


class WitnessLock:
    """Observe contention on the real send serialization boundary."""
    def __init__(self):
        self.raw = threading.RLock()
        self.contended = threading.Event()

    def __enter__(self):
        if not self.raw.acquire(blocking=False):
            self.contended.set()
            if not self.raw.acquire(timeout=3):
                raise AssertionError('send serialization fixture was not released')
        return self

    def __exit__(self, *_):
        self.raw.release()


class OfferAndAckReviewTests(unittest.TestCase):
    visible: Callable[..., Any] = fixture.ReceiveBackendTests.visible
    client: Callable[..., Any] = fixture.ReceiveBackendTests.client

    def introduce(self, writer, *, files=(), texts=()):
        raw = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(
            type=wire.V1Frame.INTRODUCTION, introduction=wire.IntroductionFrame(
                file_metadata=files, text_metadata=texts))).SerializeToString()
        for value in receive.wrap_offline_bytes_payload(raw):
            writer(value)

    def test_offer_exposes_sanitized_names_and_declared_types_before_consent(self):
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        self.introduce(writer,
            files=[wire.FileMetadata(payload_id=100, id=0, size=7,
                name="../invoice.pdf", type=wire.FileMetadata.DOCUMENT)],
            texts=[wire.TextMetadata(payload_id=101, id=1, size=7,
                text_title="Meeting link", type=wire.TextMetadata.URL)])
        offer = events.wait(Offer)
        self.assertEqual(offer.pin, pin)
        self.assertTrue(offer.incoming)
        self.assertTrue(offer.offer_id)
        self.assertEqual(list(output.iterdir()), [])
        self.assertIn('File DOCUMENT: "invoice.pdf"', offer.summary)
        self.assertIn('Text URL: "Meeting link"', offer.summary)
        self.assertIn("14 bytes", offer.summary)
        self.assertNotIn("../", offer.summary)
        offer.decide(False)
        events.wait(Transfer, lambda event: event.status == "cancelled")

    def test_offer_labels_are_plain_single_line_data(self):
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        self.introduce(writer,
            files=[wire.FileMetadata(payload_id=100, id=0, size=0,
                name='../<private>&.pdf\n', type=wire.FileMetadata.DOCUMENT)],
            texts=[wire.TextMetadata(payload_id=101, id=1, size=0,
                text_title='<b>Private & title</b>\n\r\x1b\u202e\u2028\u2029', type=wire.TextMetadata.URL)])
        offer = events.wait(Offer)
        self.assertIn('_private_&.pdf', offer.summary)
        self.assertIn('<b>Private & title</b>', offer.summary)
        self.assertNotIn('&amp;', offer.summary)
        self.assertFalse(any(unicodedata.category(char).startswith('C')
            or unicodedata.category(char) in ('Zl', 'Zp') for char in offer.summary))
        self.assertEqual(list(output.iterdir()), [])
        offer.decide(False)
        events.wait(Transfer, lambda event: event.status == 'cancelled')

    def test_offer_preview_fits_existing_ui_bound_and_discloses_omitted_count(self):
        from qsdesktop.backend import Limits
        backend, events, output, advert = self.visible(limits=Limits(max_files=128))
        sock, channel, pin, writer = self.client(advert)
        self.introduce(writer, files=[wire.FileMetadata(payload_id=100 + index, id=index,
            size=0, name=f'{index}-' + '\u754c' * 100, type=wire.FileMetadata.CONTACT_CARD)
            for index in range(128)])
        offer = events.wait(Offer)
        self.assertLessEqual(len(offer.summary), 300, 'the UI truncates summaries after 300 characters')
        self.assertEqual(offer.summary.count('File CONTACT_CARD:'), 3)
        self.assertIn('125 more attachment(s) not shown', offer.summary)
        self.assertIn('…', offer.summary)
        self.assertEqual(list(output.iterdir()), [])
        offer.decide(False)
        events.wait(Transfer, lambda event: event.status == 'cancelled')

    def approved_text(self, **options):
        backend, events, output, advert = self.visible(**options)
        sock, channel, pin, writer = self.client(advert)
        self.introduce(writer, texts=[wire.TextMetadata(payload_id=101, id=0,
            size=7, text_title='Generated title', type=wire.TextMetadata.TEXT)])
        offer = events.wait(Offer)
        offer.decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)),
            wire.ConnectionResponseFrame.ACCEPT)
        operation = backend._operation
        session = operation.receiver
        self.assertTrue(session._offer_accepted)
        self.assertTrue(session.control_policy.attachment_content_allowed())
        self.assertFalse(operation.cancel.is_set())
        return backend, events, output, sock, channel, writer, operation, session

    def remaining_frames(self, sock, channel):
        result = []
        for _ in range(32):
            try:
                value = framing.recv_frame(sock)
            except framing.ConnectionClosedImmediately:
                return result
            result.append(receive.parse_offline_frame(channel.decrypt(value)))
        self.fail('fixture peer did not close within its bounded frame budget')

    def assert_no_ack(self, frames):
        self.assertFalse(any(frame.v1.type == off.V1Frame.PAYLOAD_TRANSFER
            and frame.v1.payload_transfer.packet_type == off.PayloadTransferFrame.CONTROL
            and frame.v1.payload_transfer.control_message.event
                == off.PayloadTransferFrame.ControlMessage.PAYLOAD_RECEIVED_ACK for frame in frames))

    def test_text_publication_rechecks_direct_session_or_policy_revocation(self):
        for revoke in ('session', 'policy'):
            with self.subTest(revoke=revoke):
                backend, events, output, sock, channel, writer, operation, session = self.approved_text()
                real_fsync = receive.os.fsync
                witness = threading.Event()
                premises = []
                def revoke_after_private_write(fd):
                    real_fsync(fd)
                    premises.append((session.texts_by_payload_id[101].body,
                        session.control_policy.attachment_content_allowed(), operation.cancel.is_set()))
                    if revoke == 'session':
                        session.request_cancel()
                    else:
                        session.control_policy.cancel()
                    witness.set()
                with patch.object(receive.os, 'fsync', revoke_after_private_write):
                    for value in send.build_text_payload('fixture', payload_id=101):
                        writer(value)
                    terminal = events.wait(Transfer, lambda event: event.status in ('failed', 'cancelled'))
                self.assertTrue(witness.is_set(), 'actual private text fsync boundary was not reached')
                self.assertEqual(premises, [('fixture', True, False)])
                self.assertFalse(operation.cancel.is_set(), 'this must exercise session-only revocation')
                self.assert_no_ack(self.remaining_frames(sock, channel))
                self.assertEqual(list(output.iterdir()), [], 'revoked text must not acquire a public link')
                self.assertNotEqual(terminal.status, 'complete')
                backend.close()
                self.assertTrue(backend.wait_closed(3))

    def test_receipt_rechecks_revocation_after_actual_encryption_before_wire_write(self):
        from quickshare.secure_frame import SecureChannel
        for revoke in ('session', 'policy'):
            with self.subTest(revoke=revoke):
                backend, events, output, sock, channel, writer, operation, session = self.approved_text()
                real_encrypt = SecureChannel.encrypt
                encrypted, release = threading.Event(), threading.Event()
                premises = []
                def hold_receipt(secure, clear):
                    result = real_encrypt(secure, clear)
                    if clear == receive.build_payload_received_ack(101, 7):
                        premises.append((session.texts_by_payload_id[101].received,
                            session.control_policy.attachment_content_allowed(), operation.cancel.is_set()))
                        encrypted.set()
                        if not release.wait(3):
                            raise AssertionError('receipt encryption hold was not released')
                    return result
                with patch.object(SecureChannel, 'encrypt', hold_receipt):
                    try:
                        for value in send.build_text_payload('fixture', payload_id=101):
                            writer(value)
                        self.assertTrue(encrypted.wait(2), 'real receipt encryption was not reached')
                        self.assertEqual(premises, [(True, True, False)])
                        if revoke == 'session':
                            session.request_cancel()
                        else:
                            session.control_policy.cancel()
                        self.assertFalse(operation.cancel.is_set())
                    finally:
                        release.set()
                    terminal = events.wait(Transfer, lambda event: event.status in ('complete', 'failed', 'cancelled'))
                self.assert_no_ack(self.remaining_frames(sock, channel))
                self.assertNotEqual(terminal.status, 'complete')
                self.assertIn('a file may remain', terminal.detail)
                self.assertEqual([path.read_bytes() for path in output.iterdir()], [b'fixture'])
                backend.close()
                self.assertTrue(backend.wait_closed(3))

    def test_queued_receipt_rechecks_live_approval_without_spending_crypto_sequence(self):
        from qsdesktop import backend as desktop
        for revoke in ('session', 'policy', 'operation', 'none'):
            with self.subTest(revoke=revoke):
                backend, events, output, sock, channel, writer, operation, session = self.approved_text()
                lock = WitnessLock()
                operation.write_lock = lock
                sequence = session.channel.channel.server_seq
                requested = threading.Event()
                real_encrypt = desktop._ReceiveGate.encrypt
                def receipt_requested(gate, clear):
                    result = real_encrypt(gate, clear)
                    if clear == receive.build_payload_received_ack(101, 7):
                        requested.set()
                    return result
                with patch.object(desktop._ReceiveGate, 'encrypt', receipt_requested):
                    with lock:
                        for value in send.build_text_payload('fixture', payload_id=101):
                            writer(value)
                        self.assertTrue(requested.wait(2), 'approved receipt path was not reached')
                        self.assertTrue(lock.contended.wait(1), 'receipt bypassed send serialization')
                        self.assertEqual(session.channel.channel.server_seq, sequence,
                            'a queued frame must not consume an encryption sequence')
                        if revoke == 'session':
                            session.request_cancel()
                        elif revoke == 'policy':
                            session.control_policy.cancel()
                        elif revoke == 'operation':
                            backend.cancel(operation.id)
                            self.assertTrue(operation.cancel.is_set())
                            self.assertTrue(session._cancel_requested.is_set(),
                                'normal desktop cancel must revoke the receiver as well')
                    terminal = events.wait(Transfer, lambda event: event.status in ('complete', 'failed', 'cancelled'))
                frames = self.remaining_frames(sock, channel)
                if revoke == 'none':
                    self.assertEqual([frame.SerializeToString() for frame in frames],
                        [receive.build_payload_received_ack(101, 7)])
                    self.assertEqual(terminal.status, 'complete')
                else:
                    self.assert_no_ack(frames)
                    self.assertNotEqual(terminal.status, 'complete')
                    self.assertIn('a file may remain', terminal.detail)
                self.assertEqual([path.read_bytes() for path in output.iterdir()], [b'fixture'])
                backend.close()
                self.assertTrue(backend.wait_closed(3))

    def test_offer_and_approval_remain_bound_to_the_original_cohort(self):
        from test_inbound_integration import packet
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        file = wire.FileMetadata(payload_id=100, id=0, size=7,
            name='../private-invoice.pdf', type=wire.FileMetadata.DOCUMENT)
        text = wire.TextMetadata(payload_id=101, id=1, size=7,
            text_title='Private meeting label', type=wire.TextMetadata.URL)
        self.introduce(writer, files=[file], texts=[text])
        offer = events.wait(Offer)
        session = backend._operation.receiver
        snapshot = session.control_policy.introduction
        snapshot.file_metadata[0].name = 'replacement.exe'
        snapshot.file_metadata[0].payload_id = 999
        file.name = 'also-not-approved.exe'
        text.text_title = 'also-not-approved'
        self.assertIn('"private-invoice.pdf"', offer.summary)
        self.assertIn('"Private meeting label"', offer.summary)
        offer.decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)),
            wire.ConnectionResponseFrame.ACCEPT)
        self.assertEqual(set(session.files_by_payload_id), {100})
        self.assertEqual(session.files_by_payload_id[100].name, 'private-invoice.pdf')
        self.assertEqual(session.texts_by_payload_id[101].title, 'Private meeting label')
        writer(packet(100, b'fixture', last=True, kind=off.PayloadTransferFrame.PayloadHeader.FILE))
        for value in send.build_text_payload('fixture', payload_id=101):
            writer(value)
        events.wait(Transfer, lambda event: event.status == 'complete')
        frames = self.remaining_frames(sock, channel)
        self.assertEqual([frame.SerializeToString() for frame in frames],
            [receive.build_payload_received_ack(100, 7), receive.build_payload_received_ack(101, 7)])
        self.assertEqual(sorted(path.read_bytes() for path in output.iterdir()), [b'fixture', b'fixture'])
        self.assertTrue((output / 'private-invoice.pdf').is_file())
        for event in events.items:
            if not isinstance(event, Offer):
                self.assertFalse(any(value in repr(event) for value in
                    ('private-invoice', 'Private meeting label', 'replacement.exe', 'also-not-approved')),
                    'attachment metadata escaped its offer event')

    def test_post_link_revocation_keeps_publication_uncertain_and_sends_no_receipt(self):
        for revoke in ('session', 'policy'):
            with self.subTest(revoke=revoke):
                backend, events, output, sock, channel, writer, operation, session = self.approved_text()
                real_link = receive.os.link
                links = []
                def revoke_after_link(source, destination, **kwargs):
                    real_link(source, destination, **kwargs)
                    links.append((source, session.control_policy.attachment_content_allowed()))
                    if revoke == 'session':
                        session.request_cancel()
                    else:
                        session.control_policy.cancel()
                with patch.object(receive.os, 'link', revoke_after_link):
                    for value in send.build_text_payload('fixture', payload_id=101):
                        writer(value)
                    terminal = events.wait(Transfer, lambda event: event.status in ('failed', 'cancelled'))
                self.assertEqual(links, [('payload', True)], 'a real approved link must precede revocation')
                self.assert_no_ack(self.remaining_frames(sock, channel))
                self.assertIn('a file may remain', terminal.detail)
                self.assertNotEqual(terminal.status, 'complete')
                self.assertEqual([path.read_bytes() for path in output.iterdir()], [b'fixture'])
                self.assertFalse(session.texts_by_payload_id[101].received)
                backend.close()
                self.assertTrue(backend.wait_closed(3))

    def test_transport_reply_can_precede_deferred_receipt_without_reordering_sequences(self):
        # Synthetic concurrent writer: production incoming reads use a joined,
        # sole-reader handoff, so this is ordering hardening, not a spontaneous
        # production concurrency reproduction.
        from qsdesktop import backend as desktop
        backend, events, output, sock, channel, writer, operation, session = self.approved_text()
        real_encrypt = desktop._ReceiveGate.encrypt
        requested, release = threading.Event(), threading.Event()
        starting_sequence = session.channel.channel.server_seq
        def hold_intent(gate, clear):
            result = real_encrypt(gate, clear)
            if clear == receive.build_payload_received_ack(101, 7):
                requested.set()
                if not release.wait(3):
                    raise AssertionError('deferred receipt intent was not released')
            return result
        keepalive = off.OfflineFrame(version=off.OfflineFrame.V1,
            v1=off.V1Frame(type=off.V1Frame.KEEP_ALIVE,
                keep_alive=off.KeepAliveFrame(ack=True, seq_num=17))).SerializeToString()
        with patch.object(desktop._ReceiveGate, 'encrypt', hold_intent):
            try:
                for value in send.build_text_payload('fixture', payload_id=101):
                    writer(value)
                self.assertTrue(requested.wait(2), 'real receipt intent was not reached')
                self.assertEqual(session.channel.channel.server_seq, starting_sequence)
                backend._channel_send(operation, session.channel.channel, keepalive)
                self.assertEqual(channel.decrypt(framing.recv_frame(sock)), keepalive)
            finally:
                release.set()
            terminal = events.wait(Transfer, lambda event: event.status == 'complete')
        self.assertEqual([frame.SerializeToString() for frame in self.remaining_frames(sock, channel)],
            [receive.build_payload_received_ack(101, 7)])
        self.assertEqual(channel.recv_seq, starting_sequence + 2)
        self.assertEqual(terminal.status, 'complete')
        self.assertEqual([path.read_bytes() for path in output.iterdir()], [b'fixture'])

    def test_changed_interface_at_receipt_boundary_blocks_ack_and_dispatches_outside_locks(self):
        import ifaddr
        from quickshare.secure_frame import SecureChannel
        from qsdesktop.interface import Error
        state, callback_locks = {}, []
        def observer(event):
            if 'operation' in state:
                callback_locks.append((state['backend']._lock._is_owned(),
                    state['operation'].write_lock._is_owned()))
        backend, events, output, sock, channel, writer, operation, session = self.approved_text(event_handler=observer)
        state.update(backend=backend, operation=operation)
        name, index, address, prefix = backend._binding
        changed = SimpleNamespace(nice_name=name, index=index, ips=[SimpleNamespace(
            is_IPv4=True, ip=address, network_prefix=31 if prefix != 31 else 32)])
        real_encrypt, enumerate_interfaces = SecureChannel.encrypt, ifaddr.get_adapters
        encrypted, release, changed_observed = threading.Event(), threading.Event(), threading.Event()
        def hold_receipt(secure, clear):
            result = real_encrypt(secure, clear)
            if clear == receive.build_payload_received_ack(101, 7):
                state['reader'] = threading.get_ident()
                encrypted.set()
                if not release.wait(3):
                    raise AssertionError('interface receipt hold was not released')
            return result
        def interfaces():
            # Do not race the watchdog: only the actual receipt's fresh check
            # sees a synthetic NIC fingerprint change; host settings stay put.
            if release.is_set() and threading.get_ident() == state.get('reader'):
                changed_observed.set()
                return [changed]
            return enumerate_interfaces()
        with patch.object(SecureChannel, 'encrypt', hold_receipt), patch.object(ifaddr, 'get_adapters', interfaces):
            try:
                for value in send.build_text_payload('fixture', payload_id=101):
                    writer(value)
                self.assertTrue(encrypted.wait(2), 'actual receipt encryption was not reached')
                self.assertFalse(operation.cancel.is_set())
                self.assertTrue(session.control_policy.attachment_content_allowed())
            finally:
                release.set()
            terminal = events.wait(Transfer, lambda event: event.status in ('failed', 'cancelled', 'complete'))
            events.wait(Error, lambda event: 'netmask changed' in event.message)
        self.assertTrue(changed_observed.is_set(), 'receipt admission did not observe the changed fingerprint')
        self.assert_no_ack(self.remaining_frames(sock, channel))
        self.assertNotEqual(terminal.status, 'complete')
        self.assertIn('a file may remain', terminal.detail)
        self.assertTrue(callback_locks, 'no real callback dispatch was observed')
        self.assertFalse(any(any(owned) for owned in callback_locks), 'callback ran under a backend/send lock')
        self.assertEqual([path.read_bytes() for path in output.iterdir()], [b'fixture'])

    def test_session_cancellation_during_final_interface_lookup_blocks_receipt(self):
        import ifaddr
        from quickshare.secure_frame import SecureChannel
        backend, events, output, sock, channel, writer, operation, session = self.approved_text()
        real_encrypt, enumerate_interfaces = SecureChannel.encrypt, ifaddr.get_adapters
        state, witnesses = {}, []
        def note_receipt_encryption(secure, clear):
            result = real_encrypt(secure, clear)
            if clear == receive.build_payload_received_ack(101, 7):
                state['receipt_writer'] = threading.get_ident()
            return result
        def cancel_during_admission():
            if threading.get_ident() == state.get('receipt_writer'):
                del state['receipt_writer']
                witnesses.append((session._cancel_requested.is_set(), operation.cancel.is_set(),
                    session.control_policy.attachment_content_allowed()))
                session.request_cancel()
            return enumerate_interfaces()
        with patch.object(SecureChannel, 'encrypt', note_receipt_encryption), patch.object(ifaddr, 'get_adapters', cancel_during_admission):
            for value in send.build_text_payload('fixture', payload_id=101):
                writer(value)
            terminal = events.wait(Transfer, lambda event: event.status in ('complete', 'failed', 'cancelled'))
        self.assertEqual(witnesses, [(False, False, True)], 'cancellation must occur inside real final admission')
        self.assert_no_ack(self.remaining_frames(sock, channel))
        self.assertNotEqual(terminal.status, 'complete')
        self.assertIn('a file may remain', terminal.detail)
        self.assertEqual([path.read_bytes() for path in output.iterdir()], [b'fixture'])


if __name__ == "__main__":
    unittest.main()
