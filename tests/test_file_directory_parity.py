"""FILE output policy parity: generated private fixtures and loopback only.

Run: PYTHONPATH=src:tests .venv/bin/python -B -m unittest test_file_directory_parity -v
No phone, discovery, multicast, installation or host configuration changes.
The explicit directory checks are admission boundaries, not a same-UID lease.

Author REDs: 0755 after real fsync reported complete; writer-open mode/replacement
changes still obtained ACCEPT; content admission after mode/replacement/symlink
changes wrote seven bytes. The remaining tests characterize the shared fixes
and existing safe behavior, not additional invented pre-fix REDs.
"""

import os
import stat
import threading
import time
from typing import Any, Callable
import unittest
from unittest.mock import patch

from quickshare import framing, receive, send
from quickshare.proto import offline_wire_formats_pb2 as off
from quickshare.proto import wire_format_pb2 as wire
from qsdesktop.interface import Offer, Transfer, Visibility
import test_offer_and_ack_review as fixture


class AdmissionLock:
    """Witness real receive admission contention with a bounded acquire."""
    def __init__(self):
        self.raw: Any = threading.RLock()
        self.contended = threading.Event()

    def acquire(self, blocking=True):
        if self.raw.acquire(blocking=False):
            return True
        self.contended.set()
        return self.raw.acquire(timeout=3) if blocking else False

    def release(self):
        self.raw.release()

    def __enter__(self):
        if not self.acquire():
            raise AssertionError('admission fixture lock timed out')
        return self

    def __exit__(self, *_):
        self.release()


class FileDirectoryParityTests(unittest.TestCase):
    visible: Callable[..., Any] = fixture.OfferAndAckReviewTests.visible
    client: Callable[..., Any] = fixture.OfferAndAckReviewTests.client
    introduce: Callable[..., Any] = fixture.OfferAndAckReviewTests.introduce
    remaining_frames: Callable[..., Any] = fixture.OfferAndAckReviewTests.remaining_frames
    assert_no_ack: Callable[..., Any] = fixture.OfferAndAckReviewTests.assert_no_ack

    def pending_file(self, **options):
        backend, events, output, advert = self.visible(**options)
        sock, channel, pin, writer = self.client(advert)
        self.introduce(writer, files=[wire.FileMetadata(payload_id=201, id=0,
            size=7, name='fixture.bin', type=wire.FileMetadata.DOCUMENT)])
        offer = events.wait(Offer)
        self.assertEqual(offer.pin, pin)
        operation = backend._operation
        session = operation.receiver
        self.assertEqual(list(output.iterdir()), [])
        return backend, events, output, sock, channel, writer, operation, session, offer

    def approved_file(self, **options):
        *items, offer = self.pending_file(**options)
        offer.decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(items[3], items[4])),
            wire.ConnectionResponseFrame.ACCEPT)
        session = items[7]
        self.assertTrue(session._offer_accepted)
        self.assertTrue(session.control_policy.attachment_content_allowed())
        self.assertIsNotNone(session.files_by_payload_id[201]._fh)
        return tuple(items)

    def payload(self, writer):
        writer(send.build_payload_chunk(201, 0, b'fixture', total_size=7,
            file_name='fixture.bin', is_last=False))
        writer(send.build_payload_chunk(201, 7, b'', total_size=7,
            file_name='fixture.bin', is_last=True))

    def terminal(self, events):
        return events.wait(Transfer, lambda event: event.status in ('complete', 'failed', 'cancelled'))

    def approve_and_finish_if_admitted(self, items, offer):
        # The pre-fix implementation can ACCEPT; exercise its real payload too.
        # A fixed receiver closes without ACCEPT, so do not race its sole
        # pending-consent reader by pushing content before the handoff.
        backend, events, output, sock, channel, writer, operation, session = items
        offer.decide(True)
        try:
            response = send._recv_sharing_frame(sock, channel)
        except framing.ConnectionClosedImmediately:
            accepted = False
        else:
            self.assertEqual(send.parse_connection_response(response), wire.ConnectionResponseFrame.ACCEPT)
            accepted = True
            self.payload(writer)
        return accepted, self.terminal(events)

    def test_actual_writer_open_rejects_changes_after_approved_path_check(self):
        for change in ('mode', 'replacement', 'symlink'):
            with self.subTest(change=change):
                *items, offer = self.pending_file()
                backend, events, output, sock, channel, writer, operation, session = items
                previous = output.parent / 'approved-original'
                real_open, witnesses = receive.IncomingFile.open, []
                def change_at_open(incoming):
                    witnesses.append((session.control_policy.attachment_content_allowed(),
                        session._admission_lock._is_owned(), not session._consent_pending.is_set()))
                    if change == 'mode':
                        output.chmod(0o755)
                    else:
                        output.rename(previous)
                        if change == 'replacement':
                            output.mkdir(mode=0o700)
                            self.assertNotEqual(receive._identity(output.stat()), backend._output_identity)
                        else:
                            output.symlink_to(previous, target_is_directory=True)
                            self.assertTrue(output.is_symlink())
                    return real_open(incoming)
                with patch.object(receive.IncomingFile, 'open', change_at_open):
                    accepted, terminal = self.approve_and_finish_if_admitted(items, offer)
                self.assertEqual(witnesses, [(True, True, True)], 'mutation must follow local approval inside writer admission')
                incoming = session.files_by_payload_id[201]
                self.assertFalse(accepted, 'unapproved writer received ACCEPT; '
                    f'status={terminal.status}, written={incoming.bytes_written}, published={incoming.finalized}')
                self.assertEqual(terminal.status, 'failed')
                self.assertEqual(list(output.iterdir()), [])
                if previous.exists():
                    self.assertEqual(list(previous.iterdir()), [])
                self.assert_no_ack(self.remaining_frames(sock, channel))
                if change == 'mode':
                    self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o755)
                backend.close()
                self.assertTrue(backend.wait_closed(3))

    def test_file_finalization_rejects_mode_relaxation_after_real_fsync(self):
        backend, events, output, sock, channel, writer, operation, session = self.approved_file()
        real_fsync, witnesses = receive.os.fsync, []
        def relax(fd):
            real_fsync(fd)
            incoming = session.files_by_payload_id[201]
            witnesses.append((incoming.partial_path.read_bytes(), stat.S_IMODE(output.stat().st_mode)))
            output.chmod(0o755)
        with patch.object(receive.os, 'fsync', relax):
            self.payload(writer)
            terminal = self.terminal(events)
        self.assertEqual(witnesses, [(b'fixture', 0o700)], 'real private fsync must precede mode relaxation')
        self.assertEqual(terminal.status, 'failed', 'FILE accepted a nonprivate approved output directory')
        self.assertEqual(list(output.iterdir()), [])
        self.assert_no_ack(self.remaining_frames(sock, channel))
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o755, 'do not repair modes')

    def test_content_admission_rechecks_directory_before_private_write(self):
        for change in ('mode', 'replacement', 'symlink'):
            with self.subTest(change=change):
                backend, events, output, sock, channel, writer, operation, session = self.approved_file()
                incoming = session.files_by_payload_id[201]
                original = output.parent / 'approved-original'
                if change == 'mode':
                    output.chmod(0o755)
                else:
                    output.rename(original)
                    if change == 'replacement':
                        output.mkdir(mode=0o700)
                    else:
                        output.symlink_to(original, target_is_directory=True)
                self.assertTrue(session._offer_accepted)
                self.assertEqual(incoming.bytes_written, 0)
                writer(send.build_payload_chunk(201, 0, b'fixture', total_size=7,
                    file_name='fixture.bin', is_last=True))
                terminal = self.terminal(events)
                self.assertEqual(incoming.bytes_written, 0, 'content was written after output policy changed')
                self.assertEqual(terminal.status, 'failed')
                self.assert_no_ack(self.remaining_frames(sock, channel))
                self.assertEqual(list(output.iterdir()), [])
                if original.exists():
                    self.assertEqual(list(original.iterdir()), [])
                backend.close()
                self.assertTrue(backend.wait_closed(3))


    def test_actual_writer_fd_cannot_hide_behind_restored_approved_path(self):
        *items, offer = self.pending_file()
        backend, events, output, sock, channel, writer, operation, session = items
        approved = output.parent / 'parked-approved'
        substituted = output.parent / 'substituted-writer'
        real_open, open_directory = receive.IncomingFile.open, receive._open_directory
        witnesses, staging = [], []
        real_mkdir = receive.os.mkdir
        def substitute_directory_fd(path):
            self.assertEqual(path, output)
            output.rename(approved)
            output.mkdir(mode=0o700)
            try:
                fd = open_directory(path)
                writer_info = os.fstat(fd)
            finally:
                output.rename(substituted)
                approved.rename(output)
            witnesses.append((receive._identity(writer_info) != backend._output_identity,
                receive._identity(output.stat()) == backend._output_identity,
                writer_info.st_uid == os.geteuid(), stat.S_IMODE(writer_info.st_mode)))
            return fd
        def open_other_inode(incoming):
            with patch.object(receive, '_open_directory', substitute_directory_fd):
                return real_open(incoming)
        def note_staging(name, *args, **kwargs):
            if str(name).startswith('.quickshare-'):
                staging.append(name)
            return real_mkdir(name, *args, **kwargs)
        with patch.object(receive.IncomingFile, 'open', open_other_inode), patch.object(receive.os, 'mkdir', note_staging):
            accepted, terminal = self.approve_and_finish_if_admitted(items, offer)
        self.assertEqual(witnesses, [(True, True, True, 0o700)], 'wrong FD and restored approved path must both be witnessed')
        self.assertEqual(staging, [], 'writer FD validation must precede even empty staging allocation')
        self.assertFalse(accepted)
        self.assertEqual(terminal.status, 'failed')
        self.assertEqual(list(output.iterdir()), [])
        self.assertEqual(list(substituted.iterdir()), [])
        self.assert_no_ack(self.remaining_frames(sock, channel))

    def test_file_owner_revalidation_rejects_synthetic_writer_metadata_change(self):
        # No chown/privilege is used: inject only the kernel metadata result for
        # the actual pinned writer FD, leaving real content/path I/O intact.
        backend, events, output, sock, channel, writer, operation, session = self.approved_file()
        incoming = session.files_by_payload_id[201]
        target_fd, real_stat, witnessed = incoming._dir_fd, receive.os.fstat, []
        def foreign_owner(fd):
            info = real_stat(fd)
            if fd == target_fd:
                values = list(info)
                values[4] = os.geteuid() + 1
                witnessed.append(True)
                return os.stat_result(values)
            return info
        with patch.object(receive.os, 'fstat', foreign_owner):
            writer(send.build_payload_chunk(201, 0, b'fixture', total_size=7,
                file_name='fixture.bin', is_last=True))
            terminal = self.terminal(events)
        self.assertTrue(witnessed, 'actual writer-FD ownership check was not exercised')
        self.assertEqual(incoming.bytes_written, 0)
        self.assertEqual(terminal.status, 'failed')
        self.assert_no_ack(self.remaining_frames(sock, channel))
        self.assertEqual(list(output.iterdir()), [])

    def test_replaced_or_symlinked_directory_after_fsync_prevents_link(self):
        for change in ('replacement', 'symlink'):
            with self.subTest(change=change):
                backend, events, output, sock, channel, writer, operation, session = self.approved_file()
                original = output.parent / 'approved-original'
                real_fsync, real_link = receive.os.fsync, receive.os.link
                witnessed, links = [], []
                def change_after_fsync(fd):
                    real_fsync(fd)
                    witnessed.append(session.files_by_payload_id[201].partial_path.read_bytes())
                    output.rename(original)
                    if change == 'replacement':
                        output.mkdir(mode=0o700)
                    else:
                        output.symlink_to(original, target_is_directory=True)
                def note_link(*args, **kwargs):
                    links.append(True)
                    return real_link(*args, **kwargs)
                with patch.object(receive.os, 'fsync', change_after_fsync), patch.object(receive.os, 'link', note_link):
                    self.payload(writer)
                    terminal = self.terminal(events)
                self.assertEqual(witnessed, [b'fixture'])
                self.assertEqual(links, [], 'changed directory acquired a public link')
                self.assertEqual(terminal.status, 'failed')
                self.assert_no_ack(self.remaining_frames(sock, channel))
                self.assertEqual(list(output.iterdir()), [])
                self.assertEqual(list(original.iterdir()), [])
                backend.close()
                self.assertTrue(backend.wait_closed(3))

    def test_post_link_directory_changes_keep_possible_publication_without_ack(self):
        for change in ('mode', 'replacement', 'symlink'):
            with self.subTest(change=change):
                backend, events, output, sock, channel, writer, operation, session = self.approved_file()
                original = output.parent / 'published-original'
                real_link, links, public_unlinks = receive.os.link, [], []
                real_unlink = receive.os.unlink
                def change_after_link(source, destination, **kwargs):
                    real_link(source, destination, **kwargs)
                    links.append((destination, (output / destination).read_bytes(), stat.S_IMODE(output.stat().st_mode)))
                    if change == 'mode':
                        output.chmod(0o755)
                    else:
                        output.rename(original)
                        if change == 'replacement':
                            output.mkdir(mode=0o700)
                            (output / destination).write_bytes(b'foreign')
                        else:
                            output.symlink_to(original, target_is_directory=True)
                def reject_public_unlink(name, *args, **kwargs):
                    if os.fspath(name) == 'fixture.bin':
                        public_unlinks.append(True)
                        raise OSError('public rollback forbidden by fixture')
                    return real_unlink(name, *args, **kwargs)
                with patch.object(receive.os, 'link', change_after_link), patch.object(receive.os, 'unlink', reject_public_unlink):
                    self.payload(writer)
                    terminal = self.terminal(events)
                self.assertEqual(links, [('fixture.bin', b'fixture', 0o700)], 'change must follow a real safe publication')
                self.assertEqual(public_unlinks, [], 'no deletion of published or substituted public paths')
                published = original / 'fixture.bin' if change in ('replacement', 'symlink') else output / 'fixture.bin'
                self.assertEqual(published.read_bytes(), b'fixture')
                if change == 'replacement':
                    self.assertEqual((output / 'fixture.bin').read_bytes(), b'foreign')
                self.assertEqual(terminal.status, 'failed')
                self.assertIn('a file may remain', terminal.detail)
                self.assert_no_ack(self.remaining_frames(sock, channel))
                backend.close()
                self.assertTrue(backend.wait_closed(3))

    def test_post_link_cancel_never_unlinks_a_foreign_public_replacement(self):
        backend, events, output, sock, channel, writer, operation, session = self.approved_file()
        real_link, real_unlink, links, public_unlinks = receive.os.link, receive.os.unlink, [], []
        kept = output / 'retained-published.bin'
        def replace_then_cancel(source, destination, **kwargs):
            real_link(source, destination, **kwargs)
            public = output / destination
            links.append(public.read_bytes())
            public.rename(kept)
            public.write_bytes(b'foreign')
            session.request_cancel()
        def reject_public_unlink(name, *args, **kwargs):
            if os.fspath(name) in ('fixture.bin', 'retained-published.bin'):
                public_unlinks.append(name)
                raise OSError('public rollback forbidden by fixture')
            return real_unlink(name, *args, **kwargs)
        with patch.object(receive.os, 'link', replace_then_cancel), patch.object(receive.os, 'unlink', reject_public_unlink):
            self.payload(writer)
            terminal = self.terminal(events)
        self.assertEqual(links, [b'fixture'])
        self.assertTrue(session._cancel_requested.is_set())
        self.assertEqual(public_unlinks, [])
        self.assertEqual(kept.read_bytes(), b'fixture')
        self.assertEqual((output / 'fixture.bin').read_bytes(), b'foreign')
        self.assertEqual(terminal.status, 'failed')
        self.assertIn('a file may remain', terminal.detail)
        self.assert_no_ack(self.remaining_frames(sock, channel))

    def test_late_mode_relaxation_after_verification_or_cleanup_sends_no_ack(self):
        for boundary in ('verification', 'cleanup'):
            with self.subTest(boundary=boundary):
                backend, events, output, sock, channel, writer, operation, session = self.approved_file()
                real_method = (receive.IncomingFile._verify_published_path if boundary == 'verification'
                    else receive.IncomingFile.discard)
                witnessed, publication_errors = [], []
                def relax_after(incoming, *args):
                    result = real_method(incoming, *args)
                    if incoming.finalized and not witnessed:
                        witnessed.append((incoming.dest_path.read_bytes(), incoming._dir_fd == -1))
                        output.chmod(0o755)
                    return result
                real_handle = receive.ReceiveSession.handle_encrypted_frame
                def capture_publication(receiver, encrypted):
                    try:
                        return real_handle(receiver, encrypted)
                    except receive.PublicationError as error:
                        publication_errors.append(error.published)
                        raise
                target = '_verify_published_path' if boundary == 'verification' else 'discard'
                with patch.object(receive.IncomingFile, target, relax_after), patch.object(receive.ReceiveSession, 'handle_encrypted_frame', capture_publication):
                    self.payload(writer)
                    terminal = self.terminal(events)
                self.assertEqual(witnessed, [(b'fixture', boundary == 'cleanup')])
                self.assertEqual(publication_errors, [True], 'late failure must propagate honest partial-publication state')
                self.assertEqual(terminal.status, 'failed')
                self.assertIn('a file may remain', terminal.detail)
                self.assertEqual((output / 'fixture.bin').read_bytes(), b'fixture')
                self.assert_no_ack(self.remaining_frames(sock, channel))
                backend.close()
                self.assertTrue(backend.wait_closed(3))


    def test_normal_file_has_one_authenticated_ack_private_mode_and_no_replace(self):
        state, callback_locks, dispatched = {}, [], threading.Event()
        def observer(event):
            if state:
                callback_locks.append((state['backend']._lock._is_owned(), state['operation'].write_lock._is_owned()))
                if isinstance(event, Transfer) and event.status == 'complete':
                    dispatched.set()
        *items, offer = self.pending_file(event_handler=observer)
        backend, events, output, sock, channel, writer, operation, session = items
        state.update(backend=backend, operation=operation)
        gate, boundaries = session.check_file_directory, []
        def witness_gate(incoming):
            boundaries.append((session._admission_lock._is_owned(), backend._lock._is_owned(),
                operation.write_lock._is_owned(), incoming is not None,
                incoming._stage_fd == -1 if incoming is not None else None))
            return gate(incoming)
        session.check_file_directory = witness_gate
        offer.decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)),
            wire.ConnectionResponseFrame.ACCEPT)
        # Install a collision AFTER advisory selection/open, before real link.
        collision_fd = os.open(output / 'fixture.bin', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(collision_fd, 'wb') as collision:
            collision.write(b'foreign')
        self.payload(writer)
        terminal = self.terminal(events)
        self.assertTrue(dispatched.wait(1), 'terminal subscriber did not complete')
        frames = self.remaining_frames(sock, channel)
        receipts = [(frame.v1.payload_transfer.payload_header.id, frame.v1.payload_transfer.control_message.offset)
            for frame in frames if frame.v1.type == off.V1Frame.PAYLOAD_TRANSFER
            and frame.v1.payload_transfer.packet_type == off.PayloadTransferFrame.CONTROL
            and frame.v1.payload_transfer.control_message.event == off.PayloadTransferFrame.ControlMessage.PAYLOAD_RECEIVED_ACK]
        self.assertEqual(receipts, [(201, 7)], 'exactly one authenticated matching FILE ACK is required')
        self.assertEqual(terminal.status, 'complete')
        self.assertEqual(terminal.progress, 1.0)
        self.assertEqual((output / 'fixture.bin').read_bytes(), b'foreign')
        saved = output / 'fixture (1).bin'
        self.assertEqual(saved.read_bytes(), b'fixture')
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        self.assertEqual(sorted(path.name for path in output.iterdir()), ['fixture (1).bin', 'fixture.bin'])
        self.assertTrue(any(writer_fd and no_stage for _, _, _, writer_fd, no_stage in boundaries),
            'actual writer FD must be validated before allocating staging')
        self.assertTrue(all(admitted and not backend_lock and not operation_lock
            for admitted, backend_lock, operation_lock, _, _ in boundaries))
        self.assertTrue(callback_locks)
        self.assertFalse(any(backend_lock or operation_lock for backend_lock, operation_lock in callback_locks),
            'external event subscribers must not own backend or operation locks')

    def test_waiting_content_rechecks_policy_after_real_admission_contention(self):
        backend, events, output, sock, channel, writer, operation, session = self.approved_file()
        incoming = session.files_by_payload_id[201]
        lock = AdmissionLock()
        session._admission_lock = lock
        gate, witnessed = session.check_file_directory, []
        def witness_gate(file):
            witnessed.append((lock.raw._is_owned(), backend._lock._is_owned(), operation.write_lock._is_owned()))
            return gate(file)
        session.check_file_directory = witness_gate
        with lock:
            writer(send.build_payload_chunk(201, 0, b'fixture', total_size=7,
                file_name='fixture.bin', is_last=True))
            self.assertTrue(lock.contended.wait(1), 'receiver did not reach the held admission lock')
            self.assertEqual(incoming.bytes_written, 0)
            self.assertEqual(witnessed, [], 'directory permission was cached before admission')
            output.chmod(0o755)
        terminal = self.terminal(events)
        self.assertEqual(witnessed, [(True, False, False)])
        self.assertEqual(incoming.bytes_written, 0)
        self.assertEqual(terminal.status, 'failed')
        self.assert_no_ack(self.remaining_frames(sock, channel))
        self.assertEqual(list(output.iterdir()), [])

    def test_cancel_off_and_close_while_real_fsync_is_held_prevent_publication(self):
        for revoke in ('cancel', 'off', 'close'):
            with self.subTest(revoke=revoke):
                backend, events, output, sock, channel, writer, operation, session = self.approved_file()
                entered, release = threading.Event(), threading.Event()
                real_fsync, real_link, links = receive.os.fsync, receive.os.link, []
                def hold_after_fsync(fd):
                    real_fsync(fd)
                    entered.set()
                    if not release.wait(3):
                        raise AssertionError('private fsync fixture was not released')
                def note_link(*args, **kwargs):
                    links.append(True)
                    return real_link(*args, **kwargs)
                with patch.object(receive.os, 'fsync', hold_after_fsync), patch.object(receive.os, 'link', note_link):
                    try:
                        self.payload(writer)
                        self.assertTrue(entered.wait(1), 'actual private fsync boundary was not reached')
                        self.assertEqual(session.files_by_payload_id[201].partial_path.read_bytes(), b'fixture')
                        started = time.monotonic()
                        if revoke == 'cancel':
                            backend.cancel(operation.id)
                        elif revoke == 'off':
                            backend.set_visible(False)
                        else:
                            backend.close()
                        self.assertLess(time.monotonic() - started, .3, 'revocation waited on receiver I/O')
                        self.assertTrue(operation.cancel.is_set())
                        self.assertTrue(session._cancel_requested.is_set())
                    finally:
                        release.set()
                    self.assertTrue(operation.done.wait(3), 'receive worker did not finish cleanup')
                    if revoke != 'close':
                        self.assertEqual(self.terminal(events).status, 'cancelled')
                self.assertEqual(links, [])
                self.assert_no_ack(self.remaining_frames(sock, channel))
                self.assertEqual(list(output.iterdir()), [])
                self.assertFalse(any(isinstance(event, Transfer) and event.status == 'complete' for event in events.items))
                if revoke == 'off':
                    events.wait(Visibility, lambda event: not event.visible)
                    self.assertIsNone(backend._listener)
                    self.assertFalse(backend._visible or backend._desired_visible)
                backend.close()
                self.assertTrue(backend.wait_closed(3))

    def test_visibility_off_after_real_link_retains_possible_publication(self):
        backend, events, output, sock, channel, writer, operation, session = self.approved_file()
        real_link, links = receive.os.link, []
        def off_after_link(source, destination, **kwargs):
            real_link(source, destination, **kwargs)
            links.append((output / destination).read_bytes())
            backend.set_visible(False)
        with patch.object(receive.os, 'link', off_after_link):
            self.payload(writer)
            terminal = self.terminal(events)
        self.assertEqual(links, [b'fixture'])
        self.assertEqual(terminal.status, 'cancelled')
        self.assertIn('a file may remain', terminal.detail)
        self.assertEqual((output / 'fixture.bin').read_bytes(), b'fixture')
        self.assert_no_ack(self.remaining_frames(sock, channel))
        events.wait(Visibility, lambda event: not event.visible)
        self.assertIsNone(backend._listener)
        self.assertFalse(backend._visible or backend._desired_visible)


    def test_earlier_confirmed_file_survives_later_directory_policy_failure(self):
        backend, events, output, advert = self.visible()
        sock, channel, pin, writer = self.client(advert)
        self.introduce(writer, files=[wire.FileMetadata(payload_id=201 + index, id=index,
            size=7, name=name, type=wire.FileMetadata.DOCUMENT)
            for index, name in enumerate(('first.bin', 'second.bin'))])
        events.wait(Offer).decide(True)
        self.assertEqual(send.parse_connection_response(send._recv_sharing_frame(sock, channel)),
            wire.ConnectionResponseFrame.ACCEPT)
        session = backend._operation.receiver
        writer(send.build_payload_chunk(201, 0, b'fixture', total_size=7,
            file_name='first.bin', is_last=True))
        receipt = receive.parse_offline_frame(channel.decrypt(framing.recv_frame(sock))).v1.payload_transfer
        self.assertEqual((receipt.packet_type, receipt.payload_header.id,
            receipt.control_message.event, receipt.control_message.offset),
            (off.PayloadTransferFrame.CONTROL, 201, off.PayloadTransferFrame.ControlMessage.PAYLOAD_RECEIVED_ACK, 7))
        self.assertEqual((output / 'first.bin').read_bytes(), b'fixture')
        self.assertTrue(session.files_by_payload_id[201].finalized)
        output.chmod(0o755)
        writer(send.build_payload_chunk(202, 0, b'fixture', total_size=7,
            file_name='second.bin', is_last=True))
        terminal = self.terminal(events)
        self.assertEqual(terminal.status, 'failed')
        self.assertIn('a file may remain', terminal.detail)
        self.assertEqual(session.files_by_payload_id[202].bytes_written, 0)
        self.assertFalse(session.files_by_payload_id[202].finalized)
        self.assertEqual([path.name for path in output.iterdir()], ['first.bin'])
        self.assertEqual((output / 'first.bin').read_bytes(), b'fixture')
        self.assert_no_ack(self.remaining_frames(sock, channel))


if __name__ == '__main__':
    unittest.main()
