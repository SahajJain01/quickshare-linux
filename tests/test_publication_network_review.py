"""Publication review: generated attachments, private fixtures, loopback only.

Run: PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests .venv/bin/python -m unittest test_publication_network_review -v
The watchdogs are positively parked where needed to distinguish synchronous
publication-error handling from a later polling recovery. No live NIC changes.

Author REDs preceded fixes for swallowed post-link network handling, erased
post-link timeout state, duplicate concurrent network errors, replaced/0755
text-start directories and 0755 changes after real private fsync and public
path verification. The symlink case already failed closed. Writer-FD and
post-link-mode tests are later characterizations of the shared directory fix,
not invented additional REDs.
The incomplete-control decline delay is characterized and documented, not fixed.
"""

from types import SimpleNamespace
from typing import Any, Callable
import threading
import time
import unittest
from unittest.mock import patch

from quickshare import receive, send
from qsdesktop import backend as desktop
from qsdesktop.interface import Error, Offer, Transfer, Visibility
import test_offer_and_ack_review as fixture


class PublicationNetworkReviewTests(unittest.TestCase):
    visible: Callable[..., Any] = fixture.OfferAndAckReviewTests.visible
    client: Callable[..., Any] = fixture.OfferAndAckReviewTests.client
    introduce: Callable[..., Any] = fixture.OfferAndAckReviewTests.introduce
    approved_text: Callable[..., Any] = fixture.OfferAndAckReviewTests.approved_text
    remaining_frames: Callable[..., Any] = fixture.OfferAndAckReviewTests.remaining_frames
    assert_no_ack: Callable[..., Any] = fixture.OfferAndAckReviewTests.assert_no_ack

    def test_post_link_network_change_is_handled_before_watchdogs_resume(self):
        import ifaddr
        visibility_parked, session_parked, release = threading.Event(), threading.Event(), threading.Event()
        real_visibility, real_session = desktop.QuickShareBackend._watch_visibility, desktop.QuickShareBackend._watch_session
        def held_visibility(backend, *args):
            visibility_parked.set()
            if not release.wait(5):
                raise AssertionError('visibility watchdog fixture was not released')
            return real_visibility(backend, *args)
        def held_session(backend, *args):
            session_parked.set()
            if not release.wait(5):
                raise AssertionError('session watchdog fixture was not released')
            return real_session(backend, *args)
        state, callbacks, publications = {}, [], []
        def observer(event):
            if 'operation' in state:
                callbacks.append((isinstance(event, Error), state['backend']._lock._is_owned(),
                    state['operation'].write_lock._is_owned()))
        with patch.object(desktop.QuickShareBackend, '_watch_visibility', held_visibility), patch.object(desktop.QuickShareBackend, '_watch_session', held_session):
            backend, events, output, sock, channel, writer, operation, session = self.approved_text(event_handler=observer)
        self.addCleanup(release.set)
        self.assertTrue(visibility_parked.wait(1))
        self.assertTrue(session_parked.wait(1))
        state.update(backend=backend, operation=operation)
        name, index, address, prefix = backend._binding
        changed = SimpleNamespace(nice_name=name, index=index, ips=[SimpleNamespace(
            is_IPv4=True, ip=address, network_prefix=31 if prefix != 31 else 32)])
        real_link, real_finalize, enumerate_interfaces = receive.os.link, receive.IncomingFile.finalize, ifaddr.get_adapters
        def link_then_change(source, destination, **kwargs):
            real_link(source, destination, **kwargs)
            state['linked_writer'] = threading.get_ident()
            state['destination'] = output / destination
        def interfaces():
            if threading.get_ident() == state.get('linked_writer'):
                state['changed_observed'] = True
                return [changed]
            return enumerate_interfaces()
        def capture_publication(incoming, check=None):
            try:
                return real_finalize(incoming, check)
            except receive.PublicationError as error:
                publications.append((error.published, error.__suppress_context__,
                    backend._network_invalid.is_set(), operation.cancel.is_set()))
                raise
        try:
            with patch.object(receive.os, 'link', link_then_change), patch.object(ifaddr, 'get_adapters', interfaces), patch.object(receive.IncomingFile, 'finalize', capture_publication):
                for value in send.build_text_payload('fixture', payload_id=101):
                    writer(value)
                terminal = events.wait(Transfer, lambda event: event.status in ('complete', 'failed', 'cancelled'))
            self.assertEqual(publications, [(True, True, True, False)], 'real post-link network failure was not wrapped')
            self.assertTrue(state.get('changed_observed'))
            self.assertFalse(release.is_set())
            self.assert_no_ack(self.remaining_frames(sock, channel))
            self.assertEqual(state['destination'].read_bytes(), b'fixture')
            self.assertIn('a file may remain', terminal.detail)
            self.assertEqual(terminal.status, 'failed')
            network_errors = [event for event in events.items if isinstance(event, Error)
                and 'netmask changed' in event.message]
            self.assertEqual(len(network_errors), 1, 'publication wrapper deferred network teardown to a watchdog')
            self.assertFalse(backend._desired_visible)
            events.wait(Visibility, lambda event: not event.visible)
            self.assertTrue(callbacks)
            self.assertFalse(any(backend_lock or send_lock for _, backend_lock, send_lock in callbacks))
            self.assertFalse(session._timed_out.is_set(), 'a network failure must not become a timeout')
            backend._network_changed()
            self.assertEqual(len([event for event in events.items if isinstance(event, Error)
                and 'netmask changed' in event.message]), 1)
        finally:
            release.set()

    def test_post_link_deadline_expiry_remains_timeout_not_network_change(self):
        from quickshare.inbound_control import Phase
        parked = threading.Event()
        def hold_session_watchdog(backend, operation):
            parked.set()
            operation.done.wait(3)
        with patch.object(desktop.QuickShareBackend, '_watch_session', hold_session_watchdog):
            backend, events, output, sock, channel, writer, operation, session = self.approved_text()
        self.assertTrue(parked.wait(1))
        real_link = receive.os.link
        links = []
        def link_then_expire(source, destination, **kwargs):
            real_link(source, destination, **kwargs)
            links.append(destination)
            operation.deadline = time.monotonic() - 1
        with patch.object(receive.os, 'link', link_then_expire):
            for value in send.build_text_payload('fixture', payload_id=101):
                writer(value)
            terminal = events.wait(Transfer, lambda event: event.status in ('complete', 'failed', 'cancelled'))
        self.assertEqual(len(links), 1, 'a real public link must precede deadline expiry')
        self.assert_no_ack(self.remaining_frames(sock, channel))
        self.assertEqual((output / links[0]).read_bytes(), b'fixture')
        self.assertEqual(terminal.status, 'failed')
        self.assertIn('a file may remain', terminal.detail)
        self.assertTrue(session._timed_out.is_set(), 'the publication wrapper erased the timeout signal')
        self.assertEqual(session.control_policy.phase, Phase.TIMED_OUT)
        self.assertFalse(backend._network_invalid.is_set())
        self.assertFalse(any(isinstance(event, Error) and 'netmask changed' in event.message for event in events.items))

    def test_concurrent_network_teardown_reports_the_error_once(self):
        from test_backend import Events, eventually
        backend = desktop.QuickShareBackend(address='127.0.0.1')
        self.addCleanup(backend.close)
        lock = fixture.WitnessLock()
        backend._lock = lock
        events, callback_locks = Events(), []
        def observer(event):
            callback_locks.append(lock.raw._is_owned())
            events(event)
        backend.subscribe(observer)
        real_is_set = backend._network_reported.is_set
        first_read, second_read, release = threading.Event(), threading.Event(), threading.Event()
        claim_lock = threading.Lock()
        reads, errors = [], []
        def held_claim_read():
            result = real_is_set()
            with claim_lock:
                reads.append(result)
                first = len(reads) == 1
            if first:
                first_read.set()
                if not release.wait(3):
                    raise AssertionError('network report claim was not released')
            else:
                second_read.set()
            return result
        def report():
            try:
                backend._network_changed()
            except BaseException as error:
                errors.append(type(error))
        workers = [threading.Thread(target=report, daemon=True) for _ in range(2)]
        with patch.object(backend._network_reported, 'is_set', held_claim_read):
            try:
                workers[0].start()
                self.assertTrue(first_read.wait(1), 'first network report claim was not reached')
                workers[1].start()
                eventually(lambda: lock.contended.is_set() or second_read.is_set(), timeout=1)
            finally:
                release.set()
                for worker in workers:
                    if worker.ident is not None:
                        worker.join(2)
        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertEqual(errors, [])
        self.assertTrue(lock.contended.is_set() or second_read.is_set(), 'no competing report attempt was witnessed')
        self.assertEqual(len([event for event in events.items if isinstance(event, Error)
            and 'netmask changed' in event.message]), 1)
        self.assertFalse(any(callback_locks), 'network report dispatch held the backend lock')

    def test_text_start_rejects_replaced_or_nonprivate_receive_directory(self):
        import os
        import stat
        for change in ('replacement', 'mode', 'symlink'):
            with self.subTest(change=change):
                backend, events, output, sock, channel, writer, operation, session = self.approved_text()
                original_identity = backend._output_identity
                previous = output.parent / 'original-approved-directory'
                if change in ('replacement', 'symlink'):
                    output.rename(previous)
                    if change == 'replacement':
                        output.mkdir(mode=0o700)
                        info = output.stat()
                        self.assertEqual(info.st_uid, os.geteuid())
                        self.assertNotEqual((info.st_dev, info.st_ino), original_identity)
                    else:
                        output.symlink_to(previous, target_is_directory=True)
                        self.assertTrue(output.is_symlink())
                else:
                    output.chmod(0o755)
                    self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o755)
                for value in send.build_text_payload('fixture', payload_id=101):
                    writer(value)
                terminal = events.wait(Transfer, lambda event: event.status in ('complete', 'failed', 'cancelled'))
                self.assertEqual(list(output.iterdir()), [], 'text was published outside the approved private directory')
                self.assert_no_ack(self.remaining_frames(sock, channel))
                self.assertEqual(terminal.status, 'failed')
                self.assertFalse(any(isinstance(event, Error) and 'netmask changed' in event.message for event in events.items))
                if change == 'mode':
                    self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o755, 'the app must not repair permissions')
                backend.close()
                self.assertTrue(backend.wait_closed(3))

    def test_text_finalization_rechecks_owner_only_mode_after_private_fsync(self):
        import stat
        backend, events, output, sock, channel, writer, operation, session = self.approved_text()
        real_fsync, witness = receive.os.fsync, []
        def relax_after_private_write(fd):
            real_fsync(fd)
            witness.append((stat.S_IMODE(output.stat().st_mode), session.texts_by_payload_id[101].body))
            output.chmod(0o755)
        with patch.object(receive.os, 'fsync', relax_after_private_write):
            for value in send.build_text_payload('fixture', payload_id=101):
                writer(value)
            terminal = events.wait(Transfer, lambda event: event.status in ('complete', 'failed', 'cancelled'))
        self.assertEqual(witness, [(0o700, 'fixture')], 'real private text persistence must precede the mode change')
        self.assertEqual(list(output.iterdir()), [], 'mode relaxation before publication must not acquire a public link')
        self.assert_no_ack(self.remaining_frames(sock, channel))
        self.assertEqual(terminal.status, 'failed')
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o755)
        self.assertFalse(any(isinstance(event, Error) and 'netmask changed' in event.message for event in events.items))

    def test_actual_writer_fd_cannot_substitute_a_different_same_uid_directory(self):
        import os
        backend, events, output, sock, channel, writer, operation, session = self.approved_text()
        real_open, real_write = receive.IncomingFile.open, receive.IncomingFile.write_chunk
        approved = output.parent / 'parked-approved-directory'
        substituted = output.parent / 'substituted-writer-directory'
        witnesses, writes = [], []
        def open_on_other_inode(incoming):
            output.rename(approved)
            output.mkdir(mode=0o700)
            real_open(incoming)
            writer_info = os.fstat(incoming._dir_fd)
            output.rename(substituted)
            approved.rename(output)
            current = output.stat()
            witnesses.append(((writer_info.st_dev, writer_info.st_ino) != backend._output_identity,
                (current.st_dev, current.st_ino) == backend._output_identity))
        def note_write(incoming, *args):
            writes.append(True)
            return real_write(incoming, *args)
        with patch.object(receive.IncomingFile, 'open', open_on_other_inode), patch.object(receive.IncomingFile, 'write_chunk', note_write):
            for value in send.build_text_payload('fixture', payload_id=101):
                writer(value)
            terminal = events.wait(Transfer, lambda event: event.status in ('complete', 'failed', 'cancelled'))
        self.assertEqual(witnesses, [(True, True)], 'path approval and actual writer must refer to different witnessed inodes')
        self.assertEqual(writes, [], 'content was written through the unapproved directory FD')
        self.assertEqual(list(output.iterdir()), [])
        self.assertEqual(list(substituted.iterdir()), [], 'owned staging should be cleaned through its pinned FD')
        self.assert_no_ack(self.remaining_frames(sock, channel))
        self.assertEqual(terminal.status, 'failed')

    def test_post_link_mode_change_retains_possible_publication_without_ack(self):
        import stat
        backend, events, output, sock, channel, writer, operation, session = self.approved_text()
        real_link, links = receive.os.link, []
        def relax_after_link(source, destination, **kwargs):
            real_link(source, destination, **kwargs)
            links.append((destination, stat.S_IMODE(output.stat().st_mode)))
            output.chmod(0o755)
        with patch.object(receive.os, 'link', relax_after_link):
            for value in send.build_text_payload('fixture', payload_id=101):
                writer(value)
            terminal = events.wait(Transfer, lambda event: event.status in ('complete', 'failed', 'cancelled'))
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0][1], 0o700, 'the mode change must occur after a real approved public link')
        self.assertEqual((output / links[0][0]).read_bytes(), b'fixture')
        self.assert_no_ack(self.remaining_frames(sock, channel))
        self.assertEqual(terminal.status, 'failed')
        self.assertIn('a file may remain', terminal.detail)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o755)
        self.assertFalse(any(isinstance(event, Error) and 'netmask changed' in event.message for event in events.items))

    def test_incomplete_pending_control_has_bounded_decline_handoff_delay(self):
        # Characterization, not a claimed fix: preserving the sole reader takes
        # precedence over discarding an in-flight control on a human decision.
        from quickshare.proto import wire_format_pb2 as wire
        limits = desktop.Limits(io_timeout=.2, offer_timeout=2, session_timeout=5)
        backend, events, output, advert = self.visible(limits=limits)
        sock, channel, pin, writer = self.client(advert)
        self.introduce(writer, texts=[wire.TextMetadata(payload_id=101, id=0,
            size=7, text_title='Pending fixture', type=wire.TextMetadata.TEXT)])
        offer = events.wait(Offer)
        session = backend._operation.receiver
        real_pending = receive.ReceiveSession.handle_pending_encrypted_frame
        pending = threading.Event()
        def observe_pending(receiver, encrypted):
            result = real_pending(receiver, encrypted)
            if receiver is session and receiver.pending_controls:
                pending.set()
            return result
        with patch.object(receive.ReceiveSession, 'handle_pending_encrypted_frame', observe_pending):
            # Deliver one entire authenticated data chunk, deliberately omit
            # its LAST_CHUNK. This is sharing reassembly, not a fake wire recv.
            writer(receive.build_connection_response_frame(True)[0])
            self.assertTrue(pending.wait(1), 'the sole consent reader never admitted the incomplete control')
            self.assertTrue(session.pending_controls)
            started = time.monotonic()
            offer.decide(False)
            terminal = events.wait(Transfer, lambda event: event.status in ('complete', 'failed', 'cancelled'), timeout=3)
            elapsed = time.monotonic() - started
        self.assertGreaterEqual(elapsed, .1, 'the characterized handoff delay disappeared')
        self.assertLess(elapsed, 2, 'decline escaped its bounded handoff/close window')
        self.assertEqual(terminal.status, 'failed')
        self.assertIn('Pending peer control could not be stopped', terminal.detail)
        self.assert_no_ack(self.remaining_frames(sock, channel))
        self.assertEqual(list(output.iterdir()), [])
        self.assertFalse(session._timed_out.is_set(), 'a handoff failure before the consent deadline is not a timeout')

    def test_text_finalization_checks_mode_after_actual_path_verification(self):
        backend, events, output, sock, channel, writer, operation, session = self.approved_text()
        real_verify, verified = receive.IncomingFile._verify_published_path, []
        def relax_after_verification(incoming, name):
            real_verify(incoming, name)
            verified.append((incoming.finalized, (output / name).read_bytes()))
            output.chmod(0o755)
        with patch.object(receive.IncomingFile, '_verify_published_path', relax_after_verification):
            for value in send.build_text_payload('fixture', payload_id=101):
                writer(value)
            terminal = events.wait(Transfer, lambda event: event.status in ('complete', 'failed', 'cancelled'))
        self.assertEqual(verified, [(True, b'fixture')], 'the mode change must follow actual successful publication verification')
        self.assert_no_ack(self.remaining_frames(sock, channel))
        self.assertEqual(terminal.status, 'failed')
        self.assertIn('a file may remain', terminal.detail)
        self.assertEqual([path.read_bytes() for path in output.iterdir()], [b'fixture'])


if __name__ == '__main__':
    unittest.main()
