import unittest
from unittest import mock
from quickshare import send
from quickshare.proto import offline_wire_formats_pb2 as off
from quickshare.proto import wire_format_pb2 as wf

class SendTextTests(unittest.TestCase):
    def test_introduction_announces_utf8_size_and_payload_id(self):
        self.assertTrue(hasattr(send, 'build_text_introduction'))
        frames = send.build_text_introduction('hello 🌍', payload_id=123, is_link=False)
        frame = off.OfflineFrame.FromString(frames[0])
        inner = wf.Frame.FromString(frame.v1.payload_transfer.payload_chunk.body)
        meta = inner.v1.introduction.text_metadata[0]
        self.assertEqual(meta.payload_id, 123)
        self.assertEqual(meta.size, len('hello 🌍'.encode()))
        self.assertEqual(meta.type, wf.TextMetadata.Type.TEXT)

    def test_link_is_explicit_and_payload_uses_bytes_with_terminator(self):
        self.assertTrue(hasattr(send, 'build_text_introduction'))
        self.assertTrue(hasattr(send, 'build_text_payload'))
        intro = send.build_text_introduction('https://example.org', payload_id=9, is_link=True)
        frame = off.OfflineFrame.FromString(intro[0]); inner = wf.Frame.FromString(frame.v1.payload_transfer.payload_chunk.body)
        self.assertEqual(inner.v1.introduction.text_metadata[0].type, wf.TextMetadata.Type.URL)
        a,b = send.build_text_payload('https://example.org', payload_id=9)
        chunk = off.OfflineFrame.FromString(a).v1.payload_transfer
        last = off.OfflineFrame.FromString(b).v1.payload_transfer
        self.assertEqual(chunk.payload_header.id, 9)
        self.assertEqual(chunk.payload_header.type, off.PayloadTransferFrame.PayloadHeader.PayloadType.BYTES)
        self.assertEqual(chunk.payload_chunk.body, b'https://example.org')
        self.assertEqual(last.payload_header.id, 9)
        self.assertEqual(last.payload_chunk.offset, len(b'https://example.org'))
        self.assertTrue(last.payload_chunk.flags & off.PayloadTransferFrame.PayloadChunk.Flags.LAST_CHUNK)

    def test_empty_and_oversize_text_are_rejected(self):
        self.assertTrue(hasattr(send, 'MAX_TEXT_BYTES'))
        self.assertTrue(hasattr(send, 'build_text_introduction'))
        for value in ('', 'a' * (send.MAX_TEXT_BYTES + 1)):
            with self.subTest(length=len(value)), self.assertRaises(ValueError):
                send.build_text_introduction(value, payload_id=1, is_link=False)

    def test_large_text_is_sent_in_bounded_ordered_chunks(self):
        text = 'x' * (send.CHUNK_SIZE + 17)
        records = [off.OfflineFrame.FromString(b).v1.payload_transfer for b in send.build_text_payload(text, payload_id=5)]
        self.assertEqual(len(records), 3)
        self.assertEqual([r.payload_chunk.offset for r in records], [0, send.CHUNK_SIZE, len(text)])
        self.assertEqual(b''.join(r.payload_chunk.body for r in records), text.encode())
        self.assertTrue(all(len(r.payload_chunk.body) <= send.CHUNK_SIZE for r in records))

    def test_sender_never_sends_content_if_peer_declines(self):
        self.assertTrue(hasattr(send, 'send_text'))
        response = wf.Frame(version=wf.Frame.Version.V1, v1=wf.V1Frame(type=wf.V1Frame.FrameType.RESPONSE, connection_response=wf.ConnectionResponseFrame(status=wf.ConnectionResponseFrame.Status.REJECT))).SerializeToString()
        channel = mock.Mock(); channel.encrypt.side_effect = lambda value: value
        sock = mock.MagicMock()
        with mock.patch.object(send.socket, 'create_connection', return_value=sock), mock.patch.object(send, '_run_client_handshake', return_value=(channel, '1234')), mock.patch.object(send, '_recv_sharing_frame', side_effect=[b'', b'', response]), mock.patch.object(send.framing, 'send_frame') as writer:
            status = send.send_text('192.0.2.1', 1234, b'TEST', b'info', 'private text')
        self.assertEqual(status, wf.ConnectionResponseFrame.Status.REJECT)
        self.assertFalse(any(b'private text' in call.args[1] for call in writer.call_args_list))

    def test_sender_emits_payload_only_after_peer_accepts(self):
        self.assertTrue(hasattr(send, 'send_text'))
        response = wf.Frame(version=wf.Frame.Version.V1, v1=wf.V1Frame(type=wf.V1Frame.FrameType.RESPONSE, connection_response=wf.ConnectionResponseFrame(status=wf.ConnectionResponseFrame.Status.ACCEPT))).SerializeToString()
        channel = mock.Mock(); channel.encrypt.side_effect = lambda value: value
        sock = mock.MagicMock()
        pins = []
        with mock.patch.object(send.socket, 'create_connection', return_value=sock), mock.patch.object(send, '_run_client_handshake', return_value=(channel, '1234')), mock.patch.object(send, '_recv_sharing_frame', side_effect=[b'', b'', response]), mock.patch.object(send.framing, 'send_frame') as writer, mock.patch.object(send, '_wait_for_received_ack'):
            status = send.send_text('192.0.2.1', 1234, b'TEST', b'info', 'private text', on_pin=pins.append)
        self.assertEqual(status, wf.ConnectionResponseFrame.Status.ACCEPT)
        self.assertEqual(pins, ['1234'])
        self.assertTrue(any(b'private text' in call.args[1] for call in writer.call_args_list))

if __name__ == '__main__': unittest.main()
