import unittest
from unittest import mock
from quickshare import send
from quickshare.proto import offline_wire_formats_pb2 as p


def payload(pid, offset, body, size, last=False):
    return p.OfflineFrame(version=p.OfflineFrame.Version.V1, v1=p.V1Frame(type=p.V1Frame.FrameType.PAYLOAD_TRANSFER, payload_transfer=p.PayloadTransferFrame(packet_type=p.PayloadTransferFrame.PacketType.DATA, payload_header=p.PayloadTransferFrame.PayloadHeader(id=pid, type=p.PayloadTransferFrame.PayloadHeader.PayloadType.BYTES, total_size=size), payload_chunk=p.PayloadTransferFrame.PayloadChunk(offset=offset, body=body, flags=p.PayloadTransferFrame.PayloadChunk.Flags.LAST_CHUNK if last else 0)))).SerializeToString()

class ControlReassemblyTests(unittest.TestCase):
    def receive(self, frames):
        channel = mock.Mock(); channel.decrypt.side_effect = lambda x: x
        with mock.patch.object(send.framing, 'recv_frame', side_effect=frames):
            return send._recv_sharing_frame(mock.Mock(), channel)

    def test_correct_order(self):
        self.assertEqual(self.receive([payload(1,0,b'ab',4), payload(1,2,b'cd',4), payload(1,4,b'',4,True)]), b'abcd')

    def test_duplicate_or_out_of_order_offsets_rejected(self):
        with self.assertRaises(send.SendError):
            self.receive([payload(1,0,b'ab',4), payload(1,0,b'cd',4), payload(1,4,b'',4,True)])

    def test_switching_payload_id_rejected(self):
        with self.assertRaises(send.SendError):
            self.receive([payload(1,0,b'ab',4), payload(2,2,b'cd',4), payload(2,4,b'',4,True)])

    def test_rejects_premature_terminator(self):
        with self.assertRaises(send.SendError):
            self.receive([payload(1,0,b'ab',4), payload(1,2,b'',4,True)])

    def test_rejects_declared_oversize_before_buffering(self):
        with self.assertRaises(send.SendError):
            self.receive([payload(1,0,b'a',1024*1024+1)])

if __name__ == '__main__': unittest.main()
