import unittest
from unittest import mock
from types import SimpleNamespace
from quickshare import send, server, ukey2, framing
from quickshare.proto import offline_wire_formats_pb2 as p

def response(status):
    return p.OfflineFrame(version=p.OfflineFrame.Version.V1, v1=p.V1Frame(type=p.V1Frame.FrameType.CONNECTION_RESPONSE, connection_response=p.ConnectionResponseFrame(response=status))).SerializeToString()

def request():
    return p.OfflineFrame(version=p.OfflineFrame.Version.V1, v1=p.V1Frame(type=p.V1Frame.FrameType.CONNECTION_REQUEST, connection_request=p.ConnectionRequestFrame(endpoint_id='TEST'))).SerializeToString()

def handshake_result():
    return SimpleNamespace(keys=SimpleNamespace(encrypt_key=b'e'*32, decrypt_key=b'd'*32, send_hmac_key=b's'*32, recv_hmac_key=b'r'*32, pin='1234'))

class ConnectionDecisionTests(unittest.TestCase):
    def test_sender_rejects_transport_rejection(self):
        wire = response(p.ConnectionResponseFrame.ResponseStatus.REJECT)
        with mock.patch.object(send.ukey2, 'run_client_handshake', return_value=handshake_result()), mock.patch.object(send.framing, 'recv_frame', return_value=wire), mock.patch.object(send.framing, 'send_frame'):
            with self.assertRaises(send.SendError): send._run_client_handshake(mock.Mock(), b'TEST', b'info')

    def test_receiver_rejects_transport_rejection(self):
        wire = response(p.ConnectionResponseFrame.ResponseStatus.REJECT)
        with mock.patch.object(server.ukey2, 'run_server_handshake', return_value=handshake_result()), mock.patch.object(server.framing, 'recv_frame', side_effect=[request(), b'init', wire]), mock.patch.object(server.framing, 'send_frame'):
            with self.assertRaises(ukey2.Ukey2Error): server._run_handshake(mock.Mock())

    def test_sender_accepts_transport_acceptance(self):
        wire = response(p.ConnectionResponseFrame.ResponseStatus.ACCEPT)
        with mock.patch.object(send.ukey2, 'run_client_handshake', return_value=handshake_result()), mock.patch.object(send.framing, 'recv_frame', return_value=wire), mock.patch.object(send.framing, 'send_frame'):
            _, pin = send._run_client_handshake(mock.Mock(), b'TEST', b'info')
        self.assertEqual(pin, '1234')

    def test_legacy_status_zero_is_accepted_and_missing_status_rejected(self):
        def wrap(r): return p.OfflineFrame(version=p.OfflineFrame.Version.V1, v1=p.V1Frame(type=p.V1Frame.FrameType.CONNECTION_RESPONSE, connection_response=r))
        self.assertTrue(framing.connection_response_accepted(wrap(p.ConnectionResponseFrame(status=0))))
        self.assertFalse(framing.connection_response_accepted(wrap(p.ConnectionResponseFrame())))
        self.assertFalse(framing.connection_response_accepted(wrap(p.ConnectionResponseFrame(status=1, response=p.ConnectionResponseFrame.ResponseStatus.ACCEPT))))

if __name__ == '__main__': unittest.main()
