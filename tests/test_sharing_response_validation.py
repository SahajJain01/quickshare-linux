import unittest
from quickshare import send
from quickshare.proto import wire_format_pb2 as p

class SharingResponseValidationTests(unittest.TestCase):
    def make(self, version=1, status=1):
        return p.Frame(version=version, v1=p.V1Frame(type=p.V1Frame.RESPONSE, connection_response=p.ConnectionResponseFrame(status=status)))

    def test_valid_accept_and_reject(self):
        for status in (p.ConnectionResponseFrame.ACCEPT, p.ConnectionResponseFrame.REJECT):
            self.assertEqual(send.parse_connection_response(self.make(status=status).SerializeToString()), status)

    def test_invalid_version_rejected(self):
        with self.assertRaises(send.SendError): send.parse_connection_response(self.make(version=0).SerializeToString())

    def test_missing_status_rejected(self):
        value = self.make(); value.v1.connection_response.ClearField('status')
        with self.assertRaises(send.SendError): send.parse_connection_response(value.SerializeToString())

    def test_competing_frame_body_rejected(self):
        value = self.make(); value.v1.introduction.start_transfer = True
        with self.assertRaises(send.SendError): send.parse_connection_response(value.SerializeToString())

if __name__ == '__main__': unittest.main()
