import unittest
from quickshare import inbound_control as control
from quickshare.proto import wire_format_pb2 as wire

class LocalSenderCompatibilityTests(unittest.TestCase):
    def test_own_sender_first_file_metadata_id_zero_is_accepted(self):
        state = control.InboundControl()
        def frame(kind, name, body):
            message = wire.Frame(version=wire.Frame.V1, v1=wire.V1Frame(type=kind))
            getattr(message.v1, name).CopyFrom(body)
            return message.SerializeToString()
        state.observe(frame(wire.V1Frame.PAIRED_KEY_ENCRYPTION, 'paired_key_encryption', wire.PairedKeyEncryptionFrame(signed_data=b's', secret_id_hash=b'h')), 1)
        state.observe(frame(wire.V1Frame.PAIRED_KEY_RESULT, 'paired_key_result', wire.PairedKeyResultFrame(status=wire.PairedKeyResultFrame.UNABLE)), 2)
        intro = wire.IntroductionFrame(file_metadata=[wire.FileMetadata(name='example.txt', size=1, payload_id=5, id=0)])
        observation = state.observe(frame(wire.V1Frame.INTRODUCTION, 'introduction', intro), 3)
        self.assertEqual(observation.action, control.Action.INTRODUCTION)
        self.assertFalse(state.attachment_content_allowed())

if __name__ == '__main__': unittest.main()
