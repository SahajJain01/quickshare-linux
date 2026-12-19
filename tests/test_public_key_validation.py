import unittest
from quickshare import crypto, ukey2
from quickshare.proto import securemessage_pb2

class PublicKeyValidationTests(unittest.TestCase):
    def key(self):
        _, public = crypto.generate_keypair()
        key = securemessage_pb2.GenericPublicKey()
        key.ParseFromString(ukey2._encode_p256_public_key(public))
        return key

    def test_explicit_p256_key_is_accepted(self):
        self.assertIsNotNone(ukey2._parse_p256_public_key(self.key()))

    def test_missing_type_is_rejected(self):
        key = self.key(); key.ClearField('type')
        with self.assertRaises(ukey2.Ukey2Error): ukey2._parse_p256_public_key(key)

    def test_missing_coordinate_is_rejected(self):
        key = self.key(); key.ec_p256_public_key.ClearField('x')
        with self.assertRaises(ukey2.Ukey2Error): ukey2._parse_p256_public_key(key)

if __name__ == '__main__': unittest.main()
