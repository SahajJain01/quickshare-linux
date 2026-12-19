import random
import unittest
from unittest import mock
from quickshare import mdns

class AdvertisementSecurityTests(unittest.TestCase):
    def test_endpoint_info_does_not_use_noncryptographic_prng(self):
        with mock.patch.object(random, 'randbytes', side_effect=AssertionError('insecure PRNG')):
            info = mdns.build_endpoint_info('Linux', mdns.ShareTargetType.LAPTOP)
        self.assertEqual(info[0], 6)
        self.assertEqual(info[17:], b'\x05Linux')

if __name__ == '__main__':
    unittest.main()
