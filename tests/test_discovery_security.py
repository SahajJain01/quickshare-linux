import base64
import unittest
from quickshare import discover, mdns

class DiscoveryValidationTests(unittest.TestCase):
    def test_discovery_rejects_wrong_service_hash(self):
        data = bytes([0x23]) + b'TEST' + b'BAD' + b'\0\0'
        name = base64.urlsafe_b64encode(data).decode().rstrip('=')
        txt = {b'n': mdns.build_endpoint_info_txt_value('phone', mdns.ShareTargetType.PHONE)}
        with self.assertRaises(discover.DiscoverError):
            discover.parse_discovered_service(name, txt, '192.0.2.1', 1234)

    def test_discovery_accepts_matching_service_hash(self):
        name = mdns.build_service_instance_name(b'TEST')
        txt = {b'n': mdns.build_endpoint_info_txt_value('phone', mdns.ShareTargetType.PHONE)}
        peer = discover.parse_discovered_service(name, txt, '192.0.2.1', 1234)
        self.assertEqual(peer.endpoint_id, b'TEST')
        self.assertEqual(peer.device_name, 'phone')

    def test_rejects_truncated_endpoint_name(self):
        name = mdns.build_service_instance_name(b'TEST')
        info = bytes([2]) + bytes(16) + bytes([20]) + b'ab'
        txt = {b'n': base64.urlsafe_b64encode(info).rstrip(b'=')}
        with self.assertRaises(discover.DiscoverError):
            discover.parse_discovered_service(name, txt, '192.0.2.1', 1234)

if __name__ == '__main__': unittest.main()
