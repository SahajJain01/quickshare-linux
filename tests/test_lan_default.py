import unittest
from types import SimpleNamespace as NS
from unittest.mock import patch
from qsdesktop.backend import QuickShareBackend, BackendUnavailable


def adapter(name, index, ip='192.168.1.5'):
    return NS(nice_name=name, index=index, ips=[NS(ip=ip, is_IPv4=True, network_prefix=24)])


class AutoLan(unittest.TestCase):
    def setUp(self):
        self.backend = QuickShareBackend()
        self.addCleanup(self.backend.close)

    def test_prefers_metric_then_remains_pinned(self):
        from qsdesktop.lan_choice import ranked
        adapters = [adapter('tailscale0', 2), adapter('wifi', 4), adapter('wired', 3, '192.168.1.8')]
        with patch('ifaddr.get_adapters', return_value=adapters), patch('qsdesktop.lan_choice.inventory', return_value={'wifi': 600, 'wired': 100}):
            self.assertEqual(self.backend._select_address(), '192.168.1.8')
            self.assertEqual(self.backend._binding[0], 'wired')
        with patch('ifaddr.get_adapters', return_value=adapters[:2]):
            with self.assertRaises(Exception): self.backend._select_address()
            self.assertTrue(self.backend._network_invalid.is_set())

    def test_no_virtual_fallback_or_link_local(self):
        with patch('ifaddr.get_adapters', return_value=[adapter('tun0',2),adapter('wifi',4,'169.254.0.5')]), patch('qsdesktop.lan_choice.inventory', return_value={'wifi': 600}):
            with self.assertRaises(BackendUnavailable): self.backend._select_address()
            self.assertIsNone(self.backend._binding)
