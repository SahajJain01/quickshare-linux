import socket
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock
import ifaddr
from qsdesktop.backend import QuickShareBackend, _NetworkChanged

class NetworkWatchdogTests(unittest.TestCase):
    def test_index_disappears_after_initial_selection_invalidates_network(self):
        device = SimpleNamespace(nice_name='lo', index=None, ips=[SimpleNamespace(is_IPv4=True, ip='127.0.0.1', network_prefix=8)])
        backend = QuickShareBackend(address='127.0.0.1', interface='lo')
        with mock.patch.object(ifaddr, 'get_adapters', return_value=[device]), mock.patch.object(socket, 'if_nametoindex', side_effect=[1, OSError('interface removed')]):
            self.assertEqual(backend._select_address(), '127.0.0.1')
            with self.assertRaises(_NetworkChanged): backend._select_address()
        self.assertTrue(backend._network_invalid.is_set())

    def test_unexpected_watchdog_error_revokes_visibility(self):
        backend = QuickShareBackend(address='127.0.0.1', interface='lo')
        with mock.patch.object(backend, '_select_address', side_effect=OSError('interface failure')), mock.patch.object(backend, '_network_changed') as revoke:
            backend._watch_visibility(0, threading.Event(), time.monotonic() + .5)
        revoke.assert_called_once()
        self.assertTrue(backend._network_invalid.is_set())

    def test_unexpected_session_watchdog_error_revokes_sharing(self):
        backend = QuickShareBackend(address='127.0.0.1', interface='lo')
        operation = SimpleNamespace(done=threading.Event())
        with mock.patch.object(backend, '_check', side_effect=OSError('interface failure')), mock.patch.object(backend, '_network_changed') as revoke:
            backend._watch_session(operation)
        revoke.assert_called_once()
        self.assertTrue(backend._network_invalid.is_set())

if __name__ == '__main__': unittest.main()
