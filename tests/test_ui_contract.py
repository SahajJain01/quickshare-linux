import unittest

from qsdesktop.interface import UnavailableBackend, BackendUnavailable


class UnavailableTests(unittest.TestCase):
    def test_unavailable_fails_closed(self):
        backend = UnavailableBackend()
        with self.assertRaises(BackendUnavailable):
            backend.browse()
        with self.assertRaises(BackendUnavailable):
            backend.set_visible(True)
        with self.assertRaises(BackendUnavailable):
            backend.send('device', (), 'hello')


if __name__ == '__main__':
    unittest.main()
