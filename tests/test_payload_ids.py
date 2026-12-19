import unittest
from unittest import mock
from qsdesktop import backend

class PayloadIdentifierTests(unittest.TestCase):
    def test_unique_positive_ids_retry_collisions_and_zero(self):
        self.assertTrue(hasattr(backend, '_new_payload_id'))
        used = set()
        with mock.patch.object(backend.secrets, 'randbits', side_effect=[0, 7, 7, 8]):
            self.assertEqual(backend._new_payload_id(used), 7)
            self.assertEqual(backend._new_payload_id(used), 8)
        self.assertEqual(used, {7, 8})

    def test_collisions_fail_closed_in_bounded_attempts(self):
        self.assertTrue(hasattr(backend, '_new_payload_id'))
        used = {7}
        with mock.patch.object(backend.secrets, 'randbits', return_value=7) as source:
            with self.assertRaises(ValueError): backend._new_payload_id(used)
        self.assertLessEqual(source.call_count, 128)
        self.assertEqual(used, {7})

if __name__ == '__main__': unittest.main()
