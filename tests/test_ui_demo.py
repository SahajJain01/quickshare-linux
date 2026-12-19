import socket
import unittest
from unittest.mock import patch

from qsdesktop.interface import Devices, Offer, Transfer, Visibility
from qsdesktop.demo import DemoBackend


class DemoTests(unittest.TestCase):
    def test_demo_exercises_both_directions_without_network(self):
        events = []
        with patch.object(socket, 'socket', side_effect=AssertionError('network forbidden')):
            demo = DemoBackend()
            demo.subscribe(events.append)
            demo.browse()
            self.assertIsInstance(events[-1], Devices)
            demo.set_visible(True)
            self.assertIsInstance(events[-2], Visibility)
            self.assertIsInstance(events[-1], Offer)
            self.assertTrue(events[-1].incoming)
            events[-1].decide(False)
            demo.send('demo-device', (), 'hello')
            offer = events[-1]
            self.assertIsInstance(offer, Offer)
            self.assertFalse(offer.incoming)
            offer.decide(True)
            self.assertIsInstance(events[-1], Transfer)
            self.assertIn('SIMULATED', events[-1].detail)
            demo.cancel(events[-1].id)
            self.assertEqual(events[-1].status, 'cancelled')
            demo.close()

if __name__ == '__main__': unittest.main()
