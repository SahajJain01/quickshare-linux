import sys
import unittest
from unittest import mock
from qsdesktop import __main__ as entry

class EntrypointTests(unittest.TestCase):
    def test_default_ready_without_network_activity(self):
        from qsdesktop.backend import QuickShareBackend
        from gi.repository import Gtk
        with mock.patch.object(sys, 'argv', ['qsdesktop']), mock.patch('qsdesktop.window.ShareWindow') as factory, mock.patch.object(Gtk, 'main'):
            entry.main()
        backend = factory.call_args.args[0]
        self.assertIsInstance(backend, QuickShareBackend)
        self.assertIsNone(backend._interface)
        self.assertFalse(backend._visible or backend._threads or backend._listener or backend._binding)
        backend.close()

    def test_old_interface_flag_remains_compatible(self):
        import qsdesktop.backend as backend
        import qsdesktop.window as window
        from gi.repository import Gtk
        with mock.patch.object(sys, 'argv', ['qsdesktop', '--experimental-real', '--interface', 'wlo1']), mock.patch.object(backend, 'QuickShareBackend') as factory, mock.patch.object(window, 'ShareWindow') as window_factory, mock.patch.object(Gtk, 'main'):
            entry.main()
        factory.assert_called_once_with(interface='wlo1')
        window_factory.assert_called_once_with(factory.return_value)

    def test_demo_and_real_are_mutually_exclusive(self):
        with mock.patch.object(sys, 'argv', ['qsdesktop', '--demo', '--experimental-real']):
            with self.assertRaises(SystemExit): entry.main()

if __name__ == '__main__': unittest.main()
