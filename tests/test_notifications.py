import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from gi.repository import GLib
from qsdesktop.window import ShareWindow, Gtk
from qsdesktop.backend import QuickShareBackend
from qsdesktop.interface import Offer, OfferRevoked, Transfer


@unittest.skipUnless(Gtk.init_check()[0], 'display required')
class Notifications(unittest.TestCase):
    def setUp(self):
        from qsdesktop.notifications import Notifications as Service
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.proxy = Mock()
        self.proxy.get_name_owner.return_value = ':1.512'
        self.proxy.call_sync.side_effect = [item for n in range(1,12) for item in (GLib.Variant('(as)', (['actions'],)), GLib.Variant('(u)',(n,)))]
        self.backend = QuickShareBackend(address='127.0.0.1', output_dir=self.root)
        self.w = ShareWindow(self.backend, tray=False)
        self.w.notifications = Service(self.proxy)
        self.addCleanup(self.w.shutdown)
        self.answers = []
        self.offer = Offer('Phone','1 file: <b>R&D</b>.pdf','0247',True,self.answers.append,'test')

    def notification(self):
        values = self.proxy.call_sync.call_args.args[1].unpack()
        return values[3], values[4], dict(zip(values[5][1::2], values[5][::2]))

    def action(self, key, ident=1, owner=':1.512'):
        self.w.notifications.signal(self.proxy, owner, 'ActionInvoked', GLib.Variant('(us)',(ident,key)))

    def test_accept_only_current_notification(self):
        self.w._handle_event(self.offer)
        title, body, keys = self.notification()
        self.assertIn('0247', title+body)
        self.assertIn('&lt;b&gt;R&amp;D', body)
        self.assertFalse(self.w.get_visible())
        self.assertIsNone(self.w.offer_dialog)
        self.action(keys['Accept'],owner=':1.777')
        self.action('default')
        self.assertEqual(self.answers, [])
        self.action(keys['Accept']); self.action(keys['Decline'])
        self.assertEqual(self.answers, [True])
        self.assertFalse(self.w.get_visible())

    def test_revoke_close_and_decline(self):
        self.w._handle_event(self.offer)
        old = self.notification()[2]['Accept']
        self.w._handle_event(OfferRevoked('test'))
        self.action(old)
        self.w._handle_event(Offer('A','B','1234',True,self.answers.append,'next'))
        self.action(old, 2)
        self.action(self.notification()[2]['Decline'],2)
        self.w._handle_event(Offer('A','B','1234',True,self.answers.append,'third'))
        self.w.notifications.signal(self.proxy, ':1.512','NotificationClosed', GLib.Variant('(uu)',(3,2)))
        self.assertEqual(self.answers,[False,False,False])
        self.assertFalse(self.w.get_visible())

    def test_service_down_does_not_raise_window(self):
        self.proxy.get_name_owner.return_value = None
        self.w._handle_event(self.offer)
        self.assertEqual(self.answers,[False])
        self.assertFalse(self.w.get_visible())

    def test_only_successful_receives_offer_actions(self):
        from qsdesktop.notifications import saved_file
        file = self.root/'test #1.txt'; file.write_text('fixture'); file.chmod(0o600)
        target = saved_file(file)
        self.w._handle_event(Transfer('1','Phone','complete',1))
        self.w._handle_event(Transfer('2','Phone','failed',incoming=True))
        self.assertFalse(self.proxy.call_sync.called)
        with patch.object(Gtk,'show_uri_on_window',return_value=True) as show:
            for index, action in enumerate(['Open file','Open folder','Open file'],1):
                self.w._handle_event(Transfer(str(index+2),'Phone','complete',1,incoming=True,saved=(target,)))
                keys = self.notification()[2]
                self.assertEqual(set(keys),{'Open file','Open folder'})
                if index==3:
                    file.unlink(); file.symlink_to(self.root/'other')
                self.action(keys[action],index)
            self.assertEqual([call.args[1] for call in show.call_args_list], [file.as_uri(),self.root.as_uri()])
        self.assertFalse(self.w.get_visible())
