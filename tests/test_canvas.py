import unittest
from test_ui_shell import FakeBackend, drain
from qsdesktop.window import Gtk, ShareWindow
from qsdesktop.interface import Device, Devices, Transfer, Visibility, Offer

@unittest.skipUnless(Gtk.init_check()[0], 'GTK display required')
class CanvasTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()
        self.w = ShareWindow(self.backend, tray=False)
        self.w.show_all(); drain()
        self.addCleanup(self.w.shutdown)

    def test_canvas_and_peer_selection(self):
        w = self.w
        self.assertTrue(hasattr(w, 'canvas'))
        self.assertFalse(w.device_combo.get_mapped())
        self.assertFalse(w.text_entry.get_mapped())
        self.assertFalse(w.progress.get_mapped())
        self.assertEqual(self.backend.calls, [])
        self.backend.emit(Devices(tuple(Device(str(i), 'Phone '+str(i)) for i in range(7)))); drain()
        self.assertEqual(len(w.peers), 4)
        w.next_devices.clicked(); drain()
        self.assertEqual(len(w.peers), 3)
        w.peers[2].clicked(); drain()
        self.assertEqual(self.backend.calls, [])
        self.assertEqual(w.device_combo.get_active(), 6)
        self.assertTrue(w.stage_files(['file:///tmp/my%20file.png']))
        self.assertEqual(w.files, ['/tmp/my file.png'])
        self.assertIn('my file.png',w.files_label.get_text())
        self.assertTrue(w.send_button.get_visible())
        w.send_button.clicked(); drain()
        self.assertIn(('send','6',('/tmp/my file.png',),''),self.backend.calls)
        self.backend.emit(Devices(())); drain()
        self.assertFalse(w.send_button.get_visible())
        self.assertFalse(w.peers)

    def test_reject_nonlocal_drops_and_respect_text_draft(self):
        w=self.w
        self.assertTrue(hasattr(w,'stage_files'))
        for bad in (['https://example.com'],['file://host/tmp/a'],['file:///tmp/a','smb://server/b'],[]):
            self.assertFalse(w.stage_files(bad))
            self.assertFalse(w.files)
        w.text_button.clicked(); drain()
        w.text_entry.get_buffer().set_text('a draft')
        self.assertFalse(w.stage_files(['file:///tmp/b']))
        self.assertFalse(w.files)
        self.assertEqual(self.backend.calls, [])

    def test_live_state_and_prompt(self):
        w=self.w
        self.assertTrue(hasattr(w,'visibility_button'))
        w.visibility_button.clicked(); drain()
        self.assertEqual(self.backend.calls,[('visible',True)])
        self.assertNotEqual(w.visibility_button.get_label(),'Visible')
        self.backend.emit(Visibility(True)); drain()
        self.assertIn('Visible',w.visibility_button.get_label())
        self.backend.emit(Transfer('a','Phone','active',.5,'Sending')); drain()
        self.assertEqual(w.center.get_visible_child_name(),'transfer')
        self.assertTrue(w.cancel_button.get_sensitive())
        self.backend.emit(Transfer('a','Phone','complete',1,'Acknowledged')); drain()
        w.done_button.clicked(); drain()
        self.assertEqual(w.center.get_visible_child_name(),'home')
        answers=[]
        self.backend.emit(Offer('Phone','One file','0234',True,answers.append)); drain()
        self.assertEqual(answers,[])
        w.offer_dialog.response(Gtk.ResponseType.REJECT);drain()
        self.assertEqual(answers,[False])
