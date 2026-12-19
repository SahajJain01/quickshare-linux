"""One sharing surface. Selection never starts a transfer or a scan."""
from pathlib import Path
import gi
gi.require_version('Gtk', '3.0')
from gi.repository import Gtk, Gdk, GLib, Pango
from .artwork import image, Orbits
from .interface import UnavailableBackend

CSS = b'''
.qs, .qs popover, .qs-options { background: #f6f9ff; color: #173153; font-family: 'Noto Sans', sans-serif; font-size: 14px; }
.qs label, .qs-options label { color: inherit; text-shadow: none; }
.qs .title { font-size: 24px; font-weight: 500; letter-spacing: -0.8px; }
.qs .brand { font-size: 20px; font-weight: 500; letter-spacing: -0.5px; }
.qs .section, .qs-options .section { font-weight: 600; font-size: 17px; }
.qs label.subtitle, .qs-options label.subtitle { color: #506887; font-size: 13px; }
.qs label.caption { color: #536984; font-size: 12px; }
.qs button, .qs-options button { background: transparent; color: #1255ab; padding: 10px 18px; border-radius: 28px; border: 1px solid transparent; box-shadow: none; font-weight: 600; text-shadow:none; min-height: 20px; }
.qs button.tint, .qs-options button { background: #e1edff; }
.qs button:hover, .qs-options button:hover { background: #d3e6ff; }
.qs button:focus, .qs-options button:focus { outline-offset: -3px; outline-color:#568bda; }
.qs button.primary { background: #105bc5; color: white; }
.qs button.primary:hover { background: #034ba9; }
.qs button.round { padding: 8px; }
.qs button.online { background:#c9f4df; color:#00634b; }
.qs button:disabled, .qs-options button:disabled { opacity:.55; }
.qs button.peer { padding: 6px; color: #203650; font-weight: 500; font-size: 13px; }
.qs .disc { padding: 15px 17px; border: 4px solid #f6f9ff; border-radius: 50%; background: #cbf2e6; }
.qs .chosen .disc { border-color: #2164c5; }
.qs .pin { font-size: 36px; font-weight: 600; letter-spacing: 7px; padding: 16px; border-radius: 18px; background: #e1edff; color:#114785; }
.qs progressbar trough { min-height: 7px; background:#d5e6fa; border-radius:8px; }
.qs progressbar progress { background:#105bc5; border-radius:8px; min-height:7px; }
.qs-options textview text { color:#173153; background:white; }
.qs-options textview text selection { background:#cce3ff; color:#102745; }
'''


def style(widget, name):
    widget.get_style_context().add_class(name)
    return widget


def caption(text, kind='subtitle', width=30):
    item = style(Gtk.Label(label=text, justify=Gtk.Justification.CENTER), kind)
    item.set_line_wrap(True)
    item.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    item.set_max_width_chars(width)
    return item


def button(title, handler, icon=None, kind='plain'):
    item = style(Gtk.Button(label=title), kind)
    if icon:
        art = image(icon)
        if title: art.set_margin_end(6)
        item.set_image(art)
        item.set_always_show_image(True)
    item.connect('clicked', handler)
    return item


def box(vertical=False, spacing=8):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL, spacing=spacing)


def popup(anchor):
    pop = style(Gtk.Popover.new(anchor), 'qs-options')
    content = box(True, 12)
    content.set_border_width(18)
    pop.add(content)
    return pop, content


def reveal(pop):
    pop.show_all()
    pop.popup()


def conditional(widget):
    widget.show_all()
    widget.set_no_show_all(True)
    widget.hide()
    return widget


class Canvas:
    def build_canvas(self, outer):
        style(self, 'qs')
        self.peers = []
        self.page = 0
        self._busy = False
        top = box(spacing=10)
        top.pack_start(image('mark'), False, False, 0)
        top.pack_start(caption('Quick Share', 'brand'), False, False, 0)
        self.visible_switch = Gtk.Switch()
        self.visible_switch.connect('notify::active', self._visibility_changed)
        self.visibility_button = button('Hidden', self._toggle_receive, 'eye', 'tint')
        self.visibility_button.set_tooltip_text('Toggle temporary visibility. Turning it off also cancels active transfers.')
        self.settings_button = button('', lambda *_: reveal(self.settings), 'gear', 'round')
        self.settings_button.set_tooltip_text('Connection settings')
        self.settings_button.get_accessible().set_name('Connection settings')
        top.pack_end(self.settings_button, False, False, 0)
        self.folder_button = button('', self._open_received, kind='round')
        self.folder_button.set_image(Gtk.Image.new_from_icon_name('folder-open-symbolic', Gtk.IconSize.LARGE_TOOLBAR))
        self.folder_button.set_always_show_image(True)
        self.folder_button.set_tooltip_text('Open received files')
        self.folder_button.get_accessible().set_name('Open received files')
        self.folder_button.set_sensitive(hasattr(self.backend, 'received_folder_uri'))
        top.pack_end(self.folder_button, False, False, 0)
        top.pack_end(self.visibility_button, False, False, 0)
        outer.pack_start(top, False, False, 0)
        self.settings, self.settings_box = popup(self.settings_button)
        self.settings_box.pack_start(caption('Connection settings', 'section'), False, False, 0)
        self.connection_info = caption('Choose your local network interface. Sharing starts hidden.', width=38)
        self.settings_box.pack_start(self.connection_info, False, False, 0)
        self.notice = caption('Choose a network in settings to start sharing.' if self._offline() else '', 'caption', 76)
        self.canvas = Gtk.Grid(column_homogeneous=False, row_homogeneous=True)
        self.canvas.set_size_request(532, 316)
        field = Gtk.Overlay()
        field.set_size_request(544,316)
        field.add(Orbits())
        field.add_overlay(self.canvas)
        outer.pack_start(field, True, True, 0)
        self.slots = []
        for col,row in [(2,0),(0,1),(0,0),(2,1)]:
            slot = box(True)
            slot.set_size_request(136, 116)
            slot.set_halign(Gtk.Align.CENTER)
            slot.set_valign(Gtk.Align.CENTER)
            slot.set_hexpand(True)
            slot.set_vexpand(True)
            self.canvas.attach(slot,col,row,1,1)
            self.slots.append(slot)
        self.center = Gtk.Stack(halign=Gtk.Align.CENTER, valign=Gtk.Align.CENTER)
        self.center.set_size_request(268,-1)
        self.center.set_homogeneous(False)
        self.canvas.attach(self.center,1,0,1,2)
        home = box(True,5)
        home.pack_start(image('laptop'),False,False,0)
        self.headline = caption('Drop files anywhere','title',22)
        self.files_label = caption('or choose what to share below')
        home.pack_start(self.headline,False,False,0)
        home.pack_start(self.files_label,False,False,0)
        actions = box()
        actions.set_halign(Gtk.Align.CENTER)
        self.clear_button = conditional(button('Clear',self._clear_draft))
        self.send_button = conditional(button('Send',self._send,kind='primary'))
        self.next_devices = conditional(button('More',self._next_devices))
        for btn in (self.clear_button,self.send_button,self.next_devices):
            actions.pack_start(btn,False,False,0)
        home.pack_start(actions,False,False,0)
        self.center.add_named(home,'home')
        self.device_store = Gtk.ListStore(str,str)
        self.device_combo = Gtk.ComboBox.new_with_model(self.device_store)
        self.device_combo.connect('changed',lambda *_: self._sync_draft())
        activity = box(True,12)
        self.transfer_store = Gtk.ListStore(str,str)
        self.transfer_combo = Gtk.ComboBox.new_with_model(self.transfer_store)
        self.transfer_combo.connect('changed',self._transfer_selected)
        self.transfer_status = caption('', 'section', 27)
        self.progress = Gtk.ProgressBar(show_text=True)
        self.cancel_button = conditional(button('Cancel transfer',self._cancel,kind='tint'))
        self.done_button = conditional(button('Done',lambda *_: self.center.set_visible_child_name('home'),kind='primary'))
        self.open_received = conditional(button('Open folder', self._open_received, kind='tint'))
        for item in (self.transfer_status,self.progress,self.cancel_button,self.open_received,self.done_button):
            activity.pack_start(item,False,False,0)
        self.center.add_named(activity,'transfer')
        self.footer = box(spacing=12)
        self.footer.set_halign(Gtk.Align.CENTER)
        self.choose_button = button('Select files',self._choose_files,'folder','primary')
        self.text_button = button('Text or link',self._edit_text,'type','tint')
        self.browse_button = button('Find devices',self._browse,'refresh')
        for item in (self.choose_button,self.text_button,self.browse_button):
            self.footer.pack_start(item,False,False,0)
        outer.pack_start(self.footer,False,False,0)
        outer.pack_start(self.notice,False,False,0)
        self.editor, content = popup(self.text_button)
        content.pack_start(caption('Text or link','section'),False,False,0)
        self.text_entry = Gtk.TextView(wrap_mode=Gtk.WrapMode.WORD_CHAR)
        self.text_entry.set_border_width(8)
        scroll = Gtk.ScrolledWindow(min_content_height=110,min_content_width=300)
        scroll.add(self.text_entry)
        content.pack_start(scroll,True,True,0)
        content.pack_start(button('Done',lambda *_: self.editor.popdown()),False,False,0)
        self.text_entry.get_buffer().connect('changed',lambda *_: self._sync_draft())
        self.drag_dest_set(Gtk.DestDefaults.ALL,[],Gdk.DragAction.COPY)
        self.drag_dest_add_uri_targets()
        self.connect('drag-data-received',self._drop)

    def _open_received(self, *_):
        if self._closed or not hasattr(self.backend, 'received_folder_uri'):
            return
        try:
            uri = self.backend.received_folder_uri()
            if Gtk.show_uri_on_window(self, uri, Gtk.get_current_event_time()):
                return
        except (GLib.Error, OSError, ValueError):
            pass
        self.notice.set_text('Could not open the received files folder. Check folder permissions and your file manager.')

    def _offline(self):
        return isinstance(self.backend,UnavailableBackend)

    def _toggle_receive(self,*_):
        if self._offline():
            reveal(self.settings)
        elif not self._visibility_unknown:
            self.visible_switch.set_active(not self.visible_switch.get_active())

    def _sync_visibility(self):
        state = ('Visibility unknown' if self._visibility_unknown else
                 'Cancel start' if self._visibility_pending is True else
                 'Stopping…' if self._visibility_pending is False else
                 'Visible to everyone' if self._visible else 'Hidden')
        self.visibility_button.set_label(state)
        self.visibility_button.set_sensitive(not self._visibility_unknown and self._visibility_pending is not False)
        ctx = self.visibility_button.get_style_context()
        (ctx.add_class if self._visible else ctx.remove_class)('online')
        self._sync_draft()

    def _browse(self,*_):
        if self._offline():
            reveal(self.settings)
        elif self._call(self.backend.browse):
            self.notice.set_text('Looking for nearby devices…')

    def _next_devices(self,*_):
        self.page = (self.page+1) % max(1,(len(self.device_store)+3)//4)
        self._draw_devices()

    def _draw_devices(self):
        for peer in self.peers: peer.destroy()
        self.peers.clear()
        start = self.page * 4
        for index in range(start,min(start+4,len(self.device_store))):
            ident,name = self.device_store[index][:]
            peer = style(Gtk.Button(),'peer')
            body = box(True,4)
            icon = style(image('phone'),'disc')
            icon.set_halign(Gtk.Align.CENTER)
            body.pack_start(icon,False,False,0)
            title = Gtk.Label(label=name, max_width_chars=14,ellipsize=Pango.EllipsizeMode.END)
            body.pack_start(title,False,False,0)
            peer.set_tooltip_text(name)
            peer.get_accessible().set_name(name)
            peer.add(body)
            peer.connect('clicked',self._select_peer,index,ident)
            self.slots[index-start].pack_start(peer,False,False,0)
            peer.show_all()
            self.peers.append(peer)
        self.next_devices.set_visible(len(self.device_store)>4)
        self.browse_button.set_label('Refresh' if len(self.device_store) else 'Find devices')
        self._sync_draft()

    def _select_peer(self,peer,index,ident):
        if peer in self.peers and index<len(self.device_store) and self.device_store[index][0]==ident:
            self.device_combo.set_active(index)
            if not self._busy: self.center.set_visible_child_name('home')

    def _sync_draft(self):
        if not hasattr(self,'text_entry'): return
        count = self.text_entry.get_buffer().get_char_count()
        selected = self.device_combo.get_active()
        target = self.device_store[selected][1] if 0<=selected<len(self.device_store) else None
        for i,peer in enumerate(self.peers):
            ctx=peer.get_style_context()
            (ctx.add_class if i+self.page*4==selected else ctx.remove_class)('chosen')
        draft = bool(count or self.files)
        title = ('1 file selected' if len(self.files)==1 else f'{len(self.files)} files selected') if self.files else (
            'Text or link ready' if count else 'Ready to receive' if self._visible and not self._visibility_unknown and self._visibility_pending is None else 'Drop files anywhere')
        self.headline.set_text(title)
        text = ('To '+target if target else 'Choose a nearby device' if self.peers else 'Find a device to send to') if draft else (
            'Share with '+target if target else 'Check the codes before accepting' if title=='Ready to receive' else 'or choose what to share below')
        shown = text[:34]+('…' if len(text)>34 else '')
        if self.files:
            from .window import safe_text
            first = safe_text(Path(self.files[0]).name)
            shown = (first[:30]+'…' if len(first)>30 else first) + '\n' + shown
            text = '\n'.join(safe_text(Path(path).name) for path in self.files[:5]) + '\n' + text
        self.files_label.set_text(shown)
        self.files_label.set_tooltip_text(text)
        self.clear_button.set_visible(draft)
        self.send_button.set_visible(target is not None and draft)
        self.text_button.set_sensitive(not self.files)
        self.choose_button.set_sensitive(not count)

    def _edit_text(self,*_):
        if not self.files:
            self.center.set_visible_child_name('home')
            reveal(self.editor)
            self.text_entry.grab_focus()

    def _clear_draft(self,*_):
        self.files=[]
        self.text_entry.get_buffer().set_text('')
        self._sync_draft()

    def stage_files(self,uris):
        if self._closed or self._busy or self.offer_dialog is not None or self.text_entry.get_buffer().get_char_count():
            self.notice.set_text('Finish the current transfer or clear the draft first.')
            return False
        if not uris or len(uris)>100: return False
        paths=[]
        try:
            for uri in uris:
                path,host=GLib.filename_from_uri(uri)
                if host or not Path(path).is_absolute(): return False
                paths.append(path)
        except (ValueError,TypeError,GLib.Error,UnicodeError):
            return False
        self.files=paths
        self.center.set_visible_child_name('home')
        self._sync_draft()
        return True

    def _drop(self,widget,context,x,y,data,info,stamp):
        if not self.stage_files(data.get_uris()):
            self.notice.set_text('Drop local files only, with no active transfer or text draft.')