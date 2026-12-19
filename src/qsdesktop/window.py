"""GTK3 presentation. All backend notifications are marshalled via GLib."""
from collections import deque
import math
import socket
import threading
import unicodedata

import gi
gi.require_version('Gtk', '3.0')
from gi.repository import Gtk, GLib, Gdk

from .interface import Devices, Visibility, VisibilityFailed, Transfer, Offer, OfferRevoked, Error, UnavailableBackend


from .canvas import CSS, Canvas, style


def safe_text(text):
    """Bound untrusted text and make invisible control characters visible."""
    value = str(text)
    cleaned = ''.join('�' if unicodedata.category(c).startswith('C') else c for c in value[:300])
    return cleaned + ('…' if len(value) > 300 else '')


def label(text, style=None):
    result = Gtk.Label(label=text, xalign=0)
    result.set_line_wrap(True)
    result.set_selectable(False)
    result.set_max_width_chars(46)
    result.set_line_wrap_mode(2)
    if style:
        result.get_style_context().add_class(style)
    return result


class ShareWindow(Gtk.Window, Canvas):
    def __init__(self, backend=None, tray=True, preferences=None):
        super().__init__(title='Quick Share')
        self.backend = backend if backend is not None else UnavailableBackend()
        self.set_default_size(860, 570)
        self.set_border_width(20)
        self._closed = False
        self._visible = False
        self._visibility_unknown = False
        self._visibility_pending = None
        self._switch_updating = False
        self.notifications = None
        self._notified_offers = {}
        self._offers = deque()
        self._revoked_offers = {}
        self.offer_dialog = None
        self._current_offer = None
        self._transfers = {}
        self._current_transfer = None
        self.files = []
        self.preferences = preferences
        self._persistent = False
        self._saving_failed = False
        self.tray = None
        self._tray_visibility_item = None
        provider = Gtk.CssProvider()
        provider.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=15)
        self.add(outer)
        self.build_canvas(outer)
        if isinstance(self.backend, UnavailableBackend):
            self.lan_row = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            self.lan_row.pack_start(label('Network interface'), False, False, 0)
            self.lan_interface = Gtk.ComboBoxText()
            try:
                for _, name in socket.if_nameindex():
                    if name != 'lo':
                        self.lan_interface.append_text(name)
            except OSError:
                self.notice.set_text('Cannot list interfaces. Check your connection and restart.')
            self.lan_button = Gtk.Button(label='Use this network')
            self.lan_button.set_sensitive(False)
            self.lan_interface.connect('changed', lambda box: self.lan_button.set_sensitive(box.get_active() >= 0))
            self.lan_button.connect('clicked', self._enable_lan)
            self.lan_row.pack_start(self.lan_interface, True, True, 0)
            self.lan_row.pack_start(self.lan_button, False, False, 0)
            self.settings_box.pack_start(self.lan_row, False, False, 0)
        else:
            interface = getattr(self.backend, '_interface', None)
            network = safe_text(interface) if interface else 'Automatic · Wi-Fi or Ethernet'
            self.connection_info.set_text(network + '\nTurning off visibility stops active transfers.')
        self.connect('delete-event', self._delete)
        self.backend.subscribe(self._enqueue_event)
        self.name_dialog = None
        if preferences is not None:
            self.device_name = preferences.device_name
            self.backend.rename_device(self.device_name)
            self.name_label = Gtk.Label(label=self.device_name)
            self.name_label.set_max_width_chars(28)
            self.name_label.set_line_wrap(True)
            self.name_label.set_line_wrap_mode(2)
            self.settings_box.pack_start(self.name_label, False, False, 0)
            self.rename_button = Gtk.Button(label='Rename device…')
            self.rename_button.connect('clicked', self._rename)
            self.settings_box.pack_start(self.rename_button, False, False, 0)
        self.direct_panel = None
        self.ble_panel = None
        self._attach_radio_controls()
        if tray:
            self._setup_tray()

    def _attach_radio_controls(self):
        if not getattr(self.backend, 'supports_radio_controls', False) is True:
            return
        from .radio_ui import BlePanel
        self.ble_panel = BlePanel()
        self.settings_box.pack_start(self.ble_panel, False, False, 0)
        self.ble_panel.show_all()
        from .direct_panel import DirectPanel
        self.direct_panel = DirectPanel()
        self.settings_box.pack_start(self.direct_panel, False, False, 0)
        self.direct_panel.show_all()
        self.settings.connect('closed', lambda *_: self.direct_panel.cancel())
        for panel, other in ((self.direct_panel, self.ble_panel), (self.ble_panel, self.direct_panel)):
            panel.connect('notify::expanded', lambda p, _, sibling=other:
                          sibling.set_expanded(False) if p.get_expanded() else None)

    def _enable_lan(self, *_):
        name = self.lan_interface.get_active_text()
        if self._closed or not name or not isinstance(self.backend, UnavailableBackend):
            return
        try:
            from .backend import QuickShareBackend
            backend = QuickShareBackend(interface=name)
            backend.subscribe(self._enqueue_event)
        except Exception:
            self.notice.set_text('Cannot start LAN sharing. Check the app dependencies and restart.')
            return
        self.backend = backend
        self.folder_button.set_sensitive(hasattr(backend, 'received_folder_uri'))
        self.settings.popdown()
        self.connection_info.set_text('Sharing on ' + safe_text(name) + ' · Restart to change networks.')
        self.lan_row.destroy()
        self._attach_radio_controls()
        self.set_title('Quick Share · ' + safe_text(name))
        self.notice.set_text('Not visible · Find devices to send, or turn on visibility to receive.')

    def _call(self, func, *args):
        try:
            func(*args)
            return True
        except Exception as exc:
            self.notice.set_text('Backend error: ' + safe_text(exc))
            return False

    def _visibility_changed(self, switch, _pspec):
        if self._switch_updating or self._closed:
            return
        desired = switch.get_active()
        if self.preferences is not None:
            self._persistent = False
            self._save_visibility(False)
        if not desired and self.ble_panel is not None:
            self.ble_panel.cancel()
            self.direct_panel.cancel()
        self._visibility_pending = desired
        if self._call(self.backend.set_visible, desired):
            self.notice.set_text('Starting visibility · not yet confirmed' if desired else 'Stopping visibility · waiting for confirmation')
        else:
            self._visibility_pending = None
            self._set_switch(self._visible)
        self._sync_tray_visibility()

    def _set_switch(self, value):
        self._switch_updating = True
        try:
            self.visible_switch.set_active(value)
        finally:
            self._switch_updating = False
        self._sync_tray_visibility()

    def _choose_files(self, *_):
        dialog = Gtk.FileChooserDialog(title='Choose files', transient_for=self, action=Gtk.FileChooserAction.OPEN)
        dialog.add_buttons('Cancel', Gtk.ResponseType.CANCEL, 'Choose', Gtk.ResponseType.ACCEPT)
        dialog.set_select_multiple(True)
        if dialog.run() == Gtk.ResponseType.ACCEPT:
            self.files = dialog.get_filenames()
            self.center.set_visible_child_name('home')
            self._sync_draft()
        dialog.destroy()

    def _clear_files(self, *_):
        self.files = []
        self._sync_draft()

    def _send(self, *_):
        selected = self.device_combo.get_active_iter()
        buf = self.text_entry.get_buffer()
        text = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), True)
        if selected is None:
            self.notice.set_text('Choose a device before sending.')
        elif self.files and text:
            self.notice.set_text('Send files and text in separate transfers. Clear one selection first.')
        elif not self.files and not text.strip():
            self.notice.set_text('Choose files or enter text to send.')
        elif self._call(getattr(self.backend, 'send_selected', self.backend.send),
                        self.device_store[selected][0], tuple(self.files), text):
            self.notice.set_text('Send requested · waiting for backend')

    def _cancel(self, *_):
        if self._current_transfer is not None:
            self._call(self.backend.cancel, self._current_transfer)

    def _enqueue_event(self, event):
        # Called from arbitrary backend threads; never touch GTK here.
        GLib.idle_add(self._handle_event, event)

    def _handle_event(self, event):
        if self._closed:
            if isinstance(event, Offer):
                try: event.decide(False)
                except Exception: pass
            return False
        if self.ble_panel is not None and (
                isinstance(event, (VisibilityFailed, Offer, Error)) or
                isinstance(event, Visibility) and not event.visible or
                isinstance(event, Transfer) and event.status in ('pending', 'active')):
            self.ble_panel.cancel()
            self.direct_panel.cancel()
        if isinstance(event, Devices):
            selected = self.device_combo.get_active_iter()
            previous = self.device_store[selected][0] if selected is not None else None
            self.device_store.clear()
            for index, device in enumerate(event.items):
                self.device_store.append((device.id, safe_text(device.name)))
                if device.id == previous: self.device_combo.set_active(index)
            self.page = 0
            self._draw_devices()
            self.notice.set_text('Choose a device to share with' if event.items else 'No devices found. Open Quick Share on your phone and choose Receive.')
        elif isinstance(event, Visibility):
            self._visible = event.visible
            self._visibility_unknown = False
            if self._visibility_pending is not None and self._visibility_pending != event.visible:
                self._set_switch(self._visibility_pending)
                self.notice.set_text('Starting visibility · not yet confirmed' if self._visibility_pending else 'Stopping visibility · still visible')
            else:
                self._visibility_pending = None
                self._set_switch(event.visible)
                if event.visible and self._persistent:
                    self._save_visibility(True)
                self.notice.set_text(('Always visible on LAN' if self._persistent else 'Visible for 10 minutes')
                                     if event.visible else 'Not visible to nearby devices')
                if self._saving_failed:
                    self._show()
                    self.notice.set_text('Could not save visibility. Check settings before restarting.')
        elif isinstance(event, VisibilityFailed):
            if self._persistent:
                self._show()
            if event.visible is None:
                self._visibility_unknown = True
                self._sync_tray_visibility()
                self.notice.set_text('Visibility status unknown · ' + safe_text(event.message))
            else:
                self._visibility_unknown = False
                self._visible = event.visible
                self._visibility_pending = None
                self._set_switch(event.visible)
                self.notice.set_text('Visibility error · ' + safe_text(event.message))
        elif isinstance(event, Transfer):
            is_new = event.id not in self._transfers
            if (self.notifications is not None and event.incoming and event.status == 'complete'
                    and (is_new or self._transfers[event.id].status != 'complete')):
                self._notify_received(event)
            self._transfers[event.id] = event
            if is_new:
                self.transfer_store.append((event.id, safe_text(event.peer)))
                self.transfer_combo.set_active(len(self.transfer_store) - 1)
            if self._current_transfer == event.id:
                self._render_transfer(event)
        elif isinstance(event, Offer):
            if event.offer_id and event.offer_id in self._revoked_offers:
                self._call(event.decide, False)
            elif not isinstance(event.pin, str) or not (1 <= len(event.pin) <= 32) or not event.pin.isascii() or not event.pin.isdigit():
                self.notice.set_text('Transfer rejected: invalid verification PIN')
                self._call(event.decide, False)
            else:
                if event.incoming and self.notifications is not None:
                    self._notify_request(event)
                else:
                    self._offers.append(event)
                    self._next_offer()
        elif isinstance(event, OfferRevoked):
            if not event.offer_id:
                return False
            self._revoked_offers[event.offer_id] = None
            pending = self._notified_offers.get(event.offer_id)
            if pending is not None:
                self.notifications.withdraw(pending)
            if len(self._revoked_offers) > 512:
                del self._revoked_offers[next(iter(self._revoked_offers))]
            kept = deque()
            while self._offers:
                offer = self._offers.popleft()
                if offer.offer_id == event.offer_id:
                    self._call(offer.decide, False)
                else:
                    kept.append(offer)
            self._offers = kept
            if self._current_offer is not None and self._current_offer.offer_id == event.offer_id and self.offer_dialog is not None:
                self.offer_dialog.response(Gtk.ResponseType.REJECT)
        elif isinstance(event, Error):
            self.notice.set_text('Backend error: ' + safe_text(event.message))
        self._sync_visibility()
        return False

    def _transfer_selected(self, combo):
        row = combo.get_active_iter()
        self._current_transfer = self.transfer_store[row][0] if row is not None else None
        if self._current_transfer in self._transfers:
            self._render_transfer(self._transfers[self._current_transfer])

    def _render_transfer(self, transfer):
        status, detail = transfer.status, transfer.detail
        if transfer.delivery_unverified:
            status = 'Delivery unverified'
            detail = 'Transmission finished without a receipt. Check the other device before sending again.'
        self.transfer_status.set_text(f'{safe_text(transfer.peer)} · {safe_text(status)}' + (f' · {safe_text(detail)}' if detail else ''))
        fraction = transfer.progress if math.isfinite(transfer.progress) else 0
        self.progress.set_fraction(max(0, min(1, fraction)))
        self.progress.set_text(f'{round(max(0, min(1, fraction)) * 100)}%')
        self._busy = transfer.status in ('pending', 'active')
        self.center.set_visible_child_name('transfer')
        self.cancel_button.set_sensitive(self._busy)
        self.cancel_button.set_visible(self._busy)
        self.done_button.set_visible(not self._busy)
        self.open_received.set_visible(transfer.incoming and transfer.status == 'complete'
                                       and self.folder_button.get_sensitive())
        self.footer.set_sensitive(not self._busy)
        for slot in self.slots:
            slot.set_sensitive(not self._busy)

    def _notify_request(self, event):
        if not event.offer_id or event.offer_id in self._notified_offers:
            self._call(event.decide, False)
            return

        def answer(yes):
            if self._notified_offers.pop(event.offer_id, None) is None:
                return
            accepted = yes and not self._closed and event.offer_id not in self._revoked_offers
            self._call(event.decide, accepted)

        ident = self.notifications.post('Compare code ' + event.pin,
            safe_text(event.peer) + '\n' + safe_text(event.summary),
            [('Accept', lambda: answer(True)), ('Decline', lambda: answer(False))],
            dismissed=lambda: answer(False))
        if ident is None:
            self._call(event.decide, False)
            self.notice.set_text('Request declined: desktop notification actions unavailable.')
        else:
            self._notified_offers[event.offer_id] = ident

    def _notify_received(self, event):
        from .notifications import openable
        files = event.saved
        actions = []
        if len(files) == 1:
            try:
                if openable(files[0], self.backend.received_folder_uri()):
                    actions.append(('Open file', lambda: self._open_saved(files[0])))
            except (OSError, ValueError):
                pass
        actions.append(('Open folder', self._open_received))
        summary = '1 item saved to your received files folder' if len(files) == 1 else (
            f'{len(files)} items saved' if files else 'Saved to your received files folder')
        self.notifications.post('Received successfully', summary, actions)

    def _open_saved(self, target):
        from .notifications import openable
        if self._closed:
            return
        try:
            if openable(target, self.backend.received_folder_uri()):
                if Gtk.show_uri_on_window(self, target[0].as_uri(), Gtk.get_current_event_time()):
                    return
        except (GLib.Error, OSError, ValueError):
            pass
        self.notifications.post('Could not open file', 'Check the file in your received folder.',
                                [('Open folder', self._open_received)])

    def _next_offer(self):
        if self.offer_dialog is not None or not self._offers or self._closed:
            return
        if self.name_dialog is not None:
            self.name_dialog.response(Gtk.ResponseType.CANCEL)
        event = self._offers.popleft()
        self._current_offer = event
        self._show()
        dialog = Gtk.Dialog(title='Confirm transfer', transient_for=self, modal=True)
        style(dialog, 'qs')
        dialog.set_default_size(420, -1)
        dialog.add_button('Decline', Gtk.ResponseType.REJECT)
        style(dialog.add_button('Accept' if event.incoming else 'PINs match', Gtk.ResponseType.ACCEPT), 'primary')
        dialog.set_default_response(Gtk.ResponseType.REJECT)
        box = dialog.get_content_area()
        box.set_border_width(18)
        box.set_spacing(12)
        box.pack_start(label(('Incoming from ' if event.incoming else 'Sending to ') + safe_text(event.peer), 'section'), False, False, 0)
        box.pack_start(label(safe_text(event.summary)), False, False, 0)
        box.pack_start(label('Compare this PIN on both devices before accepting:'), False, False, 0)
        pin = label(safe_text(event.pin), 'pin')
        pin.set_xalign(.5)
        box.pack_start(pin, False, False, 0)
        dialog.connect('response', self._offer_response)
        self.offer_dialog = dialog
        dialog.show_all()

    def _offer_response(self, dialog, response):
        offer = self._current_offer
        self.offer_dialog = None
        self._current_offer = None
        dialog.destroy()
        self._call(offer.decide, response == Gtk.ResponseType.ACCEPT)
        self._next_offer()

    def _rename(self, *_):
        if self._closed or self.offer_dialog is not None:
            return
        if self.name_dialog is not None:
            self.name_dialog.present()
            return
        self.settings.popdown()
        dialog = self.name_dialog = Gtk.Dialog(title='Rename device', modal=True,
            transient_for=self if self.get_visible() else None, destroy_with_parent=True)
        style(dialog, 'qs')
        dialog.add_button('Cancel', Gtk.ResponseType.CANCEL)
        style(dialog.add_button('Save', Gtk.ResponseType.OK), 'primary')
        dialog.set_default_response(Gtk.ResponseType.OK)
        area = dialog.get_content_area()
        area.set_border_width(20)
        area.set_spacing(12)
        area.pack_start(label('Name shown to nearby devices', 'section'), False, False, 0)
        self.name_entry = Gtk.Entry(text=self.device_name, activates_default=True)
        self.name_entry.set_width_chars(35)
        area.pack_start(self.name_entry, False, False, 0)
        self.name_hint = label('Up to 32 UTF-8 bytes. Only changes Quick Share.')
        area.pack_start(self.name_hint, False, False, 0)
        dialog.connect('response', self._rename_response)
        dialog.show_all()
        dialog.present()
        self.name_entry.grab_focus()
        self.name_entry.select_region(0, -1)

    def _rename_response(self, dialog, response):
        if response == Gtk.ResponseType.OK and not self._closed:
            from .preferences import checked_name
            if self._visibility_unknown or self._visibility_pending is not None:
                self.name_hint.set_text('Wait for visibility to settle before renaming.')
                return
            try:
                name = checked_name(self.name_entry.get_text())
                refreshing = self.backend.rename_device(name, self.preferences.save_name)
            except ValueError as exc:
                self.name_hint.set_text(str(exc))
                return
            except (OSError, RuntimeError):
                self.name_hint.set_text('Could not save this name. Check settings and try again.')
                return
            self.device_name = name
            self.name_label.set_text(name)
            if refreshing:
                self._visible = False
                self._visibility_pending = True
                self._sync_tray_visibility()
                self.notice.set_text('Updating the name shown to nearby devices…')
        self.name_dialog = None
        dialog.destroy()

    def _save_visibility(self, enabled):
        try:
            self.preferences.set_always(enabled)
            self._saving_failed = False
        except OSError:
            self._saving_failed = True

    def restore_visibility(self):
        if self.preferences is not None and self.preferences.always:
            self._always_visible()

    def _always_visible(self, *_):
        if self._closed or self._visibility_unknown or self._visibility_pending is not None:
            return
        self._persistent = True
        if not self._call(lambda: self.backend.set_visible(True, persistent=True)):
            self._persistent = False
            self._show()
            return
        if self._visible:
            self._save_visibility(True)
            self.notice.set_text('Always visible on LAN' if not self._saving_failed else 'Visibility not saved.')
        else:
            self._visibility_pending = True
            self._set_switch(True)
        self._sync_tray_visibility()

    def _toggle_login(self, item):
        if self._closed or self._login_sync:
            return
        try:
            self.preferences.set_autostart(item.get_active())
        except OSError:
            self._login_sync = True
            item.set_active(self.preferences.autostart)
            self._login_sync = False
            self._show()
            self.notice.set_text('Could not update Start at login. Check desktop settings.')

    def _sync_tray_visibility(self):
        self._sync_visibility()
        if self._tray_visibility_item is not None:
            if self._visibility_unknown:
                text = 'Visibility unknown — open app'
            elif self._visibility_pending is False:
                text = 'Stopping visibility…'
            elif self._visibility_pending is True and not self._visible:
                text = 'Cancel becoming visible'
            else:
                text = 'Stop being visible' if self._visible else 'Make visible'
            if self.preferences is not None:
                if self._visibility_pending is None and not self._visibility_unknown:
                    text = 'Hide from nearby devices' if self._visible else 'Visible for 10 minutes'
                state = ('Visibility unknown' if self._visibility_unknown else
                         'Starting…' if self._visibility_pending is True else
                         'Stopping…' if self._visibility_pending is False else
                         'Always visible on LAN' if self._visible and self._persistent else
                         'Visible · temporary' if self._visible else 'Hidden')
                self.tray_state.set_label('Quick Share · ' + state)
                self.always_item.set_sensitive(not self._visibility_unknown and self._visibility_pending is None
                                               and not (self._visible and self._persistent))
                self.forget_item.set_visible(self.preferences.always and not self._visible and self._visibility_pending is None)
            self._tray_visibility_item.set_label(text)
            self._tray_visibility_item.set_sensitive(not self._visibility_unknown and self._visibility_pending is not False)

    def _build_tray_menu(self):
        menu = self.tray_menu = Gtk.Menu()
        if self.preferences is not None:
            self.tray_state = Gtk.MenuItem(label='Quick Share · Hidden')
            self.tray_state.set_sensitive(False)
            menu.append(self.tray_state)
        open_item = Gtk.MenuItem(label='Open Quick Share')
        open_item.connect('activate', lambda *_: self._show())
        menu.append(open_item)
        if self.preferences is not None:
            self.rename_item = Gtk.MenuItem(label='Rename device…')
            self.rename_item.connect('activate', self._rename)
            menu.append(self.rename_item)
        self._tray_visibility_item = Gtk.MenuItem(label='Make visible')
        self._tray_visibility_item.connect(
            'activate', lambda *_: self.visible_switch.set_active(not self.visible_switch.get_active())
        )
        menu.append(self._tray_visibility_item)
        if self.preferences is not None:
            self.always_item = Gtk.MenuItem(label='Always visible on LAN')
            self.always_item.connect('activate', self._always_visible)
            menu.append(self.always_item)
            self.forget_item = Gtk.MenuItem(label='Forget saved visibility')
            self.forget_item.connect('activate', self._forget_visibility)
            self.forget_item.set_no_show_all(True)
            menu.append(self.forget_item)
            menu.append(Gtk.SeparatorMenuItem())
            self._login_sync = False
            self.login_item = Gtk.CheckMenuItem(label='Start at login')
            self.login_item.set_active(self.preferences.autostart)
            self.login_item.connect('toggled', self._toggle_login)
            menu.append(self.login_item)
        quit_item = Gtk.MenuItem(label='Quit')
        quit_item.connect('activate', lambda *_: self.shutdown())
        menu.append(quit_item)
        self._sync_tray_visibility()
        menu.show_all()
        return menu

    def _forget_visibility(self, *_):
        self._save_visibility(False)
        self._persistent = False
        self._sync_tray_visibility()

    def _tray_connected(self):
        if isinstance(self.tray, Gtk.StatusIcon):
            return self.tray.is_embedded()
        return bool(hasattr(self.tray, 'get_property') and self.tray.get_property('connected'))

    def _check_tray(self):
        if not self._closed and not self.get_visible() and not self._tray_connected():
            self._show()
        return False

    def _setup_tray(self):
        # Ayatana is optional. Legacy StatusIcon is a fallback on desktops that support it.
        try:
            gi.require_version('AyatanaAppIndicator3', '0.1')
            from gi.repository import AyatanaAppIndicator3 as Indicator
            indicator = Indicator.Indicator.new('qsdesktop', 'quickshare-linux', Indicator.IndicatorCategory.APPLICATION_STATUS)
            menu = self._build_tray_menu()
            indicator.set_title('Quick Share')
            indicator.set_menu(menu)
            indicator.connect('connection-changed', lambda _, connected:
                              None if connected else GLib.timeout_add(1500, self._check_tray))
            indicator.set_status(Indicator.IndicatorStatus.ACTIVE)
            self.tray = indicator
        except (ValueError, ImportError):
            # Only hide if a host actually embeds the fallback icon.
            icon = Gtk.StatusIcon.new_from_icon_name('quickshare-linux')
            icon.set_tooltip_text('Quick Share')
            icon.connect('activate', lambda *_: self._show())
            menu = self._build_tray_menu()
            icon.connect('popup-menu', lambda status, button, time: menu.popup(None, None, Gtk.StatusIcon.position_menu, status, button, time))
            self.tray = icon

    def _show(self):
        if self._closed and not getattr(self, '_shutdown_uncertain', False):
            return
        self.show_all()
        self.present()

    def _delete(self, *_):
        if (not self._closed and self.preferences is not None and self._tray_connected()
                and not self._visibility_unknown and self.offer_dialog is None):
            if self.ble_panel is not None:
                self.ble_panel.cancel()
                self.direct_panel.cancel()
            self.hide()
            return True
        self.shutdown()
        return True

    def shutdown(self):
        if getattr(self, '_shutdown_uncertain', False):
            self._finish_close()
            return
        if self._closed: return
        self._closed = True
        if self.notifications is not None:
            self.notifications.close()
        if self.name_dialog is not None:
            self.name_dialog.response(Gtk.ResponseType.CANCEL)
        if self.ble_panel is not None:
            self.ble_panel.cancel(closing=True)
            self.direct_panel.cancel(closing=True)
        if self.offer_dialog is not None:
            self.offer_dialog.response(Gtk.ResponseType.REJECT)
        while self._offers:
            offer = self._offers.popleft()
            self._call(offer.decide, False)
        self.notice.set_text('Stopping sharing…')
        self.get_child().set_sensitive(False)
        if self._tray_visibility_item is not None:
            self._tray_visibility_item.set_sensitive(False)
        if isinstance(self.tray, Gtk.StatusIcon): self.tray.set_visible(False)
        close_ok = self._call(self.backend.close)
        wait = getattr(self.backend, 'wait_closed', None)
        if wait is None and self.ble_panel is None:
            self._finish_close(close_ok)
            return

        def check_closed():
            # A missing or failed LAN closer must not skip either radio join.
            checks = [(wait, 10)]
            if self.ble_panel is not None:
                checks.extend(((self.ble_panel.wait_closed, 5),
                               (self.direct_panel.controller.wait_closed, 6)))
            stopped = close_ok
            for join, timeout in checks:
                try:
                    if join is None or join(timeout) is not True:
                        stopped = False
                except Exception:
                    stopped = False
            GLib.idle_add(self._finish_close, stopped)
        threading.Thread(target=check_closed, daemon=True).start()

    def _finish_close(self, stopped=True):
        if not stopped:
            self._shutdown_uncertain = True
            self._show()
            self.notice.set_text('Shutdown not confirmed. Visibility is unknown. Close again to exit.')
            return False
        self.destroy()
        if Gtk.main_level(): Gtk.main_quit()
        return False