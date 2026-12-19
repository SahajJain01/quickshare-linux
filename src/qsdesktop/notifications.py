"""Desktop notification actions, scoped to a daemon owner and a single offer."""
import html
import secrets
import stat
from pathlib import Path


def saved_file(path):
    """Snapshot a locally published result, not a sender-provided path."""
    path = Path(path)
    st = path.lstat()
    return path, st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size


def openable(target, folder):
    path = target[0]
    if path.parent.as_uri() != folder or saved_file(path) != target:
        return False
    mode = path.lstat().st_mode
    return (stat.S_ISREG(mode) and not mode & 0o177 and path.suffix.lower() in {
        '.jpg', '.jpeg', '.png', '.webp', '.heic', '.avif', '.bmp', '.gif', '.tif', '.tiff',
        '.mp4', '.webm', '.mov', '.mkv', '.avi', '.m4v', '.mp3', '.ogg', '.opus', '.wav',
        '.m4a', '.flac', '.pdf', '.txt', '.md', '.csv', '.docx', '.xlsx', '.pptx', '.odt',
        '.ods', '.odp', '.epub', '.zip', '.7z', '.rar', '.tar', '.gz'})


class Notifications:
    def __init__(self, proxy=None):
        from gi.repository import Gio, GLib
        self.gio, self.glib = Gio, GLib
        self.live = {}
        self.proxy = proxy
        if proxy is None:
            try:
                self.proxy = Gio.DBusProxy.new_for_bus_sync(Gio.BusType.SESSION,
                    Gio.DBusProxyFlags.DO_NOT_LOAD_PROPERTIES, None, 'org.freedesktop.Notifications',
                    '/org/freedesktop/Notifications', 'org.freedesktop.Notifications', None)
            except GLib.Error:
                return
        self.proxy.connect('g-signal', self.signal)
        self.proxy.connect('notify::g-name-owner', self._owner_changed)

    def _owner_changed(self, *_):
        for ident in list(self.live):
            self._finish(ident, close=False)

    def post(self, title, body, buttons, dismissed=None):
        owner = self.proxy.get_name_owner() if self.proxy else None
        if not owner:
            return None
        GLib, flags = self.glib, self.gio.DBusCallFlags.NO_AUTO_START
        actions, callbacks = [], {}
        for label, callback in buttons:
            key = secrets.token_hex(16)
            actions.extend([key, label])
            callbacks[key] = callback
        try:
            caps = self.proxy.call_sync('GetCapabilities', None, flags, 700, None).unpack()[0]
            if 'actions' not in caps:
                return None
            hints = {'desktop-entry': GLib.Variant('s', 'quickshare-linux'),
                     'transient': GLib.Variant('b', dismissed is not None)}
            args = GLib.Variant('(susssasa{sv}i)', ('Quick Share', 0, 'quickshare-linux', title,
                html.escape(body, quote=False), actions, hints, 0 if dismissed else 12000))
            ident = self.proxy.call_sync('Notify', args, flags, 1200, None).unpack()[0]
            if not ident or self.proxy.get_name_owner() != owner:
                return None
        except GLib.Error:
            return None
        if ident in self.live:
            self._finish(ident, close=False)
        while len(self.live) >= 24:
            self._finish(next(iter(self.live)))
        self.live[ident] = owner, callbacks, dismissed
        return ident

    def signal(self, proxy, sender, member, args):
        if sender != proxy.get_name_owner() or member not in ('ActionInvoked','NotificationClosed'):
            return
        if args.get_type_string() != ('(us)' if member == 'ActionInvoked' else '(uu)'):
            return
        ident, value = args.unpack()
        entry = self.live.get(ident)
        if not entry or entry[0] != sender:
            return
        if member == 'NotificationClosed':
            self._finish(ident, close=False)
        elif value in entry[1]:
            self._finish(ident, action=entry[1][value])

    def _finish(self, ident, action=None, close=True):
        entry = self.live.pop(ident, None)
        if entry is None:
            return
        if close and entry[0] == self.proxy.get_name_owner():
            try:
                self.proxy.call('CloseNotification', self.glib.Variant('(u)', (ident,)),
                                self.gio.DBusCallFlags.NO_AUTO_START, 1000, None, None, None)
            except self.glib.Error:
                pass
        callback = action or entry[2]
        if callback:
            callback()

    def withdraw(self, ident):
        self._finish(ident)

    def close(self):
        for ident in list(self.live):
            self._finish(ident)
