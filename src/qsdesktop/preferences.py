"""User-level opt-ins. Missing or unrecognised files never enable visibility."""
import os
from pathlib import Path
import tempfile
import unicodedata


def checked_name(text):
    name = unicodedata.normalize('NFC', text.strip())
    if not name or not name.isprintable() or len(name.encode('utf-8')) > 32:
        raise ValueError('Use a printable name of 1–32 UTF-8 bytes.')
    return name


class Preferences:
    def __init__(self, root=None):
        root = Path(root or os.getenv('XDG_CONFIG_HOME') or Path.home()/'.config')
        self.visible_path = root/'quickshare-linux'/'visibility'
        self.login_path = root/'autostart'/'quickshare-linux.desktop'

    @property
    def device_name(self):
        path = self.visible_path.with_name('device-name')
        try:
            if not path.is_symlink() and path.is_file() and path.stat().st_size <= 32:
                return checked_name(path.read_text(encoding='utf-8'))
        except (ValueError, OSError):
            pass
        return 'Quick Share'

    def save_name(self, name):
        self._store(self.visible_path.with_name('device-name'), checked_name(name).encode('utf-8'))

    @property
    def always(self):
        try:
            p = self.visible_path
            return (not p.is_symlink() and p.is_file() and p.stat().st_uid == os.getuid()
                    and p.stat().st_size == 7 and p.read_bytes() == b'always\n')
        except OSError:
            return False

    @staticmethod
    def _store(path, value):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
            try:
                f.write(value)
                f.flush()
                os.fsync(f.fileno())
                os.replace(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)

    def set_always(self, enabled):
        if enabled is True:
            self._store(self.visible_path, b'always\n')
        else:
            self.visible_path.unlink(missing_ok=True)

    @property
    def login_entry(self):
        launcher = Path.home()/'.local/bin/quickshare-linux'
        return ('[Desktop Entry]\nType=Application\nName=Quick Share\nIcon=quickshare-linux\n'
                f'Exec="{launcher}" --background\nTerminal=false\nX-GNOME-Autostart-enabled=true\n').encode()

    @property
    def autostart(self):
        try:
            return self.login_path.is_file() and self.login_path.read_bytes() == self.login_entry
        except OSError:
            return False

    def set_autostart(self, enabled):
        if self.login_path.is_symlink() or (self.login_path.exists() and not self.autostart):
            raise OSError('Existing login entry is managed elsewhere.')
        if enabled is True:
            self._store(self.login_path, self.login_entry)
        else:
            self.login_path.unlink(missing_ok=True)
