"""Run with PYTHONPATH=src /usr/bin/python3 -m qsdesktop [--demo]."""
import argparse
from pathlib import Path
import stat


def _stage_selection(window, selection):
    try:
        paths = [Path(name) for name in selection]
        if len(paths) <= 32 and all(p.is_absolute() and stat.S_ISREG(p.lstat().st_mode) for p in paths):
            if window.stage_files([p.as_uri() for p in paths]):
                return
    except (ValueError, OSError, UnicodeError):
        pass
    window.notice.set_text('Select up to 32 regular local files. Folders and shortcuts are not supported.')


def main(*, desktop=False):
    parser = argparse.ArgumentParser(description='Quick Share desktop shell')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--demo', action='store_true', help='use a simulated backend, never real networking')
    mode.add_argument('--experimental-real', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--background', action='store_true', help='start in the system tray')
    parser.add_argument('--interface', help='use a specific network interface instead of automatic selection')
    parser.add_argument('files', nargs='*', help='absolute local file paths to stage without sending')
    args = parser.parse_args()
    import gi
    gi.require_version('Gtk', '3.0')
    from gi.repository import Gtk
    from .window import ShareWindow
    if args.demo:
        from .demo import DemoBackend
        backend = DemoBackend()
    else:
        from .backend import QuickShareBackend
        backend = QuickShareBackend(interface=args.interface)
    if desktop and not args.demo:
        from gi.repository import GLib, Gio
        from .preferences import Preferences
        # All normal launches, including Dolphin, share one tray and listener.
        app = Gio.Application(application_id='org.quickshare.LinuxDesktop',
                              flags=Gio.ApplicationFlags.HANDLES_OPEN)
        app.register(None)
        if app.get_is_remote():
            if args.files:
                app.open([Gio.File.new_for_path(name) for name in args.files], '')
            elif not args.background:
                app.activate()
            app.get_dbus_connection().flush_sync(None)
            return
        from .notifications import Notifications
        window = ShareWindow(backend, preferences=Preferences())
        window.notifications = Notifications()
        def opened(_app, files, count, hint):
            window._show()
            paths = [item.get_path() for item in files]
            if not all(paths) or window.files or window._busy or window.offer_dialog is not None:
                window.notice.set_text('Finish or clear your selection before opening other files.')
                return
            _stage_selection(window, paths)
        app.connect('open', opened)
        app.connect('activate', lambda *_: window._show())
        if args.background and not args.files:
            GLib.timeout_add(3000, window._check_tray)
        else:
            window.show_all()
        window.restore_visibility()
    else:
        window = ShareWindow(backend)
        window.show_all()
    if args.files:
        _stage_selection(window, args.files)
    if args.demo:
        window.set_title('Quick Share — SIMULATION (no transfers)')
        window.notice.set_text('SIMULATION ONLY · no data will be sent or received')
    Gtk.main()


if __name__ == '__main__':
    main(desktop=True)