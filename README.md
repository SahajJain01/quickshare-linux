# Quick Share for Linux

**Unofficial source preview · GTK 3 · LAN transfers**

Send files, text and web links between a Linux desktop and Android’s built-in Quick Share. Both devices need to be on the same local network. No Google account, cloud upload or companion Android app is required. This independent project is not affiliated with Google or Samsung.

> **For testing on a trusted network.** Try a non-sensitive file first. Device names are not proof of identity. Compare the code on both screens before accepting. This is not a stable release or a universal Linux binary.

## Run from source

The development environment is Ubuntu 26.04 x86-64, KDE Plasma 6 and system Python 3.14. Other distributions and Python versions are not yet qualified. Use a graphical session with a session bus and a notification service that supports action buttons. On Ubuntu, the relevant packages include `python3-gi`, `gir1.2-gtk-3.0`, `librsvg2-common`, `dbus-daemon` and, for tray support, `gir1.2-ayatanaappindicator3-0.1`. Install [uv](https://docs.astral.sh/uv/) separately if needed.

```sh
git clone https://github.com/SahajJain01/quickshare-linux.git
cd quickshare-linux
uv venv --python /usr/bin/python3 --system-site-packages .venv
uv pip install --python .venv/bin/python -r requirements.txt
bin/quickshare-linux --demo
```

The demo simulates transfers. Close it, then run **`bin/quickshare-linux`** for LAN sharing. The first launch is hidden. Discovery and visibility are separate actions. The app picks an active physical IPv4 interface; use `--interface NAME` to override it. Quit and reopen after changing networks.

## Share

- **Send:** On Android, open Quick Share → Receive. Drop files onto the Linux window or choose **Text or link**. Click **Find devices**, choose the right device and click **Send**. This is your only local confirmation. Check the code on Android before accepting.
- **Receive:** Click **Hidden** to become visible for ten minutes. Select this computer on Android and compare the code in the desktop notification. Choose **Accept** or **Decline**. Without notification actions, requests are declined. Received text and links are saved as text, not opened automatically.
- **Find downloads:** Use the folder icon or **Open folder** after receiving. A single supported file also offers **Open file**. The default folder is `~/.local/share/quickshare/received/` and must be private to your user.
- **Delivery unverified:** Android may receive the data but not acknowledge it to Linux. Check the destination before retrying.
- **Tray:** Closing the window keeps the app running if a tray is connected. **Quit** stops it. **Always visible on LAN** persists across launches, even on a different network. Use **Hide from nearby devices** to clear it. Hiding or expiry may cancel active transfers.

## Optional desktop integration

Keep the checkout in place. The following commands install user-level shortcuts for a **new** installation. Skip them if you already have a launcher. No root privileges are needed. The desktop entry provides the icon and launcher; **Start at login** uses the installed command.

```sh
mkdir -p ~/.local/bin ~/.local/share/applications ~/.local/share/icons/hicolor/scalable/apps
ln -s "$PWD/bin/quickshare-linux" ~/.local/bin/quickshare-linux
install -m644 packaging/quickshare-linux.svg ~/.local/share/icons/hicolor/scalable/apps/
install -m644 packaging/quickshare-linux.desktop ~/.local/share/applications/
```

Ensure `~/.local/bin` is on your desktop session’s PATH. For KDE 6 with Purpose, install the optional Dolphin action below, then reopen Dolphin. Right-click 1–32 regular local files → **Share → Quick Share**. Files are staged, never automatically sent.

```sh
mkdir -p ~/.local/share/kpackage/Purpose
cp -R packaging/purpose/quickshare-linux ~/.local/share/kpackage/Purpose/
```

To uninstall, turn off **Start at login**, choose **Quit**, and remove only the shortcuts and Purpose folder you installed above. Remove the checkout and optionally `~/.config/quickshare-linux/` for saved preferences. Your received files are separate.

## Compatibility and limits

Earlier builds exchanged small synthetic files, text and links in both directions with a Xiaomi 11T Pro on Android 17, using desktop Ethernet and phone Wi-Fi. The latest desktop notification workflow has loopback coverage, not a repeated Android qualification. See [test evidence](docs/INTEROP-STATUS.md) and [known limits](STATUS.md).

Bluetooth signalling and Wi-Fi Direct discovery in Settings are experimental and opt-in. They do **not** switch the transfer away from LAN. Google account recognition, contacts-only visibility and automatic acceptance are not supported. Use the desktop launcher, not the legacy protocol CLI.

## Test and contribute

Run in a graphical session with the virtual environment above. Tests use local fixtures, private buses and loopback sockets. Check for skips if running headless.

```sh
PYTHONPATH=src:tests .venv/bin/python -B -W error::ResourceWarning -W ignore::DeprecationWarning:gi.events -m unittest discover -s tests -q
```

Please include your desktop, distribution, Android version and reproduction steps when reporting a bug. Do not post personal filenames, addresses, PINs, credentials or raw transfer logs.

## License and credits

[Apache-2.0](LICENSE) with third-party components under their respective terms. The protocol engine adapts Aditya Telange’s MIT-licensed [quickshare-cli-py](https://github.com/adityatelange/quickshare-cli-py). Protocol definitions derive from Google Nearby and UKEY2. See [third-party notices](third_party/NOTICE.md).
