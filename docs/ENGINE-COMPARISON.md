# Google Nearby Linux alternatives — evaluation

Decision: retain the GTK build for attended same-LAN use. No migration. Revisit a native Nearby backend when Bluetooth or hotspot operation is a requirement. The two Qt apps are related, not independent implementations: QuixShare credits kidfromjupiter/nearby in `sharing/linux/app/SettingsModal.qml:369`.

## Baseline

Ubuntu 26.04.1 x86-64. Existing GTK implementation exercised small synthetic files, text and links in both directions with the Xiaomi (see INTEROP-STATUS.md). Tests span multiple revisions, not a packaged release sign-off. Android delivery evidence is distinct from a protocol receipt.

## QuixShare

[Source](https://github.com/xntsO/QuixShare/tree/1eeacd0788308b2e56bab2b78adf5a26ef8e1d17), Apache-2.0 source with separate artwork terms in PROVENANCE.md. GitHub public releases, tags and Actions artifacts returned no candidates at inspection. The README describes packaging, not proof a binary is available. No local Bazel/Bazelisk; pkg-config could not resolve Qt6Core, bluez or sdbus-c++. No build attempted. The Qt interface supports multiple files, visibility and destination preferences (`sharing/linux/app/backend.h:135–145`). It constructs file attachments at `backend.cc:565–566`. No text/link send entry point or verification token display was found in the Linux application; the underlying library does have text handling and a transfer token. Source assessment only.

## Nearby Linux

[Source v0.7](https://github.com/kidfromjupiter/nearby/tree/5ead2b3f4c10a8e844d3a57c21e38b496f47d897). GitHub's newest published AppImage was [v0.6](https://github.com/kidfromjupiter/nearby/releases/tag/v0.6), tag commit `6887b0983200c6c8c29e614ea2633d13bf18315d`. Both tags have the same `sharing/linux/app` tree (`1e969aa7c8a69edf63ccaad9a4e536e88f544b99`) but the underlying libraries changed. The v0.7 changelog includes cancellation and incomplete-file cleanup changes and disables Wi-Fi Direct. The README lists LE advertisement cleanup and Bluetooth interference concerns. The Linux UI exposes single-file sending (`backend.h:124–129`, `backend.cc:474–475`). As for QuixShare, the visible transfer model has a confirmation state but no PIN field was found (`backend.cc:343–350`; compare QuixShare `backend.cc:391–398`). This is a UI integration finding, not a claim that the core lacks these capabilities.

The 43,784,696-byte v0.6 AppImage SHA-256 `8c817f5ecca143020b7b152f4b2b8612996ef7f2314490ae9807201b33946c5b` matched the publisher checksum and API digest. Extraction and Qt offscreen startup used isolated bubblewrap namespaces, no host buses, home, devices or external networking. Without D-Bus it aborted with sdbus::Error. A private bus run timed out during notification activation; with service activation isolated it aborted with std::bad_cast. This does not establish failure on a normal desktop. No host Bluetooth, LAN or Android test was performed with either alternative.

## Reconsideration criteria

Require an inspectable build, per-offer verification UI, reliable visibility shutdown, equivalent text and URL handling, and the same six attended transfers before switching. Both native cores may be useful behind an adapter; neither Qt application is a drop-in substitute for the current scope. No software installed and no product code modified by this evaluation.
