# Source preview status

The supported test path is the GTK desktop app on a trusted IPv4 LAN. This preview is not qualified for sensitive, unattended or multi-user operation. See [interoperability evidence](docs/INTEROP-STATUS.md).

## Implemented

- File, text and link sharing with explicit local sending and receiver approval. Each incoming request is tied to a live offer. A notification is not proof of sender identity.
- Tray controls, opt-in persistent visibility, device naming, folder shortcuts, notification actions and optional KDE Purpose integration.
- [Bluetooth LE](docs/BLE.md) and [Wi-Fi Direct](docs/WIFI-DIRECT.md) discovery controls. A brief BlueZ 5.85 test confirmed advertising and scan startup and cleanup, not phone detection. Discovery hints never authorize a transfer.

## Before a stable release

- Repeat the Android send/receive matrix with the final UI and real notification buttons. Test on more hardware, distributions and Wi-Fi configurations. Verify peer receipts before claiming delivery.
- Review cancellation delays, interface changes, advertisement shutdown, filesystem replacement races and staging cleanup. Network pinning may constrain egress without enforcing ingress. A same-user filesystem change after a final check is still possible. If cleanup is uncertain, inspect the receive folder.
- Qualify install and uninstall on clean desktops. The [local bundle](docs/LOCAL-BUNDLE.md) uses native dependencies and is not a general-purpose release package.
- [Classic Bluetooth](docs/BLUETOOTH-STREAM.md) and [temporary hotspots](docs/HOTSPOT.md) are development components, not selectable transfer routes. Bluetooth Classic has socketpair coverage only. Do not infer Android bandwidth upgrades from OS-level discovery or group formation.
