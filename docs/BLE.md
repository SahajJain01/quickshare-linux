# Optional BLE Fast Initiation worker

**Experimental, explicit-use only.** `qsdesktop.ble` implements BlueZ Fast
Initiation advertising and presence scanning over Gio D-Bus. Importing the
module does not import Gio, connect to a bus, scan, advertise, or change a radio.
It has no UI wiring, background autostart, LAN discovery, or consent decisions.

## API and event contract

```python
run_ble(mode: str, stop: threading.Event,
        notify: Callable[[str], None], *, timeout: int = 30) -> None
```

Call this blocking function on an explicitly started worker thread, not GTK's
main thread. `notify` runs on that worker and must return promptly; marshal UI
updates separately. The owner must set `stop` and join the worker when its
explicit BLE operation ends. Do not reuse an event whose cancellation belongs
to another operation.

| Mode | Role and effect |
| --- | --- |
| `advertise` | **Sender FastInit.** Broadcasts a V1 **Silent** initiation beacon, asking nearby receiving implementations to make themselves available. This is not a receiver-availability advertisement. |
| `scan` | **Receiver-side presence.** Looks for current V1 Notify or Silent FastInit senders. It does not search for available receivers, connect to a sender, or start LAN discovery/receiving. |

`notify` receives only these literal strings, never addresses, names, paths,
service data, or D-Bus errors:

- `ready`: registration succeeded. Scans require owned discovery and a signal
  barrier, plus monitor activation or a completed compatibility baseline.
- `detected`: at most once per scan. In compatibility mode this is a changed
  service-data hint, not proof of a fresh radio packet. Neither mode establishes identity, trust, reachability,
  an offer, or permission to enable any other activity.
- `stopped`: cleanup completed without an observed error, all local exports and
  subscriptions were released, and the dedicated connection was closed.
  Pre-cancelled calls emit just `stopped` without importing Gio or opening a bus.

Normal stop or expiry of a ready session returns normally after cleanup.
Startup failure, unexpected BlueZ release/owner loss, adapter power loss,
connection failure, callback failure, or unconfirmed cleanup raises
`BLEError("Bluetooth operation failed.")`, without the original exception chain.
A failed operation can still emit `stopped` if its cleanup succeeded; that event
is **not** an operation-success result. Cleanup errors suppress `stopped` even
when disconnect subsequently releases the daemon's sender-owned resources.
Invalid mode or timeout raises `ValueError("Invalid BLE options.")` before bus
access. `timeout` must be an integer in `1..300`; booleans are not accepted.

## Direction and wire format

The direction was checked against the supplied, clean Apache-2.0 source snapshot
of [`kidfromjupiter/nearby`, tag `v0.7`](https://github.com/kidfromjupiter/nearby/tree/v0.7),
commit **`5ead2b3f4c10a8e844d3a57c21e38b496f47d897`**, entirely offline:

- `sharing/nearby_sharing_service_impl.cc:1628–1643,1968–2015` uses
  `StartFastInitiationAdvertising(kSilent)` for a **foreground send surface**.
- `sharing/linux/app/backend.cc:781–829` arms **receiving-side** monitoring with
  `StartScanning` and a sender-presence callback.
- `sharing/linux/nearby_fast_init.cc:44–46` is a local **Notify demo**, not the
  foreground sender's Silent setting. This worker follows the latter.
- `sharing/internal/api/fast_init_ble_beacon.h:46–70` defines V1 as **enum value
  zero**, Notify=0, Silent=1, service UUID `FE2C`, model `FC 12 8E`, and the sizes.
- `sharing/linux/nearby_fast_init_ble_beacon.h:9–43` defines field packing;
  `sharing/linux/nearby_fast_init_manager.cc:99–125,436–464` supplies advertisement
  values and the V1 Notify/Silent presence predicate.

The BlueZ `ServiceData` key is
`0000fe2c-0000-1000-8000-00805f9b34fb`. Its `ay` value is **24 bytes**, excluding
both UUID bytes (BlueZ adds the UUID to service-data AD type `0x16`). It is not
manufacturer data and is not a full Nearby Connections discovery advertisement.

| Service-data offsets | Sender value | Meaning |
| --- | --- | --- |
| 0–2 | `fc 12 8e` | FastInit model ID |
| 3 | `04` | V1=0, Silent=1 shifted by two; UWB/certificate capability bits clear |
| 4 | `2d` | Adjusted transmit-power field, 45, matching the Linux reference |
| 5 | `00` | UWB metadata |
| 6–13 | zero | UWB address |
| 14 | `00` | Salt |
| 15–22 | zero | Secret-ID hash |
| 23 | `80` | Require Bluetooth advertising; not self-only |

`LEAdvertisement1.Type` is `broadcast`, not connectable. There is no local name,
service-UUID list, included TX-power field, identity, certificate, or pairing
agent. The 24-byte payload plus UUID and AD framing fits a legacy advertisement
without a redundant UUID-list/name field. The value 45 is the reference's
uncalibrated placeholder, **not a measurement or a change to hardware TX power**.
The advertisement also supplies BlueZ's finite `Timeout` property as a second
lifetime guard.

## Freshness and ownership

Every call creates its own Gio connection with
`DBusConnection.new_for_address`, a private thread-default GLib context, and
random per-session object paths. It does **not** use shared `Gio.bus_get`.
The default address is the Linux system bus socket, with
`DBUS_SYSTEM_BUS_ADDRESS` honored. The existing `org.bluez` unique owner is
resolved without activation; all subsequent BlueZ calls and incoming callbacks
are bound to that owner. A daemon restart does not silently re-register or
follow a replacement owner.

When BlueZ omits `AdvertisementMonitorManager1`, the compatibility path reads
a post-start snapshot solely to exclude repeats of known FE2C payloads. Only a
later single-service change with valid, different FastInit data can signal a
possible sender. The baseline is cleared on exit. Unchanged or mixed beacons
may be missed; without a monitor this is a property change, not proof of a
fresh RF packet. Never treat it as a recipient or consent. A present manager
without pattern support or a registration failure does not select this path.

Monitored scanning requires `AdvertisementMonitorManager1` with `or_patterns`. The worker
exports an ObjectManager application and `AdvertisementMonitor1`, then registers
it and waits for `Activate`. Its eight AD-type-`0x16` patterns match
`2c fe fc 12 8e` followed by metadata `00..07`: the little-endian UUID, model,
V1 Notify/Silent, and either value of the two capability bits.

A monitored detection requires **both**, on the selected adapter and within 500 ms:

1. a live `DeviceFound` callback for that exact FastInit pattern; and
2. a post-start `Device1.PropertiesChanged` containing a valid 24-byte FE2C
   service-data value, model ID, V1 version and Notify/Silent type.

These can arrive in either order. Neither event alone consults cached peer
properties. In particular, a new `ServiceData` dictionary update can include an
old FE2C entry alongside an unrelated new entry; that alone cannot trigger
presence. `GetManagedObjects` selects a powered adapter and, in compatibility
mode only, supplies a post-start exclusion baseline. A snapshot cannot itself
trigger detection. No `InterfacesAdded`, RSSI/name update,
`Properties.Get`/`GetAll` on a device, or prior session contributes a detection.
Startup events are ignored. DeviceLost and service-data invalidation retire the
corresponding correlation tokens. Tokens expire after 500 ms, are bounded to
64 entries per side, and are cleared on detection/cleanup. Only the fixed presence
event crosses the API boundary.

Scanning sets a **sender-owned** discovery filter (`Transport=le`,
`DuplicateData=true`, no UUID-list restriction) and calls `StartDiscovery` even if another
client is already discovering. It neither borrows their ownership nor stops
it. Cleanup calls `StopDiscovery` only for this connection's attempted start,
unregisters its own monitor/advertisement even after an ambiguous startup
reply, removes every local export/subscription, and closes its connection.
BlueZ's sender-disconnect ownership is the final fallback, not a reason to claim
an unacknowledged cleanup succeeded.

There is no pairing, agent registration, power-on, discoverable/pairable change,
connection to a Bluetooth device, device removal, or settings write. Discovery
may cause BlueZ itself to create/update device-cache objects; the worker does
not delete daemon-owned caches or other clients' resources. BlueZ merges filters
and radio work across clients, so an owned session does not imply exclusive
radio access or unchanged global discovery traffic.

## Bounds and limitations

- The monotonic session deadline includes connection setup and registration.
  Async D-Bus calls/authentication have a two-second cap, shortened to remaining
  session time; a 100 ms cancellation handoff is reserved **inside** that cap.
  Stop is checked by a private-context 10 ms source. Cleanup has a separate
  three-second shared budget, with time reserved for connection close.
  These are application scheduling bounds, not hard-real-time guarantees.
- `notify`, Python imports, and OS scheduling must remain responsive. A blocking
  caller-supplied callback cannot be forcibly interrupted by this thread API.
  Daemon/hardware teardown cannot be proven if D-Bus is unavailable; the worker
  raises rather than asserting successful cleanup. A close/cancellation failure
  is not retried forever.
- First suitable already-powered adapter, sorted by object path, is used. There
  is no adapter picker, automatic power change, or fallback to a cached-device
  scan if monitoring is unsupported. BlueZ build, permissions, controller and
  monitor support can prevent startup. No policy changes or installs are made.
- The 500 ms two-event rule is intentionally conservative. Controllers/BlueZ
  versions that omit duplicate service-data updates, report monitor callbacks
  late, or find a device during startup may produce false negatives. There is
  no cached-data fallback. Freshness relies on BlueZ's advertised live-monitor
  callback semantics; this API is not a raw packet capture or freshness proof
  against a compromised daemon or a radio replay/spoofing attacker.
- FastInit alone cannot perform a transfer, guarantee an Android prompt, wake
  every receiver, establish an authenticated identity, or select a LAN address.
  No Bluetooth Classic, Wi-Fi Direct, QR/provisioning or automatic discovery,
  visibility change, receive window, pairing, or consent is implemented here.
  Any later integration must require its own explicit user action/consent.
- There has been **no live system-bus, radio, phone or hardware interoperability
  test** of this worker. Real BlueZ/controller behavior remains an attended,
  separately authorized integration gate; this is not release qualification.

## Offline tests and provenance

Run only the isolated BLE suite:

```sh
PYTHONPATH=src:tests .venv/bin/python -B \
  -W ignore::DeprecationWarning:gi.events -W error::ResourceWarning \
  -m unittest test_ble -v
```

The narrow deprecation filter addresses the installed PyGObject asyncio-policy
warning under Python 3.14, not product errors. The tests launch an owned
AF_UNIX-only private `dbus-daemon`, export a fake BlueZ service over **real Gio
D-Bus**, and read back registrations, payloads, per-sender discovery ownership
and disconnect cleanup. A separate AF_UNIX fixture holds authentication open to
exercise real connection cancellation. They never contact the live system bus,
radios, LAN, or real devices; temporary fixture storage honors `TMPDIR`.
Gio/private-daemon tests are skipped, not treated as hardware verification, if
those existing dependencies are unavailable.

Strict test-first slices established pre-cancelled behavior, option validation,
real sender registration, live receiver discovery, owner-loss handling, the
cached-dictionary false-positive regression, unexport-failure cleanup, and
adapter-power-loss handling. Additional isolated characterization covers
malformed/spoofed events, concurrent ownership, cancelled/failed/ambiguous
starts, missing activation, call/session/cleanup deadlines, callback errors,
unexpected releases, and optional Gio availability. The complete application
suite and integration are the parent integrator's separate gates.

**Attribution / modification notice:** the FastInit constants, field layout and
Linux behavior were studied from Google Nearby and the Linux implementation in
`kidfromjupiter/nearby` above, licensed Apache-2.0. The API header identifies
**Copyright 2022 Google LLC**. This feature is a new Python/Gio implementation,
not a copied C++/Qt backend; modifications include explicit bounded sessions,
Silent sender selection, per-connection ownership, stronger live-pattern/data
correlation, sanitized events/errors, and fail-closed cleanup reporting. Its
source is marked Apache-2.0. The repository already supplies the full license in
[`third_party/Apache-2.0.txt`](../third_party/Apache-2.0.txt) and [`LICENSE`](../LICENSE).
No code from the sibling `q` checkout was imported for this worker.

Inspected source SHA-256 identities (clean `v0.7` snapshot):

| Source | SHA-256 |
| --- | --- |
| `sharing/internal/api/fast_init_ble_beacon.h` | `527921c0eff10471a36e07a09b84c21ef00ee26cf06008d7bec6ac6b22007b43` |
| `sharing/linux/nearby_fast_init_ble_beacon.h` | `cb48813b672dd80709b6dae5e61b2153a0ef948750c76cbc1fccc4f475b6be6d` |
| `sharing/linux/nearby_fast_init_manager.cc` | `b60e64f5db06ab617015f7fe6f652b0ba673b08d2386ccc5c540fe18c99a1cac` |
