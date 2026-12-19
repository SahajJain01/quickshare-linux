# Linux Wi-Fi Direct: opt-in OS link, not stock Quick Share

## Status and boundaries

`qsdesktop.wifi_direct` implements real NetworkManager D-Bus operations for an
attended, explicitly selected Wi-Fi P2P peer. It is **not** a Nearby discovery,
authentication, bandwidth-upgrade (BWU), or payload implementation. A successful
`GroupReady` means an activated OS link with a local IPv4 address, **not** a
connected Android Quick Share recipient, verified identity, or delivered file.
The existing LAN backend and its security gates are unchanged; this module does
not import, start, or silently reconfigure that backend.

Implementation and isolated tests are present. **No live system D-Bus, Wi-Fi,
Bluetooth, networking probe, device operation, setting change, installation or
phone interoperability test was performed for this work.** The supplied
`p2p-dev-wlo1` observation is not proof of NetworkManager availability, driver
concurrency, peer discoverability, policy permission, or Quick Share support.

NetworkManager exposes `Device.WifiP2P.StartFind`, the `Peers` property, and peer
name/address/strength properties.[1][4]
Its `wifi-p2p.peer` setting identifies the peer to create/join a group with; the
published setting explicitly says this is currently the only create/join route.[2]
Android's public `WifiP2pManager` likewise separates peer discovery, selected
peer connection, group lifecycle, and subsequent application data transfer.[6]
Those APIs do not establish Quick Share protocol interoperability.

## Parent/UI API

Import and construction do not import GI, open a bus, start a worker, scan,
advertise, listen, or connect. No automatic probe runs at application startup.
All initiating methods return an opaque operation ID promptly; one operation
(including a live group) is allowed at a time. No retries or automatic renewals.

```python
from qsdesktop.wifi_direct import (
    WifiDirectController, Event, Adapters, Peers, GroupReady, Failure, Finished,
)

p2p = WifiDirectController()

# User explicitly asks to inspect support. Read-only; does not scan.
probe_id = p2p.probe()

# A GTK timer can call this on the UI thread. No GLib loop is required by p2p.
def on_p2p_event(event: Event) -> None:
    # Render plain text; match operation_id and retain the latest snapshot.
    # Never start transfers just because GroupReady arrived.
    pass

p2p.drain_events(on_p2p_event)

# Only after a discovery warning and fresh affirmative user action:
# scan_id = p2p.discover(selected_adapter.path, consent=True)
# ... collect Peers events; let scan finish, or cancel it and await Finished ...
# p2p.cancel(scan_id)

# Only after a SEPARATE explicit choice of one Peer.id and connect approval:
# group_id = p2p.connect(selected_peer.id, consent=True)
# ... GroupReady reports an OS link, not Quick Share authentication ...
# p2p.disconnect(group_id)

# On shutdown, prompt return; continue draining terminal events if desired.
p2p.close()
# OFF the UI thread only: p2p.wait_closed(timeout=6.0)
```

This is an API usage sketch, not a runnable UI integration or a live-test
instruction. `consent` must be the literal `True`; truthy integers/strings are
rejected. Consent is per action, never saved, inferred from discovery, or carried
from a scan to a connection. Parent code must obtain consent from an actual
attended interaction, not pass `True` unconditionally.

| Method | Contract |
| --- | --- |
| `probe() -> str` | Read-only device/radio capability snapshot through a private bus connection. |
| `discover(adapter_path, *, consent=False) -> str` | One bounded P2P find on the explicitly chosen NetworkManager device path. Never pairs or connects. |
| `connect(peer_id, *, consent=False) -> str` | Consumes one unexpired peer ID from this controller, revalidates it, then requests a temporary selected-peer group. No name-based guessing or strongest-peer selection. |
| `cancel(operation_id) -> bool` | Synchronously marks that exact live operation cancelled and cancels its GIO token. Stale IDs do nothing. Terminal cleanup is asynchronous. |
| `disconnect(operation_id) -> bool` | Same operation-scoped cancellation, including an owned live group. Not a device-wide disconnect. |
| `close() -> None` | Permanently prevents new operations, revokes selection, requests cancellation; never waits on GTK or a subscriber. |
| `wait_idle(timeout=0) -> bool` | Worker finished, not necessarily successful cleanup. Explicit finite bound, at most 30 seconds. |
| `wait_closed(timeout=0) -> bool` | Closed, worker idle, and cleanup confirmed. False on incomplete/uncertain cleanup. Not a claim of radio silence. |
| `drain_events(callback: Callable[[Event], None], *, limit=32) -> int` | Calls at most `limit` callbacks on the caller's thread, outside controller locks. `limit` is 1–64. |

There is deliberately no automatic discovery-to-connect continuation. Connecting
while the scan worker is active raises `busy`. A cancelled scan retains its last
observed candidates until their TTL, so a subsequent **new** connect approval
can use one after the scan's `Finished`; it does not revive scan consent. A new
scan replaces its candidate set. A connection consumes the chosen ID once;
retry requires another scan and approval. A peer ID is not an identity proof.

### Typed events and presentation

`Event` is the closed union `Adapters | Peers | GroupReady | Failure | Finished`;
`EventCallback` is exactly `Callable[[Event], None]`. All event dataclasses are
frozen and carry `operation_id`:

- `Adapters.items`: immutable `Adapter(path, interface, available)` values.
  Availability requires enabled networking and hardware/software Wi-Fi, a
  managed P2P device, disconnected device state, and no active connection.
- `Peers.items`: immutable `Peer(id, name, strength)` values, bounded by
  `max_peers`. IDs are local random handles. MAC addresses and daemon peer paths
  are kept at the OS boundary, not returned to the UI. Names are bounded to 80
  characters with control/format characters removed; still use **plain text**,
  never markup. Identical names can represent different IDs and must not be
  auto-selected.
- `GroupReady(peer_id, interface, ipv4_addresses)`: actual `IpInterface` and local
  addresses, not `p2p-dev-*`, guessed gateway, remote service port, or socket.
  Do not turn this into a transfer-success event.
- `Failure.code`: fixed `ErrorCode`, never a raw daemon exception or credentials.
  Relevant codes include `unavailable`, `unsupported`, `permission-denied`,
  `adapter-unavailable`, `peer-changed`, `activation-failed`, `link-changed`,
  `timeout`, `bad-response`, `failed`, and `cleanup-unconfirmed`.
- `Finished(outcome, cleanup_confirmed, discovery_may_continue)`: `outcome` is
  `complete`, `cancelled`, `failed`, or `expired`. `complete` for a probe/scan is
  not sharing success. A live group has no transfer-completion outcome.
  `cleanup_confirmed=False` is an actionable uncertainty, not ordinary success.

Peer snapshots for the same operation are coalesced. New work is refused with
`events-pending` before undrained events can grow without bound. Drain regularly.
A queued `GroupReady` is suppressed after cancellation/closure or worker end;
an already admitted callback cannot be retracted. The parent must revoke any
link-dependent work on cancellation, `Failure`, or `Finished`, and must keep
existing PIN, incoming-offer, output-directory, quota and receipt checks intact.
Callbacks execute only when the parent drains events: a held or raising callback
cannot block network-worker cleanup, although it can block/raise on its own
caller. No callback is implicitly marshalled to GTK.

## OS request and ownership policy

The optional GIO adapter uses the **system bus**, but only after an explicit
operation. It creates a new private `Gio.DBusConnection`, not shared `bus_get`,
and resolves/pins NetworkManager's unique bus owner. Calls do not auto-start a
missing service, nor set the interactive-authorization call flag. A daemon
restart fails closed instead of applying old paths to a replacement daemon.
The implementation conservatively requires a parseable NetworkManager version
at least 1.20 and the required methods/options to work; the version floor is an
implementation gate, not a claim that every such installation supports P2P.
There is no weaker fallback if an API or policy permission is missing.

The mutation allowlist is:

1. `Device.WifiP2P.StartFind({'timeout': int32(seconds)})`, once per approved scan.
2. `AddAndActivateConnection2`, only for the chosen/revalidated adapter and peer:
   - random UUID, generic profile ID, `type='wifi-p2p'`, `autoconnect=False`;
   - exact selected `wifi-p2p.peer`, WPS push-button method `0x4`;
   - IPv4 `auto`, `may-fail=False`, `never-default=True`,
     `ignore-auto-routes=True`, `ignore-auto-dns=True`;
   - IPv6 `disabled`, `never-default=True`;
   - **explicit** `persist='volatile'` and `bind-activation='dbus-client'`.
3. `DeactivateConnection` only for the active-connection object returned to this
   private client, after rechecking UUID, type, settings path and device ownership.

NetworkManager documents that `volatile` avoids saving the profile to disk and
removes it when disconnected, and `dbus-client` binds activation to the caller's
bus lifetime.[3]
The selected peer object is passed as the activation's specific object as well
as in the setting; the inspected fork's Linux adapter uses this API shape.[8]
The adapter never obtains or publishes PSKs, SSIDs, WPS PINs, `GetSecrets`,
serial numbers, or raw error messages. No secret agent, shell command, password
entry, TCP listener, pairing daemon, configuration-file edit, firewall command,
radio enable, unmanaged-device takeover, checkpoint/rollback, saved-profile
modification, or device-wide disconnect is implemented.

Activation is not considered ready merely because the method returned.
NetworkManager's active-connection object tracks the attempt and eventual
activated state.[5]
The implementation waits for state `2` (activated), verifies its selected device
still points to that same active connection, and reads local IPv4 addresses from
that device's IP configuration. It monitors state/interface/addresses for the
lease; a changed link revokes it without reconnecting. These checks are sampled
observations, **not** an exclusive cross-client or kernel configuration lease.

### Cancellation and cleanup: precise limits

All GIO calls have a finite per-call timeout and an operation deadline.
Bus address/handshake and private-bus close also have deadline-cancelled GIO
tokens because their synchronous APIs lack a timeout argument. User cancellation
sets the operation barrier promptly and cancels the active token; cleanup uses
a **separate**, uncancelled token and one bounded cleanup deadline. A request
already admitted to D-Bus cannot be unsent. A late successful activation reply
is retained solely for owned cleanup, never published as readiness.

Normal group cleanup rechecks ownership, sends one exact deactivation, and
reads NetworkManager's `ActiveConnections` until that path is absent. A success
reply alone is not confirmation. It then closes its private bus identity even
on failure, providing the documented bus-client-bound fallback. It never walks
and deactivates other connections, deletes profiles, or resets an interface.
If an admitted activation loses its reply, the private connection is still
closed, but remote completion **cannot be confirmed**: the result stays
unconfirmed rather than guessing an active path or retrying. Unconfirmed cleanup
poisons this controller against new work; `wait_closed()` remains false.
Confirmation is NetworkManager-level inactivity plus private-bus closure, not
independent proof of kernel/driver teardown, profile-cache erasure or RF silence.

**Immediate, exclusively owned cancellation of P2P discovery is not safely
available through this public NetworkManager API.** `StartFind` has a timeout
but no per-client lease/token; `StopFind` stops the device's ongoing find.[1]
Consequently this module deliberately **never calls `StopFind`**, even on
cancel/close, to avoid interrupting another application's discovery. It stops
local polling promptly and lets its bounded request expire. `discovery_may_continue`
is conservatively true whenever a find was attempted, including a lost reply;
it is not cleared by an unverified elapsed-time guess. Nearby visibility or
another client's renewal can outlast this operation. The UI must disclose this
before discovery and must not display “radio off” after cancellation.

| Limit | Default | Accepted bound |
| --- | --- | --- |
| `setup_seconds` | 10 | finite, positive, ≤15 |
| `call_seconds` | 3 | finite, positive, ≤5 |
| `cleanup_seconds` | 5 | finite, positive, ≤10 |
| `discovery_seconds` | 15 | integer, 1–60; NetworkManager's API allows 1–600[1] |
| `poll_seconds` | 0.25 | 0.01–1 |
| `peer_ttl_seconds` | 30 | finite, positive, ≤60 |
| `max_peers` | 64 | integer, 1–128 |
| `connect_seconds` | 30 | finite, positive, ≤60 |
| `group_seconds` | 120 | finite, positive, ≤600; no renewal |

Opening the bus and the subsequent capability/discovery setup each have a setup
budget; connection work has a separate connect budget after opening. The group
lease starts only after readiness. Cleanup has its own final budget. Timing
bounds rely on GIO honouring cancellation/timeouts and normal scheduling, not a
hard-real-time guarantee. Injected factories/clocks are trusted test seams; a
provider blocking arbitrary Python forever cannot be forcibly terminated.

Temporary profiles are not a promise of **zero persistent traces**: the OS can
log actions or maintain DHCP/driver state. NetworkManager, supplicant, driver
and radio policy control negotiation and interface creation. This module cannot
safely force GO versus group-client role or guarantee infrastructure Wi-Fi
concurrency; an explicit group request can disrupt the current Wi-Fi link or
cause OS-managed addressing/firewall/sharing behaviour. No rollback of unrelated
configuration is attempted. If the product requires guaranteed GC-only, no
routing/firewall side effects, or zero trace persistence, this adapter cannot
promise those requirements and must remain disabled pending another audited
platform facility.

## Exact native Nearby BWU work still required

The inspected Apache-licensed fork is `kidfromjupiter/nearby` at
`5ead2b3f4c10a8e844d3a57c21e38b496f47d897`, not an asserted description of every
shipping Android/Google Play services version.[8]
Its Linux `ImplementationPlatform::CreateWifiDirectMedium()` returns an
unsupported stub with no auth types, despite experimental Linux helper files
(`internal/platform/implementation/linux/platform.cc:295–330`).[8]
The following native integration is **absent** from this Python module:

1. **Bootstrap and endpoint/role negotiation.** Establish the actual Nearby
   discovery/service and authenticated endpoint channel, with endpoint IDs and
   session-bound consent. Negotiate supported mediums, group-owner/client roles
   and `MediumMetadata.supported_wifi_direct_auth_types`, rather than inferring
   support from a P2P device name. The pinned proto defines password (`1`),
   deprecated PIN (`2`), and device-name (`3`) auth types and medium-role fields
   (`offline_wire_formats.proto:525–568,597+`).[8]
2. **UPGRADE_PATH_AVAILABLE on the existing channel.** The pinned
   `WifiDirectBwuHandler::HandleInitializeUpgradedMediumForEndpoint` starts a GO
   and service listener, then serializes `OfflineFrame.V1` /
   `BANDWIDTH_UPGRADE_NEGOTIATION` / `UPGRADE_PATH_AVAILABLE` with medium
   `WIFI_DIRECT` (`8`). `UpgradePathInfo.wifi_direct_credentials` contains
   SSID/password, port, frequency, gateway, device name and PIN; the proto also
   defines optional IPv6 address data. `offline_frames.cc:396–424` sets
   `supports_client_introduction_ack=true` and the encryption capability flag.
   Preserve secret handling and validate these peer-supplied fields; do not log
   or expose credentials to the ordinary UI.[8]
3. **Controlled platform association, not identity by name.** The pinned
   `CreateUpgradedEndpointChannel` rejects a nonempty SSID/password branch in
   this handler, invokes `ConnectWifiDirect(credentials)` for the device-name
   path, then opens the TCP endpoint at the negotiated gateway/port with the
   endpoint cancellation flag (`wifi_direct_bwu_handler.cc:135–202`). A selected
   NM P2P peer is only a possible association mechanism. This module has **no**
   authenticated mapping from that peer to the negotiated Nearby endpoint,
   supported auth/role advertisement, credential API, remote gateway/port, or
   service socket. Do not silently pick a same-name/stronger peer.[8]
4. **New-channel introduction and old-channel drain.** The client first writes
   BWU `CLIENT_INTRODUCTION` with current and last endpoint IDs on the new
   channel, and reads `CLIENT_INTRODUCTION_ACK` when negotiated
   (`bwu_manager.cc:1187–1258`). Incoming introduction must be validated and
   matched to the existing endpoint; the normal upgrade protocol pauses the new
   channel while reusing the existing UKEY2 context, exchanges
   `LAST_WRITE_TO_PRIOR_CHANNEL` / `SAFE_TO_CLOSE_PRIOR_CHANNEL`, drains the old
   channel, then resumes the replacement (`861–925,1311–1399,1402+`). Changing a
   socket address or starting a fresh unrelated handshake is not this handoff.[8]
5. **Keep security and cancellation through handoff.** Reject encryption
   downgrades regardless of a remote `supports_disabling_encryption` flag.
   Preserve ordered crypto sequences, both-party acceptance, local PIN
   comparison, file-offer consent, receive policy and payload receipt semantics.
   Native upgrade failure/cancellation must tear down only its owned new
   socket/group, retain the old channel only when protocol-safe, and propagate
   a truthful result. This is a required integration policy, not implemented
   native behaviour in this module.

The public NetworkManager setting does **not** offer standalone autonomous GO
creation plus controlled exported Nearby credentials through the peer-less API
used here.[2]
This adapter therefore cannot supply the fork's initiating GO/listener contract,
force the Android GO/client role, or accept every credential branch. Android's
public `createGroup()` is an Android application API, not a remote-control API
for a stock Quick Share service.[6]
Do not advertise native Wi-Fi Direct medium/auth support or label this UI
“stock Android Quick Share over Wi-Fi Direct” until the missing native path and
an explicitly authorized interoperability matrix are independently verified.

## Offline verification and future gates

Run only the isolated suite for this scope:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python \
  -W error::ResourceWarning -m unittest discover -s tests -p test_wifi_direct.py -v
```

The suite uses actual `GLib.Variant` and `Gio.Cancellable` objects with an inert
recording connection, never a bus or radio. Per-test guards reject Python
sockets, subprocesses, shared-bus access, and actual GIO bus address/connection
factories; a positive guard test exercises those rejections. Coverage includes
literal consent, explicit selection and TTL, peer replacement, busy devices,
cancellation during revalidation/handshake/activation, held callbacks, bounded
handshake/close, exact volatile wire payloads, owner pinning, foreign/UUID-mismatched
cleanup, lost replies, readback failure, link change, group expiry and safe
fixed diagnostics. TDD red/green cycles were exercised for the new lifecycle
and its safety regressions; additional passing cases characterize the boundary.

The full inherited suite was not run in this scoped task because it contains
socket/loopback and other integration tests outside the no-networking mandate.
Real device/driver behaviour, OS-side effects and stock Android compatibility
remain **unverified**. A future separately approved attended test must verify
adapter/policy availability, identify the selected phone, measure Wi-Fi impact,
inspect only owned profile/group removal, exercise cancellation/crash recovery,
and complete native endpoint authentication/BWU and payload receipt checks.
No live test or global cleanup is authorized merely by reading this document.

## Sources

[1] https://networkmanager.dev/docs/api/latest/gdbus-org.freedesktop.NetworkManager.Device.WifiP2P.html
[2] https://networkmanager.dev/docs/api/latest/settings-wifi-p2p.html
[3] https://networkmanager.dev/docs/api/latest/gdbus-org.freedesktop.NetworkManager.html
[4] https://networkmanager.dev/docs/api/latest/gdbus-org.freedesktop.NetworkManager.WifiP2PPeer.html
[5] https://networkmanager.dev/docs/api/latest/gdbus-org.freedesktop.NetworkManager.Connection.Active.html
[6] https://developer.android.com/develop/connectivity/wifi/wifip2p
[8] https://github.com/kidfromjupiter/nearby/tree/5ead2b3f4c10a8e844d3a57c21e38b496f47d897
