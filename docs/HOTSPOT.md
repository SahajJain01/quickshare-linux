# Temporary local Wi-Fi hotspot transport

Experimental transport building block, **not wired into the desktop shell by
this change**. Import is passive. The module does not discover devices, enable
Quick Share visibility, pair with a phone, or start a transfer.

This creates an ordinary Linux access point. The user manually joins it from
Android and then uses the existing same-LAN Quick Share protocol. It is **not**
Wi-Fi Direct, Google's automatic `WIFI_HOTSPOT` bandwidth-upgrade medium, BLE
credential exchange, account provisioning, or a new Quick Share protocol.
Stock Android interoperability on this new network still needs attended testing.

## Consent and integration contract

```python
from qsdesktop.hotspot import HotspotError, run_hotspot

# Only after explicit approval to create a temporary local network:
# run on an application-owned worker, never on GTK's main thread.
try:
    run_hotspot(interface, stop_event, on_ready, timeout=180)
except HotspotError as error:
    report_hotspot_error(error.code, str(error))  # Fixed, credential-free text.
```

- `run_hotspot(interface, stop, ready, *, timeout=180)` blocks until stop,
  expiry, link failure, or startup/cleanup failure. A confirmed normal stop
  returns `None`, **not a delivery receipt**. `timeout` is a finite positive
  number of seconds, at most 180, including startup; it cannot renew itself.
- `stop` must behave like `threading.Event` (`is_set()` returns promptly).
  A pre-set event causes no bus connection or configuration change. Invalid
  arguments are still rejected first. Do not clear/reuse an event mid-session.
- `ready(interface, ssid, password)` is invoked at most once on the **calling
  worker**, after NM reports activation, AP mode and the expected IPv4 address,
  and profile/kernel isolation checks pass. Its return value is ignored; return
  `None` promptly. Readiness callbacks must signal cancellation through `stop`,
  not by raising: even callback `BaseException` aborts are sanitized after cleanup.
  Readiness means Linux is ready for a manual join, not that a
  phone has joined, has working IP configuration, or was authenticated by Quick
  Share. No probe is sent to a phone or the internet.
- Marshal readiness to GTK using a generation/session-bound queued callback.
  Recheck cancellation/current generation before displaying credentials or
  constructing/enabling the LAN backend. A stop can race publication: readiness
  is a checked snapshot, not an atomic network lease or continuing permission.
- Keep SSID and password in the temporary join UI only. Do not print, log, persist,
  put them in command lines, analytics, error text, or transfer history. Clear
  widgets/references on stop/failure. Python strings cannot be securely erased;
  NM and the supplicant necessarily receive the key in memory. This is not
  protection against privileged bus monitors, debuggers or crash dumps.
- Bind the existing LAN backend to the **returned Wi-Fi interface**, not the
  wired uplink. Enable discovery/visibility only under the application's normal
  explicit LAN-sharing policy. Preserve per-transfer PIN comparison and consent.
  Hotspot consent does not approve receiving files or sharing arbitrary content.
- On disconnect, window close, visibility expiry, or transport switch: immediately
  revoke/close the LAN backend, set `stop`, and await this worker off the GTK
  thread. Revoke queued readiness. Do not offer another operation on this
  interface until teardown has completed. A returned worker/error is also a
  signal to revoke a currently enabled LAN backend. Phone Wi-Fi disassociation
  alone is not exposed by the NM properties used here: the integration must set
  `stop` on its own protocol/UI disconnect, or the AP remains until its deadline.
- An independent owned lifetime thread keeps enforcing stop/expiry while the
  readiness callback runs. Tests positively park that callback and verify actual
  AP/profile teardown before releasing it. An arbitrary callback that never
  returns can still prevent the **calling worker** from returning; no Python
  callback is forcibly killed. Keep callbacks non-blocking.

### Default: never deliberately replace a connection

The default requires a managed Wi-Fi device in NM's `DISCONNECTED` state with
no active connection or controller/master. AP, RSN and CCMP capabilities and an
already-enabled hardware/software radio are required. It will not unblock
rfkill, enable Wi-Fi, stop another connection, create a virtual radio, or modify
saved Wi-Fi settings. It reserves the interface within this process and checks
idleness again immediately before requesting activation.

On the described host, `enp4s0` is not a Wi-Fi device; an already connected
`wlo1` is rejected as busy by the default function. Use an unused AP-capable
adapter, the existing shared LAN, or the separately approved mode below.
NetworkManager's activation API has no compare-and-activate/idle-only operation:
these checks cannot defeat a different process connecting the same device in
the final check-to-activation gap. Do not change its network concurrently.

### Separate, explicitly approved reversible mode

`run_hotspot_replacing(interface, stop, ready, *, timeout=180)` is an additional
entry point with the same callback/lifetime contract. **Never automatically
retry with it after a busy error.** Obtain specific approval to interrupt the
selected Wi-Fi connection; make clear that Ethernet is not being shared and
that Wi-Fi restoration can fail.

Only a stable, already activated, single-device Wi-Fi connection backed by a
saved, non-external/non-volatile profile is eligible. The NM profile must expose
`VersionId`; older implementations without it are rejected. The module reads
only its public properties and active-connection identity, not its settings or
secrets. It creates an NM checkpoint for **that device only**, with flags zero,
no destruction of other checkpoints, and a finite daemon-side automatic rollback
at the session deadline plus approximately five seconds. If checkpoint creation
is unsupported/denied, it does not activate the AP.

The old profile is not edited or deleted. On exit the AP is removed, the scoped
checkpoint is rolled back, and the original profile must be active again before
a clean return. A rollback method acknowledgement alone is not restoration.
If the saved profile's version changes or a different controller chooses another
connection, the module disarms its own checkpoint where possible and reports
unconfirmed cleanup instead of overwriting that new choice. This is not a
transaction against concurrent administrators: checks and rollback are separate
D-Bus calls. Use this mode only with exclusive control of the selected device
and its saved profile for the session.

NM/supplicant failure, daemon restart, deleted/changed profiles, missing stored
credentials, or slow reassociation/DHCP can prevent verified restoration. In
those cases the user must inspect/reconnect Wi-Fi in their normal network UI;
the app must not claim “previous Wi-Fi restored.” A still-armed daemon checkpoint
is a fallback, not proof of restoration. NM may maintain its usual runtime
caches/journal and activation timestamps; this code does not save/update any
persistent connection profile or system configuration.

## Addressing: no internet sharing and no implicit DHCP

Linux uses `192.168.247.1/24`; the exported constants are `HOTSPOT_ADDRESS`,
`HOTSPOT_PREFIX`, and `PHONE_ADDRESS` (`192.168.247.2`). Existing IPv4 addresses
and non-default routes reported by NM are checked for subnet overlap before
activation. An overlap fails closed; no route or LAN settings are rewritten.
NM's view is not a complete lease over unmanaged routes, VPN policy rules or
future network changes.

**There is deliberately no DHCP server in this implementation.** NM's supported
`ipv4.method=shared` starts DHCP/DNS together with forwarding/NAT; the installed
NM settings documentation explicitly says `ipv4.forwarding` is ignored in
`shared` mode because forwarding is always enabled there. `never-default=true`
does not turn shared mode into an isolated DHCP-only AP. No supported NM-only,
DHCP-without-routing API was established for this implementation. The safe
fallback is manual addressing, not `shared`, a new privileged DHCP server,
installing dnsmasq, firewall commands, or global sysctl changes.

After the user approves creation and sees the credentials:

1. On Android open the Wi-Fi join/add-network UI, choose the displayed SSID,
   and enter the newly generated WPA2 password.
2. In advanced options choose **Static IP**:
   - IP address: `192.168.247.2`
   - Network prefix length: `24`
   - Gateway: leave empty if the phone allows it. If Android requires one, use
     `192.168.247.1`; Linux does **not** forward it to an upstream network.
   - DNS: leave empty if permitted. If a value is mandatory, use
     `192.168.247.1` as a non-upstream placeholder. This AP runs no DNS server;
     internet/domain lookups will not work. Quick Share's existing LAN discovery
     is multicast/local and does not need an upstream resolver.
3. Accept Android's “no internet / stay connected” choice if presented. Some
   OEMs may prefer mobile data or reject such a network; the app cannot silently
   override Android's routing/settings. No phone-side settings are automated.
4. Use the normal Quick Share Receive/send UI and compare both PINs. If LAN
   discovery or transfer is blocked, use the previously supported shared LAN
   instead; do not disable firewalls or enable internet sharing as a workaround.
5. After stopping, forget this temporary Android network or revert the manually
   selected static configuration as appropriate. A future session has a fresh
   SSID and password. The app does not store or manipulate Android credentials.

If the phone/OEM does not permit static addressing for this connection, this
transport is unavailable on that combination. It must not be presented as an
automatic stock-Android hotspot join feature or as already device-qualified.

## Linux implementation and isolation boundaries

The implementation uses PyGObject **Gio D-Bus**, not nmcli, shell commands,
sudo, libnm installation, or edited network configuration files:

- An owned system-bus connection is opened only on explicit invocation. NM is
  not auto-started. All NM calls are pinned to its original unique bus owner,
  so a restart cannot redirect old paths to a new daemon. No GTK main loop is
  needed for the worker's synchronous, cancellable calls.
- `AddAndActivateConnection2` receives `persist="volatile"` and
  `bind-activation="dbus-client"`, never NM's persistent default. The AP profile
  has a fresh random UUID, `autoconnect=false`, a generic randomized SSID and a
  cryptographically random 32-character passphrase. WPA2/RSN and CCMP only;
  no open/WEP/TKIP fallback. The key is supplied in memory with NOT_SAVED flags.
- IPv4 is `manual`, `forwarding=0`, `never-default=true`, without a gateway,
  upstream DNS or additional routes; IPv6 is disabled. No bridge, forwarding,
  NAT, masquerade, firewall or uplink-sharing rules are added by the module.
- Before revealing the key, it reads back UNSAVED/VOLATILE flags, security/IP
  settings, actual device/AP/activation state, and the exact address. It also
  reads (never writes) per-interface IPv4 forwarding, IPv6-disabled state and
  absence of a sysfs master. Older NM kernels/APIs that cannot enforce or expose
  these facts fail closed. Link/address/default-route/kernel-isolation state
  is polled during the session, as well as stop/expiry.
- “Local-only” means this module does not route phone traffic to an uplink. It
  is **not a sandbox**: services already listening on all Linux interfaces may
  become reachable to someone with the key. Concurrent privileged firewall,
  proxy, bridge or network changes are outside its control. It does not audit
  or reconfigure those services, and does not promise an atomic configuration
  lease. Keep ordinary host firewall protections in place.
- Shutdown looks up only the newly generated UUID, checks its identity,
  deactivates its matching active connections, removes a surviving own profile,
  and polls both profile absence and active-connection removal. It does not read
  saved network secrets or remove unrelated profiles/connections. Delayed NM
  deactivation is awaited; a successful mutation call is not an OFF receipt.
- D-Bus calls are bounded (at most one second during operation); cleanup has a
  separate four-second budget and bus close has a 750 ms cancellation bound.
  Stop is polled promptly. These are cooperative bounds, not real-time OS
  guarantees. A suspended process cannot run its timer; disappearance of the
  owned bus client is the NM-side activation cleanup fallback. Reversible mode
  additionally has NM's finite checkpoint timer.
- An ambiguous/timed-out activation is never silently retried. Cleanup attempts
  exact-UUID recovery and closes its bound client, but reports `cleanup` because
  a late server-side operation cannot be certified absent by an earlier read.
  Bus loss/denied cleanup also means shutdown is **unconfirmed**, not clean OFF.

`HotspotError.code` distinguishes `invalid`, `busy`, `unsupported`, `permission`,
`conflict`, `isolation`, `timeout`, `disconnected`, `unavailable`, `callback`, and
`cleanup`. `notfound` is normally an internal UUID-lookup sentinel. Messages are
fixed text; neither remote errors (which might echo the key) nor callback
exceptions are surfaced. `cleanup` takes precedence over an earlier error when
teardown/restoration cannot be confirmed. There is no automatic unsafe fallback.

## Offline verification and remaining gates

Run from the checkout with its existing Gio-enabled interpreter:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python \
  -W error::ResourceWarning -m unittest discover -s tests -p test_hotspot.py -v
```

The tests use a fresh owned **private D-Bus daemon** and an injected NM service,
with real Gio wire calls and typed settings. Kernel checks are injected or
exercised on private synthetic files. They never connect to the system bus,
change host settings, operate radios, contact a phone or access the network.
RED/GREEN feature slices cover volatile AP creation, busy/hardware rejection,
held-callback expiry, readiness/isolation checks, validation/owner pinning,
ambiguous-write cleanup, cancellable pending bus calls, subnet/reservation
checks, checkpointed replacement, delayed deactivation, terminal activation
failure, close-error handling, and external profile edits. Additional
characterization tests cover credential nondisclosure/freshness, passive import,
link loss, rollback failure and an external controller's new selection.

These tests establish client behavior against an injected service, **not actual
NetworkManager, driver/rfkill/Polkit behavior, real kernel reconfiguration,
checkpoint restoration, Android static-IP UI behavior, mDNS reachability, or
stock Quick Share transfer over this AP**. Those require separately authorized,
attended host/phone acceptance testing and parent/UI integration. Existing LAN
interoperability evidence is not hotspot acceptance. No real host/phone test,
install, system-bus operation, privilege escalation or configuration change was
performed for this implementation.
