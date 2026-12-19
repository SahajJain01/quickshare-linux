# Bluetooth Classic stream component — opt-in, offline-verified

`qsdesktop.bluetooth_stream` supplies an **outgoing RFCOMM dialer and a duplex
byte-stream adapter**, not a new discovery service or a GTK feature. It is not
wired into the running app. Import, construction and `prepare()` do not open a
socket, contact BlueZ, scan, advertise, or change an adapter. No handset or
Bluetooth controller has been used to verify this component.

## What the reference actually does

Source inspection used the provided local checkouts, without fetching or
building them:

- `kidfromjupiter/nearby`, commit
  `5ead2b3f4c10a8e844d3a57c21e38b496f47d897` (`n`). This is a community Linux
  implementation of Google's Apache-2.0 Nearby source, **not an official Google
  Linux support claim**.
- `xntsO/QuixShare`, commit
  `1eeacd0788308b2e56bab2b78adf5a26ef8e1d17` (`q`). It shares the same UUID
  derivation; its Linux connection handling has additional late-FD handling.

The relevant `n` source-to-consumer trace (paths relative to that checkout):

| Fact | Source |
| --- | --- |
| Sharing service ID is `NearbySharing`; strategy is point-to-point, not star | `sharing/nearby_connections_manager_impl.cc:56-59` |
| Classic listener and connector derive the service UUID from that ID | `connections/implementation/mediums/bluetooth/bluetooth_classic.cc:350,518,579-580` |
| UUID = MD5 of the **raw UTF-8 ID**, then UUID version 3 / RFC variant bits; there is **no namespace prefix** | `internal/platform/uuid.cc:113-131` (also the same path/lines in `q`) |
| Result is `a82efa21-ae5c-3dde-9bbc-f16da7b16c5a` | Independently computed and pinned by the Python test |
| Classic endpoint recognition decodes a Bluetooth name, checks PCP and the first three bytes of SHA-256(service ID), and emits its endpoint ID/info | `connections/implementation/p2p_cluster_pcp_handler.cc:114-116,381-456` |
| Linux `BluetoothDevice::GetName()` actually reads BlueZ `Device1.Alias`, which may have been user-overridden | `internal/platform/implementation/linux/bluetooth_classic_device.cc:30-62` |
| Full Nearby BLE connection advertisements can also supply endpoint ID/info **and the Classic MAC**; a valid Classic device is then derived from that MAC | `connections/implementation/p2p_cluster_pcp_handler.cc:679-712` |
| Linux uses `ProfileManager1.RegisterProfile`, `Device1.ConnectProfile(uuid)`, then a `Profile1.NewConnection` UNIX FD | `internal/platform/implementation/linux/bluetooth_classic_medium.cc:111-153`; `bluetooth_bluez_profile.cc:54-88,115-151,176-245` |
| The reference profile disables authentication/authorization and uses dynamically allocated channel/PSM values | `bluetooth_bluez_profile.cc:129-139` |
| Classic channels use the common four-byte big-endian frame length and ordered stream | `connections/implementation/base_endpoint_channel.cc:50-51,112-114,233`; `internal/platform/base64_utils.cc:43-78`; `bluetooth_classic_socket.h:38-65` |
| The reference Classic channel reports a maximum transmit packet size of 1980 bytes, not the WLAN sender's 64 KiB chunk size | `connections/implementation/mediums/bluetooth/bluetooth_endpoint_channel.h:39`; `bluetooth_endpoint_channel.cc:60-61` |

The reference Linux medium also registers a `NoInputNoOutput` agent in its
constructor, sets an `auto` discovery filter and starts discovery. Classic
advertising can enable the radio and publish an encoded adapter name
(`bluetooth_classic_medium.cc:42-92`;
`p2p_cluster_pcp_handler.cc:1941-2018`). **Those behaviors are intentionally not
ported.** The `n` README itself lists pairing and Classic bandwidth problems;
its source is interoperability evidence, not proof of device support or a safe
lifecycle implementation.

This Python implementation is independent of those C++ backend implementations;
it uses their protocol facts and the repository's existing protocol encoder.
No Apache implementation files are copied into the Python transport.

### Discovery identity format

`parse_classic_name(encoded_name) -> NearbyEndpoint` is a **pure parser**, not a
scan. Prefer the actual `Device1.Name` value over an edited Alias. If a caller
uses Alias, it must still contain the encoded Nearby name. Neither field is
authenticated.

The name is URL-safe Base64 (canonical padded or unpadded encoding accepted):

| Decoded offset | Meaning |
| --- | --- |
| 0 | upper 3 bits version (1); lower 5 bits PCP (1 star, 2 cluster, **3 point-to-point**) |
| 1..4 | four-byte endpoint ID; **not** a Bluetooth MAC or a verification PIN |
| 5..7 | first three SHA-256 bytes of `NearbySharing`: `fc9f5e` |
| 8 | WebRTC connectable flag, bit 0 |
| 9..14 | six reserved bytes |
| 15 | endpoint-info byte length |
| 16.. | endpoint-info bytes, at most 131 |
| optional suffix | one-byte UWB length and that many bytes (0, 2 or 8 accepted) |

The parser preserves binary endpoint info. It accepts the three known PCPs;
`RfcommTarget` requires PCP 3 for Quick Share. Unlike the reference decoder, it
rejects oversized info, unknown UWB sizes, noncanonical Base64, truncation and
trailing bytes rather than truncating or ignoring them. Names/error diagnostics
are not logged. A full BLE connection advertisement may instead provide the
same immutable `NearbyEndpoint` fields directly. **FastInit alone supplies
neither a complete endpoint identity nor an RFCOMM channel.** The BLE discovery
agent owns that separate work.

## Exact public API

```python
nearby_service_uuid() -> str
NEARBY_SERVICE_ID = "NearbySharing"
NEARBY_SERVICE_UUID = "a82efa21-ae5c-3dde-9bbc-f16da7b16c5a"

NearbyEndpoint(endpoint_id: bytes, endpoint_info: bytes, pcp: int,
               webrtc_connectable: bool, uwb_address: bytes = b"")
parse_classic_name(name: str) -> NearbyEndpoint
build_connection_request(local_endpoint: NearbyEndpoint) -> bytes

RfcommTarget(local_address: str, peer_address: str, channel: int,
             service_uuid: str, endpoint: NearbyEndpoint)
BluetoothStreamAdapter(*, enabled: bool = False, socket_factory=None)
adapter.prepare(target, *, lifetime=120.0, connect_timeout=10.0,
                io_timeout=10.0) -> ConnectionRequest
adapter.open(request, *, approved: bool = False) -> BluetoothStream
adapter.cancel() -> None
adapter.close() -> None

stream.target                       # selected immutable RfcommTarget
stream.recv(size: int) -> bytes
stream.sendall(bytes_like) -> None
stream.fileno() -> int               # select.select-compatible; -1 after close
stream.settimeout(seconds) -> None
stream.gettimeout() -> float
stream.shutdown(socket.SHUT_RDWR) -> None
stream.close() -> None
# stream is also a context manager
```

`NearbyEndpoint`, `RfcommTarget` and `ConnectionRequest` are frozen records.
Endpoint IDs have four bytes; info is bounded at 131 bytes; mutable bytearrays
are rejected. The local ConnectionRequest builder additionally requires an
ASCII endpoint ID and PCP 3. Address syntax is six colon-separated hex octets; wildcard,
broadcast and self-connect targets are rejected. Valid address spelling is
preserved, not silently repaired. RFCOMM channels must be integers 1..30 (not
Booleans); the complete Nearby service UUID is mandatory.

### Required caller input: a real SDP-resolved channel

There is **no fixed Nearby RFCOMM channel**. The default socket path does not
perform SDP, parse an `sdptool` command, invoke a shell, resolve a BlueZ device,
or scan the radio. The caller must supply the channel from a fresh, explicitly
approved SDP lookup for **this peer and this service UUID**, on the selected
adapter. A UUID field supplied to this API cannot prove that a caller's channel
is an actual SDP result. Never guess channel 1, use the Serial Port Profile UUID,
scan channels, or treat `Device1.UUIDs` as a channel mapping.

An alternative future Gio implementation could let `Device1.ConnectProfile`
perform SDP and receive a connected FD. That is **not implemented here**; a
connected FD cannot be fed to this adapter's dialer as if it were a new socket.
It needs an explicitly scoped adoption API, sender/path validation and owned
profile unregistration. There is also **no incoming listener, SDP registration,
NewConnection handler or receive visibility advertisement** in this component.
The stream itself is duplex once an outgoing connection is approved.

### Approval, deadlines and ownership

- `enabled=True` must be literal Boolean True; construction remains passive.
  `open(..., approved=True)` is a separate transport approval, **not** the
  existing UKEY2 PIN confirmation or attachment consent.
- Present the exact `request.target` to the user and keep that same request
  object. Requests are adapter-bound and one-shot. Preparing a replacement
  revokes the older request; rejection consumes the current request. Copies,
  stale requests and cross-adapter requests cannot authorize a connection.
- Lifetime starts at **prepare**, so time spent waiting for transport approval
  consumes it. It is positive, finite, and at most 300 seconds. The connect
  timeout is at most 15 seconds; per-call I/O timeouts are at most 30 seconds.
  `settimeout(None)` and nonblocking `settimeout(0)` are deliberately unsupported;
  they must not remove the operation's bound. Invalid values fail before I/O.
- One operation is reserved before socket creation. There is no queued transfer.
  Preparing while an operation is active is rejected. Closing its socket releases
  that slot; a late result from an older canceled operation cannot release a
  newer operation's slot.
- The production factory creates only
  `socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM)`. It sets Linux
  `BT_SECURITY_LOW` **on this socket**, makes it nonblocking, binds the selected
  local Bluetooth address with local channel 0, and connects only the chosen
  peer/channel. Socket local/remote addresses and the remote channel are checked
  again before the stream is returned. Adapter name, Alias, power, discoverability,
  trust and other adapter settings are untouched.
- No `Pair`, agent registration, silent authorization, privilege escalation or
  authentication fallback is present. LOW requests an unauthenticated RFCOMM
  link; UKEY2 remains essential. A peer or another system agent may independently
  demand/display pairing. This module does not accept it, and offline tests do
  **not** prove that any real unpaired peer will connect without pairing.
- `cancel()` revokes a pending request and shuts down/closes the owned pending
  or active socket. It leaves the adapter reusable through a fresh request.
  `close()` additionally seals the adapter against future requests. Both are
  idempotent. Cancellation maps active waits to `ConnectionAbortedError`;
  expiration maps them to `TimeoutError`. Native connection failures remain
  `OSError`. Rejection uses `PermissionError`; invalid input uses `ValueError`.
- A daemon watchdog closes an active socket at the absolute lifetime even when
  nobody calls `recv` or `sendall`. Readiness waits are capped at 50 ms per poll;
  `recv`/the entire `sendall` each keep their original per-call deadline through
  EAGAIN/short-I/O retries. Any I/O timeout closes the stream: a partially sent
  protocol frame is not safe to resume. OS scheduling is not a hard real-time
  guarantee, and already-issued radio data cannot be retracted.
- The injected no-argument factory is a **trusted, bounded local dependency**,
  called outside lifecycle locks. A socket returned after cancellation is closed
  before configuration/connect. An arbitrary permanently blocked injected
  factory cannot be forcibly interrupted by a Python thread. The default factory
  performs only socket creation, not discovery or blocking connect.
- Support one reader and one writer. The caller must serialize writes, including
  **encryption sequence allocation and framing**, together. This adapter cannot
  make pre-encrypted frames safe to reorder. Do not run multiple frame readers.
  Changing `settimeout` affects subsequent calls, not a call already in progress.

## UKEY2 / application handoff for the integrating parent

1. Keep discovery selection, adapter address and generation fresh. Pin the same
   four-byte **local** endpoint ID/info to the discovery session and the outgoing
   ConnectionRequest. The selected peer's ID/info are distinct, unauthenticated
   discovery hints, not replacements for the local identity or PIN comparison.
2. Resolve the selected peer's real RFCOMM channel for `NEARBY_SERVICE_UUID`,
   create the target, obtain explicit transport approval, then open the stream.
   Revocation, visibility-off, session expiry and application close must call
   `adapter.cancel()`/`close()` as appropriate.
3. `quickshare.framing.send_frame/recv_frame` work directly on this stream.
   For the initiator, send
   `bluetooth_stream.build_connection_request(local_endpoint)` first. The existing
   `quickshare.send.build_connection_request` hardcodes `WIFI_LAN`; calling
   `send._run_client_handshake` unchanged would send the wrong medium. Factor an
   encoder/transport parameter at that seam in the parent's integration, rather
   than monkeypatching the existing builder globally.
4. Reuse `ukey2.run_client_handshake` with the existing framed send/receive
   callbacks, exchange both plaintext ConnectionResponses, and instantiate the
   existing `SecureChannel` with its derived keys. The current
   `server._run_handshake` responder can consume the socket-like stream, but
   secure receiver admission/listener ownership still needs separate work.
5. Preserve the desktop's paired-key exchange, PIN dialogs, independent control
   reader, both approvals before content, frame authentication/sequences, file
   quotas/private publication, cancellation and matching receipt requirements.
   Transport approval, a successful `sendall`, EOF and an authenticated payload
   receipt are four different events. This module claims **no delivered payload**.
6. `qsdesktop.backend.QuickShareBackend` is currently IPv4-specific: socket creation,
   binding, interface checks, device address/port, endpoint generation and its
   network watcher are not a Bluetooth adapter abstraction. This module is not
   passed off as a drop-in `socket_factory` for that backend. The parent must
   add a deliberately opt-in transport route without weakening its LAN policy.

The reference Classic `GetMaxTransmitPacketSize()` returns **1980 bytes**.
`outgoing_payload_manager.cc:150-151,509-517` passes the minimum channel value as
`chunk_size` to `DetachNextChunk`; it is not evidence of a measured Linux RFCOMM
MTU or a 1980-byte limit on every serialized frame. Do not blindly reuse the
existing WLAN sender's 64 KiB payload chunks. The parent must qualify the
Bluetooth payload/chunk budget before enabling real content transfers;
byte-stream short-write handling does not prove application packet compatibility.

## Offline evidence and remaining gates

The tests use synthetic `AF_UNIX` socketpairs with only Bluetooth address/option
syscalls replaced. The real sockets exercise length-prefix framing, short reads
and writes, real backpressure, cleanup/EOF, timer expiry and cancellation.
A real repository UKEY2 client/server handshake and bidirectional authenticated
SecureMessages run over the adapter. Those tests do not auto-accept an application
offer or exercise GTK. Selected boundary tests deliberately inject time/readiness
and cancellation races; they are synthetic hardening, not observed radio races.
The default factory syscall is verified under interception, never by opening a
Bluetooth controller. Feature-specific RED/GREEN cycles were executed before
implementation; supplementary end-to-end/cancellation/factory checks also
characterize the completed path.

Run only the owned offline selector (no bus, network scan, pairing or installation):

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src \
  .venv/bin/python -W error::ResourceWarning -m unittest discover \
  -s tests -p test_bluetooth_stream.py -v
```

## Verification receipt

Python **3.14.4** passed **66 offline tests under each protobuf implementation**
(`upb` and `python`), with `ResourceWarning` promoted to an error. The explicit
selectors were `test_bluetooth_stream` (**34 tests**), `test_secure_frame`,
`test_connection_response` and `test_sharing_response_validation`. The latter
three are existing pure protocol/security checks; this is not the full app
suite or a GTK/device result.

Verified implementation SHA-256:
`30927f57cb1c0d1fcb92ca56cae55ee0aa20877732bf5a19c67891cb704d8015`.
Verified owned test SHA-256:
`f65deb356a1a87ec9260bdcd5751dfd61ea4edf387118b57d5251a79049e3994`.

Remaining gates: integrate a consent-bound SDP provider; implement/qualify any
incoming BlueZ/profile path separately; preserve discovery identity and expiry
across BLE/Classic; integrate the unchanged application consent protocol; review
the complete app; and, only under separate attended authorization, test actual
controller/BlueZ/kernel/handset combinations and absence of unwanted pairing or
settings changes. Socketpair success proves the software stream boundary, **not
Android/Windows support, radio throughput, unpaired operation, or release
readiness**.
