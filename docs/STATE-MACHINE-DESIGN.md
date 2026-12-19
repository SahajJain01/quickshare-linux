# Inbound control integration — design under review

This is a development design, **not** a claim that the state machine is integrated or Android-compatible. The real backend remains opt-in and the default launcher remains disconnected.

## Evidence and constraints

Android sent a sharing `RESPONSE/ACCEPT` before or after the introduction, a Connections `BANDWIDTH_UPGRADE_RETRY`, and a sharing `PROGRESS_UPDATE` after local approval. The latter was rejected in the last real-device test; no inbound file was delivered. Exact observed bytes and progress values were not recorded; do not invent them. A peer's response, progress or `start_transfer` is never local approval.

Google's protocol schema separates the sharing-layer `PROGRESS_UPDATE` from Connections-layer type numbers and describes it as a sender progress update. The exact numeric range and whether Android requires a response are unverified. The current standalone machine's [0, 1] range is therefore an assumption requiring source or device evidence; fail closed rather than claim compatibility.

## Ownership boundary

1. One per-session `InboundControl` instance must cover the entire authenticated receive flow, including controls read by the pending-consent reader. It must never be reset when reassembly or reader ownership changes.
2. One thread reads/decrypts at a time. The consent reader must stop and be joined before the receiver resumes reading. Cancellation, visibility revocation and deadlines must abort reads and invalidate consent.
3. For every control BYTES payload, reserve its identifier at the first chunk and observe the fully reassembled message exactly once. A control ID must not collide with prior/pending controls or any offered attachment. FILE and offered text payloads never become control frames merely because their bytes happen to parse as protobuf.
4. State transitions validate protocol ordering and envelopes; they do not themselves open files, approve an offer or perform I/O. The receiver's current immutable offer snapshot, literal user approval, per-attachment quotas, safe staging, exact sizes, content checks, cancellation handling and no-ACK-on-failure remain mandatory. A state getter is not a transactional authorization for later disk work.
5. A valid progress message is informational only, bounded and cannot grant content permission, extend a deadline or constitute completion. Retry controls are bounded, remain on the same LAN connection and never switch radios or expand supported media.
6. Outbound attachment IDs must be unique; a disconnect is distinct from cancellation or receipt. Successful local writes or an authenticated disconnect do not prove remote receipt.

## Existing split to eliminate

`_ReceiveGate` currently validates the paired-control order while decrypting. `ReceiveSession` separately reassembles sharing frames and processes the offer. `_watch_incoming_consent` independently reassembles controls while `ReceiveSession` is parked in the approval callback. Integrating only one of these paths would leave gaps or double-observe a frame. Design a single shared policy with explicit control-ID reservation and a race-tested handoff among these readers, preserving sequential cryptographic counters.

## Gates before live use

- Independently review the standalone policy and its fail-closed wire parser; reconcile compatibility constraints, including the current sender's first attachment metadata ID of zero.
- Full loopback tests with two actual backends, same PIN before either decision, pre-consent content attempts, reordered valid controls, progress/start-transfer, timeout, cancellation, ID collisions, chunk truncation and mixed text/file payloads.
- Independent review of the integrated exact source, followed by approved synthetic device round trips and hash verification on both ends. A success toast alone is not proof.
- Recheck visibility revocation, no unsolicited multicast, truthful result status, package/launcher behavior and multi-interface selection. The Wi-Fi TCP failure and Android's lack of observed ACK remain unresolved.

## References

- Google Nearby sharing schema: https://github.com/google/nearby/blob/6ad4bf75e2e917571b42201fa2b5f30f8ba534db/sharing/proto/wire_format.proto
- Nearby Connections offline frames: https://github.com/google/nearby/blob/main/connections/implementation/proto/offline_wire_formats.proto
- Incoming session: https://github.com/google/nearby/blob/main/sharing/incoming_share_session.cc
- Outgoing session: https://github.com/google/nearby/blob/e7e75461/sharing/outgoing_share_session.cc
- Independent local test evidence: `INTEROP-STATUS.md`.
