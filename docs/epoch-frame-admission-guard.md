# EpochFrameAdmissionGuard

Opt-in, unwired, default off, no timers. Frame-type ×
encryption-level admission for the epoch plane, in the spirit of
RFC 9000 §12.4: each frame type is legal only at certain packet
protection levels (`initial` / `handshake` / `early` (0-RTT) /
`application` (1-RTT)).

## Why

Every queued epoch guard owns one frame family's semantics once
it is admitted (MAX_DATA, MAX_STREAMS, early data, connection
close, ACK frequency, …). None owns the prior question: may this
frame type appear at this level at all? Without that owner, a
buggy/hostile peer can smuggle application-only frames
(NEW_TOKEN, HANDSHAKE_DONE) into initial/handshake packets,
replay ACK/CRYPTO at the early level, or flood reserved
"grease" frame types (`0x21 + 0x1f*N`, which a receiver must
tolerate for extensibility) with no budget — and downstream
guards then reason about frames that should never have been
admitted.

## Semantics

- Disabled (default) holds no state: `admit()` returns
  `{status: 'disabled'}`, accounts nothing; default behavior and
  wire are unchanged. `reset()` throws.
- `admit({frameType, level})` — exact keys, `frameType` a
  non-negative safe integer, `level` one of the four above.
  Invalid input throws unmutated. The caller extracts the frame
  type and the level it decrypted at; this guard parses no wire
  framing, stores no payload and no peer identity, sends and
  schedules nothing. One instance per connection.
- Known type at an allowed level: admitted. The table covers
  PADDING/PING (all levels), ACK/ACK_ECN/CRYPTO/transport
  CONNECTION_CLOSE (never early), the application family
  (RESET_STREAM … PATH_RESPONSE, application CONNECTION_CLOSE,
  STREAM `0x08–0x0f`, DATAGRAM `0x30–0x31`; early/application),
  and NEW_TOKEN/HANDSHAKE_DONE (application only).
- Grease type (`0x21 + 0x1f*N`) at any level: admitted up to
  `maxGreaseFrames` (default 1024) per connection — extensibility
  tolerance, bounded against flood. Beyond: denied
  `grease-budget-exhausted`, counted as a violation.
- Known type at a disallowed level: denied
  `frame-not-allowed-at-level`, violation. Unknown non-grease
  type: denied `unknown-frame-type`, violation — fail closed;
  a future frame type needs a table entry here before any peer
  may use it.
- When violations reach `maxViolations` (default 16) the guard
  latches failed: every later `admit()` is denied
  `guard-failed`, even for legal frames, until `reset()`.
- `snapshot()` exposes counts/flags/config only — no frame
  types, no levels, no identity.

## Honest limits

- The level table is this slice's policy in the RFC 9000 §12.4
  shape; re-verify it against the RFC and any negotiated
  extensions at wiring time. Extension frame types not in the
  table (e.g. ACK_FREQUENCY) are denied as unknown until added
  deliberately — that is the fail-closed point, but it means
  wiring must add entries for extensions the plane negotiates.
- Admission only: no per-frame semantics, no ordering, no
  rate limiting of admitted frames (egress/fair-share own
  volume), no close decision (the caller maps `failed` to its
  close path).
- No WAN/NAT claim; the external 72h canary gate is untouched.
