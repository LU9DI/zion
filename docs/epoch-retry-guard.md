# EpochRetryGuard

Opt-in, unwired, default-off guard for client-side Retry packet
discipline on the epoch plane, in the spirit of RFC 9000 sections
8.1 and 17.2.5. Nothing imports it yet; enabling it changes no
default behavior and no wire format. No timers, no clock, no RNG.

## Why

Return-routability (night41) issues and verifies server-side
cookies before state exists, NEW_TOKEN (night64) owns tokens for
*future* connections, negotiation (night42) owns version and
capability agreement, and pending-handshake (night40) owns attempt
slots. None of them owns the Retry a client receives for the
*current* attempt: whether it may still be accepted, whether its
integrity was verified, and whether every following Initial echoes
its token exactly. Without that owner a spoofed or replayed Retry
can redirect an attempt that already heard from the real server, a
second Retry can swap the token mid-handshake, and a wiring bug can
send Initials that silently drop or alter the token, breaking the
address validation the server already demanded.

## Semantics

One instance per connection attempt that started tokenless.

- **Disabled** (default): every call returns `{status:'disabled'}`
  and holds no state; `reset()` throws.
- **States**: `awaiting` (no server packet processed yet) →
  `retry-accepted` (one Retry accepted) or `server-seen` (a
  non-Retry server packet arrived first); `retry-accepted` →
  `established` on the first non-Retry server packet after the
  Retry (`observeServerPacket({kind})`, kind `initial` /
  `handshake` / `application`).
- **`observeRetry({token, integrityTagVerified})`** accepts only in
  `awaiting`, only with `integrityTagVerified === true` (the caller
  verifies the Retry integrity tag; this guard holds no keys), and
  only a non-empty token of at most `maxTokenBytes` (default 1024).
  Only the token's SHA-256 digest and length are stored, never the
  raw bytes. Unverified integrity (`retry-integrity-unverified`),
  empty (`empty-retry-token`) and oversized
  (`retry-token-too-large`) tokens are violations and mutate
  nothing, so a later well-formed Retry can still be accepted.
  This is stricter than RFC 9000, which merely discards such
  packets: on this plane a forged Retry counts toward the latch.
- **Duplicate/late Retry** (outside `awaiting`) is discarded, not a
  violation, per RFC 9000 §17.2.5.2 (`duplicate-retry` /
  `retry-after-server-packet`), and never changes the accepted
  token. Discards are bounded by `maxDiscardedRetries` (default
  64); crossing the bound is a `retry-discard-flood` violation, so
  a spoofed Retry flood is never free.
- **`noteOutgoingInitial({token})`** enforces the echo: before any
  Retry is accepted the token must be absent
  (`unexpected-initial-token` otherwise); in `retry-accepted`
  every Initial must carry the exact accepted token
  (`retry-token-missing` / `retry-token-mismatch`); in
  `established` the token may be dropped, but if present it must
  still match. Digest comparison is constant-time. Denied Initials
  are not counted as sent.
- **Latch**: violations reaching `maxViolations` (default 8) latch
  `failed`; later calls are denied `guard-failed` until `reset()`
  starts a fresh attempt. The guard never decides to close; the
  caller maps `failed` to its own close path.
- Inputs are exact-keys validated; invalid shape throws and mutates
  nothing. `snapshot()` exposes counts/flags only — no token, no
  digest, no connection IDs.

## Honest limits

- Accounting only: no packet parsing (the caller extracts the token
  and asserts integrity-tag verification), no Retry issuance
  (server-side issuance stays with return-routability), no
  connection-ID handling (the Retry's source connection ID binding
  stays with the connection-id guard at wiring), no close decision.
- Attempts that begin by echoing a NEW_TOKEN token are out of
  scope: this instance models a tokenless start, so a prior-token
  Initial would read as `unexpected-initial-token`. Wiring must
  either skip the guard for such attempts or extend it with an
  explicit prior-token mode first.
- Treating unverified/empty/oversized Retry as a violation (rather
  than RFC 9000's silent discard) is this slice's fail-closed
  policy; tune `maxViolations` at wiring if the deployment prefers
  RFC-literal tolerance.
- No WAN/NAT claim. The external 72h canary (hosts/cost/CA/genesis/
  TTL) remains Lucas's gate, untouched.
