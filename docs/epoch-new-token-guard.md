# EpochNewTokenGuard

Opt-in, unwired, default-off guard for NEW_TOKEN issuance on
the epoch plane, in the spirit of RFC 9000 sections 8.1.3
and 19.7. Nothing imports it yet; enabling it changes no
default behavior and no wire format. No timers, no clock.

## Why

Frame admission (night60) already restricts NEW_TOKEN to
the application encryption level, session tickets
(night39) own ticket lifecycle, and return-routability /
anti-amplification guards own address-validation challenges
and budgets. None of them owns the tokens a peer hands us
for future address validation: who may issue one, how large
it may be, how many distinct tokens one connection may
stockpile, how often the same token may be re-sent, or
whether a consumed/discarded token may be issued again.
Without that owner a client-side peer can pose as a token
issuer, a hostile server can stockpile unbounded
bearer-like blobs in receiver memory, duplicate token
frames burn receiver work, and a retired token can be
resurrected after the receiver spent or discarded it.

## Semantics

- Only a server peer may issue (`peerRole`, default
  `'server'`); a client peer issuing is a
  `wrong-direction` violation, checked first.
- Tokens must be non-empty (`empty-token`) and at most
  `maxTokenBytes` (default 1024, `token-too-large`). Only
  the SHA-256 digest is stored, never the raw bytes; the
  caller keeps the raw token it accepted. `snapshot()`
  exposes counts only.
- Distinct stored tokens are bounded by `maxTokens`
  (default 16, `token-capacity-exceeded`) and aggregate
  length by `maxStoredTokenBytes` (default 8192,
  `stored-bytes-exceeded`). Fail closed, never evict.
- Re-issuing a stored token is a tolerated retransmit,
  bounded per token by `maxDuplicateTokens` (default 16,
  then `duplicate-token-flood`); duplicates consume no
  capacity or bytes.
- `consume()` / `discard()` retire a stored token into a
  tombstone set, freeing capacity and bytes. Re-issuing a
  tombstoned token is `token-reissued-after-retire`.
  Tombstones are bounded by `maxRetiredTombstones`
  (default 1024); retiring beyond that is denied
  `tombstone-capacity-exceeded` (not a violation) and the
  token stays stored. Retiring an unknown token is denied
  `unknown-token`, not a violation.
- Violation check order: `wrong-direction`, `empty-token`,
  `token-too-large`, `token-reissued-after-retire`,
  `duplicate-token-flood`, `token-capacity-exceeded`,
  `stored-bytes-exceeded`. At `maxViolations` (default 8)
  the guard latches `failed`; later calls are denied
  `guard-failed` until `reset()`.
- Disabled (default): every call returns
  `{status: 'disabled'}`, no state is held, `reset()`
  throws. Inputs are exact-keys validated, `token` must be
  a `Uint8Array`; invalid shape throws unmutated.

## Limits

Issuance accounting only: no frame parsing (caller
extracts decoded token bytes), no address validation, no
usable credential storage (digest only), no expiry clock
(the caller decides when to `discard()`), no close
decision (caller maps `failed` to its close path). Bounds
are this slice's policy in the RFC 9000 shape; re-verify
against the negotiated profile at wiring. One instance per
connection. No WAN/NAT claim.
