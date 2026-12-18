# EpochKeyScheduleGuard (opt-in, unwired)

`src/epoch-key-schedule-guard.js` — TLS 1.3 key-schedule
stage discipline for the epoch plane, in the spirit of
RFC 8446 section 7.1. Default `enabled: false`, unwired:
disabled admits everything and records nothing, so default
and wire behavior are unchanged. No timers, no clock, no
RNG. No secret material ever crosses the API — only
stage/kind names and derived-secret lengths.

## Why

Key-usage budgets when traffic-key material is spent,
key-update owns post-handshake phase updates, and
epoch-transition decides which epoch a receiver accepts —
but nothing owns the derivation schedule itself. Without
this guard, deriving a binder or 0-RTT traffic secret
without a PSK, deriving application/exporter secrets
before the server Finished, deriving the resumption secret
before the client Finished, retaining the early/handshake
secret to derive from it after the schedule moved on,
discarding a stage secret before its successor exists, or
accepting a derived secret whose length is not the
negotiated hash length passes every other guard.

## API

One instance per connection attempt. Options:
`{ enabled = false, maxBinders = 4 }` (`maxBinders` 1..16).

- `noteEarlySecret({hashBytes, psk, secretBytes})` — pins
  the hash length (32/48/64 only) and whether a PSK fed the
  early secret.
- `noteDerive({kind, secretBytes})` — one Derive-Secret
  output. Early kinds (`binder` up to `maxBinders`,
  `client-early-traffic`, `early-exporter`) require a PSK;
  handshake kinds are the two handshake traffic secrets;
  master kinds are the two application traffic secrets,
  `exporter` and `resumption`. Non-binder kinds derive
  exactly once; `resumption` requires the client Finished.
- `noteHandshakeSecret({secretBytes})` — requires the early
  secret; closes the early stage.
- `noteFinished({side})` — `server` requires both handshake
  traffic secrets; `client` requires the server Finished.
- `noteMasterSecret({secretBytes})` — requires the handshake
  secret, both handshake traffic secrets and the server
  Finished; closes the handshake stage.
- `noteDiscard({stage})` — `early` only after the handshake
  secret, `handshake` only after the master secret,
  `master` only after both application traffic secrets and
  the exporter. Deriving from a discarded stage is denied.
- `reset()` — initial state (throws when disabled).
- `snapshot()` — counts/flags only.

Every `secretBytes` must equal the pinned `hashBytes`.
Denials are fail-closed and unmutated (only the denials
counter moves): `already-early-secret`,
`unsupported-hash-length`, `secret-length-mismatch`,
`early-secret-pending`, `already-handshake-secret`,
`handshake-secret-pending`, `already-master-secret`,
`handshake-traffic-pending`, `server-finished-pending`,
`stage-not-reached`, `secret-discarded`,
`early-stage-closed`, `handshake-stage-closed`,
`psk-required`, `binder-limit`, `already-derived`,
`client-finished-pending`, `already-finished`,
`already-discarded`, `discard-too-early`. Invalid
shape/type (caller bug) throws unmutated.

## Caller contract and limits

Report the real derivations from the actual key schedule
and abort the handshake on any denial. The guard derives
nothing, parses no wire, sends no alert and verifies no
Finished MAC. Simplified RFC 8446: one hash length pinned
at the early secret, binder count bounded but not bound to
specific PSK identities, no early-data acceptance or
ticket issuance judgement (early-data/session-ticket
guards own those), no traffic-secret update judgement
(key-update owns it). No WAN/NAT claim; the external 72h
canary remains Lucas's gate (hosts/cost/CA/genesis/TTL).
