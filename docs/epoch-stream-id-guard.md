# EpochStreamIdGuard (opt-in, unwired)

Stream-ID space admission for the epoch plane, in the spirit of
RFC 9000 section 2.1. Default off (`enabled: false`), not wired
into any transport path, no timers, no clock. Enabling it changes
nothing until a caller explicitly feeds it decoded stream IDs;
default behavior and wire are unchanged.

## Why

Queued guards bound how many streams may be open (MAX_STREAMS),
how much data each may carry (MAX_STREAM_DATA, flow credit) and
the final size a reset may declare — but none owns the ID space
itself. Without that owner a buggy/hostile peer can:

- open streams in the local endpoint's initiator space (bit 0),
  colliding with locally initiated streams;
- reopen a retired stream ID, resurrecting state already freed;
- use unidirectional IDs (bit 1) where the application never
  offered them;
- jump to a huge ID, forcing accounting for an unbounded run of
  implicitly opened streams (opening an ID implicitly opens
  every lower ID of the same type; IDs of a type step by 4).

## Contract

One instance per connection. `observe({streamId})` /
`retire({streamId})`, exact keys; `streamId` a non-negative
safe-integer number or a BigInt (the space runs to 2^62-1, past
`Number.MAX_SAFE_INTEGER`). Invalid shape throws, unmutated.

- Disabled: both calls return `{status:'disabled'}`, hold no
  state; `reset()` throws.
- First-seen legal ID: `{status:'opened', implicitOpened}` —
  skipped IDs of the same type are implicitly opened, bounded by
  `maxImplicitGap` (default 1024); a larger jump is denied
  `stream-id-gap-too-large`, unmutated.
- Already-open ID (explicit or implicit): `{status:'already-open'}`,
  not a violation — frames on an open stream are normal.
- `retire()` tombstones an open ID (`{status:'retired'}`).
  Double retire (`already-retired`) and retiring a never-opened
  ID (`unknown-stream`) are denied but not violations.
  Observing a retired ID is denied `stream-id-reuse` and is a
  violation: IDs are never reused within a connection.
- Violations, checked in order: `stream-id-out-of-range`
  (> 2^62-1), `wrong-initiator` (initiator bit is the local
  endpoint's; `peerRole` option, default `'server'`),
  `unidirectional-not-allowed` (`allowUnidirectional`, default
  true), `stream-id-reuse`, `stream-id-gap-too-large`,
  `tracked-capacity-exceeded` (open + tombstones would exceed
  `maxTrackedStreams`, default 65536 — fail closed, tombstones
  are never evicted, or reuse becomes possible again).
- At `maxViolations` (default 8) the guard latches failed:
  every later call is denied `guard-failed`, even for legal
  IDs, until `reset()` clears all state for a new connection.
- `snapshot()` exposes counts and flags only — no stream IDs,
  no peer identity.

## Limits

ID-space accounting only: no frame parsing, no stream data, no
concurrency limit (MAX_STREAMS keeps that), no close decision
(the caller maps `failed` to its close path). The gap/capacity
bounds are this slice's policy in the RFC 9000 section 2.1
shape; re-verify against the negotiated profile at wiring. No
WAN/NAT claim; the external 72h canary gate is untouched.
