# Epoch MAX_DATA guard (opt-in, unwired)

`EpochMaxDataGuard` (`src/epoch-max-data-guard.js`) is the sender-side
owner of the peer's cumulative connection-level flow-control limit, in
the spirit of QUIC `MAX_DATA` / `DATA_BLOCKED` (RFC 9000 §4.1,
§19.9/§19.12). It is **off by default** (`enabled: false`), unwired, and
has no timers; enabling it changes no default behavior or wire format
until a later wiring slice connects it.

## Why

Queued guards bound other things — receiver flow credit we grant
(night18), stream count (night49), per-stream final size (night53),
congestion in-flight bytes (night24) — but none remembers the peer's
cumulative `MAX_DATA`. Without an owner, a sender can overrun the
peer's receive buffer, or accept a regressed limit and wedge or
double-spend credit already used.

## Semantics

One instance per peer/connection. The caller reports advertisements
and asks before sending; the guard stores only cumulative counts.

- `observeLimit(limit)` — peer advertisement. Higher: accepted, clears
  pending blocked state. Equal: idempotent duplicate. Lower: latches
  `failed` (`limit-regressed`), never applied — the limit is cumulative
  and monotonic. Above the local `hardCeiling` (default 2^40 cumulative
  bytes): denied unmutated (`limit-above-ceiling`), previous limit
  kept, connection not killed over a value we can safely ignore.
- `trySend(bytes)` — admitted iff `bytes` fit the remaining credit
  (`limit - sent`); admission advances `sent`. Otherwise denied
  unmutated (`flow-control-blocked`), no partial admission. Report
  only first transmission of new stream-data bytes; retransmissions
  consume no flow-control credit and must not be reported.
- `admitBlockedSignal()` — admits one `DATA_BLOCKED`-style signal per
  distinct limit value, only after a `trySend` denial at that limit
  (`not-blocked` / `blocked-already-signaled` otherwise). A limit
  increase re-arms signaling.
- While `failed`, mutating methods account only
  `rejectedAfterFailure`; only `reset()` clears the latch, restoring
  `initialLimit` (default 0). Invalid input throws, mutating nothing,
  including while failed. Disabled: no state, `reset()` throws.
- `snapshot()` is counts/flags only — no peer identity, no content.

## Limits / non-claims

Decides only: stores no payload, parses no wire, enforces no
per-stream limit, delivers and schedules nothing. A buggy peer and a
hostile peer are indistinguishable (same safe latch/denial). No
WAN/NAT/public-network claim. Whether `initialLimit`/`hardCeiling` fit
real peers is a canary question; the external 72h canary remains
Lucas's gate (hosts/cost/CA/genesis/TTL). Wiring (frame call sites,
chunk splitting, teardown on latch) is a separate, later slice.
