# Epoch MAX_STREAM_DATA guard (opt-in, unwired)

`EpochMaxStreamDataGuard` (`src/epoch-max-stream-data-guard.js`) is a
sender-side, per-stream flow-control limit for the epoch plane, in
the spirit of QUIC MAX_STREAM_DATA / STREAM_DATA_BLOCKED
(RFC 9000 sections 4.1 and 19.10/19.13). It is **opt-in
(`enabled` defaults to `false`), unwired, and timer-free**: with
the default, every method returns `{ status: 'disabled' }`, no
state is held, and default behavior/wire are unchanged.

## Why

Connection-level MAX_DATA (night54) bounds aggregate bytes across
all streams and explicitly enforces no per-stream limit; max
streams (night49) counts streams; final size (night53) fixes
inbound per-stream ends; receiver flow credit (night18) bounds
what we grant. Nothing remembered the peer's cumulative
per-stream limit, so a sender could overrun one stream's receive
buffer inside the connection limit, or accept a regressed
per-stream limit and wedge/double-spend that stream's credit.

## Semantics

One instance per peer/connection. The caller reports limit
advertisements and asks before sending **new** data;
retransmissions do not consume credit and must not be reported.
Stream keys are opaque caller strings, never exposed in
`snapshot()` (counts/flags only), and must never be reused for a
different stream after `forget()`.

- `observeLimit(key, limit)` — increase accepted (clears that
  stream's pending blocked state); equal is an idempotent
  duplicate; lower (including below `initialLimitPerStream` on a
  never-seen stream) latches `failed`
  (`stream-limit-regressed`), never applied; above
  `hardCeilingPerStream` (default 2^40) denied unmutated
  (`limit-above-ceiling`), consuming no table slot.
- `trySend(key, bytes)` — admitted iff `bytes` fit the stream's
  remaining credit; otherwise denied unmutated
  (`stream-flow-control-blocked`), no partial admission.
- `admitBlockedSignal(key)` — one STREAM_DATA_BLOCKED-style
  signal per distinct limit value per stream, only after a
  denial at that limit; a limit increase re-arms it.
- `closeStream(key)` / `forget(key)` — caller asserts the stream
  is finished; late frames for a closed stream are denied
  unmutated (`stream-closed`), and only closed streams can be
  forgotten to free a table slot.
- Table bounded by `maxStreams` (default 1024, cap 2^20);
  new streams past the bound are denied fail-closed
  (`stream-table-limit`), never evicted silently.
- While `failed`, mutating methods account only
  `rejectedAfterFailure`; only `reset()` clears the latch.
  Invalid input throws, mutating nothing.

## Non-claims

Decides only: stores no payload, parses no wire, enforces no
connection-level limit, delivers nothing, schedules nothing.
Buggy vs hostile peer are indistinguishable (same safe
latch/denial). No WAN/NAT/public-network claim. Whether the
initial limit/ceiling fit real peers is a canary question; the
external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL). Wiring (frame call sites, chunk
splitting, teardown on latch) is a separate, later slice.
