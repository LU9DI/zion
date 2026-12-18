# EpochMaxStreamsGuard (opt-in, unwired, default off)

Cumulative stream-count flow control for the epoch plane,
RFC 9000 §4.6 (`MAX_STREAMS` / `STREAMS_BLOCKED`) style. One
instance per peer/connection, two independent classes (`bidi`,
`uni`), only counts cross the API. No timers; the caller owns
stream objects, wire parsing and frame sending.

## Why

Byte credit (flow-credit), session registries and fair-share
budgets exist in the queue, but nothing bounds how many streams
a peer may ever open. Each stream carries state even when tiny
and short-lived, and a "concurrently open" limit refunds credit
on close, so open/close churn never hits any bound. The RFC
limit is cumulative: streams ever opened count, closing refunds
nothing, only an explicit limit increase admits more.

## Semantics

- `enabled: false` (default): holds no state, every method
  returns `disabled`, `reset()` throws. Default behavior and
  wire are unchanged.
- Sender side: `openStream(kind)` denied unmutated
  (`stream-limit`) once streams ever opened reach the peer's
  cumulative limit (`initialBidiLimit` / `initialUniLimit`,
  default 16 each); success returns the per-class sequence
  number (0-based, never reused). `closeStream(kind)` lowers
  active only — never refunds credit.
- `noteLimitUpdate(kind, newLimit)`: equal is an idempotent
  retransmit; greater raises the limit and clears any blocked
  episode; smaller (regression) or above `maxLimitCap`
  (default 2^20) is a peer protocol violation and latches
  `failed`, cleared only by `reset()`.
- Blocked signalling: a denied open latches one blocked episode
  per class; `shouldSendBlocked(kind)` is a pure query and
  `noteBlockedSent(kind)` clears it (spurious signal throws).
  A limit increase also clears the episode, so the peer is
  never flooded with repeat `STREAMS_BLOCKED`.
- Receiver side: peer streams count cumulatively against
  `advertisedBidiLimit` / `advertisedUniLimit` (default 16);
  `notePeerStreamOpened` beyond it latches `failed`.
  `raiseAdvertisedLimit` must strictly increase within the cap,
  else denied unmutated (caller policy error, no latch).
- Invalid input and caller bugs (closing with none active)
  throw, mutating nothing. `snapshot()` is counts and limits
  only — no peer IDs, no stream IDs, no timestamps.

## Non-claims

Decides only: opens no stream, parses no wire, sends no frame,
schedules nothing. Buggy and hostile peers are
indistinguishable (same safe latch). No WAN/NAT/public-network
claim; real-path interop is a canary question and the external
72h canary remains Lucas's gate (hosts/cost/CA/genesis/TTL).
Wiring (stream-open call sites, MAX_STREAMS frame handling,
raise policy) is a separate, later slice.
