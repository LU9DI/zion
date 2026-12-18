# Epoch connection-ID guard (opt-in, unwired)

`EpochConnectionIdGuard` owns the sequence-number bookkeeping of
peer-issued connection IDs (CIDs) on the epoch plane, RFC 9000
§5.1 / §19.15–19.16 style: which CIDs are active, which is in
use, what `retire_prior_to` has retired, and which retirements
still must be announced and acked. Without it, rotation is
ad-hoc: one CID reused across paths/epochs links them to an
observer, sending to an already-retired CID black-holes cells,
and a peer issuing CIDs (or forcing retirements) without bound
grows local state without limit. This guard is that accounting
decision and nothing else: it generates no CID, parses no wire,
sends no frame, proves no path, and starts no timers. The caller
owns the CID bytes; only sequence numbers cross this API.

## Semantics

- **Default off.** `enabled: false` (default): every method
  returns `disabled` and holds no state; `reset()` throws.
  Default behavior and wire are unchanged.
- **One instance per peer/connection.** `noteIssued({seq,
  retirePriorTo})` records one peer NEW_CONNECTION_ID.
  `retirePriorTo` retires every active seq below it into a
  bounded retirement queue; if the in-use seq is retired,
  `canSend()` goes false until `rotate()` picks a live CID —
  fail-closed, never silently keep sending on a retired CID.
- **Rotation prefers fresh.** `rotate()` picks the lowest
  never-used active seq (unlinkable), else the lowest active
  seq other than current, else `no-cid-available`. `useSeq(seq)`
  pins a specific active seq; a non-active seq is a caller bug
  and throws, mutating nothing.
- **Retirement handshake.** `drainRetirements(max)` returns
  seqs to announce (RETIRE_CONNECTION_ID) and moves them to
  awaiting-ack; `noteRetirementAcked(seq)` completes one.
  Queue + awaiting-ack is capped by `maxPendingRetirements`
  (default 32); the active set by `maxActiveCids` (default 8,
  the peer's `active_connection_id_limit` as configured).
- **Peer inconsistency latches `failed`** (reported, not
  thrown; clears only via `reset()`): `retirePriorTo > seq`,
  watermark regression, seq reissue (active, queued, awaiting,
  or below the watermark), active-limit excess after applying
  the frame's own retirements, or retirement-queue overflow.
  A latching frame mutates nothing except the latch/counters.
  Draining/acking retirements still works after failure, for
  cleanup.
- **Invalid input throws, mutating nothing** (types, ranges,
  unknown fields). `snapshot()` is counts plus state only: no
  seq values, peer IDs, addresses, or timestamps.

## Limits / non-claims

Decides only. It cannot distinguish a buggy peer from a hostile
one (same safe outcome: latch, stop trusting its CIDs). It does
not choose CIDs per path, schedule rotation, or guarantee
unlinkability — a caller that never calls `rotate()` gets no
privacy benefit. No WAN/NAT/public-network claim; whether
rotation unlinks real paths is a canary question, and the
external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL). Wiring (NEW_CONNECTION_ID /
RETIRE_CONNECTION_ID frame handling + rotation call sites) is a
separate, later slice.
