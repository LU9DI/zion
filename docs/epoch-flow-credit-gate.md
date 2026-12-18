# Epoch flow-credit gate (opt-in, unwired)

`EpochFlowCreditGate` (`src/epoch-flow-credit-gate.js`, `enabled`
default `false`, not wired into bootstrap-join or any wire) is a
sender-side credit ledger a composer places in front of
`EpochCellWire.sendCells()`.

## Gap

Every existing/queued epoch bound rejects after the fact: inbound
budgets count cells already received, the egress gate caps local
writes per window, the circuit breaker quarantines invalid
frames. But the reorder receiver buffers only `maxBufferedCells`
(default 64) ahead of the expected seq and throws beyond it,
while a sender may write thousands of cells per window. Nothing
tells the sender how much room the receiver has, so a fast honest
sender overruns the reorder window, cells drop as invalid,
EPOCH_END/NACK tail-loss recovery repairs avoidable loss, and the
drops look like protocol abuse.

## Semantics

- `register(peer)` opens a zero-credit ledger (fail closed until
  the receiver advertises room). Duplicate registration throws —
  a reset goes through `unregister()` first. The table is bounded
  (`maxPeers`, default 32) and fails closed instead of evicting.
- `grant(peer, cumulativeLimit, grantSeq)` records a receiver
  advertisement, cumulative like a TCP/HTTP-2 window: at most
  `cumulativeLimit` cells sent in total this session. `grantSeq`
  must strictly increase and the limit must never decrease, so a
  replayed/reordered stale advertisement can neither inflate nor
  shrink credit. A grant leaving more than `maxOutstanding`
  (default 64, mirroring the reorder window) unconsumed is
  rejected whole, never clamped silently.
- `tryConsume(peer, cells)` atomically spends credit for a whole
  batch before any cell is written; insufficient, expired or
  unknown-peer credit spends nothing. No refund: a downstream
  partial send still spent the reserved window.
- Credit goes stale after `creditTtlMs` (default 30 s) without a
  fresh grant: consumption fails closed (`credit-expired`) until
  a higher-seq grant refreshes it. Expiry never resets cumulative
  counters, so refreshing cannot mint credit.
- `unregister(peer)` drops the ledger; re-registering is a new
  session at zero credit (the receiver window also restarts;
  join-flap damping bounds churn).

Local-only entry points, no wire parser: the composer feeds
`grant()` only from authenticated receiver advertisements. A
future advertisement wire type is a separate genesis-gated
decision — none is added here, and the default/legacy wire is
unchanged. Backwards clock is clamped; invalid clock fails
closed. `snapshot()` is counts and aggregate credit only, no
peer IDs. Disabled is not a passthrough: `tryConsume` rejects
and `register`/`grant`/`unregister` throw.

Not an egress budget (rate over time), not fair share (splitting
a shared window), not tail-loss recovery (repair after loss): it
only stops the sender overrunning the receiver's advertised
room. No WAN/NAT/public-network claim; the external 72 h canary
remains a Lucas gate (hosts/cost/CA/genesis/TTL).
