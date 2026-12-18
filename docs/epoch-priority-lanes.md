# Epoch priority lanes (opt-in, unwired, default off)

`EpochPriorityLanes` (`src/epoch-priority-lanes.js`) decides the
dequeue order of already-admitted epoch cells. Admission/volume
guards (egress, fair-share, flow credit, congestion window,
admission waitlist) decide whether and how much may be sent; none
decided order, so bulk queued first could delay control cells
(EPOCH_NACK / EPOCH_END / heartbeat probes) and stall tail-loss
recovery and graceful drain behind bulk transfer.

## Semantics

- Four fixed lanes, highest first: `control`, `high`, `normal`,
  `low`. `enqueue(lane, ref, nowMs)` appends an opaque caller ref
  (no payload stored); `dequeue(nowMs)` returns the head of the
  highest non-empty effective lane, FIFO within an effective lane.
- Aging prevents starvation: one lane of promotion per `agingMs`
  waited (default 5000), but never into `control` — aged bulk can
  overtake fresh `normal`/`high` traffic yet never delays a genuine
  control cell. `agingMs: 0` is pure strict priority, chosen
  explicitly by the caller.
- Bounded and fail-closed: `maxPerLane` (default 256) and
  `maxTotal` (default 1024). Full rejects with
  `lane-full`/`queue-full` and never evicts — a low cell can never
  displace a queued control cell, and nothing queued is silently
  dropped. A ref already queued is rejected (`duplicate-ref`) so a
  cell cannot be scheduled twice; it frees on dequeue/purge.
- `peek(nowMs)` is non-mutating; `purge(lane)` drops one lane and
  returns the count (e.g. bulk lanes at drain time).
- Monotonic clock: a regressed `nowMs` throws and mutates nothing.
- Disabled (default): queues nothing, dequeues nothing; default
  behavior and wire are unchanged. `snapshot()` is counts only —
  per-lane depths and totals, no refs.

## Caller contract

Enqueue only cells already admitted by the egress/fair-share/
flow-credit guards; classify `control` strictly (NACK/END/probe),
never bulk. Dequeue grants no permission to send — the normal send
path still applies. Pairs with the drain coordinator (purge bulk,
let control flush) and the heartbeat monitor (probes as control)
at wiring time.

## Non-claims

Not admission or flow control, not a sender or wire format, not
receive-side duplicate suppression, not QoS on any real network.
No WAN/NAT/public-network claim (NAT hole-punch still not
implemented). Evidence is local unit tests only; the external 72h
canary remains a separate gate.
