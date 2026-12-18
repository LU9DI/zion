# Epoch delivery-rate estimator (opt-in, unwired)

`EpochDeliveryRateEstimator` measures, per peer, the rate at which
epoch cells are actually being delivered — the ACK clock — so a
future wiring of the pacing gate and congestion window has an
evidence-based rate instead of only a fixed configured constant
(pacing default 100 cells/s) and loss/ECN reaction (AIMD).

It is **opt-in (`enabled` default false), unwired, and timer-free**.
Disabled, it never fabricates a rate: `estimate()` returns
unavailable with reason `disabled` and no state is held, so default
behavior and the wire are unchanged.

## Semantics

- `register(peerId, nowMs)` anchors the peer's ACK clock.
- `noteAck(peerId, ackedCells, nowMs)` reports newly acknowledged
  cells. Feed only authenticated cumulative/selective ACK advance
  (e.g. from the retransmit ledger); duplicate or retransmit ACKs
  must not be double-counted — the estimator cannot tell.
- Acked cells accumulate until at least `minIntervalMs` (default
  10) has elapsed since the anchor, then one sample is taken:
  `rate = pendingCells / elapsed` in integer milli-cells/s.
  Sub-interval ACK bursts (ACK compression) cannot mint an
  inflated instantaneous rate, and `dt = 0` never divides.
- `estimate(peerId, nowMs)` is a windowed max filter (BBR-style):
  the highest sample still fresh within `windowMs` (default
  10000; a sample exactly `windowMs` old is expired). App-limited
  samples only underestimate, so max is the right shape; expiry
  bounds how long a stale high rate survives path degradation.
  With no fresh sample the estimate is unavailable
  (`no-fresh-sample`) — fail closed: keep the configured
  conservative rate, never trust an ancient measurement forever.
- Samples are capped at `maxCellsPerSec` (default 100000) and
  capped samples are counted, so a forged or buggy ACK report
  cannot push the estimate past the cap. Per-call `ackedCells`
  (`maxAckCells`, default 8192) and pending accumulation
  (`maxPendingCells`, default 65536) are bounded; exceeding
  either throws with nothing mutated.
- Peer table `maxPeers` (default 256) fails closed with no
  eviction; the per-peer sample ring (`maxSamplesPerPeer`,
  default 32) overwrites the oldest sample. Unknown peers throw
  creating nothing; duplicate register throws; per-peer clock
  regression throws unmutated.
- `unregister()` throws while acked cells are pending un-sampled;
  `abandon()` is the explicit, counted discard.
- `snapshot()` returns counts only — no peer IDs, no per-peer
  rates.

Shaped cells are fixed-size, so cells/s is proportional to
bytes/s. The estimate is evidence, not permission: egress,
fair-share, flow credit, congestion window and pacing still bound
every send.

## Non-claims

Not congestion control, pacing, flow control, RTT/RTO estimation,
loss detection, authentication, a sender, timer, or wire format.
Not persistence (restart forgets all samples, fail-closed to the
configured rate). No claim that a windowed max equals true
bottleneck bandwidth under arbitrary ACK manipulation — the cap
and minimum interval bound, not eliminate, that risk. No
WAN/NAT/public-network claim; evidence is local only and the
external 72h canary remains a separate gate.
