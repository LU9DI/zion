# EpochCongestionWindow (opt-in, unwired)

Per-peer AIMD congestion window in whole epoch cells for the epoch
plane. Default `enabled: false`: admits everything, records nothing,
feedback is a no-op, so default behavior and the wire format are
unchanged. Nothing wires this in yet; it sends nothing and parses no
wire frames.

## Why

Queued/merged epoch guards bound permission (egress gate, fair-share,
receiver flow credit, NACK budgets) and the RTO estimator decides when
loss is declared, but nothing adapts how much may be in flight to the
path. A fixed inflight cap floods slow relay paths (loss and
retransmits spend the other guards' budgets) or starves fast ones.

## Semantics

- `tryAcquire(peerId, cells=1)` — admitted iff
  `inflight + cells <= floor(cwnd)`; denial (`window-full`,
  `table-full`) mutates no peer state. A full peer table
  (`maxPeers`, default 256) fails closed for unknown peers instead of
  evicting a tracked peer, whose collapsed window would silently
  reset to the initial window.
- `ack(peerId, cells=1)` — releases inflight; slow start
  (`+cells` per ack) while `cwnd < ssthresh`, congestion avoidance
  (`+cells/cwnd`, ~+1 cell per RTT) at/above it; capped at
  `maxWindowCells` (default 1024). Defaults: initial window 10 cells,
  initial ssthresh 64, minimum window 1.
- `loss(peerId, cells=1)` — releases inflight; multiplicative
  decrease `ssthresh = cwnd = max(min, cwnd/2)`.
- `ecn(peerId)` — explicit congestion mark without loss: gentler
  `x0.8` decrease, inflight untouched.
- `timeout(peerId)` — `ssthresh = max(min, cwnd/2)`, cwnd collapses
  to the minimum, inflight cleared (all presumed lost); a late ack
  for those cells then throws instead of double-counting.
- Feedback (`ack`/`loss`/`ecn`/`timeout`) on an unknown peer throws:
  feedback never creates a peer. Feedback exceeding inflight throws
  and mutates nothing. Invalid peerId/cells/options throw.
- `window(peerId)` reads without creating a peer; `snapshot()`
  exposes counts only — no peer IDs, no per-peer windows.

## Caller contract

Feed `ack`/`loss`/`ecn`/`timeout` only from authenticated epoch
feedback, exactly once per cell admitted by `tryAcquire`
(ack xor loss xor timeout). Pair with the RTO estimator for timeout
detection and with the flow-credit gate for receiver capacity: the
effective inflight limit is the minimum of the two.

## Non-claims

Not a sender, not pacing, not receiver flow control, not
authentication. No WAN/NAT/public-network claim; evidence is local
and in-process only. The external 72h canary remains a separate gate.
