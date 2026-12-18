# EpochLossDetector (opt-in, unwired, default off)

Loss declaration for the epoch plane, RFC 9002 style. The RTO
estimator (night23) estimates when to stop waiting, the NACK
coalescer/registry (nights 7/19) ask for missing cells, the AIMD
congestion window (night24) and retransmit ledger (night28) react
to loss, and the delivery-rate estimator (night32) measures the
result — but nothing owned the decision of *which* in-flight cells
are declared lost, and by which rule. This slice is that single
owner, so every consumer agrees about the same cell.

## Rules

One instance per session; the caller owns peer identity,
retransmission and any timer (this module sets none).

- `recordSent(seq, nowMs)` — seq strictly increasing (retransmits
  carry a fresh seq, as in QUIC; the sequence allocator, night22,
  already guarantees monotonicity). Bounded in-flight table
  (`maxInFlight`, default 4096): at capacity it returns
  `table-full` instead of evicting a tracked cell, because eviction
  would silently forgive a possible loss.
- `onAck(ackedSeqs, nowMs)` — duplicate-free batch; an ack for a
  seq never sent throws, mutating nothing. Duplicate acks are
  counted, not errors. A late ack of a declared-lost cell counts
  as a *spurious loss* (it was reordering, not loss), so threshold
  mis-tuning is visible. Recently lost seqs are remembered in a
  bounded history; forgetting only degrades that metric.
- `detect(nowMs, smoothedRttMs, latestRttMs)` — declares lost every
  in-flight cell older than the largest acked seq that meets either
  rule (packet threshold checked first):
  - packet threshold: `largestAcked - seq >= packetThreshold`
    (default 3);
  - time threshold: age `>= max(smoothed, latest) * 9/8`.
  Cells at/after the largest acked seq are never declared here:
  silence is the RTO/PTO path's job, not evidence of loss. Each
  cell is declared at most once; lost seqs are returned sorted,
  split by rule.
- `nextLossDeadlineMs(smoothedRttMs, latestRttMs)` — earliest time
  a time-threshold declaration could fire, or `null`, so the
  caller can arm its own timer instead of polling.

Disabled (default) holds no state and declares nothing; default
behavior and wire are unchanged. Clock regression and invalid
input throw, mutating nothing. `snapshot()` is counts only.

## Non-claims

Declares loss; retransmits nothing, parses no wire, authenticates
nobody. Thresholds are the RFC 9002 defaults, not measurements from
any real path. No WAN/NAT/public-network claim; the external 72h
canary remains Lucas's gate (hosts/cost/CA/genesis/TTL), and tuning
against it is future work. Relay-first and the opt-in, fail-closed
public profile are untouched.
