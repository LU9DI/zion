# Epoch retransmit ledger (opt-in, unwired)

`EpochRetransmitLedger` (`src/epoch-retransmit-ledger.js`) is
sender-side bookkeeping for unacknowledged epoch cells: which seqs
are still unacked per peer, how many attempts each has had, and
when each is due for retransmission again.

It complements, and does not replace, the existing guards: the NACK
registry/coalescer and egress retransmit reserve decide whether a
retransmit may happen, the RTO estimator says how long to wait, the
sequence allocator owns seq uniqueness, and pacing/congestion/flow
credit bound sending. None of them remembers the unacked set.

## Contract

- `enabled` defaults to `false`; disabled is not a passthrough
  (`track` rejects, other operations throw). Nothing is wired into
  the send path by this slice.
- Register only authenticated peers. `track(peerId, seq, nowMs,
  rtoMs)` once per cell actually sent; duplicate seqs reject
  without resetting attempts, unknown peers create no state, and a
  full ledger (`maxUnackedPerPeer`, default 1024) rejects without
  evicting — stop sending to that peer instead.
- Feed only authenticated ACKs to `ack(peerId,
  cumulativeThroughSeq, selectiveSeqs)`. Validation is atomic; a
  cumulative ACK beyond the highest seq ever tracked throws and
  mutates nothing.
- Poll `due(peerId, nowMs)` (read-only): expired cells split into
  `retransmit` (attempts < `maxAttempts`, default 5) and
  `exhausted`. After a resend actually happens, call
  `markRetransmitted(peerId, seq, nowMs, rtoMs)`. Exhausted cells
  are never silently dropped — they stay tracked until ACKed or
  the caller tears the peer down.
- `unregister` refuses while cells are unacked; `abandon` is the
  explicit, counted discard. Peer table is bounded (`maxPeers`,
  default 256) with no eviction. Clock must be monotonic.
- `snapshot()` returns counts only — no peer IDs, no seqs.

## Non-claims

Not a sender, timer, RTO estimator, congestion/flow control, or
wire format; not persistence (restart forgets the ledger). No
WAN/NAT/public-network claim; evidence is local and in-process.
The external 72h canary remains a separate gate.
