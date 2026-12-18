# Epoch NACK coalescer (opt-in, unwired)

`EpochNackCoalescer` (`src/epoch-nack-coalescer.js`, `enabled`
default `false`, not wired into bootstrap-join or any wire) is a
receiver-side pacer a composer places between
`EpochEndWire.onNack` / gap detection and
`EpochNackWire.sendNack()`.

## Gap

Tail-loss recovery re-announces by design: `EpochEndWire` invokes
`onNack` on every EPOCH_END announcement and gap detection can
fire per arriving cell, yet nothing coalesces those events. Wiring
`onNack` straight to `sendNack()` emits one NACK frame per event,
each requesting up to 64 retained 4096 B cells, and burns the
nack wire's anti-amplification budget (defaults 32 frames / 1024
cells per 60 s) on duplicates of the same missing set. Once spent,
later legitimate NACKs are rejected over-budget and tail loss is
unrecoverable for the rest of the window — recovery exhausts
itself. Queued slices bound other things (nack registry:
multi-peer dispatch; circuit breaker: invalid frames;
egress/fair-share/flow-credit: data-plane writes); none paces the
NACKs themselves.

## Semantics

- `register(peer)` opens an empty pending set. Duplicate
  registration throws — a reset goes through `unregister()`
  first. The table is bounded (`maxPeers`, default 32) and fails
  closed instead of evicting.
- `noteMissing(peer, seqs)` merges a missing set (1..64 uint32
  seqs, mirroring the nackThrough/sendNack cap; input duplicates
  collapse). The first note after registration or progress
  returns `send-now` with the merged sorted batch, so recovery
  latency is unchanged. Further notes inside the interval return
  `coalesced` and only merge; seqs already pending are suppressed,
  never re-requested in a second frame. A note that would push
  pending past `maxPendingSeqs` (default 64, the wire cap) is
  rejected whole, merging nothing — the next re-announcement
  retries, and a partial merge would silently drop seqs.
- `flush(peer)` is the composer's timer tick: `idle` when nothing
  is pending, `coalesced` with `retryAfterMs` while the interval
  runs, else `send-now` with the pending batch (`splitNackSeqs`
  downstream still handles the uint32 wrap). Each send without
  intervening progress doubles the interval from
  `baseIntervalMs` (default 250 ms) up to `maxIntervalMs`
  (default 30 s).
- `noteProgress(peer, seqs)` records seqs the reorder receiver
  actually delivered: they leave pending and backoff resets, so
  the next genuine gap sends immediately. Progress is local-only
  truth; a remote peer cannot mint it to reset pacing.
- `unregister(peer)` drops all state; re-registering starts
  empty, bounded by the queued join-flap damping.

Local-only entry points, no wire parser: the composer feeds
`noteMissing()` only from the authenticated end/gap report and
`noteProgress()` only from local delivery. No wire type is added
and the default/legacy wire is unchanged. A backwards clock is
clamped; an invalid clock fails closed (nothing merged or sent).
`snapshot()` exposes counts only, no peer IDs. Disabled is not a
passthrough: `noteMissing`/`flush` reject and
`register`/`unregister`/`noteProgress` throw.

Non-claims: this is not the sender-side nack budget
(anti-amplification, unchanged), not retransmit retention, not
loss detection, and no WAN/NAT or external-canary claim — the
72 h external canary remains a Lucas gate
(hosts/cost/CA/genesis/TTL).
