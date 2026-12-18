# Epoch gap watchdog (opt-in, unwired)

`src/epoch-gap-watchdog.js` — `EpochGapWatchdog`, `enabled`
default `false`. No wire type is added; default/legacy wire
unchanged. Local evidence only (in-process, synthetic peer
IDs, fake clock); no WAN/NAT/public-network claim. The
external 72 h canary remains a Lucas gate
(hosts/cost/CA/genesis/TTL).

## Gap

The reorder receiver delivers strictly in seq order and
buffers successors behind a missing cell (max 64 × 4096 B).
If that cell never arrives (retransmit retention evicted it,
nack budget spent, peer stream restarted), successors are
held forever, the buffer fills, and later cells throw
beyond-window: the stream wedges permanently with no resync
signal. Skipping the hole is unsound — the codec decoder
requires in-order seq, so buffered frames cannot be
delivered byte-exact past a gap.

Not covered by queued slices: the idle sweeper expires
sessions with *no* activity (a wedged peer keeps sending
successors/cover, so it never looks idle); the circuit
breaker quarantines *invalid* frames (wedged cells are
valid); the nack coalescer paces recovery requests but
never declares recovery hopeless.

## Semantics

- `register(peer)` / `unregister(peer)`: bounded table
  (`maxPeers` 32), duplicate registration throws, full
  table fails closed (never evicts a live peer). Unknown
  peers never create state.
- `noteGap(peer, bufferedCells)` (1..64): first note anchors
  the deadline; repeats only raise the peak buffered count
  and never re-anchor, so drip-fed successors cannot extend
  the peer's own deadline.
- `noteProgress(peer)`: local delivery truth; clears an
  unexpired gap. Remote peers cannot mint it.
- `tick(peer)`: `idle` / `watching` / `warn`
  (`warnAfterMs`, default 60 s) / `expired`
  (`gapDeadlineMs`, default 180 s = three 60 s nack-budget
  windows, so legitimate recovery incl. coalescer backoff
  gets its rounds first). Expiry latches: late progress
  does not clear it; resync is `unregister()` +
  `register()`.
- `sweep(onExpire)`: notifies the composer once per newly
  expired gap; a throwing callback leaves the peer
  un-notified for the next sweep.
- Backwards clock clamped; invalid clock rejects and
  mutates nothing. `snapshot()` is counts only, no peer
  IDs. Disabled is not a passthrough.

## Non-claims

Not loss detection, not retransmission, not idle expiry,
not a wire change. Wiring into a composer (feeding
`noteGap` from receiver state, `noteProgress` from local
delivery, teardown+rejoin on expiry) is a future
routine/GPT decision.
