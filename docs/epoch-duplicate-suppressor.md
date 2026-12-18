# Epoch duplicate suppressor (opt-in, unwired)

`src/epoch-duplicate-suppressor.js` — bounded duplicate suppression
for epoch cells keyed by `(peer, seq)`. Default off
(`enabled: false` = pass-through, records nothing), not wired into
any transport path; default behavior and wire format unchanged.

## Gap

The reorder receiver delivers strictly in seq order, but once a cell
falls behind the delivery point nothing remembers it was already
presented. A retransmit — or a replayed capture — of an
already-delivered cell is indistinguishable from a fresh one above
the reorder layer. Existing/queued pieces do not cover this: the
NACK coalescer paces retransmit requests, the gap watchdog declares
a wedged gap unrecoverable, the fair-share/flow-credit gates pace
volume, the circuit breaker quarantines invalid frames. None of
them suppresses a valid, already-seen `(peer, seq)`.

## Semantics

- `checkAndMark(peerId, seq)` atomically records first sightings
  (`fresh`) and reports repeats (`duplicate`).
- Per peer only a sliding window of `windowSize` seqs (default 1024)
  ending at the highest seq seen is retained; memory is bounded by
  `maxPeers` (default 256) × `windowSize`.
- A seq below the window floor is `stale-below-window` and rejected
  (fail-closed): it can no longer be proven fresh, so replaying old
  cells never reopens.
- Forward jumps advance the window and prune; gaps inside the
  window stay acceptable (ordering is the reorder layer's job).
- A full peer table rejects unknown peers (`table-full`) instead of
  evicting a tracked peer — eviction would reopen that peer's
  replay window.
- Invalid `peerId`/`seq` throws and mutates nothing.
- `unregister(peerId)` forgets a peer (session teardown / resync).
- `snapshot()` returns counts only, never peer IDs.

## Non-claims

Not authentication (a forged fresh seq passes), not loss detection,
not ordering, not retransmission. Evidence is local/in-process with
synthetic keys only; no WAN/NAT/public-network claim. The external
72h canary (hosts/cost/CA/genesis/TTL) remains a separate decision.
