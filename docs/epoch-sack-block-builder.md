# Epoch SACK block builder (opt-in, unwired)

`src/epoch-sack-block-builder.js` — `EpochSackBlockBuilder`,
`enabled` default `false`, not wired into any epoch wire, no timers.

## Why

The queued retransmit ledger can already consume cumulative +
selective ACKs sender-side, and the queued ACK coalescer decides
*when* a cumulative ACK is due — but nothing on the receiver turns
the out-of-order cells held in the reorder buffer into bounded,
coalesced selective-ACK (SACK) ranges. A cumulative-only ACK tells
the sender nothing about which later cells already arrived, so it
retransmits cells the receiver is holding (spending NACK/egress
budgets) or the caller hand-rolls an unbounded seq list.

## Semantics

- **Disabled (default):** never fabricates selective information.
  `noteBuffered`/`noteBufferedBatch`/`noteCumulative` are no-ops
  returning reason `disabled`; `build()` returns `sack:false` with
  zero blocks, so the caller falls back to cumulative-only ACKs and
  default behavior/wire are unchanged. `register`/`unregister`/
  `abandon` throw while disabled — no state behind the flag.
- **Enabled:** `register(peerId, initialCumulativeSeq = -1)`, then
  `noteBuffered(peerId, seq)` per authenticated cell the reorder
  buffer actually holds. Seqs at/below the cumulative point are
  `already-cumulative` no-ops; repeats are idempotent `duplicate`
  no-ops. `noteBufferedBatch` is atomic — all validated first,
  all new seqs land or none do.
- **Bounds, fail-closed, nothing evicted, rejections mutate
  nothing:** peer table `maxPeers` 256; buffered cells per peer
  `maxBufferedPerPeer` 64 (mirrors the reorder buffer); a seq more
  than `maxWindowCells` 1024 above the cumulative point is rejected
  (forged/far-future seqs cannot pin SACK state); batch length
  `maxBatchCells` 256; seq space `0..2^32-1`. Duplicates and
  already-cumulative seqs stay no-ops even when the buffer is full.
- **`noteCumulative(peerId, cumulativeSeq)`** advances the
  cumulative point and prunes covered buffered seqs. Regression
  throws unmutated; a jump over `maxAdvanceCells` 4096 throws
  unmutated (forged delivery report).
- **`build(peerId)`** is read-only and idempotent: adjacent seqs
  coalesce into inclusive `{start, end}` blocks sorted by start,
  capped at `maxBlocks` 8. On truncation the lowest ranges
  (nearest the cumulative point) are reported with
  `truncated:true` and exact `omittedBlocks`/`omittedCells` —
  never silent. Building clears nothing: SACK repeats until the
  cumulative point covers the ranges.
- **`unregister()`** throws while cells are buffered; advance the
  cumulative point past them or `abandon()` (explicit, counted).
- **`snapshot()`** counts only — no peer IDs, no seqs.

## Caller contract

Register only authenticated peers; report only cells the reorder
buffer genuinely holds, never seqs merely seen and dropped; attach
`build()` output to the cumulative ACK already decided by the
coalescer/wire; treat truncated output as partial information, not
proof the omitted cells are missing. This slice grants no send
permission — egress/pacing guards still apply to the ACK itself.

## Non-claims

Not a sender, timer, ACK-timing decision, NACK, congestion/flow
control, or wire format (block encoding is the wire's job at wiring
time); not persistence (restart degrades SACK to cumulative-only,
never to false claims). No WAN/NAT/public-network claim — evidence
is local only; the external 72h canary remains a separate gate
(hosts/cost/CA/genesis/TTL).
