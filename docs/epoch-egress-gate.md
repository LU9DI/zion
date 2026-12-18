# Epoch egress gate (opt-in, unwired)

Sender-side admission for shaped epoch cells. Every inbound epoch
plane is window-bounded (`EPOCH_CELL` 8192 cells/60 s per peer in
`src/epoch-cell-wire.js`, plus the queued aggregate layers), but
outbound was not: `EpochCellWire.sendCells()` accepts an unbounded
batch, base64-encodes all of it, retains data cells and writes every
frame. With multi-peer epoch sessions that is unbounded 4096 B-cell
egress per peer, and retransmissions triggered by peer NACKs compete
with new data and cover for the same uplink — a local bug or a
retransmit storm can saturate egress, destroy the shaping cadence,
and starve the retransmissions that close tail loss.

`EpochEgressGate` (`src/epoch-egress-gate.js`) is the admission layer
a composer calls immediately before `sendCells()`. It is opt-in
(`enabled` default `false`), fail-closed, and unwired: no default or
wire change, nothing in bootstrap-join.

## Contract

- `register(peerNodeId)` / `unregister(peerNodeId)` — local caller
  only, with the transport-authenticated (genesis-bound) peer id.
  Active peers are capped (`maxPeers`, default 32); the accounting
  table is bounded (`maxTracked`, default 1024) and fails closed
  instead of evicting a live spent tombstone.
- `tryAcquire(peerNodeId, cells, kind)` — `kind` is `'data'`,
  `'retransmit'` or `'cover'`. Atomic: the whole batch is admitted
  and charged, or nothing is charged and the caller must send none
  of it (split the batch or wait `retryAfterMs`). Batch size is
  capped (`maxBatchCells`, default 64, mirroring the NACK cap).
- Budgets, per window (`windowMs`, default 60 s), none with an off
  value: per-peer cells (default 8192, mirroring the inbound
  `EPOCH_CELL` budget), aggregate cells across all peers (default
  32768, ~128 MiB/min), and an aggregate cover sub-cap (default
  8192) so cover generation gone wrong cannot crowd out data.
- Retransmit reserve: `'data'` and `'cover'` may only spend up to
  `aggregateCellsPerWindow - retransmitReserveCells` (default
  reserve 4096); only `'retransmit'` may spend the reserve, so
  new-data/cover floods cannot crowd out tail-loss recovery.
  Rejections distinguish `'retransmit-reserve'` from
  `'aggregate-budget'`.
- No refunds: acquired cells stay spent even if the downstream send
  then fails (`sendCells` may already have written earlier cells of
  the batch; refunding would allow double-spend). Churn cannot
  refund either — `unregister()` keeps the spent count as a
  tombstone until the window rolls, and re-registering in the same
  window inherits it.
- Unknown/unregistered peers reject (`'unknown-peer'`) and create no
  state; there is no wire parser, so a remote peer cannot grow the
  table. A backwards clock never reopens a window or shortens
  `retryAfterMs`; an invalid clock rejects without charging.
- Disabled is not a passthrough: `tryAcquire` rejects with
  `'disabled'`, `register`/`unregister` throw, mirroring the epoch
  wires. Malformed input (bad id, non-positive cells, unknown kind,
  impossible cap combinations) throws.
- `snapshot()` exposes counts only — no peer IDs.

## Non-claims / dedupe

- Not the queued fair-share gate (inbound aggregate starvation) and
  not the queued NACK registry (inbound-triggered retransmit
  budget): this bounds the sender's total egress across
  data/cover/retransmit and all peers, which neither covers.
- Not `AdaptiveTransferScheduler`: that queues bytes submitted
  through it (epoch sends go straight to `transport.send`), has no
  per-peer/per-class accounting, and queueing delay is the wrong
  tool for burst-cadence cells. This gate admits or rejects; it
  never queues, paces or delays.
- Local evidence only (in-process, synthetic ids, fake clock, real
  `EpochCellWire` composition on a fake transport). No WAN/NAT or
  public-network claim; the external 72h canary remains a Lucas
  gate (hosts/cost/CA/genesis/TTL).
- Wiring the gate into bootstrap-join / the queued registries and
  choosing production budget values are future routine/GPT
  decisions, not done here.
