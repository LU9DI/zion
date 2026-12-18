# Epoch-end NACK: tail-loss recovery (opt-in)

Residual from #218: `createReorderReceiver().nack()` only reports gaps
below the highest buffered cell, so losing the final cells of a stream
(tail loss, nothing buffered past the gap) was undetectable and stalled
delivery permanently.

`nackThrough(endSeq)` closes it: the sender announces the last data seq
of an epoch (e.g. at flush) and the receiver reports missing seqs in
`[expected, endSeq]`.

- Missing capped at 64/round (sender nack cap) with `complete:false`;
  repeat after each retransmit round until `complete:true`. Scan cost
  is bounded even for a forged far-future `endSeq`; the sender fails
  such a nack closed if the seqs were never retained.
- Duplicate epoch-end after completion: `missing: []`, `complete: true`
  (idempotent).
- Malformed `endSeq` throws, receiver state unchanged. Disabled
  receiver: empty report (exact passthrough preserved).
- No wire/default change: opt-in, unwired, no crypto claim. The epoch
  announcement itself (transport/authentication) is not in this slice;
  a forged announcement can only trigger bounded retransmit requests
  for retained seqs, never partial delivery.

Measured (local deterministic, 2026-12-17): 300000 B frame, last 70
cells dropped, `nack()` blind (`missing: []`), round 1 = 64 missing
`complete:false`, round 2 = 6 missing `complete:true`, recovered
byte-exact in order. Suite: traffic-shaping 23/23.

Limits: no timer (announcement-driven only), no WAN/NAT/skew proven,
does not replace the external 72h canary (Lucas gate:
hosts/cost/CA/genesis/TTL).

## Tail-loss fuzz (deterministic, seed 20261217)

`runTailLossFuzzExperiment` (40 trials): random tail drop (>=1 final
cell, 533 total) + interior loss (139), block reorder, duplicates
(139) and retransmit loss (170); invariant checked after every
receive — emitted frames are always an exact prefix of the originals
(no partial/duplicate emission), each `nackThrough` list is exactly
the first <=64 undelivered seqs with exact `complete`, and recovery
is byte-exact in <=4 rounds (96 total). Forged endSeq caps at 64 and
fails closed at the sender; evicted/malformed likewise, state
unchanged. Gate pass, exact replay under the fixed seed.

Bug found by the edge case, fixed: when the 64 cap landed exactly on
the last missing seq with the remainder already buffered,
`complete` was `false` despite a complete list (wasted round-trip).
The completion scan stays bounded (only when the remaining span fits
the window-bounded buffer). Regression test included.

## Wiring into the canary fault rig (opt-in flag, default off)

`runCanaryFaultExperiment({ nackThroughRecovery: true })` in
`src/canary-fault-gate.js` (CLI: `npm run canary:fault-gate --
--nack-through`) wires the recovery path into the deterministic
72-epoch rig/replay. Default off preserves the original loss fault
(first data cell withheld, direct emulated retransmission) and every
metric. Flag on: the sender side retains emitted data cells
(`createRetransmitSender`, cap 256/direction), the loss fault
withholds the epoch's tail data cells instead (chat last 2, control
its only data cell, every 8th epoch), plain `nack()` is verified
blind, and recovery runs only through `nackThrough(epochEndSeq)`
rounds into `handleNack()` -- the withheld cells are never handed
back directly. A forged far epoch end (capped at 64) fails closed at
the sender and a malformed endSeq throws, state unchanged; the gate
evaluator fails a flagged run that lacks exact tail-loss evidence.

Measured (deterministic, seed 20261217): 18 tail-loss epochs
(9 chat + 9 control), 27 tail cells withheld and 27 retransmitted in
18 bounded rounds, `nack()` blind 18/18, all 72 epochs per class
recovered byte-exact in order, zero partial/duplicate deliveries,
wire invariant across classes unchanged, exact replay under the
fixed seed. No wire/default change; the epoch-end announcement is
harness-local (real transport/auth stays out of slice) and this does
not replace the external 72h canary (Lucas gate:
hosts/cost/CA/genesis/TTL).

## Authenticated endSeq wire (opt-in flag, default off)

`EPOCH_END {endSeq:uint32}` now rides the real `PeerTransport` behind
`allowEpochEnd` (default off, both ends), wired to `nackThrough` by
`src/epoch-end-wire.js` (`EpochEndWire`, `enabled` default false).
Contract, fail-closed at every layer:

- `allowEpochEnd` requires a protocol genesis: announcements only
  travel on handshake-authenticated, identity-bound sessions (signed
  frame + replay guard + `boundNodeId` == signer). Legacy mode has no
  session binding -- any self-signed identity could announce -- so
  the constructor refuses the flag there, and the transport destroys
  inbound / refuses outbound `EPOCH_END` whenever the flag is off,
  even if the type is smuggled into a custom `allowedTypes`.
  Default/legacy wire is unchanged (`EPOCH_END` is not a default
  type; exact `{type, endSeq}` shape enforced inbound, outbound and
  in the official-mode operation validator).
- The bridge additionally requires the announcer to be the one
  expected peer for that receiver: a forged frame (tampered after
  signing), a correctly signed pre-handshake frame, and a fully
  authenticated wrong-peer announcement are all rejected before
  `nackThrough`, receiver state unchanged, `onNack` never called.
- An accepted announcement only reports missing seqs (<=64/round);
  it emits no frames, so partial/duplicate emission stays impossible
  -- delivery still goes through the reorder receiver, and a
  duplicate announcement after completion is idempotent
  (`missing: []`).

Measured (loopback, deterministic): 120000 B frame, last 9 cells
withheld, `nack()` blind, one authenticated announcement recovered
byte-exact exactly once; duplicate announcement re-emitted nothing.
Suite: `test/epoch-end-wire.test.js` 4/4. Not wired into
bootstrap-join by default; loopback proves the contract, not
WAN/NAT/skew, and this does not replace the external 72h canary
(Lucas gate: hosts/cost/CA/genesis/TTL).

## Authenticated epoch-nack return wire (opt-in flag, default off)

`EPOCH_NACK {seqs:uint32[<=64]}` closes the loop the endSeq wire left
open: `EpochEndWire.onNack` produced a `nackThrough` report on the
receiver with no wire back to the sender. It rides the same
`allowEpochEnd` opt-in (default off, both ends, genesis required --
legacy mode has no session binding, so any self-signed identity could
nack), wired by `src/epoch-nack-wire.js` (`EpochNackWire`, `enabled`
default false). Contract, fail-closed at every layer:

- Exact shape inbound, outbound and in the official-mode operation
  validator: only `{type, seqs}`, seqs strictly increasing uint32
  (no duplicates), cap 64 (the `nackThrough`/sender nack cap). The
  transport destroys inbound / refuses outbound `EPOCH_NACK` whenever
  the flag is off, even if the type is smuggled into a custom
  `allowedTypes`; default/legacy wire is unchanged. A `nackThrough`
  report crossing the uint32 wrap (missing `[4294967294, 4294967295,
  0, 1]`) is split by `sendNack` into one strictly increasing frame
  per run (`splitNackSeqs`); non-wrap reorders (e.g. `[5, 3]`) stay
  malformed and send nothing. The cell codec encoder gained the
  matching opt-in `startSeq` (default 0, byte-identical) so the wrap
  is reachable/testable without 2^32 cells; seq increments wrap
  modulo 2^32 like the receiver/decoder.
- The sender bridge additionally requires the nacker to be the one
  expected peer for that sender: a forged frame (tampered after
  signing), a correctly signed pre-handshake frame, and a fully
  authenticated wrong-peer nack are all rejected before
  `createRetransmitSender.handleNack`, sender state unchanged.
- Only retained cells are retransmitted: a seq never retained or
  already evicted fails the whole nack closed atomically (no partial
  retransmit) and consumes no budget. Anti-amplification: accepted
  nacks are bounded per peer by a frame+cell budget per window
  (defaults 32 frames / 1024 cells / 60 s, configurable); over-budget
  nacks are rejected before `handleNack`, state unchanged. A
  duplicate nack retransmits the same retained cells and the reorder
  receiver drops every duplicate (idempotent delivery, still counted
  against the budget); an empty seqs list is an accepted no-op.

Measured (loopback genesis sessions, deterministic): 300000 B frame
= 74 cells, last 70 withheld, `nack()` blind, no partial emission;
round 1 `EPOCH_END` -> `EPOCH_NACK` 64 seqs (`complete:false`) ->
64 cells retransmitted, still no emission; round 2 re-announce ->
`EPOCH_NACK` 6 seqs (`complete:true`) -> recovered byte-exact
exactly once (70 cells retransmitted total, exact withheld seqs).
Duplicate announcement after completion sent no new `EPOCH_NACK` and
re-emitted nothing; a duplicate `EPOCH_NACK` (6 seqs) retransmitted
6 cells, all dropped as duplicates, still one delivery. Suites:
`test/epoch-nack-wire.test.js` 4/4, `test/epoch-end-wire.test.js`
4/4, related transport/validator/traffic-shaping 98/98, full local
suite 1868 pass / 2 skipped / 0 fail (1870 tests). Not wired into bootstrap-join by default; loopback proves the
contract, not WAN/NAT/skew, and this does not replace the external
72h canary (Lucas gate: hosts/cost/CA/genesis/TTL).

## Authenticated epoch-cell data plane (opt-in flag, default off)

`EPOCH_CELL {cell:base64}` carries the shaped cells themselves over
`PeerTransport` behind `allowEpochCells` (default off, both ends,
genesis required -- legacy mode has no session binding, so any
self-signed identity could inject cells), wired by
`src/epoch-cell-wire.js` (`EpochCellWire`, `enabled` default false).
Until this slice only the control loop crossed the transport
(`EPOCH_END`/`EPOCH_NACK`); initial and retransmitted cells were
handed to the reorder receiver in-process. Contract, fail-closed at
every layer:

- Exact shape inbound, outbound and in the official-mode operation
  validator: only `{type, cell}`, canonical base64 of exactly
  4096 B with shaped-cell magic/version. The transport destroys
  inbound / refuses outbound `EPOCH_CELL` whenever the flag is off,
  even if the type is smuggled into a custom `allowedTypes`;
  default/legacy wire is unchanged and `EPOCH_END` stays a separate
  opt-in. CRC, seq window, duplicate/conflict and stream parsing
  stay in the reorder receiver, which throws before mutating state,
  so a corrupt cell never causes partial/duplicate emission; cover
  cells are accepted and emit nothing.
- The bridge additionally requires the sender to be the one
  expected peer for that receiver: a forged frame (tampered after
  signing), a correctly signed pre-handshake frame, and a fully
  authenticated wrong-peer cell are all rejected before the
  receiver, state unchanged. Inbound cells are bounded per peer by
  a window budget (defaults 8192 cells / 60 s, configurable)
  counted on every shape-valid attempt from the expected peer, so
  invalid-cell floods cannot bypass it.
- Outbound, `sendCells` validates the whole batch before sending
  any of it and retains data cells in the retransmit sender before
  the first write (cover cells are sent, never retained), so a
  nack can always answer for a cell that was sent; a mid-batch
  transport refusal leaves earlier cells sent, safe because
  delivery and retransmission are idempotent.

Measured (loopback genesis sessions, deterministic): 300000 B frame
= 74 cells, first 4 sent as `EPOCH_CELL`, last 70 retained but never
sent (simulated tail loss), `nack()` blind, no partial emission;
round 1 `EPOCH_END` -> `EPOCH_NACK` 64 seqs -> 64 `EPOCH_CELL`
retransmissions, still no emission; round 2 re-announce -> 6 cells
-> recovered byte-exact exactly once. All 74 cells crossed the
transport exactly once (initial + retransmitted); duplicate
announcement after completion sent nothing new. Suite:
`test/epoch-cell-wire.test.js`. Not wired into bootstrap-join by
default; loopback proves the contract, not WAN/NAT/skew, and this
does not replace the external 72h canary (Lucas gate:
hosts/cost/CA/genesis/TTL).
