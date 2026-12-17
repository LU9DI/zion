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
