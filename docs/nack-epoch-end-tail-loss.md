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
