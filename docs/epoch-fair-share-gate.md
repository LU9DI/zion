# Epoch fair-share gate (opt-in, unwired)

`src/epoch-fair-share-gate.js` — admission layer for aggregate
epoch budgets. Default `enabled: false`, not wired into
bootstrap-join or any registry; no default or wire change.

## Gap

Queued aggregate budgets (EPOCH_CELL, EPOCH_NACK, EPOCH_END
registries) bound total work per window but admit
first-come-first-served: one fast/hostile admitted peer can spend
the whole window early and honest peers arriving later are
rate-limited despite using nothing. Per-peer caps bound each
peer, not the race for the shared remainder. This gate decides
*who* may spend an aggregate budget; it never raises the cap.

## Semantics

- `register(peerNodeId, weight = 1..16)` / `unregister(...)` are
  local-only. `tryAcquire(peerNodeId, cost = 1)` must be called
  with the transport-authenticated (genesis-bound) `fromNodeId`,
  as the queued registries require. Unknown peers are rejected
  (`unknown-peer`) without creating state.
- Guarantee per peer: `floor(totalBudget * weight / totalWeight)`
  (defaults: `totalBudget` 4096 units / `windowMs` 60 s,
  `maxPeers` 32). Spending within guarantee: admitted subject to
  the aggregate total.
- Borrowing beyond guarantee: admitted only if the remainder
  after spending still covers other registered peers' unmet
  guarantees, scaled by `(1 - elapsed/windowMs)` (ceiling).
  Early window = late honest peers protected; late window = idle
  shares released instead of wasted. Rejection reason:
  `reserved-for-peers`; aggregate exhaustion:
  `aggregate-budget`.
- Churn cannot refund: unregister keeps a usage tombstone until
  rollover; re-registering restores the spent share. Tombstone
  usage still counts against the aggregate.
- Rollover anchors at the first call after expiry (long idle
  gaps do not leave reserve pre-released). A backwards clock is
  frozen: it never reopens a window or releases reserve early.
- Disabled is not a passthrough: `tryAcquire` rejects
  (`disabled`), register/unregister throw. Malformed IDs, costs,
  weights and unknown options throw. `snapshot()` is counts only,
  no peer IDs.

## Non-claims / limits

- Local in-process evidence only; no WAN/NAT/public-network
  claim. External 72 h canary remains a Lucas gate.
- A peer arriving after reserve has mostly released can still be
  crowded out for the rest of that window — that is the
  utilization/fairness trade-off, bounded by the window length.
- Guarantees are per registered identity; Sybil resistance is
  the admission/trust layer's job, not this gate's. Weights are
  local policy. This is not the storage `FairSharePolicy`
  (contribution quota) and does not replace per-peer wire caps.
- Wiring into a registry/composer and choosing production
  budget/weights is a future routine/GPT decision.
