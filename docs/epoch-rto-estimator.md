# Epoch RTO estimator (opt-in, unwired)

`EpochRtoEstimator` (`src/epoch-rto-estimator.js`) estimates, per
peer, when a missing acknowledgement on the epoch plane should be
treated as loss. It is **opt-in** (`enabled` defaults to `false`),
**unwired** (nothing calls it), and changes no default behavior or
wire format. It sends nothing: existing guards still decide whether
a retransmit may happen (NACK budget, egress reserve, coalescer);
this slice only owns the timing estimate.

## Why

A fixed retransmit timeout is wrong in both directions: too eager
on a slow path, spurious retransmits spend the retransmit budgets
the other guards protect; too lazy on a fast path, tail loss stalls
until `EPOCH_END`. The estimator adapts per peer instead.

## Semantics

- Jacobson/Karels (RFC 6298): first sample sets `SRTT = R`,
  `RTTVAR = R/2`; later samples update `RTTVAR` (beta 1/4) then
  `SRTT` (alpha 1/8). Base `RTO = SRTT + 4 * RTTVAR`, clamped to
  `[minRtoMs, maxRtoMs]` (defaults 100 ms / 60 s; initial 1 s).
- Karn's rule: samples flagged `retransmitted: true` are ambiguous
  and ignored (`karn-ignored`); they mutate no estimate and create
  no peer.
- `onTimeout(peerId)` doubles the effective RTO per consecutive
  timeout, capped at `maxRtoMs`; the next accepted sample resets
  the backoff exponent and recomputes RTO from SRTT/RTTVAR.
- Bounded table (`maxPeers`, default 256): unknown peers fail
  closed (`table-full`) instead of evicting a tracked peer, so a
  peer's backoff is never silently reset.
- Invalid input/options throw and mutate nothing. `rto(peerId)`
  never creates a peer. `snapshot()` exposes counts only — no peer
  IDs, no per-peer timings.
- Disabled: records nothing, always reports `initialRtoMs`.

## Non-claims

Not a retransmit sender, not congestion control, not
authentication, and no WAN/NAT/public-network claim: evidence is
local/emulation only. The external 72h canary remains a separate
gate (hosts/cost/CA/genesis/TTL).
