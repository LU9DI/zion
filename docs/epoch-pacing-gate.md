# Epoch pacing gate (opt-in, unwired)

`src/epoch-pacing-gate.js` — `EpochPacingGate`, `enabled` default
`false`, not wired into bootstrap or any epoch wire. Default
behavior and wire format are unchanged; disabled is not a
passthrough (`trySend` rejects `disabled`, register/unregister
throw), mirroring the epoch wires.

## Gap

Queued/merged epoch guards bound whether and how much may be sent
(egress batch admission, fair share, receiver flow credit,
congestion window) and in what order (priority lanes), but none
spaces sends in time. A full window/credit grant can still leave as
one burst, overflowing shallow relay queues and correlating tail
loss. The congestion-window slice lists pacing as an explicit
non-claim; this slice fills exactly that.

## Semantics

- Per-peer token bucket: refill `rateCellsPerSec` (default 100),
  cap `burstCells` (default 20), integer milli-cell arithmetic.
- Buckets start empty at registration, so unregister/re-register
  churn cannot refund a fresh burst.
- `trySend(peerId, cells, nowMs)` is atomic. Rejections:
  `disabled`, `unknown-peer` (sending never creates state),
  `exceeds-burst` (`retryAfterMs: null`; caller splits the batch),
  `pacing` (exact ceil `retryAfterMs`).
- Bounded peer table (`maxPeers`, default 256), fail-closed, no
  eviction. Monotonic clock; regression throws, mutating nothing.
- No timers, no payloads, no wire parsing. `snapshot()` is counts
  only — no peer IDs.

## Caller contract

Register only authenticated peers; ask `trySend` once per batch
actually sent; on `pacing`, retry no earlier than `retryAfterMs`.
Admission/credit/window guards still apply upstream — pacing alone
grants no permission to send.

## Non-claims

Not admission/flow/congestion control, not a sender or wire format,
not QoS on any real network. No WAN/NAT/public-network claim;
evidence is local only. The external 72h canary remains Lucas's
gate (hosts/cost/CA/genesis/TTL).
