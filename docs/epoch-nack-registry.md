# Epoch NACK registry (opt-in, unwired)

`EpochNackRegistry` (`src/epoch-nack-registry.js`) is the
control-plane counterpart of the queued epoch-session registry:
`EpochNackWire` binds one expected peer and bounds accepted nacks
per peer (default 32 frames / 1024 cells / 60 s), but a node
serving many peers had no safe routing of inbound `EPOCH_NACK`
frames to the right bridge and no aggregate bound. Per-peer caps
multiply: 32 peers × 1024 retained 4096 B cells ≈ 128 MiB/min of
retransmission driven by small nack frames.

## Behavior

- Opt-in and fail-closed: `enabled` defaults to `false`; disabled
  `register`/`sendNack` throw and `handleFrame` rejects. Nothing
  is wired into bootstrap-join; no default or wire change.
- Sessions exist only via explicit local `register(peerNodeId,
  session)` (bounded by `maxPeers`, default 32). Inbound frames
  from unregistered peers are rejected `unknown-peer` and never
  create a session, so peer input cannot grow memory.
- Routing is by transport-authenticated `fromNodeId` alone; the
  payload never selects a session. The per-peer `EpochNackWire`
  re-checks `expectedPeerNodeId`, exact shape and its own budget.
- Aggregate budget: default 256 accepted frames / 4096 accepted
  cells per 60 s (≈16 MiB/min of 4096 B cells). Checked before
  delegation, committed only on per-peer acceptance — invalid,
  not-retained and per-peer-rate-limited nacks spend no aggregate;
  aggregate-limited nacks (`registry-rate-limited`) spend no
  per-peer budget and retransmit nothing. The caps have no
  null/off value: bounding the sum is the point of this layer.
- Fairness bound: one peer can spend at most its per-peer cap of
  the aggregate (1024 of 4096 cells by default), so a flooding
  peer cannot monopolize retransmission.
- `unregister` drops the session; aggregate already spent in the
  window is not refunded, so churn cannot reset the bound.
- `snapshot()` exposes counters only (routed/unknown/limited,
  budget frames/cells, per-peer wire snapshots) — no payloads.

## Evidence (local only)

`test/epoch-nack-registry.test.js`: fail-closed construction,
authenticated routing/isolation, unknown-peer rejection without
session creation, aggregate cap across 4 peers (4×30 cells vs a
100-cell aggregate), window rollover, no aggregate spend on
rejected nacks, churn non-refund, outbound `sendNack` routing,
and a real `createRetransmitSender` case capping 4096 B cell
amplification. Fake transports / in-process senders only — no
WAN, NAT or public-network claim. The external 72 h canary stays
a Lucas gate (hosts/cost/CA/genesis/TTL); relay-first and the
isolated NAT-direct slice are unchanged.

## Future wiring (not done here)

Composing this registry (and the epoch-session registry) into
bootstrap-join for multi-peer shaped sessions, and choosing
production aggregate values, is a routine/GPT decision once the
single-peer bootstrap wiring lands.
