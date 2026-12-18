# Epoch-end registry (opt-in, unwired)

`src/epoch-end-registry.js` — `EpochEndRegistry`, `enabled`
default `false`, not wired into bootstrap-join. Default/legacy
wire unchanged; no new frame types.

## Gap

`EpochEndWire` (#229) binds one expected peer. The queued
epoch-session registry routes `EPOCH_CELL` and the queued
epoch-nack registry routes `EPOCH_NACK` (and explicitly left
`EPOCH_END` routing to a future composer), so a node receiving
shaped streams from many peers had no safe multi-peer tail-loss
recovery and no aggregate bound on announcement-driven work
(each accepted announcement runs `nackThrough` + `onNack`, which
may answer `EPOCH_NACK` and trigger up to 64 retransmitted
cells; per-peer caps alone multiply across peers).

## Semantics

- Sessions only via local `register(peerNodeId, { transport,
  receiver, onNack })`; inbound frames from unregistered peers
  are `unknown-peer` and never create a session. `maxPeers`
  default 32.
- Routing by transport-authenticated `fromNodeId` only; the
  per-peer `EpochEndWire` re-checks expected peer and exact
  shape. One peer's announcement cannot drive another's receiver.
- Aggregate budget: default 256 accepted announcements / 60 s,
  checked before delegation, committed only on per-peer
  acceptance. Malformed/unknown-peer frames consume nothing;
  aggregate-limited frames reach no receiver and call no
  `onNack`. No null/off value for the cap. Backwards clock never
  resets the window; `unregister`/re-register does not refund it.
- Per-peer fairness comes from the queued per-peer announcement
  budget (32/60 s) once that slice lands; until then the
  aggregate bounds the total without apportioning it. If that
  slice lands first, consider passing its options through
  `register()` session options.
- Disabled: `register`/`announce` throw, `handleFrame` rejects
  `disabled`. `snapshot()` includes a per-peer map keyed by
  peerNodeId (same shape as the other registries) — route it
  through the queued metrics redactor before exporting.

## Non-claims

Local/in-process evidence only (fake transport, real reorder
receivers). No WAN/NAT/public-network claim; NAT direct stays
isolated, relay-first. External 72h canary remains a Lucas gate
(hosts/cost/CA/genesis/TTL). Wiring into bootstrap-join and
production budget values are future routine/GPT decisions.
