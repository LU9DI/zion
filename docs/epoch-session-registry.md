# Multi-peer epoch-session registry (opt-in, default off, unwired)

Gap after #233 (`EPOCH_CELL` data plane) and the queued single-peer
bootstrap wiring: every epoch bridge binds exactly one expected
peer, so a node talking to several peers had no safe way to run
shaped-cell sessions concurrently. Routing inbound frames to the
wrong bridge would reject honest cells or let one admitted peer
drive another peer's reorder receiver.

`src/epoch-session-registry.js` (`EpochSessionRegistry`,
`enabled` default false) is that layer for the data plane:

- Sessions exist only via explicit local `register(peerNodeId,
  {transport, receiver, sender?, onFrames?, ...})`. Inbound frames
  from unregistered peers are rejected `unknown-peer` and never
  create a session; total sessions are capped (`maxPeers`,
  default 32), so peer input cannot grow memory.
- Routing is by the transport-authenticated `fromNodeId` only;
  the payload never selects a session. Each per-peer
  `EpochCellWire` still re-checks its expected peer, so routing
  and bridge authentication are independent layers.
- Receiver, retransmit sender and inbound cell budget are
  per-peer: one peer flooding/corrupting cells consumes only its
  own budget and cannot mutate another peer's receiver.
- A registry-wide inbound budget (default 32768 routed frames /
  60 s, `null` disables) bounds aggregate CPU; it is counted
  before delegation, so a registry-limited frame does not consume
  the peer's own budget. Callers sizing per-peer budgets should
  still check `maxPeers x maxCellsPerWindow` against their node.
- `unregister(peerNodeId)` revokes routing immediately (later
  frames are `unknown-peer`, sends throw); re-registering is an
  explicit local decision with fresh receiver state.
- Disabled is not a passthrough: `register`/`sendCells` throw,
  `handleFrame` rejects. No default or wire change.

Measured (local, deterministic): two peers with the same seq space
and different 20000 B payloads, interleaved cell-by-cell, each
delivered byte-exact to its own `onFrames`; unknown-peer frames
created no session and moved no accepted counter; a peer capped
at 1 cell/window rate-limited only itself while the other peer
kept routing, then the registry budget bound before the peer wire
without consuming its budget and released next window.
Suite: `test/epoch-session-registry.test.js` 4/4.

Limits, declared: data plane only — `EPOCH_END`/`EPOCH_NACK`
routing per peer stays with their bridges until a caller composes
them; nothing is wired into bootstrap-join here, and this does
not replace the external 72h canary (Lucas gate:
hosts/cost/CA/genesis/TTL). Loopback/local proves routing and
isolation, not WAN/NAT/skew.
