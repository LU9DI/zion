# Epoch revocation guard (opt-in, unwired)

`src/epoch-revocation-guard.js` — `EpochRevocationGuard`,
`enabled` default `false`, nothing calls it yet, no default or wire
change.

## Gap

After #233 (EPOCH_CELL wiring, default off) and the queued
multi-peer session/NACK registries, `unregister()` removes a session
but nothing stops the same `peerNodeId` from being re-registered
immediately, and no epoch wire consults revocation state. Operator
key revocation exists for the bootstrap manifest
(`bootstrap-key-lifecycle.js`) but does not reach the epoch data
plane. On a public network, a compromised peer key must stay out
for a bounded window, not just until its next reconnect.

## Semantics

- `revoke(peerNodeId, { reason })` tombstones the peer for `ttlMs`
  (default 24 h, allowed 60 s–30 d). `reason` is an allowlist:
  `compromised`, `operator`, `protocol-violation`.
- `assertAllowed(peerNodeId)` throws while the tombstone is live —
  the check a future registry composer runs before register/route,
  so a revoked peer cannot rejoin by reconnecting.
  `isRevoked(peerNodeId)` is the non-throwing form.
- No early release: there is deliberately no `unrevoke()`. A
  tombstone ends only by TTL expiry; re-revoking extends the
  expiry, never shortens it.
- Bounded, never evicting: at `maxTombstones` (default 1024,
  1–65536, no off value), expired entries are pruned first; if the
  table is still full of live tombstones, `revoke()` throws rather
  than evicting one (eviction would silently re-admit a compromised
  peer). Only local code can call `revoke()` — there is no wire
  parser, so a remote peer cannot fill the table.
- Fail closed: malformed peer IDs throw on every entry point (never
  read as "allowed"), unknown options/reasons throw, and while
  disabled every operation except `snapshot()` throws, mirroring
  the epoch wires.
- `snapshot()` returns counts only (`tombstones`, `generation`,
  `revokedTotal`, `deniedChecks`, `expiredTotal`) — no peer IDs,
  reasons, or expiries, so it cannot leak who was revoked.
  `generation` increments on every tombstone-set change, for a
  future composer that needs to detect revocation changes.

## Non-claims

Local evidence only (in-process, synthetic keys, guard composed in
front of a real `EpochCellWire`). This is not revocation
distribution: nothing gossips tombstones between nodes, and wiring
the guard into bootstrap-join / the queued registries, choosing
production TTL/capacity, and sourcing revocation decisions (e.g.
from operator key revocation) are future routine/GPT decisions. No
WAN/NAT claim; the external 72 h canary remains a Lucas gate
(hosts/cost/CA/genesis/TTL).
