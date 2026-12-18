# Epoch session idle sweeper (opt-in, unwired)

`src/epoch-session-idle-sweeper.js` — `EpochSessionIdleSweeper`,
`enabled` default `false`, not wired into bootstrap-join or any
registry. Default and wire behavior are unchanged.

## Gap

The queued multi-peer epoch registries remove a session only on
explicit `unregister()`. A peer that vanishes without a clean close
keeps its slot (and its reorder buffer, up to 64 × 4096 B cells)
forever: with a bounded peer table, churned/dead peers eventually
lock honest peers out, and stale buffers pin memory indefinitely.
Nothing in main or the queued slices tracks last activity.

## Contract

- `track(peerNodeId)` — local code only, at register time.
  Duplicate or malformed IDs throw; peer input never creates an
  entry (`touch()` on an untracked peer throws).
- `touch(peerNodeId)` — call **only** on accepted, authenticated
  activity (an `ok` EPOCH_CELL / EPOCH_END / EPOCH_NACK frame from
  that peer), never on rejected input, so an invalid-frame flood
  cannot keep a zombie session alive.
- `sweep(onExpire)` — expires entries idle ≥ `idleTtlMs`
  (default 10 min, 1 s–24 h). `onExpire(peerNodeId)` runs before
  the entry is dropped — that is where the caller unregisters the
  real session. If it throws, the entry stays tracked for the next
  sweep and is reported in `failed`; a session is never forgotten
  while still registered. Callers should sweep on a timer and
  before registering a new peer.
- Capacity (`maxTracked`, default 32) fails closed: `track()`
  reclaims already-expired tracking entries, then throws rather
  than evicting a live session. Note the reclaim inside `track()`
  drops tracking only — a caller that needs unregister-on-expire
  must `sweep(onExpire)` itself before registering.
- Clock regression never expires a session and never rewinds last
  activity; a non-finite clock throws. `snapshot()` is counts
  only, no peer IDs. Disabled throws on track/touch/sweep (not a
  passthrough); `untrack()` stays allowed so teardown never wedges.

## Non-claims

Local/in-process evidence only (synthetic keys, fake clock, a
registry-interface stand-in in tests). No WAN/NAT/public-network
claim; the external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL). Wiring into bootstrap-join/registries,
the production TTL, and the sweep timer are future routine/GPT
decisions. Idle expiry is liveness/memory hygiene, not revocation:
an expired peer may re-register through normal admission (see the
queued revocation guard for the deny path).
