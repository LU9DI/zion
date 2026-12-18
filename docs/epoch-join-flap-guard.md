# Epoch join-flap guard (opt-in, unwired)

`src/epoch-join-flap-guard.js` — `EpochJoinFlapGuard`,
`enabled` default `false`. Nothing is wired into bootstrap-join
or any registry; no default or wire change.

## Gap

Queued epoch slices bound concurrent peers, aggregate frame
work, starvation, protocol-invalid quarantine, idle expiry and
operator revocation. None bounds registration churn itself:
registry `register()` allocates a wire, reorder buffer and
sender per peer, so an admitted peer (or a churn of admitted
identities) joining and leaving in a tight loop forces
allocation/teardown and slot churn at an unbounded rate without
sending a single cell — frame budgets never see it.

## Behaviour

A composer calls `tryJoin(peerNodeId)` before
`registry.register(...)`, `noteLeft(peerNodeId)` on disconnect,
and `abortJoin(peerNodeId)` if downstream registration failed.
All calls are local-only with the transport-authenticated
(genesis-bound) peer id; there is no wire parser.

- At most `maxJoinsPerWindow` (default 64) accepted joins per
  `windowMs` (default 60 s) across all peers.
- A session lasting at least `minSessionMs` (default 30 s)
  leaves clean: no penalty, flap history cleared, immediate
  rejoin allowed.
- A shorter session is a flap: cooldown `baseCooldownMs`
  (default 5 s), doubling per consecutive flap, capped at
  `maxCooldownMs` (default 1 h). `tryJoin` during cooldown
  rejects with `reason: 'cooldown'` and `retryAfterMs`.
- Flap history decays after `flapDecayMs` (default 1 h) without
  a flap.
- Rejected joins (disabled, cooldown, already-joined,
  join-rate-limited, table-full) create no state and consume no
  join budget. `abortJoin` carries no flap penalty but does not
  refund the global join budget.
- Table bounded by `maxTracked` (default 1024); full fails
  closed instead of evicting a live cooldown. Stale entries are
  pruned lazily. Backwards clock never shortens a cooldown or
  reopens a window. `snapshot()` is counts only, no peer IDs.
- Disabled is not a passthrough: `tryJoin` rejects,
  `noteLeft`/`abortJoin` throw.

## Non-claims

Not revocation (operator-decided, no early release), not idle
expiry, not the invalid-frame circuit breaker, not fair-share
frame admission. Local evidence only (in-process, synthetic
IDs, fake clock); no WAN/NAT/public-network claim. The external
72 h canary remains a Lucas gate (hosts/cost/CA/genesis/TTL).
Wiring into bootstrap-join/registries and production values are
a future routine/GPT decision.
