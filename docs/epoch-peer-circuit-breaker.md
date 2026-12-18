# Epoch peer circuit breaker (opt-in, unwired)

`src/epoch-peer-circuit-breaker.js` — `EpochPeerCircuitBreaker`,
`enabled` default `false`, not wired into bootstrap-join or any
registry. Default and wire behavior are unchanged.

## Gap

After #233 and the queued epoch slices, budgets bound how much
work a peer may drive per window, the queued revocation guard
bans a peer only when local code decides, and the queued idle
sweeper expires quiet sessions. Nothing reacts adaptively to a
peer that keeps sending protocol-invalid epoch frames: a buggy,
version-skewed, or hostile-but-admitted peer still forces full
per-frame work every window forever (4096 B base64 decode before
the peer check in `EpochCellWire`, receiver CRC/seq validation,
`nackThrough` scans, retransmit triggers).

## Behavior

- Counts consecutive protocol failures per
  transport-authenticated peer. At `failureThreshold` (default 8)
  the breaker opens for `cooldownMs` (default 60 s): `check()` /
  `guard()` reject by cheap table lookup, before any wire
  delegation, with `reason: 'circuit-open'` and `retryAfterMs`.
- After the cooldown, exactly one half-open probe is admitted
  (`probe-in-flight` for the rest). Probe success closes and
  resets backoff; probe failure — or a probe abandoned past
  `probeTimeoutMs` (default 30 s) — reopens with doubled
  cooldown, capped at `maxCooldownMs` (default 1 h).
- Failures recorded while open are ignored and never extend the
  cooldown, so a flood cannot postpone the probe. Stale failures
  older than `failureWindowMs` (default 60 s) decay; any success
  resets the consecutive count.
- `guard(peerNodeId, fn)` runs one synchronous wire delegation:
  by default only `invalid-frame` / `invalid-cell` results count
  as failures. `unauthenticated-peer`, `rate-limited`, and
  local-config reasons (`disabled`, `no-receiver`, `no-sender`,
  `not-retained`, `invalid-clock`) never trip the breaker, so a
  spoofed id, an honest fast peer, or a local misconfig cannot
  lock a peer out. A throwing delegation counts as a failure and
  rethrows.
- Bounds: entries are created only by `recordFailure` (check and
  success never grow the table), capped at `maxTracked` (default
  1024). Stale closed entries prune first; a table full of live
  entries fails closed instead of evicting an open breaker.
- A backwards clock never shortens a cooldown or expires a probe
  early. `snapshot()` exposes counts only, no peer IDs. Disabled
  is not a passthrough: `check`/`guard` reject, `record*`/
  `forget` throw.

## Trust boundary and non-claims

Callers must pass only the transport-authenticated
(genesis-bound) `fromNodeId`, as the queued registries require
for routing; never record failures against a claimed id. This is
short-term adaptive quarantine, not revocation: state is
in-memory only, expiry is automatic, and `forget()` on
disconnect resets history — compose with the queued revocation
guard for a persistent ban, and with the queued idle sweeper /
registries at register/unregister time. No revocation
distribution between nodes. Local evidence only (in-process,
synthetic IDs, fake clock, real `EpochCellWire` composition); no
WAN/NAT claim. The external 72h canary remains a Lucas gate
(hosts/cost/CA/genesis/TTL). Wiring into bootstrap-join and
production thresholds are a future routine/GPT decision.
