# Relay health aging (opt-in, default off)

Residual gap after relay-health churn prune: pruning frees tracker
slots, but ranking memory never ages. In `createRelayHealth`
(`src/relay-selection.js`) a failure streak and the EWMA latency
persisted for the life of the entry: cooldown expiry alone never
rehabilitated a relay, so one that failed 5 times a year ago still
ranked below a never-tried identity (streak sorts before latency),
and an old fast EWMA outranked fresh relays indefinitely. Under
relay churn that permanently exiles returning relays and pins stale
latency estimates — the opposite of health-based selection.

## Change

Opt-in `staleAfterMs` on `createRelayHealth`; default off (omitted or
`null`) is the exact legacy behavior and snapshot shape. When set:

- An entry idle for at least `staleAfterMs` whose cooldown has
  expired reads as neutral in `snapshot()`: `failureStreak: 0`,
  `ewmaLatencyMs: null`, `stale: true`. Lifetime success/failure
  counts and `lastAt` are preserved for observability.
- The next `record()` for a stale entry starts from neutral: a
  failure is streak 1 with base cooldown (not streak N+1), a success
  seeds a fresh EWMA (not a blend with the stale estimate).
- `selectRelays` is unchanged; it already ranks from `snapshot()`,
  so a stale relay becomes indistinguishable from a never-tried one
  (seeded tie-break), never better than neutral.

Fail-closed edges: `staleAfterMs` must be an integer in
[`maxCooldownMs`, 30 days] — below `maxCooldownMs` it would promise
aging during a possible live cooldown, so construction throws.
Aging never shortens a live cooldown (snapshot also requires
`cooldownUntil <= now`), and a backwards or broken health clock
never ages an entry. The health clock governs aging, not
`selectRelays`' `now` option. No caller enables this yet
(`bootstrap-join` still constructs the default tracker); enabling
it in the join path, and choosing the production value, is a
routine/GPT decision.

## Measured

`test/relay-health-aging.test.js` (deterministic fake clock):
default off keeps streak 5 and EWMA 5 ms after 365 idle days and
ranks the year-old failure below a never-tried relay; with
`staleAfterMs: 10_000` the same entry is neutral at exactly
10 s idle, the next failure restarts at streak 1 / base cooldown,
and the next success reseeds EWMA exactly. Live-cooldown,
backwards-clock, broken-clock and invalid-config cases are pinned.
Local evidence only; no WAN/NAT/public-relay claim. The external
72h canary remains a Lucas gate (hosts/cost/CA/genesis/TTL) and was
not launched.
