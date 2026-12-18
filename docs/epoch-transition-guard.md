# Epoch transition guard (opt-in, unwired)

`EpochTransitionGuard` (`src/epoch-transition-guard.js`) is the
receiver-side epoch-acceptance policy for the epoch plane. The
sender-side sequence allocator rolls a peer to a strictly greater
epoch and restarts seq; the duplicate suppressor rejects replays
inside one epoch. Nothing decided which epoch a received cell may
belong to, so a captured cell from a dead epoch could be replayed
after rollover (its seq is fresh again), a forged far-future epoch
could pin receiver state, and a hard cutover would drop honest
in-flight previous-epoch cells into needless NACK repair.

## Semantics

- Default `enabled: false`: `classify()` accepts everything with
  reason `disabled` and holds no state; state calls throw. Default
  behavior and wire are unchanged.
- Enabled: `register(peerId, epoch, nowMs)` pins the current epoch
  from the authenticated session. `classify(peerId, epoch, nowMs)`
  accepts the current epoch, plus the immediately previous epoch
  during a bounded grace window after `advance()`. Older is
  `stale-epoch`, previous past its deadline is `grace-expired`,
  newer than current is `future-epoch`. The data plane never
  advances state; only the authenticated control path calls
  `advance()`.
- `advance()` requires a strictly greater epoch at most
  `maxEpochJump` (default 1) ahead. Grace lasts `graceMs`
  (default 5000, deadline exclusive; 0 = no grace) and at most
  `maxGraceCells` (default 64) accepted previous-epoch cells per
  transition, so grace is not an unbounded replay channel. A second
  advance discards the older previous epoch immediately: at most
  two epochs are ever acceptable.
- No timers: `expireGrace(peerId, nowMs)` is the poll that drops a
  previous epoch past its deadline; `classify()` enforces the
  deadline regardless. Per-peer clock regression throws unmutated,
  so time cannot rewind grace back open.
- Fail-closed bounds: `maxPeers` (default 256), epoch space
  0..2^32-1, unknown peer throws creating nothing, duplicate
  register throws, deadline overflow throws. `unregister()` refuses
  while a previous epoch is retained; expire it or `abandon()`
  (counted discard). `snapshot()` returns counts only — no peer
  IDs, no epochs.

## Caller contract

Register only authenticated peers with the session epoch; advance
only on an authenticated rotation signal, never on a data-plane
cell; classify before the reorder receiver / duplicate suppressor
so stale-epoch cells never reach seq state. Acceptance is not
delivery: budgets, circuit breaker, and seq guards still apply.

## Non-claims

Not authentication, key rotation, a sender, timer, congestion/flow
control, or wire format. Not persistence: restart forgets
transitions and the caller re-registers from the session epoch, so
grace does not survive restart (fail-closed, never fail-open). No
WAN/NAT/public-network claim; evidence is local only. The external
72h canary remains a separate gate (hosts/cost/CA/genesis/TTL).
