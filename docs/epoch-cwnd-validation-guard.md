# EpochCwndValidationGuard (opt-in, unwired)

Delay-free cwnd validation for the epoch plane, in the spirit of
RFC 7661 (use-it-or-lose-it) and the RFC 5681 restart window.
`enabled` defaults to `false`; nothing is wired, no timers, no
clock, no RNG, default/wire behavior unchanged.

## Why

A window earned on a busy path is not evidence the path still
accepts it after the sender goes idle or application-limited.
Resuming with the full stale cwnd bursts into a path that may
have changed. The AIMD window (night24) grows/halves cwnd on
ack/loss, slow-start exit (night73) decides the growth regime,
pacing (night27) times sends, and the idle sweeper (night10)
expires sessions — none decays the *usable* window when it
stops being exercised. This guard owns only that ceiling.

## Semantics

One instance per epoch/connection. The caller reports each
flight round and idle gaps; the guard returns a validated
ceiling in cells and the caller caps cwnd at
`min(cwnd, validatedCells)` via `capFor({cwndCells})`.

- `validatedCells` starts at `initialWindowCells` (default 10).
- `noteRound({inflightCells, cwndCells, appLimited})`: a fully
  utilized round (`inflight >= cwnd > 0`) validates the whole
  window (`validated = cwnd`) and clears any pending restart.
  A partial round proves only what was in flight: proven
  inflight raises `validated` to inflight (never to cwnd);
  otherwise it decays halfway toward
  `max(restartWindowCells, inflight)` per round, floored at the
  restart window (default 10).
- `noteIdle({idleRtts})`: at/above `idleThresholdRtts`
  (default 1) collapses `validated` to the restart window and
  sets `restartPending` until a fully utilized round
  revalidates. Shorter idle is a counted no-op; repeated
  collapses are counted duplicates, not errors.
- Fail-closed denials, unmutated: cell counts above `maxCells`
  (default 1048576) → `cells-too-large`; `idleRtts` above
  `maxIdleRtts` (default 1000000) → `idle-too-large`. Invalid
  shape/range throws unmutated. Disabled admits everything,
  records nothing, and `capFor` echoes the caller's cwnd.
- `snapshot()` exposes counts/flags only — no peer IDs, no RTT
  values. `reset()` restores the initial state (throws when
  disabled).

## Honest limits

Decision only: holds no cwnd of its own, sends nothing,
measures no time, parses no wire frames, authenticates no
input. The caller must report rounds at real flight boundaries
with authenticated inflight/cwnd figures, report idle gaps in
whole RTTs, and actually apply `capCells` before bursting — a
caller that reports fiction gets a fictional ceiling. Simplified
RFC 7661: whole-cell, per-round halving, no byte counting, no
pacing interaction. No WAN/NAT/public-network claim; the
external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL).
