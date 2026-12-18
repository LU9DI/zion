# EpochAntiAmplificationGuard (opt-in, unwired)

Byte-budget anti-amplification for the epoch plane, RFC 9000 §8.1 style:
before a peer's address is validated, total bytes sent to it must not
exceed `factor` (default 3) times total bytes received from it.

## Why

Return-routability (night41) proves reachability, the pending-handshake
table (night40) bounds state, path validation (night33) caps reflection
toward a migration candidate of an established peer, and the NACK slices
budget frames — but nothing owned the pre-validation byte rule itself.
Without it, a spoofed-source handshake or epoch-end burst can turn this
node into a reflector toward a victim that never sent anything.

## Semantics

- `enabled: false` by default; disabled holds no state and default/wire
  behavior is unchanged. Unwired: no caller uses it yet.
- One instance per unvalidated peer/address; the caller owns identity,
  address validation and any timer. This module sets no timers.
- `recordReceived(bytes)` credits received bytes up to `maxCreditBytes`
  (default 1 MiB) so a flood cannot bank unbounded send allowance;
  excess is counted as dropped credit.
- `trySend(bytes)` admits only if the send fits the remaining
  `factor * credited - sent` allowance. Zero received means zero
  allowance (fail-closed, no initial grant). Blocked sends mutate no
  budget and report the remaining allowance; no implicit partial sends.
- `markValidated()` is one-way and idempotent (repeats counted). There
  is no un-validate: a new address gets a fresh instance.
- Invalid byte counts throw and mutate nothing; cumulative totals
  overflow-check instead of wrapping.
- `snapshot()` is counts only — no peer IDs, addresses or timestamps.

## Non-claims

Accounts bytes only: sends nothing, parses no wire, validates no
address, authenticates nobody. No WAN/NAT/public-network claim. The 3x
factor is the RFC 9000 default, not a measurement; tuning it is a
question for the external 72h canary, which remains Lucas's gate
(hosts/cost/CA/genesis/TTL).
