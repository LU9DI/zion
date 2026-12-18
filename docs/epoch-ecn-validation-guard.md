# Epoch ECN validation guard (opt-in, unwired)

`EpochEcnValidationGuard` (`src/epoch-ecn-validation-guard.js`) validates
peer-reported ECN feedback for the epoch plane before any caller feeds it
to a congestion window, RFC 9002 §7.1 / RFC 8311 style. It is **disabled
by default and unwired**: no default behavior or wire format changes until
a caller opts in.

## Why

The queued congestion window reacts to an ECN-CE signal, but nothing
validates the signal. The cumulative ECT(0)/ECT(1)/CE counters in ACKs
are peer-controlled input:

- a forged or buggy CE jump forces spurious congestion collapse;
- counters that never move hide real marking;
- a path that bleaches ECT to Not-ECT makes the sender mark forever into
  a void, believing ECN works when no marking can be signalled back.

## Semantics

One instance per peer/path. The caller owns packet tracking, the
congestion response and any timer; the guard has no timers.

- **Disabled (default):** holds no state; `noteSent`/`evaluateAck`/
  `markDecision` return `{status:'disabled'}` and account nothing;
  `reset()` throws.
- **`noteSent({packets, ectPackets})`** (local only): accounting of what
  was actually sent, bounding later ACK claims.
- **`evaluateAck({newlyAcked, newlyAckedEct, ect0, ect1, ce})`**:
  `newlyAcked*` are the caller's local facts; `ect0/ect1/ce` are the
  peer's cumulative counters.
  - Local inconsistency (acking more than sent, more ECT than sent ECT)
    is a caller bug: throws, mutating nothing — even after failure.
  - Peer inconsistency latches state `failed` (fail-closed; ECN no
    longer trusted on this path), reported not thrown: counter
    regression → `invalid-regression`; counted total beyond cumulative
    acked, or counter increase beyond `newlyAcked` → `invalid-excess`;
    ECT packets acked while ECT+CE counters do not move is a bleach
    strike (cleared by any moving counter), and `maxBleachStrikes`
    (default 3) consecutive strikes → `invalid-bleaching`.
  - Valid ACK → `ce-marked` with the exact `ceDelta` when CE increased
    (the only value to feed a congestion window), else `ok`. The first
    valid ACK whose counters move moves `validating` → `validated`.
  - Once `failed`, later feedback returns `ecn-failed` and never clears
    the latch; only `reset()` does (e.g. a genuinely new path).
- **`markDecision()`**: `mark-ect` while validating/validated (probing
  is how bleaching is detected), `do-not-mark` once failed.
- Invalid input throws, mutating nothing. `snapshot()` is counts only
  plus state — no peer IDs, addresses or timestamps.

## Non-claims

Decides only: sends nothing, parses no wire, marks no packet, runs no
congestion control. It cannot distinguish a bleaching middlebox from a
peer that does not count ECN — both end in the same safe place (stop
trusting/marking ECN here) — and partial bleaching (some ECT counted,
some stripped) is not detected. No WAN/NAT/public-network claim; whether
ECN marking survives real paths is a question for the external 72h
canary, which remains Lucas's gate (hosts/cost/CA/genesis/TTL).
