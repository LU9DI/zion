# Epoch slow-start exit guard (opt-in, unwired)

`EpochSlowStartExitGuard` (`src/epoch-slow-start-exit-guard.js`) —
delay-based slow-start exit for the epoch plane, in the spirit of
HyStart++ (RFC 9406). Exponential window growth that only stops on
loss or a fixed ssthresh overshoots the path and pays with a loss
burst. The AIMD congestion window (night24) exits slow start only
at ssthresh or on loss; the RTO estimator (night23) times silence;
the delivery-rate estimator (night32) measures throughput;
persistent congestion (night69) decides collapse. None watches RTT
delay growth round over round to leave slow start before the burst.
This guard is that single owner: it decides the growth regime
only, holds no cwnd, and sends nothing.

## Semantics

- **Disabled (default):** admits everything, records nothing,
  `reset()` throws; default behavior and wire format unchanged.
  Nothing wires this in yet.
- **Inputs:** caller feeds authenticated RTT samples via
  `observeRtt({rttMs})` and closes each flight round with
  `endRound()`. No timers, no clock, no RNG. Exact-keys validated;
  invalid shape throws unmutated.
- **Phases / `growthDivisor`:** `slow-start` → 1 (full exponential
  growth), `css` (conservative slow start) → 4 (grow by acked/4),
  `exited` → 0 (no exponential growth; congestion avoidance is
  the AIMD window's job). Exit is terminal per instance.
- **Round comparison** uses each round's minimum RTT. A round
  needs `minSamplesPerRound` samples (default 8); shorter rounds
  are denied `round-too-short` unmutated. Samples above
  `maxRttMs` (default 10000) are denied `rtt-too-large` unmutated
  and do not count toward the quorum.
- **Entering CSS:** round minimum ≥ previous round minimum +
  eta, where eta = clamp(prevMin/8, 4, 16) ms (RFC 9406). The
  first round has no baseline and can never enter CSS.
- **Leaving CSS:** a round minimum below the entry threshold
  means the delay subsided → back to slow start. `cssMaxRounds`
  (default 5) CSS rounds with delay still elevated → exited.
- **`noteLoss()`** exits immediately from slow start or CSS;
  after exit it is a counted duplicate. Samples/rounds after exit
  are admitted and counted but move nothing.
- **`snapshot()`** exposes counts and boolean flags only — no RTT
  values, no peer IDs.

## Caller contract

Feed only RTT samples from authenticated epoch feedback, close
rounds at flight boundaries, and apply `growthDivisor` to
slow-start growth. The guard measures no RTT itself, holds no
window, declares no loss, and authenticates nothing.

## Non-claims

Not congestion control, not pacing, not RTT estimation, not ECN
handling. No WAN/NAT/public-network claim; evidence is local and
in-process only. The external 72h canary remains a separate gate
(hosts/cost/CA/genesis/TTL, Lucas's call). Wiring (enabled=true,
routing real feedback) is a separate later decision.
