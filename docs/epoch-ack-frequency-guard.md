# EpochAckFrequencyGuard (opt-in, unwired)

Admission control for peer-requested acknowledgement-frequency
parameters on one epoch-plane connection, in the spirit of
draft-ietf-quic-ack-frequency. A peer may ask this endpoint to ack
every N ack-eliciting packets (`ackElicitingThreshold`), within at
most `maxAckDelayMs`, tolerating `reorderingThreshold` out-of-order
packets before acking. This guard decides whether such a request is
admitted; it does not decide when ACKs are emitted (that is the ack
coalescer's job, night29), parse wire framing, store payloads or
peer identity, send anything, or schedule anything. No timers, no
clock: the caller passes `nowMs`. One instance per connection.

Default off (`enabled: false`): `tryApply()`/`current()` return
`{status: 'disabled'}`, hold no state, and `reset()` throws, so
default behavior and wire are unchanged. Nothing is wired to this
guard yet; handing `current()` to the coalescer is a separate,
later slice.

## Why

Without an admission owner, a buggy or hostile peer can request an
ACK per packet with zero delay (ACK flood against the egress
budget), a huge threshold and delay (ACK starvation: sender
window/credit stalls, loss detection goes blind), rapid parameter
flapping (timer resets and churn), or replay an old request over a
newer one.

## Semantics

`tryApply(request, nowMs)` takes exactly `{sequence,
ackElicitingThreshold, maxAckDelayMs, reorderingThreshold}` (all
non-negative safe integers). A request applies atomically — all
three parameters or none, never clamped, never partial — or is
denied unmutated (only denied counters move), in this order:

1. `sequence-not-monotonic` — `sequence` not above the last
   accepted sequence (`initialSequence`, default -1, seeds
   mid-stream joins). Replays/reordered control requests never
   override newer parameters.
2. `ack-eliciting-threshold-out-of-range` — outside
   `[thresholdFloor, thresholdCeiling]`, default `[1, 64]`.
3. `ack-delay-out-of-range` — outside `[ackDelayFloorMs,
   ackDelayCeilingMs]`, default `[1, 250]`. The floor stops
   zero-delay ACK-per-packet demands; the ceiling bounds ACK
   starvation in time (the threshold ceiling bounds it in packets;
   whichever fires first).
4. `reordering-threshold-out-of-range` — outside
   `[reorderingFloor, reorderingCeiling]`, default `[0, 32]`
   (0 = ack on the first gap).
5. `update-budget-exhausted` — `maxAcceptedUpdates` (default 4096)
   changing updates already accepted on this connection.
6. `update-too-soon` — less than `minUpdateIntervalMs` (default
   1000) since the last changing update; a regressed `nowMs` is
   also too soon (fail closed). The first changing update is never
   too soon.

A request equal to the current parameters is a no-op: accepted
with `changed: false`, it advances the sequence (no replay) but
consumes neither budget nor the anti-flap interval, so a peer
repeating itself cannot lock out its own next real change. Range
checks still run before the no-op path.

Initial parameters default to threshold 2, delay 25 ms, reordering
3, and must lie inside the configured bounds. `reset()` restores
initials plus `initialSequence` and clears counters; reuse is for
a new connection/epoch only. Invalid input (types, missing/extra
fields, unknown options, inverted bounds) throws, mutating
nothing. `snapshot()` is counts/flags/config only: no parameter
values, no sequence value, no identity.

## Limits / non-claims

Decides only. It cannot verify the caller extracted the request
honestly or honours `current()` in its coalescer. An in-bounds
request can still be wasteful (floors = ACK-per-packet); raising
the floors is the operator's call and egress budgeting stays the
egress gate's job. No WAN/NAT/public-network claim. Whether the
default bounds fit real peers is a canary question; the external
72h canary remains Lucas's gate (hosts/cost/CA/genesis/TTL).
