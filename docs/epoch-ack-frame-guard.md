# Epoch ACK frame guard (opt-in, unwired)

`EpochAckFrameGuard` (`src/epoch-ack-frame-guard.js`) validates
inbound ACK frames semantically for the epoch plane, RFC 9000
§19.3 style, before loss detection / congestion / RTT consumers
trust them. It is **disabled by default and unwired**: no default
behavior or wire format changes until a caller opts in. No
timers, no clock, no RNG, no wire parsing.

## Why

An ACK frame is peer-controlled input. Neighbours own adjacent
disciplines — SACK block builder (outbound ranges), ack
coalescer (outbound timing), ack-frequency (peer parameters),
loss detector (consumes trusted acked seqs), ECN validation
(ECN counters), frame admission (level legality) — but none
validates the inbound ACK itself. Without an owner, overlapping
or ascending ranges, a largest-acked beyond anything sent,
ranges covering never-sent or non-ack-eliciting seqs, an absurd
ack-delay, or a frame acking unbounded seqs reach consumers
unchecked.

## Semantics

- **Disabled (default):** admits everything, records nothing;
  `reset()` throws. Default/wire unchanged.
- **One instance per epoch/connection.** Caller notes every
  ack-eliciting send with `noteSent({seq})`, strictly
  increasing; non-ack-eliciting sends are not noted, so acking
  one is `ack-of-unsent`. Tracked history is bounded by
  `maxTrackedSent` (default 8192), fail-closed `table-full`
  with no eviction (eviction would make duplicate-vs-unsent
  undecidable).
- **`receiveAck({largestAcked, ackDelayMs, ranges})`** denies
  the whole frame unmutated, in order: `too-many-ranges`
  (`maxAckRanges` default 32), `ranges-invalid` (first range
  end ≠ largestAcked, start > end, not strictly descending
  with ≥1 unacked gap), `ack-too-large` (total acked >
  `maxAckedPerFrame` default 4096, span never iterated),
  `ack-delay-too-large` (`maxAckDelayMs` default 1000),
  `future-ack` (beyond highest noted send), `ack-of-unsent`.
- **Admitted** frames report `newlyAcked`, `duplicateAcked`
  (re-acks counted, not errors) and `stale` (largestAcked
  below the highest admitted so far; reordered ACKs are legal).
  Only newly acked seqs should reach loss/congestion consumers.
- Exact-keys input validation; caller-bug shapes throw
  unmutated. `snapshot()` is counts/flags only — no seq values.

## Caller contract / limits

Note sends before they can be acked; feed only
decrypted/authenticated frames; drop denied frames whole.
Caller decodes the ack-delay exponent into `ackDelayMs`. The
guard authenticates nothing, declares no loss, validates no
ECN counters. Per-epoch instance lifetime is the caller's job:
a long-lived connection that exhausts `maxTrackedSent` must
rotate epoch/instance rather than expect eviction. No WAN/NAT
claim; external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL).
