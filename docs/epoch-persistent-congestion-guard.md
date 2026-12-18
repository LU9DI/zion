# Epoch persistent-congestion guard (opt-in, unwired)

`src/epoch-persistent-congestion-guard.js` owns one decision for
the epoch plane, in the spirit of RFC 9002 §7.6: when
ack-eliciting packets keep being declared lost across a span
longer than the persistent congestion duration, with nothing
acknowledged in between, the path is in persistent congestion
and the congestion window must collapse to its minimum — the
TCP RTO response — instead of merely halving again.

Neighbours keep their disciplines: the loss detector declares
loss, the RTO estimator owns probe timing, the congestion
window owns AIMD growth/halving, pacing owns send spacing.
This guard only renders the stronger verdict and reports the
collapse target; the caller applies it.

## Contract

- Default `enabled: false`: admits everything, records
  nothing, never declares; default behavior and wire format
  are unchanged. `reset()` throws while disabled.
- One instance per connection/path. No timers, no clock, no
  RNG — the caller supplies monotonic millisecond timestamps
  (non-decreasing across all calls) and strictly increasing
  packet sequence numbers.
- `observeRttSample({smoothedRttMs, rttVarMs, atMs})` records
  the caller's RTT estimate. Packets sent before the first
  sample can never be period endpoints.
- `noteSent({seq, sentAtMs, ackEliciting})` tracks a sent
  packet in a bounded table (`maxTrackedPackets`, default
  4096). A full table fails closed
  (`{admitted:false, reason:'table-full'}`) instead of
  evicting the history the verdict depends on; the denied
  sequence may be retried after a declaration prunes the
  table or after `reset()`.
- `noteAcked({seq, atMs})` / `declareLost({seq, atMs})`
  resolve a tracked packet exactly once; unknown or
  already-resolved sequences throw unmutated.
- After each resolution and each RTT sample, the guard
  evaluates the RFC 9002 §7.6.2 conditions across all tracked
  packets: two ack-eliciting lost packets sent at/after the
  first RTT sample, no packet sent between them acknowledged,
  send-time span strictly exceeding
  `(smoothedRtt + max(4·rttVar, granularity) + maxAckDelay) ·
  threshold` (defaults: granularity 1ms, maxAckDelay 25ms,
  threshold 3). Non-ack-eliciting lost packets are never
  endpoints; any acknowledged packet between the endpoints
  breaks the period; in-flight packets between them do not.
- A declaration returns `{persistentCongestion:true,
  collapseToCells, periodSpanMs, durationMs, lostInPeriod}`
  exactly once per period: all packets up to the period end
  are pruned (watermark), so the same evidence cannot
  re-declare. `collapseToCells` defaults to 2 (mirroring
  QUIC's 2·max_datagram_size minimum); align it with the
  congestion window's minimum at wiring time.
- `snapshot()` exposes counts/flags and the current duration
  only — no sequence numbers, timestamps, peer IDs or payload.

## Limits

Accounting/decision only: no loss detection, no RTT
estimation, no window arithmetic, no pacing, no
authentication of inputs (a caller that under-reports sends
or acks only weakens the verdict). Resolved history is
retained until a declaration watermark or reset — there is
no silent aging, so a long-lived wiring must size
`maxTrackedPackets` for its epoch or reset per epoch; the
table-full denial makes that pressure visible. No WAN/NAT
claim: all evidence is local/synthetic until the external
72h canary gate (hosts/cost/CA/genesis/TTL, Lucas's call).
