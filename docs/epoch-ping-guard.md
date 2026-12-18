# EpochPingGuard (opt-in, unwired, default off)

PING discipline for the epoch plane, RFC 9000 §19.2 spirit: a
PING is ack-eliciting and carries no data, so it exists to
elicit an ACK — and is abusable in both directions. Heartbeat
owns per-peer liveness/probe-due, frame admission knows PING is
legal at all levels, ack-frequency admits peer ACK parameters,
the ack coalescer times cumulative ACKs, pacing/egress and
anti-amplification bound bytes; none owns the PING signal
itself: unbounded outstanding probes forcing peer ACK work and
never expiring, probe-id reuse misattributing ACKs, or inbound
PING floods forcing an ACK per packet.

## Semantics

One instance per connection; no timers/clock/RNG, caller passes
monotonic `atMs`. Disabled (default) admits everything and
records nothing; default behavior and wire are unchanged.

- `trySendPing({atMs, pingId})` — admitted only if the id is
  not already outstanding (`duplicate-outstanding`), fewer than
  `maxOutstandingPings` (default 4) are outstanding
  (`outstanding-full`), and `minPingIntervalMs` (default 250)
  elapsed since the last admitted send (`too-soon` +
  `retryAfterMs`), checked in that order.
- Outstanding pings expire lazily at the start of every timed
  call once age >= `pingTimeoutMs` (default 30000), counted as
  expirations; `expirePings({atMs})` reports the count only.
- `notePingAcked({atMs, pingId})` retires an outstanding ping
  and reports `rttMs`; unknown/duplicate/expired ids are denied
  (`unknown-ping`). Retired ids may be reused.
- `receivePing({atMs})` — at most `maxInboundPingsPerWindow`
  (default 16) per fixed `inboundWindowMs` (default 1000)
  window; excess denied (`inbound-rate` + `retryAfterMs`) with
  no ACK obligation created. Admitted pings set `ackOwed`;
  repeats while owed coalesce into one ACK.
- `noteAckSent({atMs})` discharges `ackOwed`; none owed is
  denied (`no-ack-owed`).
- Exact-keys validation; invalid shape/range/clock regression
  throws unmutated (expiry included). `reset()` zeroes (throws
  when disabled). `snapshot()` is counts/flags only — no
  timestamps, ping ids, peer IDs or payload.

## Caller contract / limits

Route every PING send/receipt and ping-retiring ACK through
the guard; feed only decrypted/authenticated frames; act on
denials by not sending / not acking for that ping. Decision
and accounting only: no liveness verdict, no frame parsing or
admission, no ACK scheduling, no loss detection, no
authentication. No WAN/NAT claim; the external 72h canary
remains Lucas's gate (hosts/cost/CA/genesis/TTL).
