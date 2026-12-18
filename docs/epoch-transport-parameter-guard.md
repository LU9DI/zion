# EpochTransportParameterGuard

Opt-in, unwired, default off, no timers, no clock. Admission of
the peer's advertised transport-parameter set for the epoch
plane, in the spirit of RFC 9000 §18.

## Why

During the handshake each endpoint advertises one parameter set
(flow-control initials, `ack_delay_exponent`, `max_ack_delay`,
`active_connection_id_limit`, connection-ID bindings, …) and
the receiver must validate the set as a whole before acting on
any of it. Every queued epoch guard owns one parameter's
runtime semantics once admitted (MAX_DATA / MAX_STREAM_DATA /
MAX_STREAMS initials, ACK frequency, connection IDs, early
data, negotiation anti-downgrade, …). None owns the prior
question: is this advertised set itself legal? Without that
owner, a buggy/hostile peer can advertise
`ack_delay_exponent` 63 (every ACK delay it reports is then
scaled by 2^63), `max_ack_delay` beyond the encodable range,
`active_connection_id_limit` 0 or 1 (starving connection-ID
rotation), a stateless-reset token of the wrong length,
server-only parameters from a client, the same parameter twice
with two different values, or omit the mandatory
source-connection-ID binding — and downstream guards then
reason from parameters that should never have been admitted.

## Semantics

- Disabled (default) holds no state: `admit()` returns
  `{status: 'disabled'}`, accounts nothing; default behavior
  and wire are unchanged. `reset()` throws.
- `admit({entries})` — exact keys; `entries` is an array of
  exact-key `{id, kind, value}` objects, `id`/`value`
  non-negative safe integers, `kind` one of `varint`, `bytes`,
  `flag`. For `bytes`, `value` is the byte length; for `flag`
  it is the encoded length and must be 0. The caller extracts
  decoded entries; no wire framing is parsed here. Invalid
  input shape throws unmutated.
- A legal set is admitted exactly once per connection
  (parameters are immutable for its lifetime); a second
  `admit()` is denied `already-admitted`, not a violation.
  `reset()` clears the latch and counters for a new connection.
- Semantic violations are denied with a reason and counted, in
  check order: `too-many-parameters` (default max 64 entries),
  then per entry in entry order `duplicate-parameter`,
  `server-only-parameter` (original destination connection ID,
  stateless reset token, preferred address, retry source
  connection ID — from a client peer),
  `parameter-kind-mismatch`, `parameter-value-out-of-range`
  (e.g. `max_udp_payload_size` 1200..65527,
  `ack_delay_exponent` ≤ 20, `max_ack_delay` < 2^14,
  `active_connection_id_limit` ≥ 2, `initial_max_streams_*`
  ≤ 2^60, connection IDs ≤ 20 bytes, stateless reset token
  exactly 16 bytes, preferred address 42..61 bytes), then
  `tolerated-budget-exceeded`, then
  `missing-required-parameter` (initial source connection ID
  always; original destination connection ID from a server).
- Unknown and grease (`0x1b + 0x1f*N`) parameters are tolerated
  for extensibility but bounded by `maxToleratedParameters`
  (default 32), so tolerance is not a flood channel.
- Violations reaching `maxViolations` (default 8) latch
  `failed`; later admits are denied `guard-failed`, even legal
  sets, until `reset()`.
- `snapshot()` exposes counts and flags only: no parameter
  IDs, no values, no identity.

## Limits

The table is this slice's policy in the RFC 9000 §18 shape —
re-verify against the RFC and negotiated extensions at wiring;
extension parameters absent from the table are tolerated as
unknown within budget, never interpreted. Set validation only:
no runtime semantics for admitted values, no remembered-set
comparison for 0-RTT (early-data guard's territory), no close
decision (the caller maps `failed` to its close path). No
WAN/NAT claim; the external 72h canary gate is untouched.
