# EpochConnectionCloseGuard (opt-in, unwired)

Per-connection close handshake for the epoch plane, in the spirit of
QUIC `CONNECTION_CLOSE` (RFC 9000 §10.2). Default off
(`enabled: false`), unwired, no timers: the caller supplies a
monotonic millisecond clock on every call and asks before sending.
Disabled holds no state and `reset()` throws, so default behavior
and wire are unchanged.

## Why

Queued guards decide *whether* to terminate (revocation, idle),
stop the whole plane (drain coordinator), track `EPOCH_END` across
peers (end registry), or answer resets for unknown connections
(stateless-reset guard). None remembers, for one connection, that a
close was sent or received — so a buggy caller could keep sending
data after closing, answer packets while draining (defeating the
peer's own close), re-close under a second error kind, flood close
re-sends under a packet flood, or extend the close period forever
by repeating the close.

## States

`open -> closing -> closed`, `open -> draining -> closed`, and
`closing -> draining -> closed`.

- `initiateClose(nowMs, kind)` (`kind`: `transport` |
  `application`): from `open`, enters `closing`, fixes the deadline
  at `nowMs + closePeriodMs` (default 3000, conventionally 3×PTO,
  caller-chosen) and admits the first close send. While `closing`
  it is an idempotent duplicate — first kind wins, deadline never
  extends. While `draining`/`closed` it is denied unmutated
  (`already-draining` / `already-closed`).
- `observePeerClose(nowMs, kind)`: from `open`, enters `draining`
  with deadline `nowMs + closePeriodMs`; from `closing`, enters
  `draining` keeping the original deadline. While `draining`, an
  idempotent duplicate. While `closed`, denied (`already-closed`).
- `trySend(nowMs, packetKind)` (`data` | `ack` | `probe`): admitted
  only while `open`; denied unmutated otherwise
  (`connection-closing` / `connection-draining` / `already-closed`).
- `admitCloseResponse(nowMs)`: while `closing`, admits one close
  re-send per call up to `maxCloseResponses` (default 8) for the
  whole closing period, then denies (`close-response-limit`).
  While `open` denied (`not-closing`); while `draining` denied
  (`connection-draining` — draining sends nothing, not even a
  close); while `closed` denied (`already-closed`).
- Expiry is lazy and exact: any call with `nowMs >= deadline` first
  moves `closing`/`draining` to `closed` (counted once), then is
  judged against `closed`. `poll(nowMs)` observes the transition
  without attempting an operation.
- A regressed clock (`nowMs` earlier than any previously seen)
  latches `failed` (`clock-regressed`): it could resurrect a
  closed connection or stretch the close period. While failed,
  mutating methods account only `rejectedAfterFailure`; only
  `reset()` clears it (reuse is for a new connection only).
- Invalid input throws, mutating nothing, including while failed.
  `snapshot()` is counts/flags only: no timestamps, no error kinds
  or codes, no reason phrases, no content.

## Non-claims

Decides only: stores no payload, parses no wire, sends nothing
itself, schedules nothing. No WAN/NAT/public-network claim.
Whether `closePeriodMs`/`maxCloseResponses` fit real peers is a
canary question; the external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL). Wiring (frame call sites, teardown on
`closed`) is a separate, later slice.
