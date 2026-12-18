# EpochStreamResetGuard (opt-in, unwired)

RESET_STREAM / STOP_SENDING signalling discipline for the epoch
plane, in the spirit of RFC 9000 sections 3.5, 19.4 and 19.5.
Default off (`enabled: false`), not wired into any transport
path, no timers, no clock. Enabling it changes nothing until a
caller explicitly feeds it decoded stream IDs and error codes;
default behavior and wire are unchanged.

## Why

Queued guards bound the stream-ID space itself (initiator /
directionality bits, implicit opening, no reuse), concurrent
streams (MAX_STREAMS), per-stream bytes (MAX_STREAM_DATA, flow
credit) and the final size a FIN/reset declares — but none owns
the terminal-signalling rules. Without that owner a
buggy/hostile peer can:

- reset the side of a locally initiated unidirectional stream
  it does not send on (or ask to stop a stream it never
  receives on);
- send a second RESET_STREAM / STOP_SENDING with a different
  error code, mutating a terminal signal the receiver already
  acted on;
- reset a stream that already ended cleanly with FIN, or FIN
  after resetting, rewriting how the stream ended;
- spray duplicate terminal frames (each normally just a
  retransmit) to burn receiver work.

## Contract

One instance per connection. `observeReset({streamId,
errorCode})`, `observeStopSending({streamId, errorCode})`,
`observeFin({streamId})`, `forget({streamId})`; exact keys;
IDs/codes are non-negative safe integers or BigInts (space to
2^62-1). Invalid shape throws, unmutated.

- Disabled: every call returns `{status:'disabled'}`, holds no
  state; `reset()` throws.
- Direction: reset/FIN are the peer's sending side (legal on
  peer-initiated and bidirectional streams); STOP_SENDING is
  the peer's receiving side (legal on locally initiated and
  bidirectional streams). Wrong side is denied
  `wrong-direction`. `peerRole` option, default `'server'`.
  The halves are independent on bidirectional streams:
  STOP_SENDING after a received reset/FIN is legal, and vice
  versa.
- First signal of a kind: `{status:'accepted', signal,
  duplicate:false}`. A duplicate with the same error code is
  a tolerated retransmit (`duplicate:true`), bounded per
  stream by `maxDuplicateSignals` (default 16, shared across
  reset/stop/FIN duplicates); beyond that,
  `duplicate-signal-flood`. A duplicate with a different code
  is denied `reset-code-changed` / `stop-code-changed` and
  never mutates the recorded code.
- FIN and reset exclude each other: `reset-after-fin` and
  `fin-after-reset` are violations, unmutated.
- A signal for a never-seen stream creates its entry (a reset
  may be a stream's first frame), bounded by
  `maxTrackedStreams` (default 65536) — beyond that
  `tracked-capacity-exceeded`, fail closed, never evict.
  `forget()` removes an entry only once the peer's sending
  side is terminal (FIN or reset); live/unknown forget is
  denied (`not-terminal` / `unknown-stream`), not a violation.
  Compose `forget()` with the stream-ID guard's tombstone so
  a forgotten ID is still never reused.
- Violations, checked in order: `stream-id-out-of-range`,
  `error-code-out-of-range`, `wrong-direction`,
  `reset-after-fin` / `fin-after-reset`, `reset-code-changed`
  / `stop-code-changed`, `duplicate-signal-flood`,
  `tracked-capacity-exceeded`. At `maxViolations` (default 8)
  the guard latches failed: every later call is denied
  `guard-failed` until `reset()` clears all state.
- `snapshot()` exposes counts and flags only — no stream IDs,
  no error codes, no peer identity.

## Limits

Signalling accounting only: no frame parsing, no final size
(the final-size guard keeps it — compose both at wiring), no
stream data, no close decision (the caller maps `failed` to
its close path). Duplicate/capacity bounds are this slice's
policy in the RFC 9000 shape; re-verify against the negotiated
profile at wiring. No WAN/NAT claim; the external 72h canary
gate is untouched.
