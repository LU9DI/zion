# EpochEarlyDataGuard (opt-in, unwired, default off)

Early-data (0-RTT style) admission for one epoch-plane
connection: application data offered before the handshake
completes, while the peer has not yet accepted or rejected it.

## Why

Queued guards own neighbouring decisions — session tickets
(night39) the resumption credential, negotiation (night42)
version/capability agreement, the duplicate suppressor
(night21) the receive-side packet replay window,
pending-handshake (night40) handshake slots — but none owns
the early-data window itself. Without an owner, a caller could
send non-replay-safe operations as early data, exceed any
pre-handshake byte budget, keep sending "early" after
rejection or handshake confirmation, flip an accept into a
reject, or restart the window to stretch it forever.

## Semantics

One instance per connection; caller supplies a monotonic
millisecond clock; no timers; nothing is sent by the guard.

- Disabled (default): every method returns
  `{status: 'disabled'}`, no state held, `reset()` throws.
  Default behavior and wire unchanged.
- `beginEarly(nowMs)`: `idle -> early`, fixes the deadline at
  `nowMs + earlyWindowMs` (default 3000). Once per connection;
  a second begin is denied, so the window never restarts.
- `trySendEarly(nowMs, bytes, replaySafe)`: admitted only in
  `early`/`accepted`, only when `replaySafe === true`, within
  cumulative `maxEarlyBytes` (default 16384) and
  `maxEarlyMessages` (default 64). Denials are unmutated and
  never partial (`not-replay-safe`, `early-byte-limit`,
  `early-message-limit`, `not-begun`, `early-rejected`,
  `early-window-expired`, `handshake-confirmed`).
- `acceptEarly(nowMs)` / `rejectEarly(nowMs)`: first peer
  decision wins; repeating it is an idempotent duplicate, the
  opposite is denied. After rejection the admitted byte/message
  counts stay in `snapshot()` so the caller knows what to
  retransmit post-handshake.
- `confirmHandshake(nowMs)`: any state -> `established`
  (duplicate idempotent), including after window expiry.
- Expiry is lazy and exact: a call at `nowMs >= deadline`
  while `early` moves to `expired` (counted once) before being
  judged. `accepted` does not expire. `poll(nowMs)` observes.
- Clock regression latches `failed` (`clock-regressed`) until
  `reset()`; invalid input throws unmutated, including while
  failed. `snapshot()` is counts/flags only.

## Non-claims

Decides only: no payload/ticket/identity stored, no wire
parsed, nothing sent or delivered, no timers, no WAN/NAT
claim. It cannot verify an operation truly is replay-safe or
that the peer truly accepted — caller/transport assertions.
Window and budget defaults are canary questions; the external
72h canary remains Lucas's gate (hosts/cost/CA/genesis/TTL).
