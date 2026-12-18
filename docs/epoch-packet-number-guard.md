# Epoch packet-number guard (opt-in, unwired)

`EpochPacketNumberGuard` (`src/epoch-packet-number-guard.js`) owns
truncated packet-number encode/decode for one epoch-plane
connection, in the spirit of QUIC RFC 9000 section 17.1 and
Appendix A. It is **off by default** (`enabled: false`), unwired,
has no timers and no clock, and changes no default behavior or
wire format. Wiring it into the cell wire is a separate, later
slice.

## Why

The sequence allocator hands out sender sequence numbers, the
duplicate suppressor owns the receive replay window over full
numbers, and the SACK builder owns acknowledgement ranges. None
of them chooses a truncation length that stays unambiguous,
reconstructs a full number from the low 1-4 bytes on the wire, or
stops one packet's bytes from dragging the reconstruction window
far forward or backward — after which honest packets decode into
the wrong epoch of the number space.

## Semantics

- **Disabled** holds no state; every method returns
  `{status: 'disabled'}` and `reset()` throws.
- **`tryEncode(fullPacketNumber, largestAcked)`** picks the
  smallest length in 1-4 bytes whose range is more than twice the
  unacked span (`fullPacketNumber - largestAcked`) and returns
  `{truncated, lengthBytes}`. Denied unmutated, in order:
  `encode-not-monotonic` (never encode the same or a lower number
  twice), `not-ahead-of-acked`, `unacked-window-too-large` (even
  4 bytes cannot cover twice the span — wait for acks).
- **`tryDecode(truncated, lengthBytes)`** reconstructs the full
  number in the half-open window
  `(expected - window/2, expected + window/2]` around the
  expected next number (`largestReceived + 1`), where
  `window = 256^lengthBytes` (RFC 9000 Appendix A.3). Denied
  unmutated, in order: `packet-number-overflow` (past
  `maxPacketNumber`, default 2^32-1; the space never wraps),
  `forward-gap-too-large` (more than `maxForwardGap`, default
  1048576, ahead of expected), `backward-gap-too-large` (more
  than `maxBackwardGap`, default 1048576, behind the largest
  received). On acceptance the largest received advances only for
  a greater candidate; equal/older candidates are accepted with
  `advanced: false` and never move the window backward —
  duplicate suppression itself remains the duplicate
  suppressor's job.
- **`initialLargestReceived`** (default -1) seeds the decode
  window for a connection joined mid-stream.
- **`reset()`** restores the seed and clears encode/decode state;
  reuse is for a new connection/epoch only.
- Invalid input/options throw and mutate nothing. `snapshot()`
  exposes counts, flags and config only — no packet-number
  values, no identity. Internal arithmetic is BigInt, exact up
  to `Number.MAX_SAFE_INTEGER`.

## Non-claims

Decides only: stores no payload, parses no wire framing (the
caller extracts the truncated value and its length), sends
nothing, schedules nothing. It cannot detect a packet so old
that its truncated bytes alias into the current window — that is
inherent to truncation and stays with duplicate suppression and
authentication. No WAN/NAT/public-network claim. Whether the gap
defaults fit real peers is a question for the external 72h
canary, which remains Lucas's gate (hosts/cost/CA/genesis/TTL).
