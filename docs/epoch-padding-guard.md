# EpochPaddingGuard (opt-in, unwired, default off)

Cell-size normalization for the epoch plane: outbound payloads are
quantized to a small set of bucket sizes (default
256/512/1024/2048/4096 bytes) so a relay or passive observer sees
only the bucket, not the exact payload length. Inbound cells must
be exactly the canonical bucket for their payload.

## Why

- MTU limits bound the largest datagram and pacing shapes timing,
  but nothing owned cell *size*: a wire size tracking payload
  length leaks that length despite encryption.
- Padding spend is budgeted: an allowance (initial 65536 B, cap
  262144 B) is charged per padded byte and earns back
  `earnPercent` (default 25%) of each payload, so perpetual
  over-padding (bandwidth amplification / covert channel) is
  denied fail-closed instead of silently allowed.
- A peer sending non-bucket sizes (no padding / downgrade) or a
  non-canonical, over-padded bucket breaks the size-hiding
  invariant for the epoch and latches the guard `failed`, cleared
  only by explicit `reset()`.

## API (counts only; no IDs, no timestamps, no timers)

- `planOutbound(payloadBytes)` → `{status:'planned', bucketBytes,
  paddingBytes}` or `{status:'denied', reason:
  'exceeds-max-bucket'|'padding-budget'}` (denied unmutated but
  for its counter). Empty payload maps to the smallest bucket
  (cover/keepalive cell).
- `verifyInbound(cellBytes, payloadBytes)` → `{status:'verified',
  bucketBytes, paddingBytes}`, or latches `failed` with reason
  `payload-exceeds-cell` / `non-bucket-cell` /
  `non-canonical-bucket`.
- `snapshot()` → state, buckets, allowance and counters only.
- Disabled (default): every method returns `{status:'disabled'}`
  and accounts nothing; `reset()` throws. Default behavior and
  wire are unchanged.

## Non-claims

Decides only: pads no buffer, parses no wire, does no crypto.
Padding must sit inside the authenticated envelope to be
indistinguishable, and bucket quantization hides exact length
only within a bucket — not timing, count or the bucket itself.
No WAN/NAT/public-network claim; real-path interop is a canary
question and the external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL). Wiring (call sites, bucket policy
per epoch, fragmentation of over-bucket payloads) is a separate,
later slice.
