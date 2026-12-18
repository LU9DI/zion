# EpochCryptoBufferGuard (opt-in, unwired, default off)

Bounded buffering for handshake (CRYPTO-style) byte streams on the
epoch plane, in the spirit of QUIC CRYPTO frames (RFC 9000 §19.6)
and CRYPTO_BUFFER_EXCEEDED. Each encryption level (`initial`,
`handshake`, `application`) carries one ordered stream; fragments
may arrive out of order and overlapping, and the receiver buffers
the gaps until the stream is contiguous.

## Why

- Pending-handshake bounds how many handshakes exist and message
  reassembly joins application messages, but nothing bounded the
  bytes held for one handshake stream: fragments at ever-larger
  offsets, or many tiny non-adjacent fragments, are a
  memory/bookkeeping exhaustion surface even before authentication
  completes.
- Caps, all fail-closed: `maxStreamBytesPerLevel` (262144),
  `maxBufferedBytesPerLevel` (65536), `maxBufferedBytesTotal`
  (131072), `maxFragmentsPerLevel` merged intervals (64),
  `maxGapBytes` before a fragment (65536). Limit hits deny the
  offer unmutated — consuming contiguous bytes or filling the gap
  can make a later offer admissible.
- Data beyond the stream cap, or for a level whose keys were
  discarded (`closeLevel`), is a protocol violation and latches
  the guard `failed`, cleared only by explicit `reset()`.

## API (level names and counts only; no IDs, no content, no timers)

- `offer(level, offset, length)` → `{status:'accepted', newBytes,
  duplicateBytes, bufferedBytes, contiguousBytes}`,
  `{status:'denied', reason:'gap-limit'|'buffer-limit'|
  'total-buffer-limit'|'fragment-limit'}`, or latches `failed`
  (`exceeds-max-stream` / `level-closed`). Zero-length is an
  accepted no-op. The guard stores sparse intervals only; the
  caller retains only bytes accepted as new.
- `consume(level, bytes)` → advances over contiguous bytes,
  freeing intervals; over-consume or closed level denied
  unmutated.
- `closeLevel(level)` → discards buffered bytes; idempotent.
- `snapshot()` → per-level counts and counters only.
- Disabled (default): every method returns `{status:'disabled'}`
  and accounts nothing; `reset()` throws. Default behavior and
  wire are unchanged.

## Non-claims

Decides only: stores no handshake bytes, parses no wire, does no
crypto/TLS. Conflicting content at identical offsets is the
authenticated envelope's problem, not detectable from counts.
No WAN/NAT/public-network claim; whether real handshakes fit
these caps on real paths is a canary question and the external
72h canary remains Lucas's gate (hosts/cost/CA/genesis/TTL).
Wiring (call sites, per-level cap policy, key-discard hooks) is
a separate, later slice.
