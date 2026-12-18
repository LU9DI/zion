# EpochReservedBitsGuard (opt-in, unwired, default off)

Header fixed/reserved-bit discipline for the epoch plane, in the
spirit of RFC 9000 sections 17.2/17.3 (long/short header formats):
the fixed bit must be 1, the two reserved bits must be 0 after
header unprotection, and a non-zero reserved-bit value is a
connection error of type PROTOCOL_VIOLATION. One instance per
connection; the caller extracts the bits — the guard parses no
header and does no cryptography. No timers, no clock, no RNG.

## Why

The queued guards own the neighbouring header fields — spin bit
(latency bit), key update (key-phase bit), packet number
(packet-number-length bits and truncation), frame admission
(frame types inside the packet), packet coalescing (which
packets share a datagram) — but none owns the fixed bit or the
two reserved bits. Without that owner, reserved bits a future
version may assign meaning to can be set by the peer (or flipped
by a wiring bug under header protection) and silently accepted,
forking the version contract the bits exist to protect.

The two bits are not treated alike, because their authentication
differs:

- **Fixed bit** — outside header protection, so any off-path
  sender can clear it. Incoming fixed-bit-clear is silently
  **dropped and counted**, never a violation, never latched:
  latching on unauthenticated garbage would hand an off-path
  attacker a connection kill switch.
- **Reserved bits** — under header protection, so only the
  key-holding peer can produce a non-zero value after
  unprotection. That is an authenticated protocol violation:
  charged, and by default (`maxViolations: 1`) it latches
  `failed` immediately, matching the RFC's connection-error
  rule. Raising `maxViolations` is a shadow/tolerance knob for
  wiring, not the default posture.

## Semantics

- `observeIncomingHeader({ kind, formBit, fixedBit, reservedBits })`
  with `kind` one of `initial` / `zero-rtt` / `handshake`
  (long header, `formBit` 1) or `one-rtt` (short header,
  `formBit` 0), `fixedBit` 0|1, `reservedBits` the 2-bit field
  value 0..3. Fixed check order: `fixedBit` 0 → dropped
  `fixed-bit-clear` (reserved bits are not judged on a packet
  that is not of this version); else `reservedBits != 0` →
  denied `reserved-bits-set` (one violation); else accepted.
- `checkOutgoingHeader(same shape)` is the local self-check:
  `fixedBit` 0 or `reservedBits != 0` is our own bug, denied
  `local-header-bits` and counted as a local fault — never a
  violation, never latched; the caller must not send it.
- Retry and Version Negotiation are out of scope by design:
  they carry unused bits a sender may set arbitrarily
  (RFC 9000 sections 17.2.1/17.2.5), and their
  acceptance/composition belongs to the Retry, negotiation and
  coalescing guards. Passing those kinds is a shape error.
- Violations reaching `maxViolations` (default 1, range
  1..1000) latch `failed`; later calls in either direction are
  denied `guard-failed` until `reset()`. The guard never
  decides to close — the caller maps `failed` to its
  PROTOCOL_VIOLATION close path.
- Disabled (default) holds no state: every call returns
  `disabled`, `reset()` throws, default behaviour and wire are
  unchanged. Inputs are exact-keys validated; invalid shape
  (unknown kind, out-of-range bits, `formBit` inconsistent with
  `kind`, extra keys) throws unmutated. `snapshot()` exposes
  counts/flags only — no addresses, no connection IDs, no
  payload.

## Limits

Accounting only: no header parsing, no header-protection
removal, no judgement of spin/key-phase/packet-number bits
(their owners do), no version-negotiation or Retry semantics,
no close decision. The drop-don't-latch rule for the fixed bit
means a fixed-bit-clear flood is visible only in the
`droppedFixedBitClear` counter; rate limiting such floods is
the ingress/anti-amplification territory, not this guard's.
No WAN/NAT claim.
