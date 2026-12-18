# Epoch packet coalescing guard (opt-in, unwired)

`EpochPacketCoalescingGuard` (`src/epoch-packet-coalescing-guard.js`)
is the single owner of datagram packet composition on the epoch
plane, in the spirit of RFC 9000 section 12.2. It is opt-in
(`enabled` default `false`), unwired, and has no timers, clock or
RNG. Default behavior and wire format are unchanged.

## Why

Neighbouring guards own frame-type x encryption-level admission,
cell-size padding, truncated packet numbers, client Retry
acceptance, version/capability negotiation and ACK/NACK feedback
batching. None owns which packets may share one datagram or in
which order. Without that owner, a peer or wiring bug can:

- coalesce a Retry or Version Negotiation packet with others
  (both must travel alone);
- place a short-header 1-RTT packet anywhere but last — it has
  no length field, so it consumes the rest of the datagram and
  everything after it is silently misparsed;
- mix 0-RTT with Handshake, repeat a packet kind, or invert
  encryption-level order;
- keep sending Initial/Handshake/0-RTT packets after handshake
  completion, when their keys are discarded.

## Semantics

One instance per connection, direction neutral. The caller feeds
each datagram it is about to send, or has just split, as an
ordered list: `observeDatagram({ packets: [{ kind, bytes }] })`
with `kind` one of `initial`, `zero-rtt`, `handshake`, `one-rtt`,
`retry`, `version-negotiation`.

Accepted only if all of these hold:

- 1..`maxPacketsPerDatagram` packets (default 8);
- total bytes <= `maxDatagramBytes` (default 65535);
- `retry` / `version-negotiation` are the sole packet;
- no kind repeats;
- `zero-rtt` and `handshake` do not coexist;
- `one-rtt` is last;
- kinds are in non-decreasing encryption-level order
  (`initial` < `zero-rtt` = `handshake` < `one-rtt`);
- after `noteHandshakeComplete()`, only `one-rtt` appears.

Each breach is a named violation (`empty-datagram`,
`too-many-packets`, `datagram-too-large`, `uncoalescable-packet`,
`duplicate-packet-kind`, `incompatible-packet-kinds`,
`one-rtt-not-last`, `packet-order`, `packet-after-established`)
and mutates nothing but the violation counters. At most one
violation is charged per datagram, in the fixed check order
above, so accounting is deterministic. The duplicate-kind and
0-RTT+Handshake bans are stricter than RFC 9000, which leaves
some of these compositions merely useless; here they are
counted, by design.

`noteHandshakeComplete()` moves `handshaking` -> `established`
and is idempotent; handshake confirmation itself is owned
elsewhere, this guard only enforces the composition
consequences. Violations reaching `maxViolations` (default 8)
latch `failed`; later calls are denied `guard-failed` until
`reset()`. The guard never decides to close — the caller maps
`failed` to its own close path.

Disabled holds no state: calls return `{ status: 'disabled' }`
and `reset()` throws. Inputs are exact-keys validated; invalid
shape (unknown kind, non-positive/non-integer bytes, extra
keys) throws unmutated, since that is a caller extraction bug,
not peer behaviour. `snapshot()` exposes counts/flags only —
no addresses, connection IDs or payload.

## Limits

Accounting only: this guard parses no packets and splits no
datagram (the caller extracts kinds and lengths), owns no Retry
or Version Negotiation semantics beyond sole-packet composition,
does not check per-packet minimum sizes or the 1200-byte
Initial-datagram rule (padding/MTU territory at wiring), and
makes no WAN/NAT claim. The external 72h canary remains a
separate gate.
