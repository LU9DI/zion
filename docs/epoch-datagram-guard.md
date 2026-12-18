# EpochDatagramGuard (opt-in, unwired, default off)

Unreliable-datagram admission for the epoch plane, in the spirit of
QUIC DATAGRAM frames (RFC 9221). Each endpoint advertises
`max_datagram_frame_size` (0/absent = unsupported); a sender must
never emit a datagram larger than the peer's advertised maximum,
and a receiver must treat a larger datagram — or any datagram when
it advertised none — as a protocol violation. Datagrams are
ack-eliciting but never retransmitted and carry no flow-control
credit.

## Why

- Flow credit bounds reliable cells, max streams counts reliable
  streams, and the MTU guard bounds the path datagram size, but
  nothing owned the negotiated per-direction datagram cap, an
  outbound datagram queue, or the inbound violation latch.
- Outbound queue caps, all fail-closed (drop-newest, denied
  unmutated apart from the expiry purge): `maxQueuedDatagrams`
  (64), `maxQueuedBytes` (65536), `maxQueueAgeMs` (1000, expiry
  evaluated only on caller calls — no timers). Unknown peer limit
  and peer-advertised 0 also deny: never send what was not
  negotiated.
- Inbound datagrams beyond `localMaxDatagramBytes` (default 0 =
  unsupported), or any datagram while unsupported, latch the
  guard `failed`, cleared only by explicit `reset()`.

## API (counts and caller timestamps only; no IDs, no content, no timers)

- `setPeerLimit(bytes)` → records the peer's advertised maximum
  once; same value idempotent, a different value denied
  unmutated (`peer-limit-already-set`).
- `enqueue(bytes, nowMs)` → `{status:'queued', queuedDatagrams,
  queuedBytes, expired}` or `{status:'denied', reason:
  'peer-limit-unknown'|'unsupported-by-peer'|'exceeds-peer-max'|
  'queue-count-limit'|'queue-byte-limit', expired}`. Expired head
  entries purge first. Zero-length datagrams are legal.
- `dequeue(nowMs)` → oldest queued size for sending, or
  `{status:'empty', expired}`. No requeue path exists:
  datagrams are never retransmitted.
- `purgeExpired(nowMs)` → drops head entries older than
  `maxQueueAgeMs`. Timestamps must be non-decreasing.
- `receive(bytes)` → `{status:'accepted', received}`, or latches
  `failed` (`datagram-not-advertised` / `exceeds-advertised-max`).
  Nothing is queued inbound.
- `snapshot()` → counts and flags only.
- Disabled (default): every method returns `{status:'disabled'}`
  and accounts nothing; `reset()` throws. Default behavior and
  wire are unchanged.

## Non-claims

Decides only: stores no payload (queued sizes/times only), parses
no wire, does no negotiation itself. No WAN/NAT/public-network
claim; whether datagram sizes/ages fit real paths is a canary
question and the external 72h canary remains Lucas's gate
(hosts/cost/CA/genesis/TTL). Wiring (transport-parameter exchange,
send/receive call sites, drop policy) is a separate, later slice.
