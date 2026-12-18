# Epoch admission waitlist (opt-in, unwired)

`src/epoch-admission-waitlist.js` — `EpochAdmissionWaitlist`,
`enabled` default `false`, not wired into bootstrap-join or any
registry. No default or wire change.

## Gap

The queued epoch registries bound concurrent peers (`maxPeers`)
and fail closed when full; join-flap damping punishes rapid
re-joins; fair share splits budgets among *admitted* peers.
A peer arriving while the plane is full has nowhere to wait:
it must retry (a retry storm exactly at saturation, which flap
damping then reads as flapping) or race every other rejected
peer for the next freed slot — a thundering-herd lottery with
no arrival order.

## Contract

A composer places the waitlist in front of the registries'
`register()` path, calling it only with transport-authenticated
(genesis-bound) peer ids. There is no wire parser.

- `enqueue(peerNodeId)` parks a peer FIFO, one entry per peer,
  returning frozen `{accepted, position, reason}` (1-based;
  the offered head is position 1). Duplicate enqueue is
  idempotent — same position, original expiry, reason
  `'duplicate'` — so refreshing cannot pin a slot. Full
  (`maxWaiting`, default 64, 1..1024) rejects with `'full'`
  and evicts nobody. Disabled rejects with `'disabled'`.
- Entries expire after `waitTtlMs` (default 60 s, always
  finite), swept lazily on every call. No timers.
- `offerNext()` — called by the composer when a registry slot
  frees — offers the slot to the head waiter only, valid for
  `offerTtlMs` (default 10 s); `onOffer(peerNodeId)` fires
  once, after the offer is committed (a throwing callback
  propagates, the offer stands, never refires). One offer
  outstanding at a time; repeat calls return the same peer
  without extending the deadline. Once offered, the offer
  deadline governs, not the wait TTL.
- `claim(peerNodeId)` is true only for the offered peer inside
  its window (entry removed; composer then `register()`s it).
  Any other peer is refused and changes no state — a slot
  cannot be stolen by a faster racer. An expired offer removes
  that peer entirely (it may re-enqueue at the tail), so a dead
  head never pins the queue.
- `cancel(peerNodeId)` removes a waiting/offered peer
  (disconnect, revocation, drain) and never auto-offers: the
  composer owns slot accounting.
- `status(peerNodeId)` → frozen `{state, position}`,
  `'offered' | 'waiting' | 'absent'`; unknown peers create no
  state. `poll()` drives lazy expiry. `snapshot()` is counts
  and stats only, no peer IDs.
- Backwards clock is clamped to the maximum seen (neither
  expires entries early nor extends them); an invalid clock
  fails closed (`enqueue`/`offerNext`/`claim` throw).
  Disabled is not a passthrough: `enqueue` rejects and
  `offerNext`/`claim`/`cancel`/`poll` throw.

## Non-claims

FIFO among authenticated ids is not Sybil resistance (identity
creation is free); one entry per id, a bounded table and finite
TTLs only cap the damage. Not fair-share budgeting, not
join-flap damping, not the drain lifecycle, not persistence.
Local evidence only (in-process, synthetic IDs, fake clock);
no WAN/NAT claim. The external 72 h canary remains a Lucas
gate (hosts/cost/CA/genesis/TTL).
