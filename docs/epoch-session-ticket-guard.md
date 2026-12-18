# EpochSessionTicketGuard (opt-in, unwired, default off)

Single-use, expiring session-resumption tickets for the epoch plane.
Nothing in the queued epoch guards owns the credential a returning
peer presents to resume instead of re-joining from scratch; the naive
version is a replay surface (ticket accepted twice / forever / for
another peer / many epochs later) and an unbounded-memory surface.

## Semantics

- Disabled (default): `issue()`/`consume()` return
  `{status:'disabled'}`, hold no state; `revokePeer`/`revokeTicket`/
  `prune` throw. Default behavior and wire unchanged.
- `issue(peerId, ticketId, epoch, nowMs)`: binds the ticket to that
  peer and epoch. `ticketId` is caller-supplied (16..128 chars floor;
  entropy from the caller's CSPRNG, transport over the authenticated
  channel — this module generates and sends nothing). A live
  `ticketId` for any peer is `duplicate`, unmutated. Expired tickets
  are swept (counted) before bounds are checked.
- Bounds fail closed, never evict: `maxPeers` 64,
  `maxTicketsPerPeer` 4, `maxTicketsGlobal` 256
  (`table-full` / `peer-ticket-limit` / `global-ticket-limit`).
- `consume(peerId, ticketId, epoch, nowMs)` is single-use: success
  removes the ticket. `unknown`, `peer-mismatch` (not consumed — a
  wrong-peer presentation must not burn the owner's ticket),
  `epoch-mismatch` (epoch outside
  `[issued, issued + maxEpochAdvance]`, default advance 1, not
  consumed), `expired` (absolute: valid while
  `nowMs < issuedAtMs + ticketTtlMs`, default 300000; dropped,
  counted). Nothing extends a ticket's life.
- `revokeTicket`/`revokePeer`/`prune(nowMs)`: explicit counted
  discards. No timers; the caller polls `prune()`.
- Clock regression / invalid input throw, mutating nothing.
  `snapshot()` is counts only: no peer or ticket IDs.

## Non-claims

No wire format, no randomness generation, no authentication by
itself, no persistence across restarts (tickets die with the
process — fail closed), no WAN/NAT/public-network claim. Wiring it
into join/resume, and the external 72h canary, remain separate
gates (canary: Lucas — hosts/cost/CA/genesis/TTL).
