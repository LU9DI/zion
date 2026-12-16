# Discovery admission authorizer + revocation (pre-registered criteria)

Gap (after `docs/relay-admission-recheck.md`): the relay consults a
voucher authorizer, but `PeerBook` does not. Any self-signed
announcement enters the book subject only to Sybil caps, is served to
others in `PEER_EXCHANGE_RESPONSE`, and stays dialable until expiry
(up to 1h) even after its voucher admission is revoked. Caps bound
share; they do not enforce admission (docs/PEER_DISCOVERY.md says so).

Scope: loopback/unit-proven, discovery stays opt-in/default-off, no
public bootstrap/relay, mTLS untouched, behavior unchanged when
`authorizePeer` is absent and nothing is revoked. Wiring:
`bookOptions: { authorizePeer: id => controller.isAdmitted(id) }`
on `createBootstrapNode` (book is exposed, so `book.revokePeer(id)`
is reachable). `isAdmitted` is synchronous in both admission
controllers, and `PeerBook` is a synchronous API, so the authorizer
is synchronous by contract: exact `true` admits; `false`, non-`true`
(including a Promise), or a throw all fail closed.

Criteria registered before implementation
(test: `test/discovery-admission-authorizer.test.js`):

1. With `authorizePeer` configured, `add()` refuses a not-admitted
   peer `not-admitted` before any slot/cap accounting, for every
   source (`pex`, `bootstrap`, `direct`): a flood of not-admitted
   announcements consumes no subnet/introducer/book slots, so an
   admitted peer from the same subnet/introducer is still accepted.
2. Revocation is effective without manual removal: a peer admitted,
   then no longer admitted by the authorizer, is purged on next use
   -- `get`/`select`/`size` exclude it and a
   `PEER_EXCHANGE_REQUEST` response never serves it; re-adding it
   (even a newer announcement) is refused `not-admitted`.
3. `revokePeer(nodeId)` purges a booked peer immediately and
   tombstones it: future adds from any source are refused `revoked`
   even if the authorizer admits it (and with no authorizer at
   all). Invalid nodeId throws.
4. Admitted peers behave exactly as before; without an authorizer
   and without revocations the book is unchanged (existing
   discovery/bootstrap suites pass unmodified).
