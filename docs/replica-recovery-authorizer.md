# Replica recovery authorizer + revocation (pre-registered criteria)

Gap (after `docs/replication-authorizer.md`): discovery, dial,
inbound, relay, gossip, parallel fetch, DHT provider and replication
consult a voucher authorizer, but `ReplicaRecoveryService` does not.
Any listed peer that is not quarantined is a candidate: a
not-admitted or revoked peer is asked for the chunk (leaking which
chunkId this node wants), can serve the recovery despite revocation,
and consumes one of the bounded `maxPeers` candidate slots -- listed
first, not-admitted peers can starve admitted ones. Digest
verification protects integrity; it does not enforce admission.
(`ReplicaReconciliationService` fetched the same way; gated in
`docs/replica-reconciliation-authorizer.md`.)

Scope: unit/loopback-proven, opt-in/default-off, no public network
claim, behavior unchanged when `authorizePeer` is absent.
Synchronous exact-`true` contract as elsewhere;
`false`/non-`true`/Promise/throw fail closed. Wiring is the
operator's: `new ReplicaRecoveryService({ authorizePeer: id =>
controller.isAdmitted(id), ... })` (same verdict as the peer book,
so a `book.revokePeer` tombstone wins over any other authorizer by
passing `id => book.admits(id)`).

Criteria registered before implementation
(test: `test/replica-recovery-authorizer.test.js`):

1. A not-admitted peer is never asked for the chunk and consumes no
   candidate slot: with `maxPeers: 1` and the not-admitted peer
   listed first, the admitted peer still recovers the chunk.
2. Recovery from not-admitted peers only returns
   `ok: false`/`attemptedPeers: 0` with zero requests dispatched --
   no wanted-chunkId leak.
3. Revocation is honored at dispatch time, not only when the
   candidate list is built: a peer revoked while an earlier peer is
   being tried is never asked; and an envelope from a peer revoked
   mid-fetch is discarded (not returned, not persisted), recovery
   falling through to the next admitted peer or failing closed.
4. Fail-closed authorizer (throw / non-`true` / Promise) admits
   nobody and dispatches nothing; a non-function `authorizePeer`
   throws `TypeError`; admitted peers and no-authorizer recovery
   behave as before (existing recovery suite passes unmodified).
