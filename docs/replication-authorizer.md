# Replication authorizer + revocation (pre-registered criteria)

Gap (after `docs/dht-provider-authorizer.md`): discovery, dial,
inbound, relay, gossip-mesh, parallel-fetch, gossip-relay and DHT
provider paths consult a voucher authorizer, but
`ReplicationCoordinator.replicate()` does not. It ranks whatever
peer list the caller hands it and sends the ciphertext envelope to
the first `replicaCount` of them, so a not-admitted or revoked
peer receives a chunk copy and consumes a first-wave replica slot
-- with enough Sybil peers ranked ahead, admitted peers are pushed
to the fallback wave (only tried after a failure) or out of the
round entirely, and the round can report confirmed replicas held
by peers admission never accepted. Replica maintenance and the
erasure wire both replicate through this coordinator, so gating
here covers them too. Being reachable/online proves nothing about
admission.

Scope: unit/loopback-proven, opt-in/default-off, no public
network claim, behavior unchanged when `authorizePeer` is absent.
Synchronous exact-`true` contract as elsewhere;
`false`/non-`true`/Promise/throw fail closed. Wiring is the
operator's: `new ReplicationCoordinator({ ..., authorizePeer:
id => controller.isAdmitted(id) })`; the authorizer sees the peer
`nodeId` exactly as supplied.

Criteria registered before implementation
(test: `test/replication-authorizer.test.js`):

1. A not-admitted peer is excluded before slot accounting: it is
   never ranked into the first wave or fallback, `sendStoreChunk`
   is never called for it (no envelope/request leak), and it
   consumes no replica slot -- a `replicaCount: 1` round whose
   peer list leads with not-admitted peers still confirms on the
   admitted peer behind them with `attempted: 1`. A round with
   only not-admitted peers attempts nothing and reports
   under-replication.
2. Revocation is immediate and the tombstone wins:
   `revokePeer(nodeId)` excludes the peer even when the authorizer
   returns `true`. Re-check at send time: a peer revoked (or whose
   authorizer verdict flips to not-`true`) after planning but
   before its fallback send is never sent to and fails as
   `not-admitted`. A receipt arriving after revocation mid-send
   is discarded -- not counted as a confirmed replica -- so the
   round falls back to an admitted peer instead.
3. Fail-closed authorizer (throw / non-`true` / Promise) sends to
   nobody; a non-function `authorizePeer` throws `TypeError`;
   admitted peers and no-authorizer replication behave as before
   (existing replication suites pass unmodified).
