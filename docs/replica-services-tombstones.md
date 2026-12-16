# Replica services tombstones (opt-in)

Gap: `ReplicaRecoveryService`, `ReplicaReconciliationService` and
`ErasurePlacementService` had `authorizePeer` (exact-true, fail-closed)
but no tombstone of their own, unlike gossip mesh (#185) and peer
admission (#186); revocation depended entirely on the caller's closure.

`revokedNodeIds` (array snapshot or live Set, <=4096 SHA-256 ids) and
`revokePeer(nodeId)` add tombstones to all three: tombstone wins over
an `authorizePeer` exact-true verdict at every existing re-check point
(candidate selection, dispatch, receipt/store). A revoked peer is never
asked/stored to, consumes no candidate/check/failure-domain slot, its
envelope/shard is discarded or counts missing, and no verified
observation is recorded for it. Recovery also re-checks after the
`destinationStore.put` await before reporting success (the persisted
content-addressed envelope, if any, is not returned). Invalid
config/ids fail closed (throw); `revokePeer` past the 4096 cap throws
rather than silently dropping the tombstone. Default off: no set =
previous behavior. No bootstrap/mTLS/governance decision implied.
