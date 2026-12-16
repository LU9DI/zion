# Fetch / race / erasure-wire tombstones (opt-in)

Gap: after #185-#187, the last `authorizePeer` surfaces without their own
tombstone were `fetchChunksParallel`, `raceValidatedRequests`, and
`ErasureWireService` (which did not forward `revokedNodeIds` to its
`ErasurePlacementService`, so wire-level revocation was impossible).

`revokedNodeIds` (array snapshot or live Set, <=4096 ids; SHA-256 ids for
fetch/wire, SDK id pattern for race) wins over an `authorizePeer`
exact-true verdict at every existing re-check: fetch candidate selection,
slot-wait and post-fetch (envelope discarded, chunk requeued to other
peers); race pre-dispatch and post-validation (revoked peer never sent
the message, cannot win); erasure-wire placement selection plus direct
store/fetch guards and post-await re-checks (shard not counted/committed).
Mutating the live Set revokes mid-operation; `ErasureWireService`
also exposes `revokePeer(nodeId)` forwarding to placement (shared set).
Invalid config/ids fail closed (throw). Default off: no set = previous
behavior. No bootstrap/mTLS/governance decision implied.
