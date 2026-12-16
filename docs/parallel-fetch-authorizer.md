# Parallel fetch authorizer + revocation (pre-registered criteria)

Gap (after `docs/gossip-mesh-authorizer.md`): discovery, dial,
inbound, relay and gossip paths consult a voucher authorizer, but
the opt-in `fetchChunksParallel` does not. Any peer in the caller's
list that is not quarantined is "usable": a not-admitted or revoked
peer receives chunk requests (leaking which chunkIds this node
wants), serves traffic despite revocation, and consumes worker
slots -- with `maxWorkers` capped and workers dealt in list order,
not-admitted peers listed first can starve admitted ones. Digest
verification protects integrity; it does not enforce admission.

Scope: unit/loopback-proven, fetcher stays opt-in/default-off, no
public network claim, behavior unchanged when `authorizePeer` is
absent. Synchronous exact-`true` contract as elsewhere;
`false`/non-`true`/Promise/throw fail closed. Wiring is the
operator's: `fetchChunksParallel({ authorizePeer: id =>
controller.isAdmitted(id), ... })` (same verdict as the peer book,
so a `book.revokePeer` tombstone is honored by passing
`id => book.admits(id)`).

Criteria registered before implementation
(test: `test/parallel-fetch-authorizer.test.js`):

1. A not-admitted peer is never asked for a chunk and consumes no
   worker slot: with `maxWorkers: 1` and the not-admitted peer
   listed first, the admitted peer still serves every chunk.
2. A chunk restricted (`peerIds`) to not-admitted peers only is
   reported unrecoverable (`AggregateError`) with zero requests
   dispatched to them -- no wanted-chunkId leak.
3. Revocation mid-fetch is immediate for new work: a peer admitted
   at start, then withdrawn, receives no further dispatch (the
   verdict is re-checked before each request, not only when the
   usable list is built); remaining chunks fail closed instead of
   being fetched from the revoked peer.
4. Fail-closed authorizer (throw / non-`true` / Promise) admits
   nobody and dispatches nothing; a non-function `authorizePeer`
   throws `TypeError`; admitted peers and no-authorizer fetches
   behave as before (existing fetcher suite passes unmodified).
