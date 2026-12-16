# Erasure placement authorizer + revocation (pre-registered criteria)

Gap (after `docs/replica-reconciliation-authorizer.md`): replication
gates shard *stores* through the coordinator, but
`ErasurePlacementService` itself has no admission gate. `place()`/
`repair()` plan over whatever peer list the caller hands in, so a
not-admitted peer consumes a failure-domain slot (and, with an
injected transport that is not coordinator-gated, receives a shard);
`#probe()` fetches from every catalog holder, so a revoked holder is
asked (leaking tracked chunk interest) and its shard counts as a live
survivor -- `recover()` depends on it and `repair()` never replaces
it, leaving the set resting on a peer admission revoked.

Scope: unit/loopback-proven, opt-in/default-off, no public network
claim, behavior unchanged when `authorizePeer` is absent. Synchronous
exact-`true` contract as elsewhere; `false`/non-`true`/Promise/throw
fail closed. Wiring is the operator's:
`new ErasurePlacementService({ authorizePeer: id =>
controller.isAdmitted(id), ... })` (same option forwarded by
`ErasureWireService`); passing `id => book.admits(id)` makes a
peer-book tombstone win over any other authorizer. Governance of who
is admitted stays the operator's/Lucas's decision.

Criteria registered before implementation
(test: `test/erasure-placement-authorizer.test.js`):

1. A not-admitted peer is excluded before failure-domain slot
   accounting: `place()` never stores a shard on it, and it does not
   count toward the `n` domains -- with fewer than `n` admitted
   domains placement fails closed (`insufficient-failure-domains`,
   `placed: 0`) storing nothing, however many not-admitted peers
   are offered.
2. Revocation is re-checked at store dispatch: a peer revoked after
   planning but before its store is never sent a shard, fails as
   `not-admitted`, and the shard retries on a later admitted
   placement instead of being recorded on the revoked peer.
3. Probe/recover/repair never ask a not-admitted/revoked holder and
   never count its shard live: it is reported missing, recovery
   proceeds from admitted survivors only, and repair replaces its
   shard onto a fresh admitted peer (catalog merged set no longer
   rests on the revoked holder; not-admitted repair candidates are
   never stored to). A holder revoked mid-fetch is likewise counted
   missing even when the fetched shard digest matches.
4. Fail-closed authorizer (throw / non-`true` / Promise) stores and
   fetches nothing; a non-function `authorizePeer` throws `TypeError`
   (placement and wire); admitted peers and no-authorizer placement
   behave as before (existing suites pass unmodified).
