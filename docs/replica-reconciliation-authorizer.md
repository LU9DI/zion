# Replica reconciliation authorizer + revocation (pre-registered criteria)

Gap (noted in `docs/replica-recovery-authorizer.md`):
`ReplicaReconciliationService` fetches from any connected peer named
in a historical receipt. A not-admitted/revoked peer is asked for the
chunk (leaking which chunkId this node tracks), its answer is recorded
as availability evidence despite revocation, and it consumes one of
the bounded `maxPeersPerChunk` check slots -- listed first,
not-admitted peers can starve admitted ones out of the check.

Scope: unit/loopback-proven, opt-in/default-off, no public network
claim, behavior unchanged when `authorizePeer` is absent. Synchronous
exact-`true` contract as elsewhere; `false`/non-`true`/Promise/throw
fail closed. Wiring is the operator's:
`new ReplicaReconciliationService({ authorizePeer: id =>
controller.isAdmitted(id), ... })`; passing `id => book.admits(id)`
makes a peer-book tombstone win over any other authorizer.

Criteria registered before implementation
(test: `test/replica-reconciliation-authorizer.test.js`):

1. A not-admitted peer is never asked and consumes no check slot:
   with `maxPeersPerChunk: 1` and the not-admitted receipt listed
   first, the admitted peer is still checked and verified.
2. Reconciliation over not-admitted peers only dispatches nothing,
   records no observation for them (no fabricated unavailability),
   and reports `checkedPeers: 0` -- no tracked-chunkId leak.
3. Revocation is honored at dispatch time, not only when candidates
   are built: a peer revoked while an earlier peer is being checked
   is never asked and gets no observation; a peer revoked mid-fetch
   is recorded unavailable-or-invalid, never verified, even when the
   envelope digest matches.
4. Fail-closed authorizer (throw / non-`true` / Promise) checks
   nobody and dispatches nothing; a non-function `authorizePeer`
   throws `TypeError`; admitted peers and no-authorizer
   reconciliation behave as before (existing suite passes unmodified).
