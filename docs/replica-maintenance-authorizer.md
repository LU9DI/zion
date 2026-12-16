# Replica maintenance authorizer + revocation (pre-registered criteria)

Gap (after `docs/erasure-placement-authorizer.md`): replication and
recovery gate their own dispatch when wired, but
`ReplicaMaintenanceService.repairChunk()` itself does not. A
not-admitted/revoked peer consumes one of the bounded `maxPeers`
candidate slots (listed first, Sybils starve admitted peers out of
the repair), a historical receipt from a since-revoked holder counts
toward `desiredReplicas` (repair is skipped as
`catalog-target-already-met` on a holder admission no longer
accepts), not-admitted holders are handed to recovery as sources,
and a receipt returned for a peer revoked mid-replicate is merged
into the catalog as a confirmed replica.

Scope: unit/loopback-proven, opt-in/default-off, no public network
claim, behavior unchanged when `authorizePeer` is absent and no
tombstone was recorded. Synchronous exact-`true` contract as
elsewhere; `false`/non-`true`/Promise/throw fail closed. Wiring is
the operator's: `new ReplicaMaintenanceService({ ..., authorizePeer:
id => controller.isAdmitted(id) })`. Historical receipts stay in the
catalog (they are historical claims); they simply stop counting
toward the target, as sources, and as destinations while their
holder is not admitted.

Criteria registered before implementation
(test: `test/replica-maintenance-authorizer.test.js`):

1. A not-admitted peer consumes no candidate slot and is never a
   source or destination: with `maxPeers: 1` and the not-admitted
   peer listed first, the admitted destination behind it is still
   replicated to; recovery is handed only admitted holders.
2. A not-admitted/revoked existing holder does not count toward
   `desiredReplicas`: repair proceeds to an admitted destination
   instead of reporting the target already met, and
   `confirmedReplicas` counts admitted holders only.
3. Revocation is immediate and the tombstone wins over an authorizer
   returning `true`: a destination revoked while the source is being
   fetched is re-checked out before replicate (coordinator never
   called for it); a receipt for a peer revoked mid-replicate is
   not merged into the catalog and does not confirm the repair; an
   envelope whose recovery source was revoked mid-fetch is
   discarded, never replicated onward.
4. Fail-closed authorizer (throw / non-`true` / Promise) contacts
   nobody (no recovery, no replicate); a non-function
   `authorizePeer` throws `TypeError`; admitted peers and
   no-authorizer maintenance behave as before (existing suite
   passes unmodified).
