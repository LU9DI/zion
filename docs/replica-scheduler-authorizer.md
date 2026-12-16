# Replica scheduler authorizer + revocation (pre-registered criteria)

Gap (after `docs/gossip-forward-scheduler-authorizer.md`):
`planReplicas` itself has no admission gate. Coordinator/erasure
gating covers only plans requested through them; a planner wired to
any other caller still ranks a not-admitted node into a placement,
lets it consume a distinct-failure-domain slot (crowding out an
admitted node in that domain), and reports `underReplicated: false`
on placements that include it. There is no revocation tombstone
input: a revoked holder is planned again unless every caller
remembers to exclude it.

Scope: unit-proven, opt-in/default-off, no public network claim, no
wire change, behavior unchanged when `authorizePeer` is absent/null
and `revokedNodeIds` is empty. Synchronous exact-`true` contract as
elsewhere; `false`/non-`true`/Promise/throw fail closed. Wiring is
the operator's: `planReplicas({ ..., authorizePeer: id =>
controller.isAdmitted(id), revokedNodeIds: [...tombstones] })`.
The planner is a pure advisory function, so the tombstone is an
input list (bounded/validated like `excludedNodeIds`), not stored
state; a revoked id wins over an authorizer still returning `true`.
Admission is checked before the identity/domain bookkeeping, so a
not-admitted node consumes no placement, no failure-domain slot and
no identity slot.

Criteria registered before implementation
(test: `test/replica-scheduler-authorizer.test.js`):

1. A not-admitted node consumes no placement or domain slot: with
   the only admitted node sharing its failure domain, the admitted
   node is still placed and the plan honestly reports the remaining
   shortfall (`underReplicated`) instead of counting the
   not-admitted node.
2. Revocation wins: an id in `revokedNodeIds` is never placed even
   when `authorizePeer` returns `true` for it; without an authorizer
   the tombstone list alone still excludes it.
3. Fail-closed authorizer (throw / non-`true` / Promise) places
   nothing; a non-function `authorizePeer` and malformed
   `revokedNodeIds` throw `TypeError`; admitted nodes and
   no-authorizer plans behave as before (existing suite passes
   unmodified).
