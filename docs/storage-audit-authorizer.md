# Storage audit authorizer + revocation (pre-registered criteria)

Gap (after `docs/replica-maintenance-authorizer.md`):
`StorageAuditSessions` gates only response trust (`isTrustedPeer`,
verify-time). `issue()` has no admission gate: a not-admitted/revoked
peer consumes one of the bounded `maxPending` session slots (Sybils
starve admitted peers out of being audited), and a proof from a peer
revoked after issuance still verifies and counts as a verified
storage proof. There is no revocation tombstone at all.

Scope: unit/loopback-proven, opt-in/default-off, no public network
claim, behavior unchanged when `authorizePeer` is absent and no
tombstone was recorded. Synchronous exact-`true` contract as
elsewhere; `false`/non-`true`/Promise/throw fail closed. Wiring is
the operator's: `new StorageAuditSessions({ ..., authorizePeer:
id => controller.isAdmitted(id) })`. The tombstone is in-memory (as
in the other authorizer slices); `revokePeer` also purges that
peer's pending sessions and persists the purge when a `stateStore`
is configured, so a restart does not resurrect them. Admission is
re-checked at verify time before any signature/Merkle work, so a
refused proof burns no verification cost and is never counted or
consumed.

Criteria registered before implementation
(test: `test/storage-audit-authorizer.test.js`):

1. A not-admitted peer consumes no session slot: `issue()` throws
   `ZION_AUDIT_NOT_ADMITTED`, `pendingCount` stays 0, nothing is
   persisted, and with `maxPending: 1` the admitted peer behind it
   still gets its session.
2. Revocation after issuance wins: a valid signed proof from a peer
   revoked (tombstone, authorizer still returning `true`; session
   purged, so the challenge is unknown) or no longer admitted
   (authorizer flips to `false`; refused `peer-not-admitted`) is
   rejected before trust/signature checks (`isTrustedPeer` never
   called), never counted, never consumed as replay.
   `revokePeer` frees the pending slot immediately, including in
   persisted state (restart sees no pending session for that peer).
3. Fail-closed authorizer (throw / non-`true` / Promise) issues
   nothing and verifies nothing; a non-function `authorizePeer`
   throws `TypeError`; admitted peers and no-authorizer sessions
   behave as before (existing suite passes unmodified).
