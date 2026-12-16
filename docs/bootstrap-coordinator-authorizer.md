# Bootstrap coordinator authorizer + revocation (pre-registered criteria)

Gap (after `docs/peer-dial-authorizer.md`, `docs/relay-selection-authorizer.md`,
`docs/discovery-admission-authorizer.md`): every dial path re-checks the
opt-in voucher authorizer and operator tombstones except
`P2PBootstrapCoordinator`. Its peers are operator-configured, but a
bootstrap peer that is later revoked (compromised anchor) or loses
admission could still be dialed at start, kept while running, and counted
toward `minConnected`/failure-domain diversity — exactly the anchor an
eclipse attack wants the victim to keep trusting. There was no way to
revoke one without rebuilding the coordinator.

Scope: opt-in/default-off, no public bootstrap/relay decision, mTLS
untouched, behavior unchanged with no authorizer and no revocation.
Synchronous authorizer by contract (as elsewhere): exact `true` admits;
`false`, non-`true` (including a Promise), or a throw fail closed.
Non-function authorizer throws `TypeError`.

Criteria registered before implementation
(test: `test/bootstrap-coordinator-authorizer.test.js`):

1. A not-admitted bootstrap peer is never dialed; admitted peers in
   other failure domains still connect and satisfy `minConnected`.
2. If admission is withdrawn (or `revokePeer` lands) while a dial is in
   flight, the completed connection is disconnected and does not count
   toward `minConnected`/diversity (revocation wins over the dial).
3. `revokePeer` while running disconnects the live peer, removes it
   from status, and a later `start()` never redials it; revoking an
   unknown/already-revoked peer is a no-op report, not a throw.
4. Authorizer that throws / returns a Promise / returns non-`true`
   fails closed for that peer only.
5. No authorizer + no revocation = unchanged (existing
   `p2p-bootstrap-coordinator` suite passes).
