# Relay tombstone: registration + selection/failover (pre-registered criteria)

Gap: `revokeRegistration(nodeId)` only dropped the live registration
(epoch guard for a pending authorizer); the same identity could
re-register immediately — with no `authorizeRegistration` at all, or
once the authorizer returned `true` again. Unlike `book.revokePeer`
and `RelayBook.revokeRelay`, there was no tombstone. Likewise
`selectRelays` / `relayFailover` / `registerWithRelay(Pool)` had no
tombstone input: a relay tombstoned by the operator was still
selected/attempted/dialed whenever `authorizeRelay` was absent or
admitting.

Scope: loopback/unit-proven, relay opt-in/default-off, no public
relay/bootstrap, mTLS untouched, default behavior unchanged when no
revocation/tombstone is supplied. Tombstones are in-memory and
operator-bounded (as elsewhere).

Criteria registered before implementation
(test: `test/relay-tombstone-register-failover.test.js`):

1. `revokeRegistration(nodeId)` tombstones: re-registration is refused
   `not-admitted` before any slot/budget allocation, even with no
   authorizer or an authorizer returning `true` again; other peers
   register/send unaffected; sends to/from the tombstoned peer stay
   refused (`not-registered` / `sender-not-registered`).
2. `selectRelays({revokedNodeIds})` rejects tombstoned candidates
   `not-admitted` before subnet/introducer/limit accounting, winning
   over an admitting/absent `authorizeRelay`; accepts an array or a
   live `Set`; malformed input throws `TypeError`.
3. `relayFailover({revokedNodeIds})` never attempts a tombstoned relay
   (recorded `not-admitted`), a tombstone landing in a live `Set`
   during a prior attempt blocks the next, and a tombstone landing
   during an attempt discards its win and fails over; all tombstoned
   => honest failure, zero attempts.
4. `registerWithRelay(ann, {revokedNodeIds})` refuses `not-admitted`
   pre-dial; `registerWithRelayPool` wires tombstones through
   selection, failover and each attempt.
5. No tombstones = unchanged (existing relay suites pass; the one
   registration-admission case that re-registered after
   `revokeRelayRegistration` is updated to the tombstone semantics).
