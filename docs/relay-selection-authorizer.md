# Relay selection authorizer + attempt re-check (pre-registered criteria)

Gap (after `docs/relay-discovery-authorizer.md`): `RelayBook` consults
`authorizeRelay`, but the paths that actually dial a relay do not.
Candidates handed directly to `selectRelays` /
`registerWithRelayPool`, or an announcement handed to
`registerWithRelay`, are selected/dialed with no voucher check; and a
relay revoked after `RelayBook.candidates()` but before/during
failover is still attempted.

Scope: unit/loopback-proven, relay stays opt-in/default-off, no
public relay/bootstrap, mTLS untouched, behavior unchanged when
`authorizeRelay` is absent. Synchronous by contract (as
`authorizePeer`/`authorizeRelay` elsewhere): exact `true` admits;
`false`, non-`true` (including a Promise), or a throw fail closed.
Non-function `authorizeRelay` throws `TypeError`.

Criteria registered before implementation
(test: `test/relay-selection-authorizer.test.js`):

1. `selectRelays({authorizeRelay})` rejects not-admitted candidates
   `not-admitted` before subnet/introducer/limit accounting: a
   not-admitted relay consumes no cap, so an admitted relay from the
   same subnet/introducer is still selected; diversity counts only
   admitted relays.
2. `relayFailover({authorizeRelay})` re-checks before each attempt:
   a relay revoked after selection is never attempted (attempt fn
   not called for it, recorded `not-admitted`), failover proceeds to
   the next admitted relay; all revoked => honest failure, zero
   attempts made.
3. `registerWithRelayPool(candidates, {authorizeRelay})` wires the
   gate through selection and failover; `registerWithRelay(ann,
   {authorizeRelay})` refuses `not-admitted` before any dial
   (reachability stays untested, relay sees no registration);
   admitted relay registers as before.
4. No authorizer = unchanged (existing relay selection/discovery/
   bootstrap suites pass).
