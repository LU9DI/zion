# Relay discovery authorizer + revocation (pre-registered criteria)

Gap (after `docs/discovery-admission-authorizer.md`): `PeerBook` and
relay registration consult a voucher authorizer, but `RelayBook` does
not. Any self-signed relay announcement enters subject only to Sybil
caps, is served in `RELAY_DISCOVERY_RESPONSE`, and stays selectable
until expiry (up to 1h) after admission is revoked.

Scope: unit-proven, relay discovery stays opt-in/default-off, no
public relay/bootstrap, mTLS untouched, behavior unchanged when
`authorizeRelay` is absent and nothing is revoked. Wiring:
`relayDiscoveryOptions: { authorizeRelay: id => controller.isAdmitted(id) }`
on `createBootstrapNode` (book exposed, so `relayBook.revokeRelay(id)`
is reachable). Synchronous by contract (as `authorizePeer`): exact
`true` admits; `false`, non-`true` (including a Promise), or a throw
fail closed.

Criteria registered before implementation
(test: `test/relay-discovery-authorizer.test.js`):

1. With `authorizeRelay`, `add()` refuses not-admitted relays
   `not-admitted` before slot/cap accounting, for every source
   (`pex`, `bootstrap`, `direct`): a flood consumes no
   subnet/introducer/book slots; an admitted relay from the same
   subnet/introducer is still accepted.
2. Revocation effective without manual removal: admitted then no
   longer admitted => purged on next use (`get`/`list`/`candidates`/
   `select`/`size` exclude it, `RELAY_DISCOVERY_REQUEST` never serves
   it); re-adding a newer announcement refused `not-admitted`.
3. `revokeRelay(nodeId)` purges immediately and tombstones: future
   adds from any source refused `revoked` even if authorizer admits
   it (and with no authorizer). Invalid nodeId throws.
4. Admitted relays behave as before; no authorizer + no revocations
   = unchanged (existing relay-discovery/bootstrap suites pass).
