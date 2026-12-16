# Gossip relay authorizer + revocation (pre-registered criteria)

Gap (after `docs/parallel-fetch-authorizer.md`): discovery, dial,
inbound, relay, gossip-mesh and parallel-fetch paths consult a
voucher authorizer, but the opt-in `GossipRelay` event store does
not. Any origin with a valid self-signed event is recorded: a
not-admitted or revoked origin's `chunk-available`/`peer-seen`
hints occupy `seen`/`transitions` capacity (bounded, so a Sybil
flood can evict-by-refusal legitimate hints), are returned for
forwarding, and surface in `transitionSnapshot()` as if admitted.
Signature validity proves authorship; it does not enforce admission.

Scope: unit/loopback-proven, relay stays opt-in/default-off, no
public network claim, behavior unchanged when `authorizeOrigin`
is absent. Synchronous exact-`true` contract as elsewhere;
`false`/non-`true`/Promise/throw fail closed. Wiring is the
operator's: `new GossipRelay({ authorizeOrigin: id =>
controller.isAdmitted(id) })` (include the node's own id, or its
own `create()`d events are refused locally like anyone else's).

Criteria registered before implementation
(test: `test/gossip-relay-authorizer.test.js`):

1. A not-admitted origin's validly signed event is refused
   (`reason: 'not-admitted'`) before signature verification and
   slot accounting: no `seen`/`transitions` entry, no forward
   copy, and it consumes no capacity (a `maxEvents: 1` relay that
   refused it still accepts an admitted origin's event).
2. A `peer-seen`/`peer-expired` event whose subject peer is not
   admitted is refused the same way, even from an admitted
   origin -- gossip hints cannot resurrect a revoked peer.
3. Revocation is immediate: `revokeOrigin(id)` tombstones the
   origin (winning over a per-call authorizer verdict of `true`),
   purges its recorded transitions from `transitionSnapshot()`,
   and refuses its later events; an authorizer verdict flipping
   to `false` likewise hides already-recorded transitions from
   `transitionSnapshot()` and refuses new events.
4. Fail-closed authorizer (throw / non-`true` / Promise) admits
   nobody and records nothing; a non-function `authorizeOrigin`
   throws `TypeError`; admitted origins and no-authorizer relays
   behave as before (existing gossip suites pass unmodified).
