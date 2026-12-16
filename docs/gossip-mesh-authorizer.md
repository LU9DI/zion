# Gossip mesh authorizer + revocation (pre-registered criteria)

Gap (after `docs/peer-inbound-authorizer.md`): peer/relay/discovery
paths consult a voucher authorizer, but the opt-in `GossipMesh` does
not. Any authenticated-but-not-admitted peer can `attach` (filling
`maxPeers` slots), inject origin-signed events that are accepted,
applied via `onTransition` and forwarded (amplification), originate
transitions others relay, and receive published/forwarded events
(revealing chunk/peer hashes) — and a revoked peer keeps all of it
until its socket dies. Caps/budgets bound share; they do not enforce
admission.

Scope: unit/loopback-proven, gossip stays opt-in/default-off, no
public bootstrap/relay, mTLS untouched, behavior unchanged when
`authorizePeer` is absent. Synchronous exact-`true` contract as
elsewhere; `false`/non-`true`/Promise/throw fail closed. Wiring is
the operator's: `new GossipMesh({ authorizePeer: id =>
controller.isAdmitted(id), ... })` (same verdict as the peer book,
so a `book.revokePeer` tombstone is honored by passing
`id => book.admits(id)`).

Criteria registered before implementation
(test: `test/gossip-mesh-authorizer.test.js`):

1. `attach` refuses a not-admitted peer (returns `false`) before
   slot accounting: with `maxPeers: 1` a not-admitted attach does
   not consume the slot and an admitted peer still attaches.
2. Inbound from a not-admitted (or unauthenticated/null) sender is
   rejected `not-admitted` before ingress-budget/verify: no
   transition, no `onTransition`, no forward, and the event is not
   marked seen — the same event via an admitted sender is accepted.
3. An event whose origin is not admitted is rejected
   `not-admitted` even when the forwarder is admitted, likewise
   unmarked: after the origin becomes admitted the same event is
   accepted. (Own-origin echoes are subject to the same verdict.)
4. Revocation is immediate: a peer admitted at attach, then
   withdrawn, is purged on next use — `publish`/forward selection
   and `snapshot().peers` exclude it, its inbound frames are
   rejected, and a forward queued before revocation is not
   delivered on drain.
5. Fail-closed authorizer (throw / non-`true` / Promise) admits
   nobody; a non-function `authorizePeer` throws `TypeError`;
   admitted peers and no-authorizer meshes behave as before
   (existing gossip suites pass unmodified).
