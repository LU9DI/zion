# DHT provider authorizer + revocation (pre-registered criteria)

Gap (after `docs/gossip-relay-authorizer.md`): discovery, dial,
inbound, relay, gossip-mesh, parallel-fetch and gossip-relay paths
consult a voucher authorizer, but the opt-in `DhtProviderDiscovery`
does not. `findProviders()` returns every well-formed provider the
(untrusted) DHT answer stream names, so a not-admitted or revoked
peer is handed to the caller as a dial/fetch candidate and consumes
one of the bounded `maxProviders` result slots -- with enough Sybil
providers ahead of it, an admitted provider is crowded out of the
result entirely. DHT hints prove nothing about admission.

Scope: unit/loopback-proven, discovery stays opt-in/default-off, no
public network claim, behavior unchanged when `authorizeProvider`
is absent. Synchronous exact-`true` contract as elsewhere;
`false`/non-`true`/Promise/throw fail closed. Wiring is the
operator's: `new DhtProviderDiscovery({ routing, hasChunk,
authorizeProvider: id => controller.isAdmitted(id) })`. The
authorizer sees the provider peerId string exactly as returned;
mapping libp2p peerIds to admission ids is the operator's, as with
the other surfaces. `announce()` (own chunk) is unaffected.

Criteria registered before implementation
(test: `test/dht-provider-authorizer.test.js`):

1. A not-admitted provider is dropped before slot accounting and
   before multiaddr scanning: it appears nowhere in the result,
   consumes no `maxProviders` slot (a `maxProviders: 1` lookup
   whose stream leads with a not-admitted provider still returns
   the admitted one behind it), and its multiaddrs are never read.
   It still counts against the existing scan budget, so a flood of
   not-admitted providers cannot extend the work bound.
2. Revocation is immediate: `revokeProvider(id)` tombstones the
   provider (winning over a per-call authorizer verdict of
   `true`), including mid-scan -- a provider revoked while the
   answer stream is still being read is absent from the result;
   an authorizer verdict flipping to `false` mid-scan likewise
   excludes already-collected providers from the result.
3. Fail-closed authorizer (throw / non-`true` / Promise) returns
   no providers; a non-function `authorizeProvider` throws
   `TypeError`; admitted providers and no-authorizer discovery
   behave as before (existing DHT suites pass unmodified).
