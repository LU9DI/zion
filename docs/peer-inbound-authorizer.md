# Peer inbound authorizer + tombstone enforcement (pre-registered criteria)

Gap (after `docs/peer-dial-authorizer.md`): `authorizePeer` gates
booking, selection and outbound dialing, but not inbound frames. A
not-admitted (or authorizer-revoked) peer that dials us still gets
PONG, a peer-exchange answer (leaking the book), can inject
`PEER_ANNOUNCE`s as introducer, trigger NAT-probe dial-backs, and
reach the application `onMessage`. Separately, an operator
`revokePeer` tombstone only purged the book: `dialPeer` with the
announcement handed in directly (authorizer still admitting, or
absent) dialed the revoked peer, and `openPeerChannel` could fall
back to relay for it.

Scope: loopback-proven, discovery/relay stay opt-in/default-off, no
public bootstrap/relay, mTLS untouched, behavior unchanged when no
authorizer is configured and nobody is tombstoned. Relay frames keep
their own gates (`authorizeRegistration`/`authorizeRelay`) and are
handled before the peer gate, so relay admission is not conflated
with peer admission; solicited replies to dials we initiated
(exact pending nonce/requestId + socket + expected identity, e.g.
the relay-registration PONG) are likewise not inbound service. Synchronous exact-`true` contract as elsewhere;
false/non-`true`/throw fail closed, dropped silently (no response
that confirms reachability or book contents).

Criteria registered before implementation
(test: `test/peer-inbound-authorizer.test.js`):

1. Inbound from a not-admitted peer is dropped: its `dialPeer` to us
   times out (no PONG), its `join()` exchange gets no answer and
   learns nothing, and its `PEER_ANNOUNCE` of an otherwise-admitted
   peer books nothing. An admitted peer still dials verified and
   its announcement is booked.
2. Revocation is immediate inbound: a peer admitted, then withdrawn
   from the authorizer, gets no further PONG; same after an operator
   `revokePeer` tombstone with no authorizer configured.
3. Tombstone wins outbound: `dialPeer`/`openPeerChannel` refuse a
   tombstoned peer `not-admitted` pre-dial (no relay fallback) even
   when a per-call authorizer admits it; only the internal explicit
   `authorizePeer: null` relay-registration path bypasses it.
4. Relay registration is not conflated: a node whose `authorizePeer`
   admits nobody still registers with a relay admitted by
   `authorizeRelay` (existing peer-dial suite), and no-authorizer
   nodes behave as before (existing bootstrap/discovery suites).
