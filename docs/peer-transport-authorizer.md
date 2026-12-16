# Peer transport authorizer + tombstones (pre-registered criteria)

Gap: `authorizePeer`/tombstone enforcement lived in wrappers
(peer-discovery book, sdk-transport channels, relay/join paths). A direct
`PeerTransport` user got only `trustedPeerIds`/admission-controller
checks: no synchronous voucher-admission gate and no operator tombstone
that wins over the allowlist/controller on inbound frames or `send()`.

Scope: loopback/unit-proven, opt-in/default-off, defaults unchanged when
neither option is supplied. No public-network or mTLS-default claim;
`connect(host, port)` cannot check an identity it does not know yet, so
outbound enforcement bites at handshake/ACK frames and at `send()` once
the session identity is bound/known.

Criteria (test: `test/peer-transport-authorizer.test.js`):
1. `authorizePeer(nodeId)` synchronous exact-true, fail-closed
   (false/non-true/Promise/throw refuses); not-admitted inbound frame
   (incl. handshake) is dropped and the socket destroyed before
   identity-tier charging, admission lookup, replay admission or dispatch.
2. `revokedNodeIds` (array snapshot or live `Set`, malformed => `TypeError`,
   own identity => throw) tombstones win over an admitting authorizer
   and over `trustedPeerIds`.
3. Withdrawal after admission (authorizer flips, or tombstone lands in
   the live Set) refuses the next inbound frame and `send()` to that
   session (destroy + throw), including re-checks after awaited
   rate/admission work before handshake completion/dispatch.
4. `revokePeer(nodeId)` tombstones at runtime and destroys live
   sessions for that identity immediately.
5. No authorizer/tombstones, or exact-true authorizer = unchanged
   (existing peer-transport suite passes).
