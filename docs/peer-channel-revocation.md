# Peer channel revocation re-check (pre-registered criteria)

Gap (after `docs/peer-dial-authorizer.md`, `docs/probenat-authorizer.md`,
`docs/race-validated-authorizer.md`): `dialPeer` checks admission only
before dialing, so admission withdrawn (or `book.revokePeer` landing)
while the PING/PONG verification is in flight still returns a verified
socket to a now-distrusted peer. Worse, `openPeerChannel`'s `send`
never re-checks: an established direct or relay channel keeps
delivering payloads to a peer revoked after the channel opened.

Scope: opt-in/default-off, behavior unchanged with no authorizer and
no revocation; explicit `authorizePeer: null` keeps its existing
meaning (relay-registration path, gated by `authorizeRelay`).
Synchronous authorizer, exact `true` admits, else fail-closed, same
per-call forms as `dialPeer` (undefined = book's, function replaces,
tombstone wins over a function).

Criteria registered before implementation
(test: `test/peer-channel-revocation.test.js`):

1. Admission withdrawn during PING/PONG verification discards the
   dial: `not-admitted`, socket destroyed/null, never `verified`.
2. `openPeerChannel` direct `send` re-checks before each payload:
   after withdrawal it resolves `{ok:false, reason:'not-admitted'}`
   and nothing is sent; admitted sends behave as before.
3. Relay-fallback `send` re-checks the same way: after withdrawal
   `relaySession.send` is not called again.
4. A `revokePeer` tombstone landing after the channel opened blocks
   `send` even when the per-call authorizer still admits.
