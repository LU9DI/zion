# Peer dial authorizer re-check (pre-registered criteria)

Gap (after `docs/discovery-admission-authorizer.md` and
`docs/relay-selection-authorizer.md`): `PeerBook` consults
`authorizePeer` on booking/selection, but the paths that actually dial
a peer do not. An announcement handed directly to `dialPeer` /
`openPeerChannel`, or a peer revoked after `PeerBook.select()` but
before/during `dialDiscovered`, is dialed with no voucher check; and
`openPeerChannel` would fall back to a relay session for a peer that
must not be contacted at all. (`join()` already books seeds through
the gated `PeerBook.add` before dialing; `probeNat` targets
operator-chosen bootstraps and is out of scope.)

Scope: loopback-proven, discovery/relay stay opt-in/default-off, no
public bootstrap/relay, mTLS untouched, behavior unchanged when no
authorizer is configured. Synchronous by contract (as elsewhere):
exact `true` admits; `false`, non-`true` (including a Promise), or a
throw fail closed. Non-function authorizer throws `TypeError`.
`dialPeer`/`dialDiscovered`/`openPeerChannel` accept a per-call
`authorizePeer`: `undefined` uses the book's configured authorizer,
a function replaces it for that call, explicit `null` disables it
for that call (used internally so relay registration, gated by its
own `authorizeRelay`, is not conflated with peer admission).

Criteria registered before implementation
(test: `test/peer-dial-authorizer.test.js`):

1. `dialPeer` refuses a not-admitted peer `not-admitted` before any
   dial (dead endpoint reports `not-admitted`, never a dial error;
   reachability stays untested), including a peer revoked after
   booking when its announcement is handed in directly; an admitted
   live peer still dials verified.
2. `dialDiscovered` re-checks before each attempt: a peer whose
   admission is withdrawn after selection is reported `not-admitted`
   and never dialed, while an admitted peer in the same batch still
   connects.
3. `openPeerChannel` refuses a not-admitted peer outright: no direct
   dial and no relay fallback (`relaySession.send` never called).
4. Relay registration is not conflated with peer admission: a node
   whose `authorizePeer` admits nobody still registers with a relay
   admitted by `authorizeRelay`.
5. No authorizer = unchanged (existing bootstrap/discovery/relay
   suites pass).
