# Relay registration admission gate (pre-registered criteria)

Gap (recorded in `docs/relay-anti-flood-caps.md`): identity creation is
free, so any fresh identity could register on an opt-in relay, consume
one of the bounded registration slots / budget entries, and Sybil-fill
the relay to deny admitted peers. Caps bound egress, not Sybil share.
Baseline (2026-12-11): admission is by vouchers; the relay must be able
to enforce the operator's admission decision.

Scope: loopback-proven, relay stays opt-in/default-off, no public
relay/bootstrap, mTLS untouched, default behavior unchanged when the
new option is absent.

Criteria registered before implementation
(test: `test/relay-registration-admission.test.js`):

1. Opt-in `authorizeRegistration(nodeId)` (sync or async) on the relay
   endpoint: only an exact `true` admits; `false`, a non-`true` value,
   or a throw refuses registration with reason `not-admitted`
   (fail-closed), before any registration slot or budget entry is
   allocated — a flood of refused Sybil identities cannot fill
   `maxRegistrations` ahead of admitted peers.
2. Admitted peers register and exchange messages exactly as before;
   wiring `authorizeRegistration: id => controller.isAdmitted(id)`
   with a real `PeerAdmissionController` admits only voucher-admitted
   subjects.
3. Revocation takes effect immediately, not at lease expiry:
   `revokeRelayRegistration(nodeId)` drops the live registration
   (sends to/from it are refused `not-registered` /
   `sender-not-registered`), and a renewal/re-registration that the
   authorizer now refuses also drops the existing registration.
4. Without `authorizeRegistration`, registration behavior is unchanged
   (existing relay suites pass unmodified).
