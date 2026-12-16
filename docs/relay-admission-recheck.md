# Relay admission re-check on send/key-query (pre-registered criteria)

Gap (after `docs/relay-registration-admission.md`): the authorizer is
consulted only at registration/renewal. With the documented wiring
`authorizeRegistration: id => controller.isAdmitted(id)`, revoking a
subject in the admission controller does not stop its live relay
registration: it keeps sending, receiving and resolving E2E keys until
the keepalive renewal is refused (up to half a lease) or the operator
also calls `revokeRelayRegistration` by hand. Revocation must not
depend on the revoked peer renewing.

Scope: loopback-proven, relay stays opt-in/default-off, no public
relay/bootstrap, mTLS untouched, behavior unchanged when
`authorizeRegistration` is absent.

Criteria registered before implementation
(test: `test/relay-admission-recheck.test.js`):

1. With an authorizer configured, `RELAY_SEND` re-checks admission of
   sender and destination before envelope verification, replay-accept
   and any budget charge. A sender no longer admitted (exact `true`
   required; `false`, non-`true` or throw all fail closed) is refused
   `not-admitted` and its live registration is dropped immediately --
   no manual `revokeRelayRegistration`, no waiting for renewal. A
   destination no longer admitted is dropped and the send refused
   `not-registered`. Nothing is forwarded or charged.
2. `RELAY_KEY_QUERY` applies the same re-check: a revoked sender gets
   `not-admitted` and is dropped; a revoked destination's E2E key is
   not served (refused `not-registered`, destination dropped), so a
   revoked peer cannot be reached through a fresh key lookup either.
3. Revocation wins over an in-flight registration: if
   `revokeRegistration(nodeId)` is called while an async authorizer
   decision for that nodeId is still pending, the registration is
   refused `not-admitted` even if the authorizer then returns `true`.
4. Admitted peers send/query exactly as before; without an authorizer
   the send/key paths are unchanged (existing relay suites pass
   unmodified). Registration displacement or revocation during the
   async re-check fails closed (`sender-not-registered` /
   `not-registered`), never forwards on a stale entry.
