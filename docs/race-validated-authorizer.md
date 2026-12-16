# raceValidatedRequests authorizer (pre-registered criteria)

Gap (after `docs/probenat-authorizer.md` and
`docs/parallel-fetch-authorizer.md`): the SDK's
`raceValidatedRequests` fans the message out to every peerId in the
caller's list with no voucher-admission re-check. A not-admitted or
revoked peer receives the request (leaking what this node wants),
and its response can win the race if it validates — traffic and
trust sourced from an identity the operator already distrusts.
Response validation protects integrity; it does not enforce
admission.

Scope: opt-in/default-off, behavior unchanged with no authorizer,
no public network claim (sandbox/adapter transport untouched).
Synchronous authorizer by contract (as elsewhere): exact `true`
admits; `false`, non-`true` (including a Promise), or a throw fail
closed. Non-function `authorizePeer` throws `TypeError` before any
dispatch. Wiring is the operator's:
`raceValidatedRequests({ authorizePeer: id => book.admits(id), ... })`
so a `book.revokePeer` tombstone is honored through the same
verdict as the peer book (as in parallel-fetch).

Criteria registered before implementation
(test: `test/race-validated-authorizer.test.js`):

1. A not-admitted peer is never sent the message and cannot win,
   even if it would answer fastest with a valid response; an
   admitted peer in the same race still wins.
2. A race whose peers are all not-admitted rejects
   (`ZION_NO_VALID_RACE_RESPONSE`, per-peer reason `not-admitted`)
   with zero dispatches — no request leak.
3. Admission withdrawn while a response is being validated
   discards that win (verdict re-checked after validation, before
   resolving); the race continues with the remaining admitted
   peers, and fails closed if none remain.
4. Authorizer that throws / returns a Promise / returns non-`true`
   admits nobody and dispatches nothing; non-function authorizer
   throws `TypeError` before any dispatch; no authorizer =
   unchanged (existing `sdk-transport` suite passes unmodified).
