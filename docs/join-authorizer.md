# Bootstrap join per-call authorizer + revocation (pre-registered criteria)

Gap (after `docs/peer-channel-revocation.md`): `join()` /
`joinFromManifest()` had no per-call `authorizePeer` form and no
in-flight re-check. `book.add` gated seeds/learned peers by the
book's authorizer only, so a caller could not narrow one join, and
admission withdrawn (or `book.revokePeer` landing) while the
peer-exchange was in flight still booked every learned peer the
now-distrusted bootstrap offered.

Scope: opt-in/default-off, behavior unchanged with no authorizer
and no revocation. Same per-call forms as `probeNat` (no second
gate exists here): undefined = book's authorizer, function =
per-call, explicit `null` = per-call gate disabled; an operator
tombstone wins over every form, including `null`. Synchronous,
exact `true` admits, else fail-closed. Because join books into the
shared book, the book's authorizer is a floor: a per-call form can
narrow a join, never widen booking past `book.add`'s gate.

Criteria registered before implementation
(test: `test/join-authorizer.test.js`):

1. A not-admitted seed is never seeded or dialed (no self-announcement
   leaks to it), is reported `not-admitted`, and the next admitted
   seed is tried.
2. Learned peers the per-call authorizer refuses are not booked;
   admitted ones are; `offered` still reports the full offer.
3. Admission withdrawn during the exchange discards the reply
   before booking: `not-admitted`, nothing learned is booked.
4. A tombstone blocks the seed even with `authorizePeer: null` or
   an admitting function; `null` without a tombstone joins as
   before; a non-function authorizer throws.
5. The book floor holds: per-call admits-all cannot join via a
   seed the book's authorizer refuses.
6. `joinFromManifest` passes `authorizePeer` through to `join`.

Re-check points: before seeding/dialing each seed, after connect
before the self-announcement/exchange is sent, at exchange-response
booking time (seed verdict + per-learned-peer filter), and before
relay discovery rides the socket. Peers booked while admitted stay
booked (individually gated); the seed entry itself is pruned by
the book on tombstone/withdrawal as before.
