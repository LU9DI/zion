# Relay discovery in-flight re-check (pre-registered criteria)

Gap (after `docs/join-authorizer.md`): relay discovery riding
`join()` checked the bootstrap/introducer only *before* sending
`RELAY_DISCOVERY_REQUEST`. Admission withdrawn, or a
`book.revokePeer` tombstone landing, while the
`RELAY_DISCOVERY_RESPONSE` was in flight still booked every relay
the now-distrusted introducer offered. (The relay itself was
already re-validated at booking: `RelayBook.add` checks its
opt-in `authorizeRelay` and `revokeRelay` tombstones, and
`candidates()`/`get()` prune on use.)

Scope: opt-in/default-off, behavior unchanged with no authorizer
and no revocation. The solicited relay-discovery reply carries
the same `joinAdmitted` verdict as the peer-exchange reply
(per-call `authorizePeer` forms as in join; operator tombstone
wins over every form, including `null`; synchronous, exact
`true` admits, else fail-closed), re-checked at booking time
before any relay is booked. Relay-discovery failure still never
fails the join itself: it is reported as `relayReason`.

Criteria registered before implementation
(test: `test/relay-discovery-recheck.test.js`):

1. Control: an admitted introducer's relay is learned via join
   (`relaysLearned` 1, present in the RelayBook).
2. Admission withdrawn during the relay-discovery exchange
   discards the reply before booking: join still `ok`,
   `relaysLearned` 0, `relayReason: 'not-admitted'`, RelayBook
   empty.
3. A tombstone landing in flight wins the same way, even though
   the per-call authorizer keeps admitting.
4. The relay-side gate still applies at booking: a RelayBook
   `authorizeRelay` refusing the discovered relay books nothing
   (`relaysOffered` 1, `relaysLearned` 0) even from an admitted
   introducer.

Out of scope: unsolicited `RELAY_DISCOVERY_ANNOUNCE` keeps its
existing gates (inbound peer admission + RelayBook
authorizer/tombstone); a per-call join authorizer does not
retroactively govern unsolicited frames.
