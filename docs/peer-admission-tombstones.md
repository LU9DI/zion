# PeerAdmissionController tombstones (opt-in)

`revokedNodeIds` (array snapshot or live Set, <=4096 SHA-256 ids) and
`revokePeer(nodeId)` add tombstones to invite-only admission, which
previously had no revocation gate: tombstone wins over trusted issuers
and over an existing admission record. A revoked subject is refused
(`subject-revoked`, vouchers unconsumed) and `isAdmitted` drops to
false immediately; vouchers from a revoked issuer do not count toward
threshold and are not consumed. Revocation during the capacity await
or the persistence await is re-checked before success is reported
(the persisted record, if any, stays gated by `isAdmitted`). Invalid
config/ids fail closed (throw). Default off: no set = previous
behavior. No bootstrap/mTLS/governance decision implied.
