# Introduction voucher tombstone seed (opt-in, default off)

`PeerAdmissionController` already tombstones revoked subjects/issuers,
but the exported `verifyPeerIntroductionVouchers` had no revocation
surface: a direct caller still counted a revoked trusted issuer (or a
revoked subject) toward the introduction threshold.

Criteria: optional `revokedNodeIds` (array snapshot copied per call, or
live Set read per call; <=4096 SHA-256 node IDs) — a seeded subject
returns `subject-revoked` with zero introductions, a seeded issuer
never counts even when also in `trustedIssuerNodeIds`, and live-Set
adds between calls take effect. A malformed seed (non-array/Set,
oversized, non-ID entries) fails closed as `invalid-input`, never
silently ignored. Absent = previous behavior exactly. No wire change,
no default-on.
