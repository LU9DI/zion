# Witness cosigning tombstone seed (opt-in, default off)

Quorum counting trusted every pinned witness key: a compromised or
retired witness still counted toward `countCosigningQuorum` /
`countDualCosigningQuorum` until every caller rotated its pinned set.

Criteria: optional trailing `{ revokedWitnessKeyIds }` on the count and
verify functions (single and dual) — IDs are sha256(SPKI DER) hex, the
existing dual key-id form; array snapshot or live Set read per call,
<=4096. A seeded witness never counts even while pinned; in dual mode
seeding either the Ed25519 or the ML-DSA half revokes the witness. A
malformed seed (non-array/Set, oversized, non-ID entries, unknown
options) fails closed as `invalid quorum inputs`, never silently
ignored. Absent = previous behavior exactly. No wire change, no
default-on; callers (e.g. witness-anchor-bridge) opt in explicitly.
