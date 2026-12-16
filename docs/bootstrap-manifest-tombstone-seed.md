# Bootstrap manifest tombstone seed (opt-in, default off)

Manifest verification trusted the pinned operator and every listed seed
until expiry (up to 7 days): a compromised seed stayed dialable and a
compromised operator key verified until callers rotated the pin
(operator-key lifecycle revocation covers rotated successors, not a
plain pin or individual seeds).

Criteria: optional `revokedNodeIds` (array snapshot or live Set re-read
per call, <=4096, SHA-256 hex IDs) on `createBootstrapManifest`,
`verifyBootstrapManifest`, `verifyBootstrapManifestWithLifecycle`, and
`joinFromManifest`/`join`. A seeded operator fails as
`operator-revoked`, winning over the pin. Seeded seed announcements are
dropped from the verified result (operator signature still covers the
full presented list); subnet diversity is judged on the presented set,
so dropping seeds cannot silently satisfy `requireSubnetDiversity`.
All seeds seeded fails closed as `all-bootstrap-revoked`. Creation
refuses a seeded operator/seed pre-signing. A malformed seed fails
closed (`invalid-revocation-seed` / TypeError), never silently ignored.
`join` re-reads a live Set per admission, so a mid-join revoke refuses
later seeds. Absent = previous behavior exactly. No wire change, no
default-on; callers opt in explicitly.
