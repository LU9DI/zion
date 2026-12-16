# Content admission tombstone seeds (opt-in, default-off)

`src/content-admission-policy.js` accepts optional revocation seeds; absent
or `null` keeps previous behavior exactly. Seeds are an array snapshot or a
live `Set` (re-read on every call, so hosts can revoke/unrevoke at runtime),
at most 4096 entries. A malformed seed fails closed: verification returns
`invalid-verification-options`, constructors throw.

- `verifyUploaderAttributionManifest(..., { revokedUploaderKeyFingerprints })`
  — SHA-256 hex of the uploader SPKI DER (the same fingerprint the verifier
  returns). A listed key is refused with `uploader-key-revoked` even with a
  valid signature.
- `verifyGatewayModerationDecision(..., { revokedAuthorityIds,
  revokedAuthorityKeyFingerprints })` — a listed authority id
  (`authority-revoked`) or authority key fingerprint
  (`authority-key-revoked`) wins over a matching `expectedAuthorityId` and a
  valid signature, for both `block` and `unblock`.
- `GatewayModerationRegistry` takes the same two seeds: `apply` refuses
  revoked decisions, and `isBlocked` stops trusting blocks recorded before
  the authority was tombstoned while the seed lists it (entries are kept;
  lifting the seed restores them).
- `UploadStakeLedger({ revokedUploaderKeyFingerprints })` — `hold` throws
  `uploader-key-revoked` before any write; `isBanned` also reports revoked
  keys. Governance adjudication of existing holds is unchanged.

No seed source, persistence, or distribution is defined here; the host
supplies and refreshes the lists, as with the other tombstone seeds.
