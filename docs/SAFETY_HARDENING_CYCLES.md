# Zion safety/PQ hardening cycles — pre-fixed thresholds

Status: experimental, opt-in, local-only. Written and committed BEFORE
running any of the three cycles below. Default behaviour (ZionClient
without `contentSafety`, in-memory `QuarantineManager`,
`SocialIdentityDirectory` without dual options, v1 social registration)
must stay byte-for-byte the control in every cycle. No AI classifier
decides crime/illegality; no central authority; no downloads — Node
built-ins only (`node:crypto`, `node:fs`, `node:zlib`). Synthetic
corpus only (no real malware, no illegal-content database).

## Cycle 1 — inspector hardening: new formats + adversarial corpus

Extend `inspectContent` (still deterministic format/policy hygiene):

- New detected types: BMP, TIFF, ICO, AVIF/HEIC + MOV via `ftyp`
  brands (unknown brand = finding), WebM/Matroska (EBML DocType),
  OGG, WAV, FLAC, MP3, RAR, 7z, XZ, Zstd, tar (`ustar`), WASM and
  DEX and Java class (CAFEBABE disambiguated from Mach-O fat) as
  executable types, SVG/HTML as scriptable types, UTF-16-BOM text.
- Active content: SVG/HTML containing `<script`, event handlers,
  `javascript:` URLs or `foreignObject` -> `active-content`; HTML is
  always scriptable -> quarantine. Clean SVG admits as `svg`.
- Filename spoofing: double extension with an executable/script inner
  or outer extension (legit `tar.gz`-style combos exempt), trailing
  dot/space, bidi-control or NUL/control characters in the name ->
  `filename-spoof`. Script extensions (js/mjs/ps1/bat/cmd/vbs/php/
  py/rb/pl) claim `script`; `<?php` content detects as script.
- Trailing/appended payload: bytes after PNG IEND, after PDF `%%EOF`
  (whitespace exempt), after ZIP EOCD, beyond RIFF/BMP declared size
  -> `trailing-data`.
- Archive member scan (bounded): ZIP central-directory and tar entry
  names with executable/script extensions -> `archive-executable-entry`,
  `../`/absolute member paths -> `archive-path-traversal`; gzip whose
  bounded decompression succeeds and yields executable/script content
  -> same archive finding (decompression failure alone is not a
  finding; declared residual).

Thresholds (pass iff all):
1. Adversarial synthetic corpus >= 240 benign + >= 240 hostile/
   disguised, parameterized variants of every old and new format.
   FN = 0 (no hostile admitted), FP <= 5% of benign, both reported
   as count + rate via test diagnostics.
2. Existing `test/content-safety.test.js` corpus verdict unchanged
   (FP 0/42, FN 0/41) and zion-client/content-admission regression
   passes; default-intact control (no layer) still admits disguised
   bytes.
3. `npm run check` syntax OK.

Residuals pre-declared: well-formed containers with hostile payloads
that carry no executable member/active markup remain out of scope;
exact-hash blocklist still misses modified copies; unknown `ftyp`
brands quarantine (possible FP on exotic-but-benign brands); gzip
members that fail bounded decompression are not inspected inside.

## Cycle 2 — durable encrypted quarantine (experimental, opt-in)

`EncryptedQuarantineStore`: drop-in sync replacement for
`QuarantineManager` in `ContentSafetyLayer`, backed by one local file.

- AES-256-GCM per item, random 12-byte nonce, AAD binds id, expiry,
  detected type and reason codes; operator-supplied 32-byte key
  (Buffer or hex), never persisted. File mode 0600, atomic
  tmp+rename writes, bounded file size.
- Same surface as in-memory quarantine: metadata listing only, NO
  get/download/catalog/replicate/release/read egress; TTL + item/byte
  capacity fail-closed; dispose/sweep remove and persist removal.
- Load verifies every item's GCM tag (plaintext zeroed after check,
  only ciphertext kept in memory); any tamper or wrong key fails
  closed with a coded error and serves nothing.

Thresholds (pass iff all):
1. Restart durability: 20/20 items' metadata intact after reopening
   with the same key; plaintext marker and content hash absent from
   the on-disk bytes (serialization scan).
2. Tamper: 1-bit flips in ciphertext, tag, and an AAD-bound metadata
   field, plus wrong key — each rejected 100% on load, coded error,
   zero items served.
3. TTL expiry and dispose persist across restart; capacity
   fail-closed (`ZION_QUARANTINE_FULL`); layer integration: layered
   upload quarantines to the encrypted store, storage adapter gets
   0 chunks, no CID/manifest.
4. Default in-memory quarantine behaviour unchanged (cycle-1 tests).

Residuals pre-declared: key management is the operator's problem
(lost key = unrecoverable quarantine, by design); metadata (reasons,
size, expiry) is plaintext in the file; deletion is unlink+rewrite,
not secure erase on SSD/journaling filesystems; sync file IO.

## Cycle 3 — dual-signature social directory (opt-in)

Ed25519+ML-DSA-65 registration v2 for `SocialIdentityDirectory`
(migration path for the dual peer signature; transport untouched):

- `createSocialIdentityRegistrationDual` /
  `verifySocialIdentityRegistrationDual`: exact v2 field set, both
  proofs over one canonical payload binding username, Ed25519 signing
  key, X25519 encryption key, ML-DSA public key and its key id;
  `identityId` derivation unchanged. V1 verifier rejects v2 and vice
  versa (version pin, no downgrade into the other).
- Directory options `allowDualSignature` / `requireDualSignature`
  (require implies allow). Default directory rejects v2 exactly as
  today; `requireDualSignature` rejects v1 registrations AND a stored
  file containing v1 records (fail-closed load). With dual allowed, a
  v1 record may upgrade to v2 (same identity/username/keys); v2 -> v1
  downgrade re-registration is always rejected. Stored v2 proofs are
  re-verified on load like v1.

Thresholds (pass iff all):
1. Roundtrip: 25/25 dual registrations register, persist, reload and
   resolve by id/username with ML-DSA fields exposed.
2. Forgery/downgrade matrix 100% rejected with no state change:
   tampered Ed proof, tampered ML-DSA proof, swapped ML-DSA key,
   retargeted username/encryption key, stripped ML-DSA fields,
   v1-as-v2, v2-as-v1, v1 into require-dual directory, v2 into
   default directory, v2->v1 downgrade re-register, expired dual.
3. Default v1 directory regression: existing
   social-identity-directory tests pass unchanged.
4. Overhead reported: v2 record bytes vs v1, dual verify time.

Residuals pre-declared: directory is still a local trust directory
(no Sybil resistance, no global consensus); ML-DSA availability is
runtime-dependent (fail-closed coded error when unsupported);
transport/social-envelope dual migration is a later cycle.

## Verdicts

(appended after measuring; thresholds above are not edited afterwards)

### Measured verdicts (Node v24.22.1)

- Cycle 1 PASS: adversarial corpus benign 254 / hostile 271,
  FP = 0/254 (0.0%, bound <=5%), FN = 0/271 (bound 0). Prior corpus
  unchanged FP 0/42 FN 0/41; default-intact control holds. Extra
  beyond pre-declared scope: OLE/MSI containers classify executable
  (honest legacy Office files quarantine — FP tradeoff, operator
  policy decision). Commit f92dafe.
- Cycle 2 PASS: restart durability 20/20 metadata, plaintext marker
  and content hash absent on disk, file mode 0600; tamper matrix
  (ciphertext/tag/AAD-reasons/AAD-expiry flips + wrong key) 5/5
  rejected coded `ZION_QUARANTINE_STORE_INVALID`, nothing served;
  TTL/dispose persist; capacity fail-closed; layered upload adapter
  0 chunks. Commit a14708a.
- Cycle 3 PASS: dual roundtrip 25/25 register+persist+reload+resolve;
  forgery/downgrade matrix 100% rejected with no state change
  (tampered Ed/ML-DSA proofs, swapped ML-DSA key, retargeted
  username/encryption key, stripped fields, version-pin both ways,
  expired, v1 into require-dual, v2 into default, v2->v1 downgrade,
  stored-file policy gates); v1->v2 upgrade works. Overhead: record
  531B (v1) -> 7832B (v2), +7301B; dual verify ~9ms. Commit 11e7fbc.
- Regression: 53/53 across content-safety x3, zion-client,
  content-admission-policy, social-identity-directory x2,
  peer-dual-signature-pq; `npm run check` syntax OK (290 files).
Residuals as pre-declared per cycle above.
