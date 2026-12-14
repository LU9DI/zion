# Zion dual/safety/witness cycles — pre-fixed thresholds

Status: experimental, opt-in, local-only. Written and committed BEFORE
running any cycle below. Defaults are the control in every cycle:
social envelope without ML-DSA sender options (exact v1/v2 field sets),
`ContentSafetyLayer`/`evaluateSafetyPolicy` without type policy,
`WitnessCosigner`/`WitnessGate` Ed25519-only cosigning and quorum.
No AI classifier, no central authority, no downloads; Node built-ins
only. Synthetic corpus/keys only. No push/merge/deploy in this block.

## Cycle 1 — dual-signature social envelope (opt-in migration)

`encryptSocialMessage` gains `senderMlDsaPrivateKeyPem` +
`senderMlDsaPublicKeyPem` (both or neither; matching ML-DSA-65 pair
proven at mint). Dual envelope adds exactly `senderMlDsaPublicKeyPem`,
`senderMlDsaKeyId` (SHA-256 of SPKI), `mlDsaSignature`; both signatures
cover the same canonical unsigned envelope (which binds the ML-DSA
public key and key id, version, ids, ciphertext, KEM/padding fields),
so stripping/swapping ML-DSA fields breaks the Ed25519 signature too.
Composes with classical v1, hybrid v2 and bucket padding.
`generateDualSocialIdentityKeys()` = classical keys + ML-DSA-65 pair.

Verification is gated like the directory migration:
`verifySocialEnvelopeSignature`/`decryptSocialMessage` accept a dual
envelope only with `allowDualSignature:true` (default rejects dual,
exactly as a default directory rejects v2); `requireDualSignature:true`
implies allow and rejects non-dual (downgrade). Optional
`trustedSenderMlDsaKeyId` pins the sender ML-DSA key. Supplying ML-DSA
trust options for a non-dual envelope is rejected, never ignored.

Pass iff all: roundtrip 30/30 (classical/hybrid/padded mix, exact
plaintext); tamper/downgrade 100% rejected — tampered ML-DSA signature,
tampered Ed25519 signature, swapped ML-DSA public key, stripped ML-DSA
fields, ciphertext bit-flip re-signed with Ed25519 only, retargeted
recipient, dual into default verify/decrypt, non-dual under
requireDualSignature, wrong trusted ML-DSA key id, ML-DSA trust option
on non-dual envelope; default control exact field set + existing
social protocol/hybrid/padding/inbox/node tests unchanged; overhead
reported (JSON bytes, median verify).

Residuals pre-declared: sender ML-DSA key authenticity still needs a
trusted directory (cycle-3 directory v2 exists; wiring inbox/node
policy to it is a later cycle); acknowledgement signatures remain
Ed25519-only; ML-DSA runtime-dependent, fail-closed coded error.

## Cycle 2 — safety: new formats + operator type policy (opt-in)

New detected types (deterministic magic + extension/MIME maps +
structural truncation checks): QOI, JPEG XL (codestream + container),
PSD, MIDI, AIFF, AMR, SQLite, Parquet, CAB (archive), PCAP, PCAPNG,
WOFF, WOFF2, TTF, OTF. Disguise/mismatch rules apply unchanged
(executable renamed to a new extension, new format renamed to an old
extension, etc. quarantine).

Operator type policy, narrowing only: `evaluateSafetyPolicy` and
`ContentSafetyLayer` accept `allowedTypes` and/or `deniedTypes`
(arrays of known detected-type names, validated at construction;
unknown names/empty allowlist/overlap throw, fail-closed). A denied
type or a type outside the allowlist quarantines with
`type-denied-by-policy` / `type-not-allowed-by-policy`. Policy can
never admit what findings/blocklist/revocation quarantine or reject:
allowlisting `elf` does not admit an ELF. Absent policy = today's
decisions byte-for-byte.

Pass iff all: synthetic corpus >=120 benign (new formats, size
variants, correct name/MIME) + >=120 hostile/disguised (executables/
scripts/active markup renamed to new-format extensions, new formats
renamed to mismatched extensions, truncated new formats); FN = 0,
FP <= 1% of benign, counts+rates reported; policy matrix 100% as
specified (allowlist admits listed clean type, quarantines unlisted
clean type, denylist quarantines listed, allowlist cannot override
executable/blocklist findings, invalid policy throws); prior corpora
unchanged (FP 0/42 FN 0/41 and FP 0/254 FN 0/271) and zion-client /
content-admission regression passes; `npm run check` OK.

Residuals pre-declared: magic-only detection for the new formats (no
full parsers; a well-formed header with hostile interior payload in a
non-executable container stays out of scope, as before); SQLite/
Parquet interiors not inspected; policy is per-operator local config,
not a shared/central list.

## Cycle 3 — dual-signature witness cosigning + quorum (opt-in)

`WitnessCosigner`/`WitnessGate` accept optional `mlDsaPrivateKey` +
`mlDsaPublicKey` KeyObjects (matching pair proven at construction,
fail-closed). `cosignDual(cp, proof)` applies the same consistency/
anti-rollback rules and returns a frozen
`{version:2, mlDsaKeyId, ed25519Signature, mlDsaSignature}` where both
signatures cover domain-separated bytes binding protocol id, both key
ids, checkpoint size and root — neither signature alone is the dual
claim, and a v1 checkpoint signature cannot be replayed as the
Ed25519 half. Gate persists the checkpoint before returning, same
lock/stale-state rules as `cosign`. `countDualCosigningQuorum` /
`verifyDualCosigningQuorum(cp, cosignatures, witnesses, k)` count a
witness only when BOTH signatures verify against that witness's
pinned Ed25519+ML-DSA key pair; distinct witnesses by Ed25519 SPKI;
Ed25519-only cosignatures, duplicates, swapped ML-DSA keys and
tampered halves never count. Default cosign/quorum untouched.

Pass iff all: dual roundtrip with quorum 3-of-5 style matrix (k met
exactly, k-1 fails); tamper/downgrade 100% not counted/rejected —
bit-flips in either signature, swapped ML-DSA public key, Ed-only
cosignature presented to dual quorum, duplicate witness filling
quorum, checkpoint root/size retarget, rollback/fork refused by
cosignDual, gate restart still refuses rollback after dual cosign;
default witness tests unchanged; overhead reported (cosignature
bytes, median dual cosign/verify-quorum).

Residuals pre-declared: witness set selection/Sybil resistance is the
operator's trust decision (unchanged); no transport wiring; ML-DSA
runtime-dependent, fail-closed.

## Verdicts

(appended after measuring; thresholds above are not edited afterwards)

### Measured verdicts (Node v24.22.1)

- Cycle 1 PASS: dual roundtrip 30/30 (classical/hybrid/padded mix);
  tamper/downgrade matrix 100% rejected (ML-DSA/Ed25519 signature
  flips, swapped ML-DSA key, stripped fields, ciphertext flip
  re-signed Ed25519-only, retargeted recipient, dual into default
  verify/decrypt, non-dual under requireDualSignature, wrong trusted
  key id, ML-DSA trust option on non-dual, mint-time pair mismatch);
  default envelope exact field set unchanged. Overhead: JSON 649B ->
  7966B; median dual verify ~1.5-1.8ms. Commit e649fae.
- Cycle 2 PASS: new-format corpus benign 120 / hostile 120,
  FP = 0/120 (0.00%, bound <=1%), FN = 0/120 (bound 0); policy matrix
  as specified (allow/deny quarantine, allowlist cannot override
  executable/blocklist, invalid policy throws at construction);
  prior corpora unchanged FP 0/42 FN 0/41 and FP 0/254 FN 0/271.
  One fix during measurement: pcapng gets its own MIME mapping
  (`application/x-pcapng`) instead of colliding with pcap.
  Commit 47e18de.
- Cycle 3 PASS: dual quorum 5/5 counted, 3-of-5 exact (2 fails);
  tamper/downgrade 100% not counted (either signature flip, swapped
  ML-DSA pinned key or key id, Ed-only presentation, stripped half,
  duplicate witness, retargeted size/root); rollback/fork refused in
  dual mode; gate persists before replying and restart refuses
  rollback; default Ed25519 cosign/quorum unchanged. Overhead:
  cosignature 64B + 3309B; median dual cosign+count(1) ~3-5ms.
  Commit bc98956.
- Regression: 144/144 across social dual/protocol/hybrid/padding/
  inbox/node, directory v1+dual, content-safety x4,
  content-admission, zion-client, witness cosigning+dual;
  `npm run check` syntax OK (293 files). No push/merge/deploy;
  PR #179 untouched. Residuals as pre-declared per cycle above;
  next migration step is wiring inbox/node dual policy to the
  directory v2 trust record and dual acknowledgement signatures.
