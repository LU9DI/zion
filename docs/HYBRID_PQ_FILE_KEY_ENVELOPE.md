# Zion hybrid post-quantum file-key envelope (opt-in)

Status: experimental, opt-in. The classical v1 envelope in
`src/file-key-sharing.js` (`zion-file-key-envelope-v1`, ephemeral
X25519 + HKDF-SHA-256 + AES-256-GCM, Ed25519-signed) stays the
default and is unchanged. This document pre-fixes the construction
and pass thresholds for a hybrid v2 BEFORE implementation runs;
the verdict is appended only after measurement. No claim beyond
the evidence: this is not "quantum-proof", it is a hybrid
key-establishment envelope whose post-quantum component is
ML-KEM-768 as implemented by the runtime's OpenSSL via Node
`crypto`. No home-grown algorithm, no new dependency/download.

## Construction (v2, opt-in only)

- Recipient identity: `generateHybridFileKeyRecipientIdentity()`
  returns the existing X25519 pair plus an ML-KEM-768 pair
  (`mlKemPublicKeyPem` / `mlKemPrivateKeyPem`).
- Create: `createFileKeyEnvelope(sender, recipientX25519Pem,
  { cid, fileKey, recipientMlKemPublicKeyPem })`. Presence of
  `recipientMlKemPublicKeyPem` selects protocol
  `zion-file-key-envelope-v2-hybrid-mlkem768-x25519`; absence is
  exactly v1 (same field set, same derivation, same AAD).
- Key establishment: ephemeral X25519 DH and ML-KEM-768
  encapsulation to the recipient (`crypto.encapsulate`), each
  yielding a 32-byte shared secret.
- Combiner (hybrid KDF, cf. draft-ietf-tls-hybrid-design and
  SP 800-56C two-step/key-combining guidance; ML-KEM per
  FIPS 203): `wrappingKey = HKDF-SHA-256(IKM = ss_mlkem ||
  ss_x25519, salt = fresh 32 bytes, info = protocol || SHA-256(
  transcript), 32)`. The transcript is the length-prefixed
  concatenation of: protocol id, algorithm ids (`ML-KEM-768`,
  `X25519`, `HKDF-SHA-256`, `AES-256-GCM`), recipient X25519 SPKI,
  recipient ML-KEM SPKI, ephemeral X25519 SPKI, KEM ciphertext,
  cid, recipient key ids, sender node id. Security intent: the
  wrapping key depends on BOTH secrets and on the exact
  algorithms/keys/ciphertext, so stripping or swapping a component
  changes the key (and the signed payload / GCM AAD, which also
  binds protocol, cid, both recipient key ids and sender).
- Payload v2 = v1 fields plus `mlKemRecipientKeyId` (SHA-256 of
  ML-KEM SPKI) and `kemCiphertext` (base64, exactly 1088 bytes).
  Exact field set enforced on open, as in v1.
- Open: `openFileKeyEnvelope(msg, x25519PrivatePem,
  { recipientMlKemPrivateKeyPem, requireHybrid })`. A v2 envelope
  without the ML-KEM private key, or with a mismatched one
  (key-id check), is rejected fail-closed. `requireHybrid: true`
  rejects a v1 envelope (downgrade). Supplying an ML-KEM private
  key for a v1 envelope is rejected (protocol/option mismatch),
  never silently ignored.
- Feature detection: `isHybridKemSupported()` probes the runtime
  (Node/OpenSSL ML-KEM-768 keygen + encapsulate/decapsulate
  availability), cached. Opt-in hybrid on an unsupported runtime
  throws a coded `ZION_HYBRID_KEM_UNSUPPORTED` error before any
  envelope is produced; the classical path never probes and keeps
  working. ML-DSA is evaluated separately below; sender identity
  stays Ed25519 in this cycle (nodeId/directory are Ed25519-bound,
  migrating identity is a separate design).

## Pre-fixed thresholds (before running)

Pass iff all of:
1. Roundtrip 100/100: fresh hybrid recipient identity per trial,
   create+open recovers the exact 32-byte file key, v2 protocol
   and exact field set, `kemCiphertext` decodes to 1088 bytes.
2. Tamper rejected 100%: bit-flips in KEM ciphertext, ephemeral
   X25519 key (swapped), salt, nonce, ciphertext, tag — including
   variants RE-SIGNED by the sender identity, so rejection is by
   the combiner/GCM layer, not only by the envelope signature.
3. Downgrade rejected 100%: v2 with KEM fields removed, v2
   relabelled as v1 protocol, algorithm/protocol string swapped,
   v1 envelope opened with `requireHybrid`, v2 opened without
   ML-KEM private key, ML-KEM private key supplied for v1.
4. Wrong keys rejected: wrong X25519 private, wrong ML-KEM
   private, mismatched pair (X25519 of A + ML-KEM of B).
5. Classical default intact: default create yields exactly the v1
   protocol/field set with no KEM fields and opens via the v1
   path; existing file-key tests and the pinned v1 test vectors
   pass unchanged (byte-level construction control).
6. Overhead measured and reported: SPKI sizes (X25519 vs
   +ML-KEM-768), KEM ciphertext size, signed-envelope JSON bytes
   v1 vs v2, median create/open wall time v1 vs v2 on this
   machine; sanity bound median hybrid create and open each
   < 50 ms locally.
7. Feature-detect: supported=true on this runtime (Node v24 /
   OpenSSL 3.5.9); a throwing/absent probe yields supported=false
   and the coded unsupported error from the guard helper.
8. ML-DSA-65 evaluation: 20/20 sign/verify roundtrip via Node
   crypto, tampered message/signature rejected, sizes reported
   vs Ed25519; integration decision documented, not silently
   wired into peer identity.

KAT note: no official ML-KEM/ML-DSA test vector is available in
this repo and none will be fetched from an unverified source;
evidence is roundtrip + tamper + downgrade against the OpenSSL
implementation, declared as such. No invented vectors.

Residuals pre-declared: hybrid envelope still signed only by
Ed25519 (authenticity is classical; confidentiality is hybrid);
recipient public-key authenticity still needs the trusted
directory/channel from v1; PEM private keys unencrypted at rest;
JS zeroization best-effort; older Node without ML-KEM cannot open
v2 (fail-closed, by design).

## Verdict (measured, Node v24.22.1 / OpenSSL 3.5.9)

**PASS** against every pre-fixed threshold above
(`test/file-key-hybrid-pq.test.js`, 6/6):

- Roundtrip 100/100 fresh hybrid identities; KEM ciphertext
  exactly 1088 bytes; v2 exact 11-field payload.
- Tamper 100% rejected, including sender-RE-SIGNED bit-flips of
  KEM ciphertext, ephemeral key swap, salt, nonce, ciphertext,
  tag and cid (combiner/transcript/GCM layer, not just signature).
- Downgrade 100% rejected: stripped KEM fields, v1 relabel,
  algorithm-id swap, `requireHybrid` vs classical, hybrid without
  ML-KEM private key, ML-KEM key supplied for classical.
- Wrong X25519, wrong ML-KEM and mismatched pair rejected;
  wrong key types on create rejected.
- Classical default intact: exact v1 protocol/9-field set, opens
  via v1 path; `file-key-sharing` + pinned v1 vector tests pass
  unchanged (15/15 with the hybrid suite), peer-security +
  social-message-protocol regression 34/34, `npm run check`
  syntax OK (282 files).
- Overhead measured: X25519 SPKI 44 B, ML-KEM-768 SPKI 1206 B,
  KEM ciphertext 1088 B; signed envelope JSON 947 B (v1) vs
  2530 B (v2), delta +1583 B; median hybrid keygen 0.425 ms,
  create 3.424 ms, open 4.048 ms vs classical create 0.449 ms,
  open 0.621 ms (local, sanity bound <50 ms met).
- Feature-detect: supported on this runtime; throwing/false
  probe -> supported=false and coded
  `ZION_HYBRID_KEM_UNSUPPORTED` from the guard helper; classical
  path never probes.
- ML-DSA-65 evaluation: 20/20 sign/verify, tampered
  message/signature rejected; SPKI 1974 B and signature 3309 B
  vs Ed25519 44 B / 64 B. Decision: NOT wired into peer identity
  this cycle — nodeId, directory and every signed payload are
  Ed25519-bound, so hybrid authenticity needs its own design
  (e.g. dual Ed25519+ML-DSA-65 signatures with downgrade rules)
  and migration plan; the primitive works via Node/OpenSSL when
  that design is approved. Envelope authenticity therefore
  remains classical; only key establishment is hybrid.
- KAT: none available in-repo, none fetched unverified, none
  invented — evidence is roundtrip/tamper/downgrade against
  OpenSSL's ML-KEM-768, as pre-declared.

Residuals: as pre-declared above, plus social-message and
peer-transport envelopes remain classical X25519/Ed25519 (same
combiner pattern applies when prioritized); recipient ML-KEM
public-key authenticity needs the trusted directory; no
independent cryptographic review yet. Opt-in only; no
"quantum-proof" claim.
