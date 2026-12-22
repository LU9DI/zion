# Zion hybrid PQ extension cycles (opt-in) — pre-fixed thresholds

Status: experimental, opt-in. Defaults stay classical and byte-identical
in construction: social-message v1 (X25519+HKDF+AES-256-GCM, Ed25519),
peer-message v1 (Ed25519), file-key v1. This document pre-fixes three
cycles BEFORE implementation/measurement; verdicts appended after.
Only Node `crypto`/OpenSSL primitives (ML-KEM-768 FIPS 203, ML-DSA-65
FIPS 204 as implemented by the runtime), no download, no home-grown
algorithm, no new dependency. No "quantum-proof" claim: hybrid means
security should hold if at least one component holds, per the combiner
design; authenticity/confidentiality claims are per cycle below.
KAT note: no official ML-KEM/ML-DSA vectors in-repo, none fetched from
unverified sources, none invented; evidence is roundtrip/tamper/
downgrade against OpenSSL. Feature-detect fail-closed with coded
errors; classical paths never probe PQ support.

## Cycle 1 — social-message hybrid envelope v2 (opt-in)

Construction: `encryptSocialMessage({..., recipientMlKemPublicKeyPem})`
selects `version: 2` + fields `kemCiphertext` (1088 B base64) and
`recipientMlKemKeyId` (SHA-256 of ML-KEM SPKI); absence is exactly v1
(same field set/derivation/AAD/salt size). Key: ephemeral X25519 DH +
ML-KEM-768 encapsulate; `HKDF-SHA-256(IKM=ss_mlkem||ss_x25519,
salt=32 fresh bytes hex, info='zion-social-message-v2-hybrid-mlkem768-x25519'
|| SHA-256(length-prefixed transcript: protocol, alg ids, sender
signing SPKI, recipient X25519 SPKI, recipient ML-KEM SPKI, ephemeral
SPKI, KEM ciphertext, id, senderId, recipientId))`. AAD binds version,
id, sender, recipient, ML-KEM key id. Ed25519 signature covers whole
unsigned envelope as in v1. `generateHybridSocialIdentityKeys()` =
v1 keys + ML-KEM pair. Decrypt: v2 requires
`recipientMlKemPrivateKeyPem` (key-id checked); supplying it for v1 is
rejected; `requireHybrid:true` rejects v1 (downgrade). Verify-signature
accepts exact v1 or v2 shape only.

Pass iff: roundtrip 100/100 fresh recipient identities (exact
plaintext incl. unicode/empty); tamper 100% rejected incl.
sender-RE-SIGNED bit-flips (KEM ct, ephemeral swap, salt, nonce, ct,
tag, recipientMlKemKeyId); downgrade 100% (strip KEM fields, relabel
v2->v1, v1+requireHybrid, v2 without ML-KEM private, ML-KEM private
for v1, wrong ML-KEM type); wrong X25519/wrong ML-KEM/mismatched pair
rejected; classical default exact v1 field set + existing social
tests/vectors unchanged; overhead measured (envelope JSON v1 vs v2,
median encrypt/decrypt, sanity <50 ms each); feature-detect coded
`ZION_HYBRID_KEM_UNSUPPORTED` on absent probe (reuse file-key guard).

## Cycle 2 — dual signature Ed25519+ML-DSA-65 for peer messages (opt-in prototype)

Construction: `createDualNodeIdentity()` = Ed25519 node identity
(nodeId unchanged, SHA-256 of Ed25519 SPKI) + ML-DSA-65 pair.
`signPeerMessageDual(identity, payload, {now, nonce})` emits
`version: 2` envelope: v1 fields + `mlDsaPublicKeyPem`,
`mlDsaKeyId` (SHA-256 SPKI), `mlDsaSignature`. BOTH signatures sign
the same canonical body `{version:2, protocol:
'zion-peer-message-v2-dual-ed25519-mldsa65', nodeId, mlDsaKeyId,
timestamp, nonce, payload}` (alg/protocol binding; neither signature
alone is the dual claim). `verifyPeerMessageDual(msg, {now,
maxClockSkewMs, maxBytes, expectedMlDsaKeyId})` requires exact field
set, both key types pinned, nodeId/keyId derivations, both signatures
valid, size cap. Default `signPeerMessage`/`verifyPeerMessage`
untouched; dual verifier rejects v1 (downgrade), v1 verifier rejects
v2. Feature-detect `isMlDsaSupported()`/`requireMlDsaSupport()` coded
`ZION_MLDSA_UNSUPPORTED`, fail-closed before signing.

Pass iff: roundtrip 50/50; tamper 100% (payload, timestamp, nonce,
either signature bit-flip, either public key swapped, mlDsaKeyId
swapped); downgrade 100% (v1 to dual verifier, v2 to v1 verifier,
strip ML-DSA fields, strip Ed25519 signature, relabel version);
wrong expectedMlDsaKeyId rejected; classical default intact (existing
peer-security tests unchanged); overhead measured (JSON bytes v1 vs
dual, sig/SPKI sizes, median sign/verify, sanity <50 ms each).

## Cycle 3 — bucket padding for social messages (opt-in, metadata defense)

Construction: `encryptSocialMessage({..., padToBucket: true})` (works
classical v1 and hybrid v2) frames plaintext INSIDE encryption as
`uint32BE len || utf8 || random pad` to the smallest bucket in
[256, 1024, 4096, 16384, 65536, 131072] fitting len+4 (plaintext cap
unchanged 64 KiB, so top bucket covers max), and adds signed field
`padding: 'bucket-v1'`. Absence = exactly today's envelope (no field,
raw plaintext). Decrypt: `padding` field present => strict frame parse
(len <= bucket-4, bucket exact, pad bytes ignored but authenticated
by GCM); `requirePadded:true` rejects unpadded (downgrade); unknown
padding value rejected. Ciphertext length then reveals only bucket,
not exact length (ids/timing/count still leak — declared residual).

Pass iff: roundtrip 100/100 across length classes (0,1,251,252,253,
1000,4092,4093,20000,65536 bytes) classical+hybrid mix; ciphertext
length constant within each bucket and equal to bucket; tamper 100%
(pad-region bit-flip re-signed, length-prefix corruption via
re-encryption control is out of scope — GCM covers it; strip padding
field, unknown padding value, unpadded+requirePadded, padded envelope
with padding field relabelled); unpadded default exact field set +
existing tests unchanged; overhead measured per bucket (ct bytes vs
plaintext, envelope JSON delta, median encrypt/decrypt padded vs not,
sanity <50 ms).

Residuals pre-declared: sender authenticity in cycles 1/3 still
Ed25519-only; cycle 2 dual identity not wired into directory/
transport/admission (prototype + downgrade rules only, migration
design still owed); recipient PQ public-key authenticity needs trusted
directory; PEM private keys unencrypted at rest; JS zeroization
best-effort; padding hides exact length only within bucket; no
independent cryptographic review; older Node without ML-KEM/ML-DSA
cannot use opt-ins (fail-closed by design).

## Verdicts (measured, Node v24.22.1 / OpenSSL 3.5.9)

Cycle 1 PASS: roundtrip 100/100 fresh hybrid recipients; tamper incl.
sender-re-signed KEM-ct/ephemeral/salt/nonce/ct/tag/keyId 100%
rejected; downgrade 100% (strip, relabel, requireHybrid, missing/
misplaced ML-KEM key); wrong/mismatched keys rejected; classical v1
exact field set + vectors unchanged. Overhead: envelope JSON
645 B (v1) -> 2237 B (v2 hybrid); median encrypt 1.124 -> 2.172 ms,
decrypt 0.981 -> 1.199 ms.
Cycle 2 PASS: dual roundtrip 50/50; tamper (payload/timestamp/nonce/
either signature/either key/either id) and downgrade (v1<->dual both
directions, stripped fields, relabel, extra field) 100% rejected;
classical peer tests unchanged. Overhead: peer JSON 421 B -> 7726 B
(ML-DSA SPKI PEM + 3309 B signature); median sign 0.061 -> 1.723 ms,
verify 0.225 -> 0.734 ms.
Cycle 3 PASS: padded roundtrip 100/100 across length classes,
classical+hybrid; ciphertext length exactly bucket
[256..131072], constant within bucket; pad-region re-signed tamper,
strip/unknown padding, requirePadded downgrade 100% rejected;
unpadded default exact. Overhead example: 5 B plaintext ct 5 -> 256 B,
JSON 637 -> 995 B; median padded encrypt 1.345 ms, decrypt 0.722 ms.
Regression: file-key hybrid+sharing, peer dual+security, social
inbox/node/protocol/vectors 59/59 in the combined run plus 19/19
social suite; `npm run check` syntax OK (285 files). KAT: none
in-repo, none fetched, none invented. Residuals as pre-declared.

## Cycle 2 wiring — transport fail-closed (2026-12-22, gate D)

Dual envelope now also binds an ML-KEM-768 public key (`mlKemPublicKeyPem`,
`mlKemKeyId` in the signed canonical body; protocol
`zion-peer-message-v2-dual-ed25519-mldsa65-mlkem768`).
`createDualNodeIdentity()` = Ed25519 + ML-DSA-65 + ML-KEM-768 and throws
(coded `ZION_MLDSA_UNSUPPORTED`/`ZION_MLKEM_UNSUPPORTED`) on a runtime
without either primitive — never degrades to classical.

`PeerTransport({ requirePostQuantum: true })` wires it end to end:
classical-only local identity is refused at construction, every outbound
frame (handshake, relay receipt, application) is dual-signed, and inbound
verification requires the complete hybrid envelope — a classical-only v1
frame is rejected as `pq-downgrade-rejected` with no silent fallback.
`verifyPeerMessage(msg, { requirePostQuantum: true })` exposes the same
gate statelessly. Default remains classical/legacy byte-identical;
`official` mode does not silently flip this on (genesis/allowlist
migration to hybrid identities is an operator decision, nodeId itself is
unchanged). Locked in CI by `test/peer-pq-failclosed.test.js`
(validate.yml, Node 24, `npm test`).
