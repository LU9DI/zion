# Zion directory-policy / dual-ack / container-interior cycles — pre-fixed thresholds

Status: experimental, opt-in, local-only. Written and committed BEFORE
running any cycle below. Defaults are the control in every cycle: node
without `dualSignaturePolicy` (legacy sender/ack checks, default
envelope/ack verifiers reject dual), inbox without
`dualEnvelopePolicy`, `inspectContent`/`ContentSafetyLayer` without
`containerInteriorScan`. No AI classifier, no central authority, no
downloads; Node built-ins only. Synthetic corpus/keys only. No
push/merge/deploy in this block; PR #179 untouched.

## Cycle 1 — node/inbox dual policy wired to directory v2 trust record

`SocialMessageNode` gains `dualSignaturePolicy: 'off' | 'directory'`
(default `'off'` = today's behaviour byte-for-byte). `'directory'`
requires an `identityDirectory` and forbids custom
`verifyEnvelope`/`verifyAcknowledgement` callbacks (a callback that
ignores the policy would be a silent bypass; construction throws).
In directory mode the sender's directory record decides, per identity:
a v2 profile must present a dual envelope whose
`senderMlDsaPublicKeyPem`/`senderMlDsaKeyId` equal the pinned profile
record (verified with `requireDualSignature` + trusted key id); a v1
profile must present a non-dual envelope (dual from a v1 identity is
rejected, not silently upgraded). Unknown sender/recipient handling is
unchanged. This closes the previous residual where a v2-registered
sender could downgrade to an Ed25519-only envelope at the node.

`SocialMessageInbox` gains `dualEnvelopePolicy: 'any' | 'require' |
'forbid'` (default `'any'` = opaque storage as today). `require`
admits only envelopes carrying all three dual fields, well-formed
(ML-DSA PEM bounded, key id SHA-256 hex, canonical 3309-byte ML-DSA
signature) — shape only, the inbox still does not verify signatures;
`forbid` rejects any dual field, including partial. Enforced on
enqueue and on store load (switching policy over an old store fails
closed). A node in directory mode refuses construction over a
`forbid` inbox (contradictory config). The inbox also accepts
version-2 (hybrid) envelopes opaquely under the same bounds — today
the protocol verifies hybrid envelopes but the inbox rejects them at
enqueue, so dual+hybrid could never be delivered; version other than
1/2 still rejects.

Pass iff all: HTTP matrix 100% as specified — directory mode: v2
sender + pinned dual envelope 202, v2 sender + non-dual (downgrade)
400, v2 sender + dual under a different ML-DSA key 400, tampered
ML-DSA signature 400, stripped dual fields 400, v1 sender + plain
202, v1 sender + dual 400, dual+hybrid from v2 sender 202 and listed
from the inbox; off mode control: v2 sender + plain 202 (legacy
migration), dual envelope 400, v1 plain 202; inbox require/forbid/any
matrix incl. partial/malformed dual fields and load-time enforcement;
invalid policy / directory-without-directory / custom-callback /
forbid-inbox constructions throw; existing node/inbox/directory/dual
tests unchanged.

Residuals pre-declared: directory is a local trust record (no global
consensus/Sybil resistance, unchanged); off mode keeps the downgrade
window open by operator choice during migration; session authority
still Ed25519-only; recipient-side decrypt policy is the client's.

## Cycle 2 — dual-signature acknowledgement (opt-in)

`createSocialMessageAcknowledgement` gains
`recipientMlDsaPrivateKeyPem` + `recipientMlDsaPublicKeyPem` (both or
neither, matching ML-DSA-65 pair proven at mint). A dual ack adds
exactly `recipientMlDsaPublicKeyPem`, `recipientMlDsaKeyId`,
`mlDsaSignature`; both signatures cover the same canonical payload
binding a dual-ack protocol id, the ML-DSA key + key id, recipient id,
sorted queue ids and `createdAt`, so stripping/swapping ML-DSA fields
breaks the Ed25519 signature too.
`verifySocialMessageAcknowledgement` is gated like the envelope:
dual ack only with `allowDualSignature:true` (default rejects),
`requireDualSignature:true` rejects non-dual (downgrade), optional
`trustedRecipientMlDsaKeyId` pins the key, ML-DSA trust options on a
non-dual ack return false, never ignored.

Node wiring under cycle 1's `dualSignaturePolicy:'directory'`: a v2
recipient profile must ack dual with the pinned ML-DSA key; a v1
profile must ack non-dual. Off mode keeps today's ack behaviour.

Pass iff all: dual ack roundtrip; tamper/downgrade 100% rejected —
bit-flips in either signature, swapped ML-DSA key+id, stripped
fields, retargeted recipient/queueIds/createdAt, expired dual ack,
duplicate/unsorted queue ids in a dual ack, dual into default
verify, non-dual under require, wrong trusted key id, trust option
on non-dual, mint half-pair/mismatch throws; node matrix — directory
mode: v2 recipient dual ack 200 and removes, plain ack 400 and does
not remove, wrong-key dual ack 400, v1 recipient plain ack 200, dual
ack 400; off mode: v2 recipient plain ack 200 (legacy), dual ack
400; default ack exact field set unchanged; overhead reported (JSON
bytes, median dual verify).

Residuals pre-declared: ack replay window/freshness unchanged
(5 min default); session authority Ed25519-only; ML-DSA
runtime-dependent, fail-closed coded error at mint.

## Cycle 3 — safety: container interior scan (opt-in)

`inspectContent` and `ContentSafetyLayer` gain
`containerInteriorScan` (boolean, default false = today's decisions
byte-for-byte; non-boolean throws). When on, bounded deterministic
interior inspection, no AI classifier:

- ZIP: central-directory entries are opened (stored and deflate via
  bounded `inflateRawSync`); entry content whose detected type is
  executable/script/html is `container-executable-entry` even under a
  benign entry name. Nested archive entries (zip/tar/gzip) are
  scanned one level deep (names + content). Encrypted entries,
  unsupported compression methods, corrupt deflate, declared or
  actual uncompressed size over the per-entry cap (4 MiB), more than
  1000 entries, or total inflated budget over 16 MiB are
  `container-entry-uninspectable` (quarantine, fail-closed) instead
  of silent admission. Central/local header disagreement is
  `malformed-structure`.
- TAR: entry contents scanned the same way (names already scanned
  today); nested archives one level deep.
- GZIP: inner tar/zip entries scanned (inner executable already
  caught today); uninspectable inner content stays as today.
- CAB: the CFFILE table is parsed and entry names scanned
  (executable extension / path traversal quarantine); malformed
  header offsets are `malformed-structure`. CAB entry content is not
  decompressed (MSZIP/LZX) — declared residual.
- SQLite/Parquet: embedded executable signatures (ELF, PE stub, ZIP
  local header, shebang, WASM, DEX) beyond the container header are
  `embedded-executable-signature`. No full parsers — declared
  residual; a database legitimately storing such blobs will
  quarantine under this opt-in, which is why it is opt-in.

Pass iff all: synthetic corpus >=120 benign (zip stored/deflate with
text/image entries, tar, gzip text/tar, CAB benign names,
SQLite/Parquet clean interiors, size/name variants) + >=120 hostile
(executable/script/html/wasm entry content under benign names in zip
stored/deflate, tar, gzip-tar; nested-archive payloads; CAB
executable/traversal names; SQLite/Parquet embedded signatures;
encrypted/unsupported/corrupt/oversize zip entries); FN = 0,
FP <= 1% of benign, counts+rates reported; default control measured
on the same hostile corpus (interior-only payloads admitted today —
the residual this opt-in closes) and prior corpora unchanged
(FP 0/42 FN 0/41, FP 0/254 FN 0/271, FP 0/120 FN 0/120);
zip-bomb-style entry (declared/actual expansion over cap) quarantines
without unbounded allocation; `npm run check` OK.

Residuals pre-declared: RAR/7z/xz/zstd interiors not opened; CAB
content not decompressed; SQLite/Parquet signature scan is not a
parser (encoded/encrypted payloads invisible); nesting deeper than
one level inside an entry is name-scanned only at the first level;
opt-in off keeps today's interior blindness by operator choice.

## Verdicts

(appended after measuring; thresholds above are not edited afterwards)

### Measured verdicts (Node v24.22.1)

- Cycle 1 PASS: directory matrix 8/8 (v2 pinned dual 202, downgrade
  400, wrong ML-DSA key 400, tampered ML-DSA sig 400, stripped 400,
  v1 plain 202, v1 dual 400, dual+hybrid 202 and listed); off-mode
  legacy control as specified; inbox require/forbid/any + load
  enforcement; construction guards throw. One existing inbox test
  updated for the deliberate wire change (version-2 hybrid envelopes
  now stored opaquely; version 3 still rejected). Commit 38038aa.
- Cycle 2 PASS: dual ack roundtrip/gating, tamper matrix 100%
  rejected, node directory ack matrix (v2 plain/wrong-key 400 not
  removed, dual 200 removes; v1 dual 400, plain 200), off-mode
  legacy. Overhead: ack JSON 245B -> 7621B; median dual verify
  ~0.87ms. Commit 18d022e.
- Cycle 3 PASS: interior corpus benign 140 FP=0 (0.00%), hostile 140
  FN=0; default control admits 140/140 interior-hostile (the residual
  the opt-in closes) with benign FP=0; prior corpora unchanged
  (0/42, 0/254+0/271, 0/120+0/120); zip-bomb/entry-cap/malformed-CAB
  bounded. Two fixes during measurement: HTML/PHP embedded
  signatures and PE detection via e_lfanew (stub bytes vary).
  Commit 627ce23.
- CI note: validate.yml runs Node 20 without ML-KEM/ML-DSA; PQ tests
  now skip cleanly there (25 skipped / 32 classical+safety+fail-closed
  pass under forced-unsupported simulation) and
  encapsulate/decapsulate are read off the node:crypto default export
  so module load cannot fail on Node 20. Commit 9bd2701.
