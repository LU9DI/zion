# Zion Content Safety Layer (experimental, opt-in) — pre-fixed thresholds

Status: experimental, opt-in, local-only. Default ZionClient behaviour
(no `contentSafety` option) is unchanged. No AI classifier decides
crime/illegality; this is deterministic format/policy hygiene:
magic-byte type detection, structural sanity, disguised-executable
detection, a locally-injected exact-hash blocklist, quarantine, and
locally-scoped signed revocation. Nodes still only ever receive
ciphertext; inspection happens client-side pre-encryption and
receiver-side post-decryption, before release. No central authority
holds keys: revocation trust is a node-operator-configured set of
revoker public keys (e.g. content owner / local operator), scope is
`local-node` only — a revocation never claims global deletion, and an
unverified report (denúncia) never deletes or blocks anything.
No hash or content is transmitted by the blocklist check; the list is
injected locally (tests use synthetic hashes; no illegal-content
database is bundled or fetched).

## Components (`src/content-safety.js`)

- `inspectContent(content, {fileName, declaredMimeType})`: magic-byte
  detection (PNG/JPEG/GIF/WebP/PDF/ZIP/gzip/MP4/ELF/PE/Mach-O/shebang
  script/UTF-8 text/unknown), structural checks (PNG IHDR CRC + IEND,
  JPEG SOI/EOI, GIF trailer, PDF EOF marker, ZIP EOCD, ELF/PE header
  bounds, RIFF size), extension + declared-MIME cross-check,
  embedded-executable/archive polyglot scan for image/PDF containers.
  Findings are reason codes only.
- `LocalHashBlocklist`: injectable local SHA-256 set; `has(content)`
  computes locally, transmits nothing.
- `evaluateSafetyPolicy(inspection, {blocklistHit})`: fail-closed
  `admit | quarantine | reject`. Blocklist hit / empty / oversize /
  inspector error -> reject. Detected executable or script (disguised
  or honest), malformed known structure, type/extension/MIME
  mismatch, polyglot suspect -> quarantine. Clean known type or
  honestly-labelled unknown binary (`.bin`/no claim) -> admit.
- `QuarantineManager`: isolated in-memory hold; NO catalog,
  replication, download or content-egress API (metadata listing only:
  id, reason codes, detected type, size, expiry); TTL + capacity
  fail-closed; `dispose`/`sweepExpired` zero the buffer before drop.
- `SafetyAuditLog`: bounded append-only entries {at, event, decision,
  reason codes, detected type, size}; never content, filename or hash.
- Revocation: `createContentRevocation` (Ed25519-signed, exact fields,
  scope `local-node`, expiry, nonce) + `ContentRevocationRegistry`
  (operator-trusted revoker keys; forged/untrusted/expired/replayed
  rejected with no state change) + `reportContent` (unverified report
  recorded as count only, never blocks/deletes).
- `ContentSafetyLayer`: facade `inspectBeforeEncryption` /
  `rescanAfterDecryption` returning admit/quarantine/reject (receiver:
  release/withhold), wiring blocklist, quarantine, audit, revocation.
- ZionClient opt-in: constructor `contentSafety` layer; upload runs
  it pre-encryption (`fileName`/`declaredMimeType` upload options),
  quarantine/reject throws coded errors and the storage adapter is
  never touched; download checks local revocation by CID and rescans
  decrypted bytes before returning them. Manifest/CID format unchanged.

## Pre-fixed thresholds (before running)

Synthetic corpus built in-test (no real malware, no external files):
>=40 benign (valid correctly-labelled PNG/JPEG/GIF/WebP/PDF/ZIP/gzip/
MP4/text/JSON/unknown-.bin variants) and >=40 hostile/disguised
(ELF/PE/Mach-O/shebang disguised as image/PDF/text, malformed/truncated
known formats, polyglots, blocklisted-hash content, honest executable).
Pass iff all of:
1. False negatives = 0: every hostile item is quarantine or reject,
   none admitted/released.
2. False positives <= 10% of benign corpus (quarantine/reject of
   benign), reported as count + rate; mislabelled-benign breakdown
   reported separately if any.
3. Quarantine non-replicable proven: quarantined upload leaves the
   storage adapter empty (0 chunks), yields no CID/manifest, and the
   quarantine API exposes no content egress (no get/download/catalog/
   replicate surface); TTL expiry + dispose zero-and-drop proven.
4. Revocation: valid trusted signed revocation blocks local download
   + re-upload of same content hash; forged signature, untrusted
   revoker, expired, replayed nonce, wrong scope each rejected 100%
   with no state change; unverified report alone blocks nothing.
5. Receiver rescan: content admitted by a sender without the layer,
   downloaded through a client WITH the layer, is withheld
   (disguised executable + blocklisted hash) and never returned.
6. Default intact: ZionClient without the layer uploads/downloads the
   same disguised-executable bytes fine (control), existing
   zion-client/content-admission tests pass unchanged, syntax check OK.
7. Audit minimality: audit entries contain no content bytes, filename
   or content hash (asserted by serialization scan).

Residuals pre-declared: format detection is not malware/illegality
classification; a well-formed container with hostile payload inside
(e.g. valid ZIP/PDF exploit) is out of scope; exact-hash blocklist
misses any modified copy; quarantine is in-memory/experimental (no
durable encrypted quarantine store yet); revocation is local-node
only — other nodes decide by their own trusted set; sender can always
encrypt without the layer, so receiver rescan + local policy is the
enforcement point; no independent security review yet.

## Verdict (measured, Node v24.22.1)

PASS against every pre-fixed threshold (`test/content-safety.test.js`
4/4; regression zion-client + content-admission-policy 33/33 combined;
`npm run check` syntax OK, 287 files):

- Corpus: benign 42, hostile/disguised 41, FP = 0/42 (0.0%, bound
  <=10%), FN = 0/41 (bound 0). No mislabelled-benign items in corpus,
  so no separate breakdown.
- Quarantine: layered upload of ELF-as-PNG throws
  `ZION_CONTENT_QUARANTINED`, storage adapter received 0 chunks, no
  CID/manifest produced; quarantine exposes no get/download/catalog/
  replicate/release/read API; TTL expiry and dispose zero-and-drop;
  capacity fail-closed (`ZION_QUARANTINE_FULL`).
- Revocation: trusted signed local revocation blocks download
  (`ZION_CONTENT_REVOKED`) and re-upload of same content hash;
  untrusted revoker, forged (retargeted) signature, expired, wrong
  scope (`global`) and replayed nonce all rejected with no state
  change; unverified report recorded, blocks nothing.
- Receiver rescan: ELF uploaded by a client without the layer is
  withheld post-decryption by a layered receiver
  (`ZION_CONTENT_QUARANTINED`), never returned; blocklisted hash
  rejected pre-encryption with adapter untouched.
- Default intact: same ELF bytes upload/download fine without the
  layer (control); manifest/CID format unchanged.
- Audit: serialized entries contain no content, filename or hash
  (asserted).
Residuals as pre-declared above.
