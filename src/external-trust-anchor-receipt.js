import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';

const ID = /^[A-Za-z0-9._:-]{1,128}$/;
const HASH = /^[a-f0-9]{64}$/;
// Strict v1 wire conformance (docs/WHITEPAPER.md section 12;
// AUDIT_CURRENT_ZION P2-17): closed receipt field set and canonical
// base64 signature of 64 bytes, matching the other v1 verifiers.
const RECEIPT_FIELDS = ['schemaVersion', 'authorityId', 'sequence', 'revision',
  'checkpointSha256', 'issuedAt', 'expiresAt', 'signature'];
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
function decodeCanonicalSignature(value) {
  if (typeof value !== 'string' || value.length > 128) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 64 && decoded.toString('base64') === value ? decoded : null;
}
const payloadOf = receipt => JSON.stringify({
  schemaVersion: receipt.schemaVersion,
  authorityId: receipt.authorityId,
  sequence: receipt.sequence,
  revision: receipt.revision,
  checkpointSha256: receipt.checkpointSha256,
  issuedAt: receipt.issuedAt,
  expiresAt: receipt.expiresAt,
});

/** Create a signed external trust receipt. Keep the private key on the independent authority. */
export function createExternalTrustAnchorReceipt(options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
    Reflect.ownKeys(options).some(k => !['authorityId','sequence','revision','checkpointSha256','issuedAt','ttlMs','privateKey'].includes(k))) throw new TypeError('Unknown external trust receipt option');
  const { authorityId, sequence, revision, checkpointSha256, issuedAt = Date.now(), ttlMs = 60_000, privateKey } = options;
  if (!ID.test(authorityId ?? '') || !Number.isSafeInteger(sequence) || sequence < 1 || !Number.isSafeInteger(revision) || revision < 0 || !HASH.test(checkpointSha256 ?? '') || !Number.isSafeInteger(issuedAt) || issuedAt < 0 || !Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 86_400_000 || !Number.isSafeInteger(issuedAt + ttlMs)) throw new TypeError('Invalid external trust receipt fields');
  const key = privateKey?.type === 'private' ? privateKey : createPrivateKey(privateKey);
  if (key.asymmetricKeyType !== 'ed25519') throw new TypeError('External trust authority key must use Ed25519');
  const body = { schemaVersion: 1, authorityId, sequence, revision, checkpointSha256, issuedAt, expiresAt: issuedAt + ttlMs };
  return Object.freeze({ ...body, signature: sign(null, Buffer.from(payloadOf(body)), key).toString('base64') });
}

/** Verify external authorization and time bounds. Sequence rollback protection requires a separately protected minimumSequence pin. */
export function verifyExternalTrustAnchorReceipt(options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
    Reflect.ownKeys(options).some(k => !['receipt','publicKey','expectedAuthorityId','expectedRevision','expectedCheckpointSha256','minimumSequence','now','maxAgeMs'].includes(k))) throw new TypeError('Unknown external trust receipt verification option');
  const { receipt, publicKey, expectedAuthorityId, expectedRevision, expectedCheckpointSha256, minimumSequence = 1, now = Date.now(), maxAgeMs = 60_000 } = options;
  const invalid = code => ({ valid: false, code, mode: 'external-signed-trust-receipt' });
  if (!exactFields(receipt, RECEIPT_FIELDS) || receipt.schemaVersion !== 1 || !ID.test(receipt.authorityId ?? '') || !Number.isSafeInteger(receipt.sequence) || receipt.sequence < 1 || !Number.isSafeInteger(receipt.revision) || receipt.revision < 0 || !HASH.test(receipt.checkpointSha256 ?? '') || !Number.isSafeInteger(receipt.issuedAt) || receipt.issuedAt < 0 || !Number.isSafeInteger(receipt.expiresAt) || !decodeCanonicalSignature(receipt.signature)) return invalid('receipt-malformed');
  if (!Number.isSafeInteger(now) || now < 0 || !Number.isSafeInteger(maxAgeMs) || maxAgeMs < 0 || !Number.isSafeInteger(minimumSequence) || minimumSequence < 1) throw new TypeError('Invalid receipt verification options');
  if (expectedAuthorityId && receipt.authorityId !== expectedAuthorityId) return invalid('authority-id-mismatch');
  if (expectedRevision !== undefined && receipt.revision !== expectedRevision) return invalid('revision-mismatch');
  if (expectedCheckpointSha256 && receipt.checkpointSha256 !== expectedCheckpointSha256) return invalid('checkpoint-hash-mismatch');
  if (receipt.sequence < minimumSequence) return invalid('external-sequence-rollback');
  if (receipt.expiresAt <= receipt.issuedAt || receipt.issuedAt > now || receipt.expiresAt < now || now - receipt.issuedAt > maxAgeMs) return invalid('receipt-stale-or-outside-validity-window');
  let key;
  try { key = publicKey?.type === 'public' ? publicKey : createPublicKey(publicKey); } catch { return invalid('authority-public-key-invalid'); }
  if (key.asymmetricKeyType !== 'ed25519') return invalid('authority-public-key-invalid');
  let valid = false;
  try { valid = verify(null, Buffer.from(payloadOf(receipt)), key, decodeCanonicalSignature(receipt.signature)); } catch {}
  if (!valid) return invalid('receipt-signature-invalid');
  return { valid: true, code: 'external-trust-receipt-verified', mode: 'external-signed-trust-receipt', authorityId: receipt.authorityId, sequence: receipt.sequence, revision: receipt.revision, checkpointSha256: receipt.checkpointSha256, issuedAt: receipt.issuedAt, expiresAt: receipt.expiresAt, currentFreshnessProven: true, warning: 'Freshness is bounded by the local clock and the configured maxAgeMs; protect minimumSequence independently to detect replay across restarts.' };
}
