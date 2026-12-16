import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';

const SHA256_RE = /^[a-f0-9]{64}$/;
const MAX_CLOCK_SKEW_MS = 5 * 60_000;

function stableJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`).join(',')}}`;
}
function assertHash(value, name = 'sha256') {
  if (typeof value !== 'string' || !SHA256_RE.test(value)) throw new TypeError(`${name} must be a lowercase SHA-256 hex digest`);
}
// Strict v1 wire conformance (docs/WHITEPAPER.md section 12;
// AUDIT_CURRENT_ZION P2-17): closed field sets even when signed, Ed25519
// keys only, bounded PEM, canonical base64 signature of 64 bytes.
function exactSubset(value, known, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Reflect.ownKeys(value).some(k => !known.includes(k))) {
    throw new TypeError(`Unknown ${label} option`);
  }
  return value;
}
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
function ed25519PublicKey(pem) {
  if (typeof pem !== 'string' || pem.length > 512) return null;
  try {
    const key = createPublicKey(pem);
    return key.asymmetricKeyType === 'ed25519' ? key : null;
  } catch { return null; }
}
function decodeCanonicalSignature(value) {
  if (typeof value !== 'string' || value.length > 128) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 64 && decoded.toString('base64') === value ? decoded : null;
}
function signObject(payload, privateKeyPem, expectedPublicKeyPem) {
  let privateKey;
  try { privateKey = createPrivateKey(privateKeyPem); } catch { throw new TypeError('privateKeyPem is invalid'); }
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new TypeError('Signing keys must use Ed25519');
  if (expectedPublicKeyPem !== undefined) {
    const expected = ed25519PublicKey(expectedPublicKeyPem);
    if (!expected || !createPublicKey(privateKey).export({ type: 'spki', format: 'der' })
        .equals(expected.export({ type: 'spki', format: 'der' }))) {
      throw new TypeError('privateKeyPem does not match the claimed public key');
    }
  }
  return cryptoSign(null, Buffer.from(stableJson(payload)), privateKey).toString('base64');
}
function keyFingerprint(publicKeyPem) {
  const key = ed25519PublicKey(publicKeyPem);
  return key ? createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex') : null;
}
// Optional tombstone seeds (docs/content-admission-tombstone-seeds.md):
// array snapshot or live Set, at most 4096 entries. Absent/null = previous
// behavior. A malformed seed is fail-closed: verification refuses and
// constructors throw, never silently ignoring a revocation list.
const validFingerprintEntry = (v) => typeof v === 'string' && SHA256_RE.test(v);
const validAuthorityEntry = (v) => typeof v === 'string' && !!v.trim() && v.length <= 256 && !/[\r\n\0]/.test(v);
function readTombstoneSeed(seed, validEntry) {
  if (seed === null || seed === undefined) return null;
  const entries = seed instanceof Set ? [...seed] : seed;
  if (!Array.isArray(entries) || entries.length > 4096 || entries.some(e => !validEntry(e))) return undefined;
  return seed instanceof Set ? seed : new Set(entries);
}
function verifyObject(payload, signature, publicKeyPem) {
  const key = ed25519PublicKey(publicKeyPem);
  const decoded = decodeCanonicalSignature(signature);
  if (!key || !decoded) return false;
  try { return cryptoVerify(null, Buffer.from(stableJson(payload)), key, decoded); }
  catch { return false; }
}

/** Local pre-encryption exact-hash screening. Never transmits the digest or content. This is NOT a ZKP. */
export function screenContentHashLocally(content, options = {}) {
  exactSubset(options, ['blacklistSha256', 'maxBytes'], 'content screening');
  const { blacklistSha256 = [], maxBytes = 64 * 1024 * 1024 } = options;
  if (!Array.isArray(blacklistSha256) || blacklistSha256.length > 100_000) {
    throw new TypeError('blacklistSha256 must be an array of at most 100000 SHA-256 digests');
  }
  const bytes = Buffer.isBuffer(content) ? content : Buffer.from(content);
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 2 * 1024 * 1024 * 1024 || bytes.length > maxBytes) return { accepted: false, reason: 'size-limit', sha256: null };
  const digest = createHash('sha256').update(bytes).digest('hex');
  const blocked = new Set(blacklistSha256);
  for (const item of blocked) assertHash(item, 'blacklist entry');
  return { accepted: !blocked.has(digest), reason: blocked.has(digest) ? 'blacklisted-hash' : 'clear', sha256: digest, bytes: bytes.length, privacy: 'local-only-no-network-disclosure' };
}

export function createUploaderAttributionManifest(args = {}) {
  exactSubset(args, ['cid', 'contentSha256', 'uploaderPublicKeyPem', 'createdAt', 'nonce', 'privateKeyPem'], 'uploader manifest creation');
  const { cid, contentSha256, uploaderPublicKeyPem, createdAt = Date.now(), nonce, privateKeyPem } = args;
  if (typeof cid !== 'string' || !cid.trim() || cid.length > 512) throw new TypeError('cid must be a non-empty string of at most 512 characters');
  assertHash(contentSha256, 'contentSha256');
  if (!ed25519PublicKey(uploaderPublicKeyPem)) throw new TypeError('uploaderPublicKeyPem must be an Ed25519 PEM public key');
  if (!Number.isSafeInteger(createdAt) || createdAt < 0) throw new TypeError('createdAt must be a non-negative integer timestamp');
  if (typeof nonce !== 'string' || nonce.length < 16 || nonce.length > 256) throw new TypeError('nonce must contain 16 to 256 characters');
  const payload = { schemaVersion: 1, cid, contentSha256, uploaderPublicKeyPem, createdAt, nonce };
  return { ...payload, signature: signObject(payload, privateKeyPem, uploaderPublicKeyPem) };
}

export function verifyUploaderAttributionManifest(manifest, options = {}) {
  exactSubset(options, ['expectedCid', 'now', 'maxAgeMs', 'revokedUploaderKeyFingerprints'], 'uploader manifest verification');
  const { expectedCid, now = Date.now(), maxAgeMs = 30 * 24 * 60 * 60_000, revokedUploaderKeyFingerprints = null } = options;
  const revokedUploaders = readTombstoneSeed(revokedUploaderKeyFingerprints, validFingerprintEntry);
  if (revokedUploaders === undefined) return { valid: false, reason: 'invalid-verification-options' };
  const fail = (reason) => ({ valid: false, reason });
  if (!exactFields(manifest, ['schemaVersion', 'cid', 'contentSha256', 'uploaderPublicKeyPem', 'createdAt', 'nonce', 'signature']) ||
      manifest.schemaVersion !== 1 || typeof manifest.cid !== 'string' || !manifest.cid.trim() || manifest.cid.length > 512) return fail('invalid-manifest');
  try { assertHash(manifest.contentSha256, 'contentSha256'); } catch { return fail('invalid-content-hash'); }
  if (expectedCid !== undefined && manifest.cid !== expectedCid) return fail('cid-mismatch');
  // Fail closed on invalid clock/limit options first: NaN/Infinity/string
  // values make every time comparison false, silently disabling the
  // future-dated and staleness checks on a peer-supplied manifest.
  if (!Number.isSafeInteger(now) || now < 0 || !Number.isSafeInteger(maxAgeMs) || maxAgeMs < 0) return fail('invalid-verification-options');
  if (!Number.isSafeInteger(manifest.createdAt) || manifest.createdAt < 0 || manifest.createdAt > now + MAX_CLOCK_SKEW_MS || now - manifest.createdAt > maxAgeMs) return fail('manifest-time-invalid-or-stale');
  if (typeof manifest.nonce !== 'string' || manifest.nonce.length < 16 || manifest.nonce.length > 256) return fail('invalid-nonce');
  // Fingerprint the DER key, not the PEM text: whitespace variants of the
  // same key must not mint a fresh identity for ban/stake accounting.
  const fingerprint = keyFingerprint(manifest.uploaderPublicKeyPem);
  if (fingerprint && revokedUploaders?.has(fingerprint)) return fail('uploader-key-revoked');
  const { signature, ...payload } = manifest;
  if (!verifyObject(payload, signature, manifest.uploaderPublicKeyPem)) return fail('invalid-uploader-signature');
  return { valid: true, cid: manifest.cid, contentSha256: manifest.contentSha256, uploaderPublicKeyFingerprint: fingerprint, createdAt: manifest.createdAt };
}

export function createGatewayModerationDecision(args = {}) {
  exactSubset(args, ['cid', 'action', 'caseId', 'authorityId', 'issuedAt', 'expiresAt', 'privateKeyPem'], 'moderation decision creation');
  const { cid, action, caseId, authorityId, issuedAt = Date.now(), expiresAt, privateKeyPem } = args;
  if (typeof cid !== 'string' || !cid.trim() || cid.length > 512) throw new TypeError('invalid cid');
  if (!['block', 'unblock'].includes(action)) throw new TypeError('action must be block or unblock');
  if (typeof caseId !== 'string' || !caseId.trim() || caseId.length > 256) throw new TypeError('invalid caseId');
  if (typeof authorityId !== 'string' || !authorityId.trim() || authorityId.length > 256) throw new TypeError('invalid authorityId');
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0 || !Number.isSafeInteger(expiresAt) || expiresAt <= issuedAt) throw new TypeError('invalid decision timestamps');
  const payload = { schemaVersion: 1, cid, action, caseId, authorityId, issuedAt, expiresAt };
  return { ...payload, signature: signObject(payload, privateKeyPem) };
}

export function verifyGatewayModerationDecision(decision, options = {}) {
  exactSubset(options, ['authorityPublicKeyPem', 'expectedAuthorityId', 'now', 'revokedAuthorityIds', 'revokedAuthorityKeyFingerprints'], 'moderation decision verification');
  const { authorityPublicKeyPem, expectedAuthorityId, now = Date.now(), revokedAuthorityIds = null, revokedAuthorityKeyFingerprints = null } = options;
  const revokedAuthorities = readTombstoneSeed(revokedAuthorityIds, validAuthorityEntry);
  const revokedAuthorityKeys = readTombstoneSeed(revokedAuthorityKeyFingerprints, validFingerprintEntry);
  if (revokedAuthorities === undefined || revokedAuthorityKeys === undefined) return { valid: false, reason: 'invalid-verification-options' };
  const fail = (reason) => ({ valid: false, reason });
  if (!exactFields(decision, ['schemaVersion', 'cid', 'action', 'caseId', 'authorityId', 'issuedAt', 'expiresAt', 'signature']) ||
      decision.schemaVersion !== 1 || !['block', 'unblock'].includes(decision.action) ||
      typeof decision.cid !== 'string' || !decision.cid.trim() || decision.cid.length > 512 ||
      typeof decision.caseId !== 'string' || !decision.caseId.trim() || decision.caseId.length > 256 ||
      typeof decision.authorityId !== 'string' || !decision.authorityId.trim() || decision.authorityId.length > 256) return fail('invalid-decision');
  // Tombstone wins over a matching expected authority: a revoked
  // moderator must not block or unblock, even with a valid signature.
  if (revokedAuthorities?.has(decision.authorityId) || revokedAuthorities?.has(decision.authorityId.trim())) return fail('authority-revoked');
  const authorityFingerprint = keyFingerprint(authorityPublicKeyPem);
  if (authorityFingerprint && revokedAuthorityKeys?.has(authorityFingerprint)) return fail('authority-key-revoked');
  if (decision.authorityId !== expectedAuthorityId) return fail('unexpected-authority');
  // Same fail-closed clock guard: a NaN/Infinity now would make the
  // future-dated and expiry comparisons false, accepting expired decisions.
  if (!Number.isSafeInteger(now) || now < 0) return fail('invalid-verification-options');
  if (!Number.isSafeInteger(decision.issuedAt) || decision.issuedAt < 0 || !Number.isSafeInteger(decision.expiresAt) || decision.issuedAt > now + MAX_CLOCK_SKEW_MS || decision.expiresAt <= now || decision.expiresAt <= decision.issuedAt) return fail('decision-expired-or-time-invalid');
  const { signature, ...payload } = decision;
  if (!verifyObject(payload, signature, authorityPublicKeyPem)) return fail('invalid-authority-signature');
  return { valid: true, cid: decision.cid, action: decision.action, caseId: decision.caseId, expiresAt: decision.expiresAt };
}

/** In-memory gateway pointer filter. Persistence/replication must be supplied by the host application. */
export class GatewayModerationRegistry {
  #blocked = new Map();
  constructor(options = {}) {
    exactSubset(options, ['authorityPublicKeyPem', 'authorityId', 'now', 'revokedAuthorityIds', 'revokedAuthorityKeyFingerprints'], 'gateway moderation registry');
    const { authorityPublicKeyPem, authorityId, now = () => Date.now(), revokedAuthorityIds = null, revokedAuthorityKeyFingerprints = null } = options;
    if (!authorityPublicKeyPem || !authorityId || typeof now !== 'function') throw new TypeError('authority key, id and clock are required');
    this.revokedAuthorityIds = readTombstoneSeed(revokedAuthorityIds, validAuthorityEntry);
    this.revokedAuthorityKeyFingerprints = readTombstoneSeed(revokedAuthorityKeyFingerprints, validFingerprintEntry);
    if (this.revokedAuthorityIds === undefined || this.revokedAuthorityKeyFingerprints === undefined) {
      throw new TypeError('revokedAuthorityIds/revokedAuthorityKeyFingerprints must be array/Set of at most 4096 bounded entries');
    }
    this.authorityPublicKeyPem = authorityPublicKeyPem; this.authorityId = authorityId; this.now = now;
  }
  apply(decision) {
    const checked = verifyGatewayModerationDecision(decision, { authorityPublicKeyPem: this.authorityPublicKeyPem, expectedAuthorityId: this.authorityId, now: this.now(), revokedAuthorityIds: this.revokedAuthorityIds, revokedAuthorityKeyFingerprints: this.revokedAuthorityKeyFingerprints });
    if (!checked.valid) return checked;
    if (checked.action === 'block') this.#blocked.set(checked.cid, { caseId: checked.caseId, expiresAt: checked.expiresAt });
    else this.#blocked.delete(checked.cid);
    return { valid: true, applied: true, cid: checked.cid, action: checked.action };
  }
  #authorityRevoked() {
    if (this.revokedAuthorityIds?.has(this.authorityId) || this.revokedAuthorityIds?.has(this.authorityId.trim())) return true;
    const fingerprint = keyFingerprint(this.authorityPublicKeyPem);
    return !!fingerprint && this.revokedAuthorityKeyFingerprints?.has(fingerprint) === true;
  }
  isBlocked(cid) {
    // Read-path invalidation: blocks recorded before the authority was
    // tombstoned stop reading as trusted while the seed lists it (live
    // Set). Entries are kept, so lifting the seed restores them.
    if (this.#authorityRevoked()) return false;
    const entry = this.#blocked.get(cid);
    if (!entry) return false;
    if (entry.expiresAt <= this.now()) { this.#blocked.delete(cid); return false; }
    return true;
  }
}

/** Small accounting primitive only: no token transfer, chain finality, or automatic punitive action. */
export class UploadStakeLedger {
  #records = new Map();
  #bannedKeys = new Set();
  constructor(options = {}) {
    exactSubset(options, ['revokedUploaderKeyFingerprints'], 'stake ledger');
    const { revokedUploaderKeyFingerprints = null } = options;
    this.revokedUploaderKeyFingerprints = readTombstoneSeed(revokedUploaderKeyFingerprints, validFingerprintEntry);
    if (this.revokedUploaderKeyFingerprints === undefined) {
      throw new TypeError('revokedUploaderKeyFingerprints must be an array/Set of at most 4096 SHA-256 fingerprints');
    }
  }
  hold(args = {}) {
    exactSubset(args, ['uploadId', 'uploaderKeyFingerprint', 'amount'], 'stake hold');
    const { uploadId, uploaderKeyFingerprint, amount } = args;
    if (typeof uploadId !== 'string' || !uploadId || typeof uploaderKeyFingerprint !== 'string' || !uploaderKeyFingerprint) throw new TypeError('uploadId and uploader fingerprint are required');
    if (!Number.isSafeInteger(amount) || amount <= 0) throw new TypeError('amount must be a positive integer in smallest accounting units');
    if (this.revokedUploaderKeyFingerprints?.has(uploaderKeyFingerprint)) throw new Error('uploader-key-revoked');
    if (this.#records.has(uploadId)) throw new Error('duplicate-upload-id');
    if (this.#bannedKeys.has(uploaderKeyFingerprint)) throw new Error('uploader-key-banned');
    this.#records.set(uploadId, { uploadId, uploaderKeyFingerprint, amount, status: 'held', adjudicationId: null });
    return { ...this.#records.get(uploadId) };
  }
  adjudicate(args = {}) {
    exactSubset(args, ['uploadId', 'adjudicationId', 'outcome', 'authorized'], 'stake adjudicate');
    const { uploadId, adjudicationId, outcome, authorized } = args;
    if (authorized !== true) throw new Error('authorized governance adjudication required');
    if (typeof adjudicationId !== 'string' || !adjudicationId) throw new TypeError('adjudicationId is required');
    if (!['release', 'slash-and-ban'].includes(outcome)) throw new TypeError('invalid outcome');
    const record = this.#records.get(uploadId);
    if (!record) throw new Error('unknown-upload');
    if (record.status !== 'held') throw new Error('stake-already-adjudicated');
    record.status = outcome === 'release' ? 'released' : 'slashed'; record.adjudicationId = adjudicationId;
    if (outcome === 'slash-and-ban') this.#bannedKeys.add(record.uploaderKeyFingerprint);
    return { ...record, banned: this.#bannedKeys.has(record.uploaderKeyFingerprint) };
  }
  get(uploadId) { const value = this.#records.get(uploadId); return value ? { ...value } : null; }
  isBanned(uploaderKeyFingerprint) { return this.#bannedKeys.has(uploaderKeyFingerprint) || this.revokedUploaderKeyFingerprints?.has(uploaderKeyFingerprint) === true; }
}
