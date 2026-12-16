import { createHash, createPublicKey, randomBytes, sign, verify } from 'node:crypto';

const ID = /^[a-f0-9]{64}$/;
const NONCE = /^[a-f0-9]{32}$/;
const MAX_LIFETIME_MS = 30 * 24 * 60 * 60_000;
// Strict v1 wire conformance (docs/WHITEPAPER.md section 12: limit
// extensions, keep public test vectors; AUDIT_CURRENT_ZION P2-17): closed
// voucher field set, bounded issuer PEM, canonical base64 signature.
// Bounds match the peer envelope verifier.
const MAX_KEY_PEM_CHARS = 512;
const MAX_SIGNATURE_CHARS = 128;
const VOUCHER_FIELDS = ['version', 'subjectNodeId', 'issuerNodeId', 'issuedAt',
  'expiresAt', 'nonce', 'issuerPublicKeyPem', 'signature'];
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
function decodeCanonicalSignature(value) {
  if (typeof value !== 'string' || value.length > MAX_SIGNATURE_CHARS) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 64 && decoded.toString('base64') === value ? decoded : null;
}
const sha256 = value => createHash('sha256').update(value).digest('hex');
function nodeIdFromKey(pem) {
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new TypeError('Peer identity must use Ed25519');
  return sha256(key.export({ type: 'spki', format: 'der' }));
}
function canonical(v) { return JSON.stringify({ version:v.version, subjectNodeId:v.subjectNodeId, issuerNodeId:v.issuerNodeId, issuedAt:v.issuedAt, expiresAt:v.expiresAt, nonce:v.nonce }); }
function validateFields(v, now) {
  if (!exactFields(v, VOUCHER_FIELDS) || v.version !== 1 || !ID.test(v.subjectNodeId ?? '') || !ID.test(v.issuerNodeId ?? '') ||
      !Number.isSafeInteger(v.issuedAt) || !Number.isSafeInteger(v.expiresAt) ||
      v.issuedAt < 0 || v.expiresAt <= v.issuedAt || v.expiresAt - v.issuedAt > MAX_LIFETIME_MS ||
      v.issuedAt > now + 120_000 || v.expiresAt < now ||
      typeof v.nonce !== 'string' || !NONCE.test(v.nonce) ||
      typeof v.issuerPublicKeyPem !== 'string' || v.issuerPublicKeyPem.length > MAX_KEY_PEM_CHARS ||
      !decodeCanonicalSignature(v.signature)) return false;
  try { return nodeIdFromKey(v.issuerPublicKeyPem) === v.issuerNodeId; } catch { return false; }
}

/** The introducer signs a time-limited statement about a subject identity. This is not proof of honesty or storage. */
export function createPeerIntroductionVoucher({ issuerIdentity, subjectNodeId, issuedAt = Date.now(), expiresAt = issuedAt + 7 * 24 * 60 * 60_000, nonce } = {}) {
  if (!issuerIdentity?.privateKey || !ID.test(issuerIdentity.nodeId ?? '') || !ID.test(subjectNodeId ?? '') ||
      !Number.isSafeInteger(issuedAt) || issuedAt < 0 || !Number.isSafeInteger(expiresAt) || expiresAt <= issuedAt ||
      expiresAt - issuedAt > MAX_LIFETIME_MS ||
      (nonce !== undefined && (typeof nonce !== 'string' || !NONCE.test(nonce))) ||
      typeof issuerIdentity.publicKeyPem !== 'string' || issuerIdentity.publicKeyPem.length > MAX_KEY_PEM_CHARS) {
    throw new TypeError('Invalid introduction voucher fields');
  }
  const issuerNodeId = nodeIdFromKey(issuerIdentity.publicKeyPem);
  if (issuerNodeId !== issuerIdentity.nodeId) throw new TypeError('Issuer identity key mismatch');
  // Refuse to mint a voucher its own verifier would reject: the private key
  // must be Ed25519 and match the claimed issuer public key.
  let derivedNodeId;
  try {
    if (issuerIdentity.privateKey.asymmetricKeyType !== 'ed25519') throw new TypeError('mismatch');
    derivedNodeId = sha256(createPublicKey(issuerIdentity.privateKey).export({ type: 'spki', format: 'der' }));
  } catch { throw new TypeError('Issuer identity key mismatch'); }
  if (derivedNodeId !== issuerNodeId) throw new TypeError('Issuer identity key mismatch');
  const value = { version:1, subjectNodeId, issuerNodeId, issuedAt, expiresAt,
    nonce: nonce ?? randomBytes(16).toString('hex'), issuerPublicKeyPem: issuerIdentity.publicKeyPem };
  return Object.freeze({ ...value, signature: sign(null, Buffer.from(canonical(value)), issuerIdentity.privateKey).toString('base64') });
}
/** Require independently pre-trusted introducers; duplicate vouchers from one issuer count only once. */
export function verifyPeerIntroductionVouchers({ subjectNodeId, vouchers, trustedIssuerNodeIds, threshold = 2, now = Date.now(), maxVouchers = 64, revokedNodeIds = null } = {}) {
  // Optional tombstone seed (array snapshot or live Set, <=4096,
  // docs/introduction-voucher-tombstone-seed.md): revoked subject or
  // issuer wins over trustedIssuerNodeIds. Absent = previous behavior;
  // a malformed seed fails closed as invalid-input, never ignored.
  const revokedIds = revokedNodeIds instanceof Set ? [...revokedNodeIds] : revokedNodeIds;
  if (!ID.test(subjectNodeId ?? '') || !Array.isArray(vouchers) || !Array.isArray(trustedIssuerNodeIds) ||
      trustedIssuerNodeIds.length > 4096 ||
      (revokedNodeIds !== null && (!Array.isArray(revokedIds) || revokedIds.length > 4096 ||
        revokedIds.some(id => !ID.test(id ?? '')))) ||
      !Number.isSafeInteger(maxVouchers) || maxVouchers < 1 || maxVouchers > 1024 ||
      !Number.isSafeInteger(threshold) || threshold < 1 || threshold > 16 || vouchers.length > maxVouchers ||
      !Number.isSafeInteger(now) || now < 0) return { ok:false, reason:'invalid-input', trustedIntroductions:0 };
  const revoked = new Set(revokedIds ?? []);
  if (revoked.has(subjectNodeId)) return Object.freeze({ ok:false, reason:'subject-revoked', trustedIntroductions:0 });
  const trusted = new Set(trustedIssuerNodeIds.filter(id => ID.test(id)));
  const accepted = new Set();
  for (const v of vouchers) {
    if (!validateFields(v, now) || v.subjectNodeId !== subjectNodeId || revoked.has(v.issuerNodeId) || !trusted.has(v.issuerNodeId) || accepted.has(v.issuerNodeId)) continue;
    try {
      if (verify(null, Buffer.from(canonical(v)), createPublicKey(v.issuerPublicKeyPem), decodeCanonicalSignature(v.signature))) accepted.add(v.issuerNodeId);
    } catch {}
  }
  return Object.freeze({ ok:accepted.size >= threshold, reason:accepted.size >= threshold ? 'trusted-introductions-met' : 'insufficient-trusted-introductions', trustedIntroductions:accepted.size });
}
