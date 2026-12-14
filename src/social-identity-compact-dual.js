import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';

// Compact dual registration v3 (opt-in, optimization cycle 1 of
// docs/OPTIMIZATION_CYCLES_2026-12-14.md). Binary frame instead of the
// v2 JSON record: no repeated ML-DSA SPKI PEM (the key is referenced by
// mlDsaKeyId and resolved from a caller-pinned source), no base64.
// 7,830 B (v2 JSON) -> ~3.5 KB. The ML-DSA-65 signature alone is
// 3,309 B, so anything near 2,500 B would require a weaker parameter
// set; that downgrade is explicitly not done here.
// v1/v2 creation and verification are untouched; this verifier accepts
// only exact-length v3 frames and fails closed on everything else.
const MAGIC = Buffer.from('ZCD3');
const DOMAIN = Buffer.from('zion-social-registration-v3-compact-dual-ed25519-mldsa65\0');
const USERNAME = /^[a-z0-9_]{3,24}$/;
const MAX_PROOF_AGE_MS = 10 * 60 * 1000;
const MLDSA_SIGNATURE_BYTES = 3309;
// SPKI DER prefixes: fixed 12-byte header + 32-byte raw key.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
// magic4 + userLen1 + createdAt8 + signingRaw32 + encryptionRaw32
// + mlDsaKeyId32 + edSig64 + mlDsaSig3309 (+ username)
const FIXED_BYTES = 4 + 1 + 8 + 32 + 32 + 32 + 64 + MLDSA_SIGNATURE_BYTES;

function rawKey(pem, type, prefix, field) {
  if (typeof pem !== 'string' || pem.length > 512) throw new TypeError(`${field} must be a bounded public key PEM`);
  let key;
  try { key = createPublicKey(pem); } catch { throw new TypeError(`${field} is invalid`); }
  if (key.asymmetricKeyType !== type) throw new TypeError(`${field} must use ${type}`);
  const der = key.export({ type: 'spki', format: 'der' });
  if (der.length !== 44 || !der.subarray(0, 12).equals(prefix)) throw new TypeError(`${field} has unexpected SPKI shape`);
  return der.subarray(12);
}
function mlDsaKey(pem) {
  if (typeof pem !== 'string' || pem.length > 4096) throw new TypeError('mlDsaPublicKeyPem must be a bounded ML-DSA-65 public key PEM');
  let key;
  try { key = createPublicKey(pem); } catch { throw new TypeError('mlDsaPublicKeyPem is invalid'); }
  if (key.asymmetricKeyType !== 'ml-dsa-65') throw new TypeError('mlDsaPublicKeyPem must use ML-DSA-65');
  return key;
}
const spkiId = key => createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest();
const pemOf = (prefix, raw) => createPublicKey({
  key: Buffer.concat([prefix, raw]), format: 'der', type: 'spki',
}).export({ type: 'spki', format: 'pem' }).toString();

export function createSocialIdentityRegistrationCompactDual({ username, signingPrivateKeyPem,
  signingPublicKeyPem, encryptionPublicKeyPem, mlDsaPrivateKeyPem, mlDsaPublicKeyPem,
  createdAt = Date.now() }) {
  if (typeof username !== 'string' || !USERNAME.test(username)) throw new TypeError('username must be 3-24 lowercase ASCII letters, digits, or underscores');
  if (!Number.isSafeInteger(createdAt) || createdAt < 0) throw new TypeError('createdAt must be a non-negative safe integer');
  const signingRaw = rawKey(signingPublicKeyPem, 'ed25519', ED25519_SPKI_PREFIX, 'signingPublicKeyPem');
  const encryptionRaw = rawKey(encryptionPublicKeyPem, 'x25519', X25519_SPKI_PREFIX, 'encryptionPublicKeyPem');
  const mlDsaPub = mlDsaKey(mlDsaPublicKeyPem);
  let signingPrivateKey; let mlDsaPrivateKey;
  try { signingPrivateKey = createPrivateKey(signingPrivateKeyPem); }
  catch { throw new TypeError('signingPrivateKeyPem is invalid'); }
  try { mlDsaPrivateKey = createPrivateKey(mlDsaPrivateKeyPem); }
  catch {
    throw Object.assign(new TypeError('mlDsaPrivateKeyPem is invalid or ML-DSA unsupported'),
      { code: 'ZION_MLDSA_UNSUPPORTED' });
  }
  if (signingPrivateKey.asymmetricKeyType !== 'ed25519' ||
      !createPublicKey(signingPrivateKey).export({ type: 'spki', format: 'der' })
        .equals(Buffer.concat([ED25519_SPKI_PREFIX, signingRaw]))) {
    throw new TypeError('signingPrivateKeyPem does not match signingPublicKeyPem');
  }
  if (mlDsaPrivateKey.asymmetricKeyType !== 'ml-dsa-65' ||
      !createPublicKey(mlDsaPrivateKey).export({ type: 'spki', format: 'der' })
        .equals(mlDsaPub.export({ type: 'spki', format: 'der' }))) {
    throw new TypeError('mlDsaPrivateKeyPem does not match mlDsaPublicKeyPem');
  }
  const head = Buffer.alloc(4 + 1 + username.length + 8 + 32 + 32 + 32);
  let offset = 0;
  MAGIC.copy(head, offset); offset += 4;
  head[offset++] = username.length;
  head.write(username, offset, 'ascii'); offset += username.length;
  head.writeBigUInt64BE(BigInt(createdAt), offset); offset += 8;
  signingRaw.copy(head, offset); offset += 32;
  encryptionRaw.copy(head, offset); offset += 32;
  spkiId(mlDsaPub).copy(head, offset);
  const signed = Buffer.concat([DOMAIN, head]);
  return Buffer.concat([head,
    sign(null, signed, signingPrivateKey),
    sign(null, signed, mlDsaPrivateKey)]);
}

/**
 * Verify a v3 frame. `resolveMlDsaPublicKeyPem(mlDsaKeyIdHex)` must
 * return the pinned ML-DSA public key PEM for that id (or null); a
 * resolved key whose fingerprint differs from the frame's keyId is
 * rejected, so key substitution cannot pass. Returns the profile or
 * null (fail-closed, same error for every failure).
 */
export function verifySocialIdentityRegistrationCompactDual(frame,
  { resolveMlDsaPublicKeyPem, now = Date.now(), maxAgeMs = MAX_PROOF_AGE_MS } = {}) {
  try {
    if (!Buffer.isBuffer(frame) || typeof resolveMlDsaPublicKeyPem !== 'function' ||
        !Number.isFinite(now) || !Number.isFinite(maxAgeMs) || maxAgeMs < 0) return null;
    if (frame.length < FIXED_BYTES + 3 || frame.length > FIXED_BYTES + 24) return null;
    if (!frame.subarray(0, 4).equals(MAGIC)) return null;
    const usernameLength = frame[4];
    if (usernameLength < 3 || usernameLength > 24 ||
        frame.length !== FIXED_BYTES + usernameLength) return null;
    let offset = 5;
    const username = frame.subarray(offset, offset + usernameLength).toString('ascii');
    offset += usernameLength;
    if (!USERNAME.test(username)) return null;
    const createdAtBig = frame.readBigUInt64BE(offset); offset += 8;
    if (createdAtBig > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    const createdAt = Number(createdAtBig);
    if (createdAt > now + 30_000 || now - createdAt > maxAgeMs) return null;
    const signingRaw = frame.subarray(offset, offset + 32); offset += 32;
    const encryptionRaw = frame.subarray(offset, offset + 32); offset += 32;
    const mlDsaKeyId = frame.subarray(offset, offset + 32); offset += 32;
    const head = frame.subarray(0, offset);
    const edSignature = frame.subarray(offset, offset + 64); offset += 64;
    const mlDsaSignature = frame.subarray(offset, offset + MLDSA_SIGNATURE_BYTES);
    const mlDsaPublicKeyPem = resolveMlDsaPublicKeyPem(mlDsaKeyId.toString('hex'));
    const mlDsaPub = mlDsaKey(mlDsaPublicKeyPem);
    if (!spkiId(mlDsaPub).equals(mlDsaKeyId)) return null;
    const signingPublicKey = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, signingRaw]), format: 'der', type: 'spki' });
    const signed = Buffer.concat([DOMAIN, head]);
    if (!verify(null, signed, signingPublicKey, edSignature)) return null;
    if (!verify(null, signed, mlDsaPub, mlDsaSignature)) return null;
    const identityId = `zion:${createHash('sha256')
      .update(Buffer.concat([ED25519_SPKI_PREFIX, signingRaw])).digest('hex')}`;
    return Object.freeze({ version: 3, username, identityId, createdAt,
      signingPublicKeyPem: pemOf(ED25519_SPKI_PREFIX, signingRaw),
      encryptionPublicKeyPem: pemOf(X25519_SPKI_PREFIX, encryptionRaw),
      mlDsaKeyId: mlDsaKeyId.toString('hex') });
  } catch { return null; }
}
