import {
  createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey,
  sign, verify, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes,
} from 'node:crypto';
import nodeCrypto from 'node:crypto';
// encapsulate/decapsulate do not exist on Node 20: a named import
// would fail module load for every classical user, so read them off
// the default export (undefined there; hybrid opt-in fails closed
// via requireHybridKemSupport before any KEM call).
const { encapsulate, decapsulate } = nodeCrypto;
import { requireHybridKemSupport } from './file-key-sharing.js';
import { requireMlDsaSupport } from './peer-security.js';

const VERSION = 1;
const MAX_MESSAGE_BYTES = 64 * 1024;
const MAX_ID_LENGTH = 128;
const KEY_DER_TYPE = 'spki';
// Strict v1 wire conformance (docs/SOCIAL_MESSAGING_PROTOCOL.md step 2):
// closed field sets, Ed25519 signing / X25519 encryption keys only, and
// canonical base64. Bounds match the peer envelope verifier: an Ed25519 or
// X25519 SPKI PEM is ~113 chars and an Ed25519 signature is 64 bytes.
const MAX_KEY_PEM_CHARS = 512;
const MAX_SIGNATURE_CHARS = 128;
const ENVELOPE_FIELDS = ['version', 'id', 'senderId', 'recipientId', 'createdAt', 'salt',
  'senderSigningPublicKeyPem', 'ephemeralPublicKeyPem', 'nonce', 'ciphertext', 'tag', 'signature'];
// Hybrid PQ v2 (opt-in, docs/HYBRID_PQ_EXTENSION_CYCLES.md cycle 1):
// ML-KEM-768 + ephemeral X25519, HKDF over ss_mlkem || ss_x25519 with
// transcript-bound info. Absent recipientMlKemPublicKeyPem, exactly v1.
const HYBRID_VERSION = 2;
const HYBRID_PROTOCOL = 'zion-social-message-v2-hybrid-mlkem768-x25519';
const KEM_CIPHERTEXT_BYTES = 1088;
const HYBRID_ENVELOPE_FIELDS = [...ENVELOPE_FIELDS, 'recipientMlKemKeyId', 'kemCiphertext'];
// Bucket padding (opt-in, cycle 3): plaintext framed inside encryption
// to a fixed bucket so ciphertext length reveals only the bucket.
const PADDING_BUCKETS = [256, 1024, 4096, 16384, 65536, 131072];
const PADDING_ID = 'bucket-v1';
// Dual sender signature (opt-in, docs/DUAL_SAFETY_WITNESS_CYCLES.md
// cycle 1): Ed25519+ML-DSA-65 over the same canonical unsigned envelope.
const DUAL_FIELDS = ['senderMlDsaPublicKeyPem', 'senderMlDsaKeyId', 'mlDsaSignature'];
const MLDSA_SIGNATURE_BYTES = 3309;
const MAX_MLDSA_KEY_PEM_CHARS = 4096;
const MAX_MLDSA_SIGNATURE_CHARS = 4420;
const ACK_FIELDS = ['version', 'recipientId', 'queueIds', 'createdAt', 'signature'];
// Dual ack (opt-in): Ed25519+ML-DSA-65 over one canonical payload that
// binds the protocol id and the ML-DSA key, so stripping/swapping the
// ML-DSA fields breaks the Ed25519 signature too.
const ACK_DUAL_PROTOCOL = 'zion-social-ack-v1-dual-ed25519-mldsa65';
const ACK_DUAL_FIELDS = ['version', 'protocol', 'recipientId', 'queueIds', 'createdAt',
  'recipientMlDsaPublicKeyPem', 'recipientMlDsaKeyId', 'signature', 'mlDsaSignature'];
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
// An array carrying extra enumerable/non-enumerable/symbol props presents
// content the signature never covers (canonical maps elements only).
const exactArray = value => Array.isArray(value) &&
  Reflect.ownKeys(value).length === value.length + 1;
// Canonical base64 only: Buffer.from(..., 'base64') silently ignores
// whitespace/junk and tolerates missing padding, so the same bytes would
// verify under many wire encodings.
function decodeCanonicalBase64(value, { exactLength, maxLength } = {}) {
  if (typeof value !== 'string') return null;
  if (value.length === 0) return exactLength === undefined ? Buffer.alloc(0) : null;
  const decoded = Buffer.from(value, 'base64');
  if (decoded.toString('base64') !== value) return null;
  if (exactLength !== undefined && decoded.length !== exactLength) return null;
  if (maxLength !== undefined && decoded.length > maxLength) return null;
  return decoded;
}
function publicKeyOfType(pem, type, maxChars = MAX_KEY_PEM_CHARS) {
  if (typeof pem !== 'string' || pem.length > maxChars) return null;
  try {
    const key = createPublicKey(pem);
    return key.asymmetricKeyType === type ? key : null;
  } catch { return null; }
}

function requiredString(value, field, max = MAX_ID_LENGTH) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max) {
    throw new TypeError(`${field} must be a non-empty string of at most ${max} characters`);
  }
  return value;
}

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function unsignedEnvelope(envelope) {
  const { signature: _signature, mlDsaSignature: _mlDsaSignature, ...unsigned } = envelope;
  return unsigned;
}
const isDualEnvelope = envelope => !!envelope && typeof envelope === 'object' &&
  Object.hasOwn(envelope, 'mlDsaSignature');

function deriveKey(privateKeyPem, publicKeyPem, salt) {
  const privateKey = createPrivateKey(privateKeyPem);
  const publicKey = publicKeyOfType(publicKeyPem, 'x25519');
  if (privateKey.asymmetricKeyType !== 'x25519' || !publicKey) {
    throw new TypeError('Encryption keys must use X25519');
  }
  let shared;
  try {
    shared = diffieHellman({ privateKey, publicKey });
  } catch {
    // Small-order public keys fail derivation (all-zero shared secret);
    // surface a clean validation error, not a raw provider error.
    throw new Error('Invalid X25519 public key');
  }
  try {
    return Buffer.from(hkdfSync('sha256', shared, Buffer.from(salt), Buffer.from('zion-social-message-v1'), 32));
  } finally {
    shared.fill(0);
  }
}

const spkiDer = key => key.export({ type: KEY_DER_TYPE, format: 'der' });
const keyIdOf = key => createHash('sha256').update(spkiDer(key)).digest('hex');
// Length-prefixed transcript binding protocol, algorithm ids, all keys,
// KEM ciphertext and routing ids into the HKDF info: stripping/swapping
// any component derives a different key (combiner hygiene, cf. file-key v2).
function hybridTranscriptHash({ senderSigningPublicKey, recipientPublicKey, recipientMlKemPublicKey,
    ephemeralPublicKey, kemCiphertext, id, senderId, recipientId }) {
  const parts = [HYBRID_PROTOCOL, 'ML-KEM-768', 'X25519', 'HKDF-SHA-256', 'AES-256-GCM',
    spkiDer(senderSigningPublicKey), spkiDer(recipientPublicKey), spkiDer(recipientMlKemPublicKey),
    spkiDer(ephemeralPublicKey), kemCiphertext, id, senderId, recipientId]
    .map(part => Buffer.isBuffer(part) ? part : Buffer.from(part));
  const framed = parts.flatMap(part => {
    const len = Buffer.alloc(4); len.writeUInt32BE(part.length); return [len, part];
  });
  return createHash('sha256').update(Buffer.concat(framed)).digest();
}
function deriveHybridKey({ x25519SharedSecret, mlKemSharedSecret, saltHex, transcriptHash }) {
  const ikm = Buffer.concat([mlKemSharedSecret, x25519SharedSecret]);
  try {
    return Buffer.from(hkdfSync('sha256', ikm, Buffer.from(saltHex, 'hex'),
      Buffer.concat([Buffer.from(HYBRID_PROTOCOL), transcriptHash]), 32));
  } finally { ikm.fill(0); }
}
function x25519Shared(privateKey, publicKey) {
  try { return diffieHellman({ privateKey, publicKey }); }
  catch { throw new Error('Invalid X25519 public key'); }
}

function signPayload(payload, privateKeyPem) {
  const privateKey = createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new TypeError('Signing keys must use Ed25519');
  return sign(null, Buffer.from(canonical(payload)), privateKey).toString('base64');
}

function verifyPayload(payload, signature, publicKeyPem) {
  try {
    const publicKey = publicKeyOfType(publicKeyPem, 'ed25519');
    const decoded = typeof signature === 'string' && signature.length <= MAX_SIGNATURE_CHARS
      ? decodeCanonicalBase64(signature, { exactLength: 64 }) : null;
    if (!publicKey || !decoded) return false;
    return verify(null, Buffer.from(canonical(payload)), publicKey, decoded);
  } catch { return false; }
}

// Shape shared by verify and decrypt: exact fields, bounded ids, hex salt
// (16 bytes as generated), canonical base64 nonce/tag/ciphertext/signature
// and pinned key types. Unknown fields are rejected even when signed, so
// implementations cannot disagree about what was authorised.
function validEnvelopeShape(envelope) {
  const hybrid = envelope?.version === HYBRID_VERSION;
  const padded = !!envelope && typeof envelope === 'object' && Object.hasOwn(envelope, 'padding');
  const dual = isDualEnvelope(envelope);
  const fields = [...(hybrid ? HYBRID_ENVELOPE_FIELDS : ENVELOPE_FIELDS),
    ...(padded ? ['padding'] : []), ...(dual ? DUAL_FIELDS : [])];
  if (!exactFields(envelope, fields) ||
      (envelope.version !== VERSION && !hybrid)) return false;
  if (padded && envelope.padding !== PADDING_ID) return false;
  try {
    requiredString(envelope.id, 'envelope.id');
    requiredString(envelope.senderId, 'envelope.senderId');
    requiredString(envelope.recipientId, 'envelope.recipientId');
  } catch { return false; }
  if (envelope.senderId === envelope.recipientId) return false;
  if (!Number.isSafeInteger(envelope.createdAt) || envelope.createdAt < 0) return false;
  if (typeof envelope.salt !== 'string' ||
      !(hybrid ? /^[a-f0-9]{64}$/ : /^[a-f0-9]{32}$/).test(envelope.salt)) return false;
  if (hybrid && (!/^[a-f0-9]{64}$/.test(envelope.recipientMlKemKeyId ?? '') ||
      !decodeCanonicalBase64(envelope.kemCiphertext, { exactLength: KEM_CIPHERTEXT_BYTES }))) return false;
  if (!publicKeyOfType(envelope.senderSigningPublicKeyPem, 'ed25519')) return false;
  if (!publicKeyOfType(envelope.ephemeralPublicKeyPem, 'x25519')) return false;
  if (!decodeCanonicalBase64(envelope.nonce, { exactLength: 12 })) return false;
  if (!decodeCanonicalBase64(envelope.tag, { exactLength: 16 })) return false;
  if (!decodeCanonicalBase64(envelope.ciphertext,
      { maxLength: padded ? PADDING_BUCKETS.at(-1) : MAX_MESSAGE_BYTES })) return false;
  if (padded && !PADDING_BUCKETS.includes(
      decodeCanonicalBase64(envelope.ciphertext)?.length)) return false;
  if (!(typeof envelope.signature === 'string' && envelope.signature.length <= MAX_SIGNATURE_CHARS &&
    !!decodeCanonicalBase64(envelope.signature, { exactLength: 64 }))) return false;
  if (!dual) return true;
  const mlDsaPublicKey = publicKeyOfType(envelope.senderMlDsaPublicKeyPem, 'ml-dsa-65',
    MAX_MLDSA_KEY_PEM_CHARS);
  return !!mlDsaPublicKey && /^[a-f0-9]{64}$/.test(envelope.senderMlDsaKeyId ?? '') &&
    keyIdOf(mlDsaPublicKey) === envelope.senderMlDsaKeyId &&
    typeof envelope.mlDsaSignature === 'string' &&
    envelope.mlDsaSignature.length <= MAX_MLDSA_SIGNATURE_CHARS &&
    !!decodeCanonicalBase64(envelope.mlDsaSignature, { exactLength: MLDSA_SIGNATURE_BYTES });
}
// Both signatures over the canonical unsigned envelope (which binds the
// ML-DSA public key + key id): stripping/swapping them breaks Ed25519 too.
function verifyDualSignature(envelope) {
  try {
    const publicKey = publicKeyOfType(envelope.senderMlDsaPublicKeyPem, 'ml-dsa-65',
      MAX_MLDSA_KEY_PEM_CHARS);
    const decoded = decodeCanonicalBase64(envelope.mlDsaSignature,
      { exactLength: MLDSA_SIGNATURE_BYTES });
    return !!publicKey && !!decoded &&
      verify(null, Buffer.from(canonical(unsignedEnvelope(envelope))), publicKey, decoded);
  } catch { return false; }
}
// Gated migration: dual only with allow (require implies allow); ML-DSA
// trust options on a non-dual envelope are an error, never ignored.
function dualGate(envelope, { allowDualSignature = false, requireDualSignature = false,
    trustedSenderMlDsaKeyId } = {}) {
  if (typeof allowDualSignature !== 'boolean' ||
      typeof requireDualSignature !== 'boolean') {
    throw new TypeError('allowDualSignature/requireDualSignature must be booleans');
  }
  if (trustedSenderMlDsaKeyId !== undefined &&
      !/^[a-f0-9]{64}$/.test(trustedSenderMlDsaKeyId ?? '')) {
    throw new TypeError('trustedSenderMlDsaKeyId must be a SHA-256 hex digest');
  }
  const dual = isDualEnvelope(envelope);
  if (dual && !allowDualSignature && !requireDualSignature) {
    throw new Error('Dual-signature social message not allowed');
  }
  if (!dual && requireDualSignature) {
    throw new Error('Dual-signature social message required');
  }
  if (!dual && trustedSenderMlDsaKeyId !== undefined) {
    throw new Error('ML-DSA trust option supplied for a non-dual social message');
  }
  if (dual && trustedSenderMlDsaKeyId !== undefined &&
      envelope.senderMlDsaKeyId !== trustedSenderMlDsaKeyId) {
    throw new Error('Sender ML-DSA key does not match the trusted key id');
  }
  return dual;
}

export function generateSocialIdentityKeys() {
  const signing = generateKeyPairSync('ed25519');
  const encryption = generateKeyPairSync('x25519');
  return {
    signingPublicKeyPem: signing.publicKey.export({ type: KEY_DER_TYPE, format: 'pem' }),
    signingPrivateKeyPem: signing.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    encryptionPublicKeyPem: encryption.publicKey.export({ type: KEY_DER_TYPE, format: 'pem' }),
    encryptionPrivateKeyPem: encryption.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

/** Classical social keys plus an ML-KEM-768 pair for hybrid v2 (opt-in). */
export function generateHybridSocialIdentityKeys() {
  requireHybridKemSupport();
  const classical = generateSocialIdentityKeys();
  const { publicKey, privateKey } = generateKeyPairSync('ml-kem-768');
  return Object.freeze({
    ...classical,
    mlKemPublicKeyPem: publicKey.export({ type: KEY_DER_TYPE, format: 'pem' }).toString(),
    mlKemPrivateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  });
}

/** Classical social keys plus an ML-DSA-65 pair for dual envelopes (opt-in). */
export function generateDualSocialIdentityKeys() {
  requireMlDsaSupport();
  const classical = generateSocialIdentityKeys();
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
  return Object.freeze({
    ...classical,
    mlDsaPublicKeyPem: publicKey.export({ type: KEY_DER_TYPE, format: 'pem' }).toString(),
    mlDsaPrivateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    mlDsaKeyId: keyIdOf(publicKey),
  });
}

/** Encrypts a message for one recipient and signs its complete routing envelope. */
export function encryptSocialMessage({
  senderId, recipientId, plaintext, senderSigningPrivateKeyPem,
  senderSigningPublicKeyPem, recipientEncryptionPublicKeyPem, recipientMlKemPublicKeyPem,
  senderMlDsaPrivateKeyPem, senderMlDsaPublicKeyPem,
  padToBucket = false, id = randomBytes(16).toString('hex'),
  createdAt = Date.now(),
}) {
  const hybrid = recipientMlKemPublicKeyPem !== undefined;
  if (hybrid) requireHybridKemSupport();
  const dual = senderMlDsaPrivateKeyPem !== undefined ||
    senderMlDsaPublicKeyPem !== undefined;
  if (dual && (senderMlDsaPrivateKeyPem === undefined ||
      senderMlDsaPublicKeyPem === undefined)) {
    throw new TypeError('Dual signature requires both sender ML-DSA keys');
  }
  if (dual) requireMlDsaSupport();
  if (typeof padToBucket !== 'boolean') throw new TypeError('padToBucket must be a boolean');
  requiredString(senderId, 'senderId');
  requiredString(recipientId, 'recipientId');
  requiredString(id, 'id', 128);
  if (senderId === recipientId) throw new TypeError('senderId and recipientId must differ');
  if (typeof plaintext !== 'string' || Buffer.byteLength(plaintext, 'utf8') > MAX_MESSAGE_BYTES) {
    throw new TypeError(`plaintext must be a string of at most ${MAX_MESSAGE_BYTES} UTF-8 bytes`);
  }
  if (!Number.isSafeInteger(createdAt) || createdAt < 0) throw new TypeError('createdAt must be a non-negative safe integer');
  // Refuse to mint an envelope strict verification would reject.
  const signingPublicKey = publicKeyOfType(senderSigningPublicKeyPem, 'ed25519');
  const signingPrivateKey = createPrivateKey(senderSigningPrivateKeyPem);
  if (!signingPublicKey || signingPrivateKey.asymmetricKeyType !== 'ed25519' ||
      !createPublicKey(signingPrivateKey).export({ type: KEY_DER_TYPE, format: 'der' })
        .equals(signingPublicKey.export({ type: KEY_DER_TYPE, format: 'der' }))) {
    throw new TypeError('Sender signing key pair must be a matching Ed25519 pair');
  }
  let senderMlDsaKeyId = null;
  if (dual) {
    const mlDsaPublicKey = publicKeyOfType(senderMlDsaPublicKeyPem, 'ml-dsa-65',
      MAX_MLDSA_KEY_PEM_CHARS);
    let mlDsaPrivateKey;
    try { mlDsaPrivateKey = createPrivateKey(senderMlDsaPrivateKeyPem); }
    catch { throw new TypeError('Sender ML-DSA key pair must be a matching ML-DSA-65 pair'); }
    if (!mlDsaPublicKey || mlDsaPrivateKey.asymmetricKeyType !== 'ml-dsa-65' ||
        !spkiDer(createPublicKey(mlDsaPrivateKey)).equals(spkiDer(mlDsaPublicKey))) {
      throw new TypeError('Sender ML-DSA key pair must be a matching ML-DSA-65 pair');
    }
    senderMlDsaKeyId = keyIdOf(mlDsaPublicKey);
  }
  const recipientPublicKey = publicKeyOfType(recipientEncryptionPublicKeyPem, 'x25519');
  if (!recipientPublicKey) {
    throw new TypeError('Recipient encryption key must use X25519');
  }
  const recipientMlKemPublicKey = hybrid
    ? publicKeyOfType(recipientMlKemPublicKeyPem, 'ml-kem-768', 8192) : null;
  if (hybrid && !recipientMlKemPublicKey) {
    throw new TypeError('Recipient ML-KEM key must use ML-KEM-768');
  }
  const ephemeral = generateKeyPairSync('x25519');
  const ephemeralPrivatePem = ephemeral.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const ephemeralPublicKeyPem = ephemeral.publicKey.export({ type: KEY_DER_TYPE, format: 'pem' });
  const salt = randomBytes(hybrid ? 32 : 16).toString('hex');
  let key; let mlKemSharedSecret; let kemCiphertext = null; let recipientMlKemKeyId = null;
  if (hybrid) {
    let encapsulated;
    try { encapsulated = encapsulate(recipientMlKemPublicKey); }
    catch { throw new Error('Invalid ML-KEM-768 recipient public key'); }
    mlKemSharedSecret = encapsulated.sharedKey;
    kemCiphertext = encapsulated.ciphertext;
    if (kemCiphertext.length !== KEM_CIPHERTEXT_BYTES || mlKemSharedSecret.length !== 32) {
      mlKemSharedSecret.fill(0);
      throw new Error('Invalid ML-KEM-768 encapsulation');
    }
    recipientMlKemKeyId = keyIdOf(recipientMlKemPublicKey);
    const xShared = x25519Shared(ephemeral.privateKey, recipientPublicKey);
    try {
      key = deriveHybridKey({ x25519SharedSecret: xShared, mlKemSharedSecret, saltHex: salt,
        transcriptHash: hybridTranscriptHash({ senderSigningPublicKey: signingPublicKey,
          recipientPublicKey, recipientMlKemPublicKey, ephemeralPublicKey: ephemeral.publicKey,
          kemCiphertext, id, senderId, recipientId }) });
    } finally { xShared.fill(0); mlKemSharedSecret.fill(0); }
  } else {
    key = deriveKey(ephemeralPrivatePem, recipientEncryptionPublicKeyPem, salt);
  }
  const nonce = randomBytes(12);
  try {
    const cipher = createCipheriv('aes-256-gcm', key, nonce);
    cipher.setAAD(Buffer.from(hybrid
      ? `${HYBRID_VERSION}:${id}:${senderId}:${recipientId}:${recipientMlKemKeyId}`
      : `${VERSION}:${id}:${senderId}:${recipientId}`));
    let framed = null;
    if (padToBucket) {
      const body = Buffer.from(plaintext, 'utf8');
      const bucket = PADDING_BUCKETS.find(size => body.length + 4 <= size);
      framed = Buffer.concat([Buffer.alloc(4), body, randomBytes(bucket - 4 - body.length)]);
      framed.writeUInt32BE(body.length, 0);
      body.fill(0);
    }
    const ciphertext = Buffer.concat([cipher.update(framed ?? plaintext, framed ? undefined : 'utf8'), cipher.final()]);
    framed?.fill(0);
    const envelope = {
      version: hybrid ? HYBRID_VERSION : VERSION, id, senderId, recipientId, createdAt, salt,
      senderSigningPublicKeyPem,
      ephemeralPublicKeyPem,
      nonce: nonce.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      ...(hybrid ? { recipientMlKemKeyId, kemCiphertext: kemCiphertext.toString('base64') } : {}),
      ...(padToBucket ? { padding: PADDING_ID } : {}),
      ...(dual ? { senderMlDsaPublicKeyPem, senderMlDsaKeyId } : {}),
    };
    envelope.signature = signPayload(envelope, senderSigningPrivateKeyPem);
    if (dual) {
      envelope.mlDsaSignature = sign(null,
        Buffer.from(canonical(unsignedEnvelope(envelope))),
        createPrivateKey(senderMlDsaPrivateKeyPem)).toString('base64');
    }
    return Object.freeze(envelope);
  } finally {
    key.fill(0);
  }
}

/** Verifies the signature and envelope dimensions without decrypting message content. */
export function verifySocialEnvelopeSignature(envelope, { trustedSenderSigningPublicKeyPem,
    allowDualSignature, requireDualSignature, trustedSenderMlDsaKeyId } = {}) {
  try {
    if (!validEnvelopeShape(envelope)) return false;
    const dual = dualGate(envelope,
      { allowDualSignature, requireDualSignature, trustedSenderMlDsaKeyId });
    if (trustedSenderSigningPublicKeyPem && trustedSenderSigningPublicKeyPem !== envelope.senderSigningPublicKeyPem) return false;
    if (!verifyPayload(unsignedEnvelope(envelope), envelope.signature,
        envelope.senderSigningPublicKeyPem)) return false;
    return !dual || verifyDualSignature(envelope);
  } catch { return false; }
}

/** Creates a recipient-signed acknowledgement for a bounded set of queue items. */
export function createSocialMessageAcknowledgement({ recipientId, queueIds, recipientSigningPrivateKeyPem, recipientMlDsaPrivateKeyPem, recipientMlDsaPublicKeyPem, createdAt = Date.now() }) {
  requiredString(recipientId, 'recipientId');
  if (!exactArray(queueIds) || queueIds.length < 1 || queueIds.length > 500 || queueIds.some(id => typeof id !== 'string' || !/^[a-f0-9]{32}$/.test(id))) {
    throw new TypeError('queueIds must contain 1 to 500 valid queue identifiers');
  }
  if (!Number.isSafeInteger(createdAt) || createdAt < 0) throw new TypeError('createdAt must be a non-negative safe integer');
  const uniqueQueueIds = [...new Set(queueIds)].sort();
  const dual = recipientMlDsaPrivateKeyPem !== undefined ||
    recipientMlDsaPublicKeyPem !== undefined;
  if (!dual) {
    const payload = { version: VERSION, recipientId, queueIds: uniqueQueueIds, createdAt };
    return Object.freeze({ ...payload, signature: signPayload(payload, recipientSigningPrivateKeyPem) });
  }
  if (recipientMlDsaPrivateKeyPem === undefined ||
      recipientMlDsaPublicKeyPem === undefined) {
    throw new TypeError('recipient ML-DSA private and public keys must both be supplied');
  }
  requireMlDsaSupport();
  const mlDsaPublicKey = publicKeyOfType(recipientMlDsaPublicKeyPem, 'ml-dsa-65',
    MAX_MLDSA_KEY_PEM_CHARS);
  let mlDsaPrivateKey;
  try { mlDsaPrivateKey = createPrivateKey(recipientMlDsaPrivateKeyPem); }
  catch { throw new TypeError('recipientMlDsaPrivateKeyPem is invalid'); }
  if (!mlDsaPublicKey || mlDsaPrivateKey.asymmetricKeyType !== 'ml-dsa-65' ||
      !spkiDer(createPublicKey(mlDsaPrivateKey)).equals(spkiDer(mlDsaPublicKey))) {
    throw new TypeError('recipient ML-DSA keys must be a matching ML-DSA-65 pair');
  }
  const payload = { version: VERSION, protocol: ACK_DUAL_PROTOCOL, recipientId,
    queueIds: uniqueQueueIds, createdAt,
    recipientMlDsaPublicKeyPem, recipientMlDsaKeyId: keyIdOf(mlDsaPublicKey) };
  const bytes = Buffer.from(canonical(payload));
  return Object.freeze({ ...payload,
    signature: signPayload(payload, recipientSigningPrivateKeyPem),
    mlDsaSignature: sign(null, bytes, mlDsaPrivateKey).toString('base64') });
}

/** Verifies a recipient acknowledgement against a previously trusted profile key. */
export function verifySocialMessageAcknowledgement(ack, { trustedRecipientSigningPublicKeyPem, now = Date.now(), maxAgeMs = 5 * 60 * 1000, allowDualSignature = false, requireDualSignature = false, trustedRecipientMlDsaKeyId } = {}) {
  try {
    if (typeof allowDualSignature !== 'boolean' ||
        typeof requireDualSignature !== 'boolean') return false;
    if (trustedRecipientMlDsaKeyId !== undefined &&
        !/^[a-f0-9]{64}$/.test(trustedRecipientMlDsaKeyId ?? '')) return false;
    const dual = !!ack && typeof ack === 'object' && Object.hasOwn(ack, 'mlDsaSignature');
    // Gated migration, mirroring the envelope: dual only with allow
    // (require implies allow); ML-DSA trust options on a non-dual ack
    // are rejected, never ignored.
    if (dual && !allowDualSignature && !requireDualSignature) return false;
    if (!dual && requireDualSignature) return false;
    if (!dual && trustedRecipientMlDsaKeyId !== undefined) return false;
    if (!exactFields(ack, dual ? ACK_DUAL_FIELDS : ACK_FIELDS) || ack.version !== VERSION) return false;
    if (!publicKeyOfType(trustedRecipientSigningPublicKeyPem, 'ed25519')) return false;
    requiredString(ack.recipientId, 'ack.recipientId');
    requiredString(ack.signature, 'ack.signature', MAX_SIGNATURE_CHARS);
    if (!exactArray(ack.queueIds) || ack.queueIds.length < 1 || ack.queueIds.length > 500 || ack.queueIds.some(id => typeof id !== 'string' || !/^[a-f0-9]{32}$/.test(id))) return false;
    if (new Set(ack.queueIds).size !== ack.queueIds.length || [...ack.queueIds].sort().some((id, i) => id !== ack.queueIds[i])) return false;
    if (!Number.isSafeInteger(ack.createdAt) || ack.createdAt > now + 30_000 || now - ack.createdAt > maxAgeMs) return false;
    const { signature, mlDsaSignature, ...payload } = ack;
    if (!verifyPayload(payload, signature, trustedRecipientSigningPublicKeyPem)) return false;
    if (!dual) return true;
    if (ack.protocol !== ACK_DUAL_PROTOCOL) return false;
    if (trustedRecipientMlDsaKeyId !== undefined &&
        ack.recipientMlDsaKeyId !== trustedRecipientMlDsaKeyId) return false;
    const mlDsaPublicKey = publicKeyOfType(ack.recipientMlDsaPublicKeyPem, 'ml-dsa-65',
      MAX_MLDSA_KEY_PEM_CHARS);
    const decoded = typeof mlDsaSignature === 'string' &&
      mlDsaSignature.length <= MAX_MLDSA_SIGNATURE_CHARS
      ? decodeCanonicalBase64(mlDsaSignature, { exactLength: MLDSA_SIGNATURE_BYTES }) : null;
    return !!mlDsaPublicKey && !!decoded &&
      /^[a-f0-9]{64}$/.test(ack.recipientMlDsaKeyId ?? '') &&
      keyIdOf(mlDsaPublicKey) === ack.recipientMlDsaKeyId &&
      verify(null, Buffer.from(canonical(payload)), mlDsaPublicKey, decoded);
  } catch { return false; }
}

/** Verifies sender signature and decrypts only for the intended recipient. */
export function decryptSocialMessage({
  envelope, recipientId, recipientEncryptionPrivateKeyPem, recipientMlKemPrivateKeyPem,
  trustedSenderSigningPublicKeyPem, requireHybrid = false, requirePadded = false,
  allowDualSignature, requireDualSignature, trustedSenderMlDsaKeyId,
}) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) throw new TypeError('envelope must be an object');
  if (envelope.version !== VERSION && envelope.version !== HYBRID_VERSION) {
    throw new Error('Unsupported Zion social message version');
  }
  const hybrid = envelope.version === HYBRID_VERSION;
  if (typeof requireHybrid !== 'boolean') throw new TypeError('requireHybrid must be a boolean');
  // Downgrade / protocol-option mismatch: fail closed, never ignore a
  // supplied ML-KEM key and never open classical when hybrid is required.
  if (requireHybrid && !hybrid) throw new Error('Hybrid social message required');
  if (hybrid && recipientMlKemPrivateKeyPem === undefined) {
    throw new Error('Hybrid social message requires the recipient ML-KEM-768 private key');
  }
  if (!hybrid && recipientMlKemPrivateKeyPem !== undefined) {
    throw new Error('ML-KEM-768 private key supplied for a classical social message');
  }
  if (hybrid) requireHybridKemSupport();
  if (typeof requirePadded !== 'boolean') throw new TypeError('requirePadded must be a boolean');
  if (requirePadded && envelope.padding === undefined) throw new Error('Padded social message required');
  const dual = dualGate(envelope,
    { allowDualSignature, requireDualSignature, trustedSenderMlDsaKeyId });
  if (!validEnvelopeShape(envelope)) throw new Error('Invalid Zion social message envelope');
  if (envelope.recipientId !== recipientId) throw new Error('Message is addressed to a different recipient');
  if (trustedSenderSigningPublicKeyPem && trustedSenderSigningPublicKeyPem !== envelope.senderSigningPublicKeyPem) {
    throw new Error('Sender signing key does not match the trusted profile key');
  }
  if (!verifyPayload(unsignedEnvelope(envelope), envelope.signature, envelope.senderSigningPublicKeyPem)) {
    throw new Error('Invalid sender signature');
  }
  if (dual && !verifyDualSignature(envelope)) {
    throw new Error('Invalid sender ML-DSA signature');
  }
  let key;
  if (hybrid) {
    const recipientPrivateKey = createPrivateKey(recipientEncryptionPrivateKeyPem);
    if (recipientPrivateKey.asymmetricKeyType !== 'x25519') {
      throw new TypeError('Encryption keys must use X25519');
    }
    let mlKemPrivateKey;
    try { mlKemPrivateKey = createPrivateKey(recipientMlKemPrivateKeyPem); }
    catch { throw new TypeError('Invalid ML-KEM-768 private key'); }
    if (mlKemPrivateKey.asymmetricKeyType !== 'ml-kem-768') {
      throw new TypeError('Recipient ML-KEM private key must use ML-KEM-768');
    }
    const recipientMlKemPublicKey = createPublicKey(mlKemPrivateKey);
    if (keyIdOf(recipientMlKemPublicKey) !== envelope.recipientMlKemKeyId) {
      throw new Error('Hybrid social message targets another ML-KEM recipient');
    }
    const kemCiphertext = Buffer.from(envelope.kemCiphertext, 'base64');
    let mlKemSharedSecret;
    try { mlKemSharedSecret = decapsulate(mlKemPrivateKey, kemCiphertext); }
    catch { throw new Error('Invalid hybrid social message KEM ciphertext'); }
    const ephemeralPublicKey = publicKeyOfType(envelope.ephemeralPublicKeyPem, 'x25519');
    const xShared = x25519Shared(recipientPrivateKey, ephemeralPublicKey);
    try {
      key = deriveHybridKey({ x25519SharedSecret: xShared, mlKemSharedSecret, saltHex: envelope.salt,
        transcriptHash: hybridTranscriptHash({
          senderSigningPublicKey: publicKeyOfType(envelope.senderSigningPublicKeyPem, 'ed25519'),
          recipientPublicKey: createPublicKey(recipientPrivateKey), recipientMlKemPublicKey,
          ephemeralPublicKey, kemCiphertext, id: envelope.id,
          senderId: envelope.senderId, recipientId: envelope.recipientId }) });
    } finally { xShared.fill(0); mlKemSharedSecret.fill(0); kemCiphertext.fill(0); }
  } else {
    key = deriveKey(recipientEncryptionPrivateKeyPem, envelope.ephemeralPublicKeyPem, envelope.salt);
  }
  try {
    const nonce = Buffer.from(envelope.nonce, 'base64');
    const tag = Buffer.from(envelope.tag, 'base64');
    const ciphertext = Buffer.from(envelope.ciphertext, 'base64');
    if (nonce.length !== 12 || tag.length !== 16 ||
        ciphertext.length > (envelope.padding ? PADDING_BUCKETS.at(-1) : MAX_MESSAGE_BYTES)) {
      throw new Error('Invalid encrypted message dimensions');
    }
    const decipher = createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(Buffer.from(hybrid
      ? `${HYBRID_VERSION}:${envelope.id}:${envelope.senderId}:${envelope.recipientId}:${envelope.recipientMlKemKeyId}`
      : `${VERSION}:${envelope.id}:${envelope.senderId}:${envelope.recipientId}`));
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    try {
      if (!envelope.padding) return plain.toString('utf8');
      // Strict frame: exact bucket (shape-checked), length prefix in range.
      if (!PADDING_BUCKETS.includes(plain.length) || plain.length < 4) {
        throw new Error('Invalid padded message frame');
      }
      const bodyLength = plain.readUInt32BE(0);
      if (bodyLength > plain.length - 4 || bodyLength > MAX_MESSAGE_BYTES) {
        throw new Error('Invalid padded message frame');
      }
      return plain.subarray(4, 4 + bodyLength).toString('utf8');
    } finally { plain.fill(0); }
  } catch (error) {
    if (error.message.includes('Invalid encrypted message dimensions')) throw error;
    throw new Error('Message authentication or decryption failed');
  } finally {
    key.fill(0);
  }
}

/**
 * Bounded replay filter with a serialisable snapshot, so a caller that owns
 * process lifecycle can persist replay state across a restart inside the
 * TTL window instead of silently reopening it
 * (docs/SOCIAL_MESSAGING_PROTOCOL.md next step 4, partial: the guard itself
 * does no I/O, and transactional persistence remains the caller's job).
 * Entries carry only sender/message IDs and seen-at times, never payloads.
 */
export class SocialMessageReplayGuard {
  #seen = new Map(); // JSON [senderId, id] -> seenAt; unambiguous even when IDs contain ':'
  constructor(options = {}) {
    const known = ['maxEntries', 'ttlMs', 'now'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) throw new TypeError('Unknown social replay guard option');
    const { maxEntries = 10_000, ttlMs = 7 * 24 * 60 * 60 * 1000, now = () => Date.now() } = options;
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) throw new TypeError('maxEntries must be a positive safe integer');
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1) throw new TypeError('ttlMs must be a positive safe integer');
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
    this.now = now;
  }
  #prune(now) {
    for (const [key, timestamp] of this.#seen) if (now - timestamp >= this.ttlMs) this.#seen.delete(key);
  }
  accept(envelope) {
    requiredString(envelope?.id, 'envelope.id', 128);
    requiredString(envelope?.senderId, 'envelope.senderId');
    const now = this.now();
    this.#prune(now);
    const key = JSON.stringify([envelope.senderId, envelope.id]);
    if (this.#seen.has(key)) return false;
    this.#seen.set(key, now);
    while (this.#seen.size > this.maxEntries) this.#seen.delete(this.#seen.keys().next().value);
    return true;
  }
  /** Snapshot of unexpired entries as [senderId, id, seenAt] tuples. */
  snapshot(now = this.now()) {
    if (!Number.isSafeInteger(now) || now < 0) throw new RangeError('Invalid replay snapshot clock');
    this.#prune(now);
    const entries = [...this.#seen.entries()].map(([key, seenAt]) => {
      const [senderId, id] = JSON.parse(key);
      return Object.freeze([senderId, id, seenAt]);
    });
    return Object.freeze({ version: 1, entries: Object.freeze(entries) });
  }
  /**
   * Restores a snapshot into an empty guard at startup. Fails closed on any
   * malformed, duplicate, over-capacity or future-dated entry: a tampered
   * state file must not pin the cache or extend replay windows.
   * Already-expired entries are dropped. Returns the restored count.
   */
  restore(state, now = this.now()) {
    if (this.#seen.size > 0) throw new Error('Replay guard restore requires an empty guard');
    if (!Number.isSafeInteger(now) || now < 0 || !exactFields(state, ['version', 'entries']) ||
        state.version !== 1 || !Array.isArray(state.entries) || state.entries.length > this.maxEntries) {
      throw new TypeError('Invalid replay guard snapshot');
    }
    const restored = new Map();
    for (const entry of state.entries) {
      if (!Array.isArray(entry) || entry.length !== 3 ||
          typeof entry[0] !== 'string' || entry[0].length === 0 || entry[0].length > MAX_ID_LENGTH ||
          typeof entry[1] !== 'string' || entry[1].length === 0 || entry[1].length > 128 ||
          !Number.isSafeInteger(entry[2]) || entry[2] < 0 || entry[2] > now) {
        throw new TypeError('Invalid replay guard snapshot entry');
      }
      const key = JSON.stringify([entry[0], entry[1]]);
      if (restored.has(key)) throw new TypeError('Invalid replay guard snapshot entry');
      if (now - entry[2] < this.ttlMs) restored.set(key, entry[2]);
    }
    for (const [key, seenAt] of restored) this.#seen.set(key, seenAt);
    return restored.size;
  }
  get size() { return this.#seen.size; }
}
