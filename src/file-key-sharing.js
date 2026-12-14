import {
  createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey,
  diffieHellman, generateKeyPairSync, hkdfSync, randomBytes,
} from 'node:crypto';
import nodeCrypto from 'node:crypto';
// encapsulate/decapsulate do not exist on Node 20: a named import
// would fail module load for every classical user, so read them off
// the default export (undefined there; hybrid opt-in fails closed
// via isHybridKemSupported/requireHybridKemSupport).
const { encapsulate, decapsulate } = nodeCrypto;
import { signPeerMessage, verifyPeerMessage } from './peer-security.js';

const PROTOCOL = 'zion-file-key-envelope-v1';
// Hybrid post-quantum v2 (opt-in, docs/HYBRID_PQ_FILE_KEY_ENVELOPE.md):
// ML-KEM-768 (FIPS 203, via Node/OpenSSL) + ephemeral X25519, combined
// with HKDF-SHA-256 over ss_mlkem || ss_x25519 and a transcript-bound
// info string. Absent the ML-KEM recipient key, creation is exactly v1.
const HYBRID_PROTOCOL = 'zion-file-key-envelope-v2-hybrid-mlkem768-x25519';
const KEM_CIPHERTEXT_BYTES = 1088;
const CID = /^[a-f0-9]{64}$/;
const KEY_BYTES = 32;
const ENVELOPE_FIELDS = ['type', 'protocol', 'cid', 'recipientKeyId', 'ephemeralPublicKeyPem', 'salt', 'nonce', 'ciphertext', 'tag'];
const HYBRID_ENVELOPE_FIELDS = [...ENVELOPE_FIELDS, 'mlKemRecipientKeyId', 'kemCiphertext'];
const MESSAGE_FIELDS = ['version', 'nodeId', 'timestamp', 'nonce', 'payload', 'publicKeyPem', 'signature'];

function exactSubset(value, known, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Reflect.ownKeys(value).some(k => !known.includes(k))) {
    throw new TypeError(`Unknown ${label} option`);
  }
  return value;
}
function sha256(value) { return createHash('sha256').update(value).digest('hex'); }
function publicKeyId(key) { return sha256(key.export({ type: 'spki', format: 'der' })); }
function parsePublicKey(pem) {
  if (typeof pem !== 'string' || pem.length > 8192) throw new TypeError('Invalid X25519 public key');
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== 'x25519') throw new TypeError('Recipient key must use X25519');
  return key;
}
function parsePrivateKey(pem) {
  if (typeof pem !== 'string' || pem.length > 16384) throw new TypeError('Invalid X25519 private key');
  const key = createPrivateKey(pem);
  if (key.asymmetricKeyType !== 'x25519') throw new TypeError('Recipient private key must use X25519');
  return key;
}
function parseMlKemPublicKey(pem) {
  if (typeof pem !== 'string' || pem.length > 8192) throw new TypeError('Invalid ML-KEM-768 public key');
  let key;
  try { key = createPublicKey(pem); } catch { throw new TypeError('Invalid ML-KEM-768 public key'); }
  if (key.asymmetricKeyType !== 'ml-kem-768') throw new TypeError('Recipient ML-KEM key must use ML-KEM-768');
  return key;
}
function parseMlKemPrivateKey(pem) {
  if (typeof pem !== 'string' || pem.length > 16384) throw new TypeError('Invalid ML-KEM-768 private key');
  let key;
  try { key = createPrivateKey(pem); } catch { throw new TypeError('Invalid ML-KEM-768 private key'); }
  if (key.asymmetricKeyType !== 'ml-kem-768') throw new TypeError('Recipient ML-KEM private key must use ML-KEM-768');
  return key;
}
// Feature-detect (cached): older Node/OpenSSL without ML-KEM must fail
// the opt-in hybrid path clearly, never silently fall back to classical.
let hybridSupportCache = null;
export function isHybridKemSupported(probe) {
  if (probe !== undefined) {
    try { return probe() === true; } catch { return false; }
  }
  if (hybridSupportCache === null) {
    try {
      if (typeof encapsulate !== 'function' || typeof decapsulate !== 'function') throw new Error('no KEM API');
      const { publicKey, privateKey } = generateKeyPairSync('ml-kem-768');
      const { sharedKey, ciphertext } = encapsulate(publicKey);
      hybridSupportCache = ciphertext.length === KEM_CIPHERTEXT_BYTES &&
        decapsulate(privateKey, ciphertext).equals(sharedKey);
      sharedKey.fill(0);
    } catch { hybridSupportCache = false; }
  }
  return hybridSupportCache;
}
export function requireHybridKemSupport(probe) {
  if (!isHybridKemSupported(probe)) {
    throw Object.assign(
      new Error('Hybrid ML-KEM-768 envelope requires a Node/OpenSSL runtime with ML-KEM support'),
      { code: 'ZION_HYBRID_KEM_UNSUPPORTED' });
  }
}
function decodeBase64(value, expectedLength, label) {
  if (typeof value !== 'string' || value.length > 8192) throw new Error(`Invalid ${label}`);
  const bytes = Buffer.from(value, 'base64');
  if (bytes.toString('base64') !== value || (expectedLength !== undefined && bytes.length !== expectedLength)) {
    bytes.fill(0);
    throw new Error(`Invalid ${label}`);
  }
  return bytes;
}
// Small-order X25519 public keys make the DH derivation fail in the
// provider (all-zero shared secret); surface that as a clean validation
// error instead of leaking a raw provider error to callers.
function sharedSecretOrThrow(privateKey, publicKey, message) {
  try { return diffieHellman({ privateKey, publicKey }); }
  catch { throw new Error(message); }
}
function aad({ cid, recipientKeyId, senderNodeId }) {
  return Buffer.from(JSON.stringify({ protocol: PROTOCOL, cid, recipientKeyId, senderNodeId }));
}
function hybridAad({ cid, recipientKeyId, mlKemRecipientKeyId, senderNodeId }) {
  return Buffer.from(JSON.stringify({ protocol: HYBRID_PROTOCOL, cid, recipientKeyId, mlKemRecipientKeyId, senderNodeId }));
}
// Length-prefixed transcript binding version, algorithm ids, both
// recipient keys, the ephemeral key, the KEM ciphertext and the
// envelope context into the HKDF info (hybrid combiner hygiene per
// draft-ietf-tls-hybrid-design / SP 800-56C): stripping or swapping
// any component derives a different wrapping key.
function hybridTranscript({ recipientPublicKey, mlKemPublicKey, ephemeralPublicKey,
    kemCiphertext, cid, recipientKeyId, mlKemRecipientKeyId, senderNodeId }) {
  const parts = [HYBRID_PROTOCOL, 'ML-KEM-768', 'X25519', 'HKDF-SHA-256', 'AES-256-GCM',
    recipientPublicKey.export({ type: 'spki', format: 'der' }),
    mlKemPublicKey.export({ type: 'spki', format: 'der' }),
    ephemeralPublicKey.export({ type: 'spki', format: 'der' }),
    kemCiphertext, cid, recipientKeyId, mlKemRecipientKeyId, senderNodeId]
    .map(part => Buffer.isBuffer(part) ? part : Buffer.from(part));
  const framed = parts.flatMap(part => {
    const len = Buffer.alloc(4); len.writeUInt32BE(part.length); return [len, part];
  });
  return createHash('sha256').update(Buffer.concat(framed)).digest();
}
function hybridWrappingKey({ mlKemSharedSecret, x25519SharedSecret, salt, transcriptHash }) {
  const ikm = Buffer.concat([mlKemSharedSecret, x25519SharedSecret]);
  try {
    return Buffer.from(hkdfSync('sha256', ikm, salt,
      Buffer.concat([Buffer.from(HYBRID_PROTOCOL), transcriptHash]), KEY_BYTES));
  } finally { ikm.fill(0); }
}

/** Generate an X25519 key pair for a recipient device. Protect the private key separately. */
export function generateFileKeyRecipientIdentity() {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  return Object.freeze({
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  });
}

/** Generate a hybrid recipient identity: X25519 plus ML-KEM-768 (opt-in v2). */
export function generateHybridFileKeyRecipientIdentity() {
  requireHybridKemSupport();
  const classical = generateFileKeyRecipientIdentity();
  const { publicKey, privateKey } = generateKeyPairSync('ml-kem-768');
  return Object.freeze({
    ...classical,
    mlKemPublicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    mlKemPrivateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  });
}

/**
 * Encrypt a 32-byte file key to one recipient device. The signed envelope binds the recipient,
 * CID, ephemeral key and ciphertext to the sender's Ed25519 node identity.
 */
export function createFileKeyEnvelope(senderIdentity, recipientPublicKeyPem, options = {}) {
  exactSubset(options, ['cid', 'fileKey', 'now', 'recipientMlKemPublicKeyPem'], 'file key envelope creation');
  const { cid, fileKey, now = Date.now(), recipientMlKemPublicKeyPem } = options;
  const hybrid = recipientMlKemPublicKeyPem !== undefined;
  if (hybrid) requireHybridKemSupport();
  if (!senderIdentity?.privateKey || !/^[a-f0-9]{64}$/.test(senderIdentity.nodeId ?? '')) throw new TypeError('Invalid sender identity');
  if (!CID.test(cid ?? '')) throw new TypeError('Invalid content identifier');
  if (!Number.isSafeInteger(now) || now < 0) throw new RangeError('Invalid envelope timestamp');
  const recipientPublicKey = parsePublicKey(recipientPublicKeyPem);
  const recipientKeyId = publicKeyId(recipientPublicKey);
  const mlKemPublicKey = hybrid ? parseMlKemPublicKey(recipientMlKemPublicKeyPem) : null;
  const mlKemRecipientKeyId = hybrid ? publicKeyId(mlKemPublicKey) : null;
  const key = Buffer.isBuffer(fileKey) ? Buffer.from(fileKey) : decodeBase64(fileKey, KEY_BYTES, 'file key');
  if (key.length !== KEY_BYTES) { key.fill(0); throw new TypeError('File key must be exactly 32 bytes'); }

  const { publicKey: ephemeralPublicKey, privateKey: ephemeralPrivateKey } = generateKeyPairSync('x25519');
  const ephemeralPublicKeyPem = ephemeralPublicKey.export({ type: 'spki', format: 'pem' }).toString();
  let sharedSecret;
  let mlKemSharedSecret;
  let wrappingKey;
  try {
    sharedSecret = sharedSecretOrThrow(ephemeralPrivateKey, recipientPublicKey, 'Invalid X25519 recipient public key');
    const salt = randomBytes(32);
    let kemCiphertext = null;
    if (hybrid) {
      let encapsulated;
      try { encapsulated = encapsulate(mlKemPublicKey); }
      catch { throw new Error('Invalid ML-KEM-768 recipient public key'); }
      mlKemSharedSecret = encapsulated.sharedKey;
      kemCiphertext = encapsulated.ciphertext;
      if (kemCiphertext.length !== KEM_CIPHERTEXT_BYTES || mlKemSharedSecret.length !== KEY_BYTES) {
        throw new Error('Invalid ML-KEM-768 encapsulation');
      }
      wrappingKey = hybridWrappingKey({ mlKemSharedSecret, x25519SharedSecret: sharedSecret, salt,
        transcriptHash: hybridTranscript({ recipientPublicKey, mlKemPublicKey, ephemeralPublicKey,
          kemCiphertext, cid, recipientKeyId, mlKemRecipientKeyId, senderNodeId: senderIdentity.nodeId }) });
    } else {
      wrappingKey = Buffer.from(hkdfSync('sha256', sharedSecret, salt, Buffer.from(PROTOCOL), KEY_BYTES));
    }
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', wrappingKey, nonce);
    cipher.setAAD(hybrid
      ? hybridAad({ cid, recipientKeyId, mlKemRecipientKeyId, senderNodeId: senderIdentity.nodeId })
      : aad({ cid, recipientKeyId, senderNodeId: senderIdentity.nodeId }));
    const ciphertext = Buffer.concat([cipher.update(key), cipher.final()]);
    const payload = {
      type: 'FILE_KEY_ENVELOPE',
      protocol: hybrid ? HYBRID_PROTOCOL : PROTOCOL,
      cid,
      recipientKeyId,
      ephemeralPublicKeyPem,
      salt: salt.toString('base64'),
      nonce: nonce.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      ...(hybrid ? { mlKemRecipientKeyId, kemCiphertext: kemCiphertext.toString('base64') } : {}),
    };
    salt.fill(0);
    return signPeerMessage(senderIdentity, payload, { now });
  } finally {
    key.fill(0);
    sharedSecret?.fill(0);
    mlKemSharedSecret?.fill(0);
    wrappingKey?.fill(0);
  }
}

/**
 * Verify and decrypt a historical key envelope. Pass expectedSenderNodeId from an independently
 * trusted directory when sender authorization matters; signature validity alone is not trust.
 * The caller owns the returned 32-byte key and should zero it when finished.
 */
export function openFileKeyEnvelope(message, recipientPrivateKeyPem, options = {}) {
  exactSubset(options, ['expectedCid', 'expectedSenderNodeId', 'recipientMlKemPrivateKeyPem', 'requireHybrid'], 'file key envelope opening');
  const { expectedCid, expectedSenderNodeId, recipientMlKemPrivateKeyPem, requireHybrid = false } = options;
  if (typeof requireHybrid !== 'boolean') throw new TypeError('requireHybrid must be a boolean');
  if (!message || typeof message !== 'object' || Array.isArray(message) ||
      Reflect.ownKeys(message).length !== MESSAGE_FIELDS.length || Reflect.ownKeys(message).some(k => !MESSAGE_FIELDS.includes(k))) {
    throw new Error('Invalid signed key envelope');
  }
  if (!Number.isSafeInteger(message.timestamp) || message.timestamp < 0) throw new Error('Invalid key envelope timestamp');
  const checked = verifyPeerMessage(message, { now: message.timestamp, maxClockSkewMs: 0 });
  if (!checked.ok) throw new Error(`Invalid key envelope signature: ${checked.reason}`);
  if (expectedSenderNodeId !== undefined && checked.nodeId !== expectedSenderNodeId) throw new Error('Unexpected key envelope sender');
  const payload = checked.payload;
  const hybrid = payload?.protocol === HYBRID_PROTOCOL;
  const fields = hybrid ? HYBRID_ENVELOPE_FIELDS : ENVELOPE_FIELDS;
  if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
      Reflect.ownKeys(payload).length !== fields.length || Reflect.ownKeys(payload).some(k => !fields.includes(k)) ||
      payload.type !== 'FILE_KEY_ENVELOPE' || (payload.protocol !== PROTOCOL && !hybrid) ||
      !CID.test(payload.cid ?? '') || !/^[a-f0-9]{64}$/.test(payload.recipientKeyId ?? '') ||
      (hybrid && !/^[a-f0-9]{64}$/.test(payload.mlKemRecipientKeyId ?? '')) ||
      typeof payload.ephemeralPublicKeyPem !== 'string' || payload.ephemeralPublicKeyPem.length > 8192) {
    throw new Error('Invalid key envelope payload');
  }
  // Downgrade / protocol-option mismatch: fail closed, never ignore a
  // supplied ML-KEM key and never open classical when hybrid is required.
  if (requireHybrid && !hybrid) throw new Error('Hybrid key envelope required');
  if (hybrid && recipientMlKemPrivateKeyPem === undefined) {
    throw new Error('Hybrid key envelope requires the recipient ML-KEM-768 private key');
  }
  if (!hybrid && recipientMlKemPrivateKeyPem !== undefined) {
    throw new Error('ML-KEM-768 private key supplied for a classical key envelope');
  }
  if (hybrid) requireHybridKemSupport();
  if (expectedCid !== undefined && payload.cid !== expectedCid) throw new Error('Key envelope content identifier mismatch');

  const recipientPrivateKey = parsePrivateKey(recipientPrivateKeyPem);
  const recipientPublicKey = createPublicKey(recipientPrivateKey);
  if (publicKeyId(recipientPublicKey) !== payload.recipientKeyId) throw new Error('Key envelope targets another recipient');
  const ephemeralPublicKey = parsePublicKey(payload.ephemeralPublicKeyPem);
  const mlKemPrivateKey = hybrid ? parseMlKemPrivateKey(recipientMlKemPrivateKeyPem) : null;
  const mlKemPublicKey = hybrid ? createPublicKey(mlKemPrivateKey) : null;
  if (hybrid && publicKeyId(mlKemPublicKey) !== payload.mlKemRecipientKeyId) {
    throw new Error('Key envelope targets another ML-KEM recipient');
  }
  const kemCiphertext = hybrid
    ? decodeBase64(payload.kemCiphertext, KEM_CIPHERTEXT_BYTES, 'key envelope KEM ciphertext') : null;
  const salt = decodeBase64(payload.salt, 32, 'key envelope salt');
  const nonce = decodeBase64(payload.nonce, 12, 'key envelope nonce');
  const ciphertext = decodeBase64(payload.ciphertext, KEY_BYTES, 'wrapped file key');
  const tag = decodeBase64(payload.tag, 16, 'key envelope tag');
  let sharedSecret;
  let mlKemSharedSecret;
  let wrappingKey;
  try {
    sharedSecret = sharedSecretOrThrow(recipientPrivateKey, ephemeralPublicKey, 'Invalid key envelope ephemeral key');
    if (hybrid) {
      try { mlKemSharedSecret = decapsulate(mlKemPrivateKey, kemCiphertext); }
      catch { throw new Error('Invalid key envelope KEM ciphertext'); }
      if (mlKemSharedSecret.length !== KEY_BYTES) throw new Error('Invalid key envelope KEM ciphertext');
      wrappingKey = hybridWrappingKey({ mlKemSharedSecret, x25519SharedSecret: sharedSecret, salt,
        transcriptHash: hybridTranscript({ recipientPublicKey, mlKemPublicKey, ephemeralPublicKey,
          kemCiphertext, cid: payload.cid, recipientKeyId: payload.recipientKeyId,
          mlKemRecipientKeyId: payload.mlKemRecipientKeyId, senderNodeId: checked.nodeId }) });
    } else {
      wrappingKey = Buffer.from(hkdfSync('sha256', sharedSecret, salt, Buffer.from(PROTOCOL), KEY_BYTES));
    }
    const decipher = createDecipheriv('aes-256-gcm', wrappingKey, nonce);
    decipher.setAAD(hybrid
      ? hybridAad({ cid: payload.cid, recipientKeyId: payload.recipientKeyId,
          mlKemRecipientKeyId: payload.mlKemRecipientKeyId, senderNodeId: checked.nodeId })
      : aad({ cid: payload.cid, recipientKeyId: payload.recipientKeyId, senderNodeId: checked.nodeId }));
    decipher.setAuthTag(tag);
    const fileKey = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    if (fileKey.length !== KEY_BYTES) { fileKey.fill(0); throw new Error('Invalid unwrapped file key length'); }
    return Object.freeze({ cid: payload.cid, senderNodeId: checked.nodeId, recipientKeyId: payload.recipientKeyId,
      ...(hybrid ? { mlKemRecipientKeyId: payload.mlKemRecipientKeyId } : {}), hybrid, fileKey });
  } finally {
    salt.fill(0); nonce.fill(0); ciphertext.fill(0); tag.fill(0); kemCiphertext?.fill(0);
    sharedSecret?.fill(0); mlKemSharedSecret?.fill(0); wrappingKey?.fill(0);
  }
}
