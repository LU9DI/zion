import {
  createCipheriv, createDecipheriv, createPrivateKey, createPublicKey,
  sign, verify, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes,
} from 'node:crypto';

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
const ACK_FIELDS = ['version', 'recipientId', 'queueIds', 'createdAt', 'signature'];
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
function publicKeyOfType(pem, type) {
  if (typeof pem !== 'string' || pem.length > MAX_KEY_PEM_CHARS) return null;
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
  const { signature: _signature, ...unsigned } = envelope;
  return unsigned;
}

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
  if (!exactFields(envelope, ENVELOPE_FIELDS) || envelope.version !== VERSION) return false;
  try {
    requiredString(envelope.id, 'envelope.id');
    requiredString(envelope.senderId, 'envelope.senderId');
    requiredString(envelope.recipientId, 'envelope.recipientId');
  } catch { return false; }
  if (envelope.senderId === envelope.recipientId) return false;
  if (!Number.isSafeInteger(envelope.createdAt) || envelope.createdAt < 0) return false;
  if (typeof envelope.salt !== 'string' || !/^[a-f0-9]{32}$/.test(envelope.salt)) return false;
  if (!publicKeyOfType(envelope.senderSigningPublicKeyPem, 'ed25519')) return false;
  if (!publicKeyOfType(envelope.ephemeralPublicKeyPem, 'x25519')) return false;
  if (!decodeCanonicalBase64(envelope.nonce, { exactLength: 12 })) return false;
  if (!decodeCanonicalBase64(envelope.tag, { exactLength: 16 })) return false;
  if (!decodeCanonicalBase64(envelope.ciphertext, { maxLength: MAX_MESSAGE_BYTES })) return false;
  return typeof envelope.signature === 'string' && envelope.signature.length <= MAX_SIGNATURE_CHARS &&
    !!decodeCanonicalBase64(envelope.signature, { exactLength: 64 });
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

/** Encrypts a message for one recipient and signs its complete routing envelope. */
export function encryptSocialMessage({
  senderId, recipientId, plaintext, senderSigningPrivateKeyPem,
  senderSigningPublicKeyPem, recipientEncryptionPublicKeyPem, id = randomBytes(16).toString('hex'),
  createdAt = Date.now(),
}) {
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
  if (!publicKeyOfType(recipientEncryptionPublicKeyPem, 'x25519')) {
    throw new TypeError('Recipient encryption key must use X25519');
  }
  const ephemeral = generateKeyPairSync('x25519');
  const ephemeralPrivatePem = ephemeral.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const ephemeralPublicKeyPem = ephemeral.publicKey.export({ type: KEY_DER_TYPE, format: 'pem' });
  const salt = randomBytes(16).toString('hex');
  const key = deriveKey(ephemeralPrivatePem, recipientEncryptionPublicKeyPem, salt);
  const nonce = randomBytes(12);
  try {
    const cipher = createCipheriv('aes-256-gcm', key, nonce);
    cipher.setAAD(Buffer.from(`${VERSION}:${id}:${senderId}:${recipientId}`));
    const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const envelope = {
      version: VERSION, id, senderId, recipientId, createdAt, salt,
      senderSigningPublicKeyPem,
      ephemeralPublicKeyPem,
      nonce: nonce.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
    };
    envelope.signature = signPayload(envelope, senderSigningPrivateKeyPem);
    return Object.freeze(envelope);
  } finally {
    key.fill(0);
  }
}

/** Verifies the signature and envelope dimensions without decrypting message content. */
export function verifySocialEnvelopeSignature(envelope, { trustedSenderSigningPublicKeyPem } = {}) {
  try {
    if (!validEnvelopeShape(envelope)) return false;
    if (trustedSenderSigningPublicKeyPem && trustedSenderSigningPublicKeyPem !== envelope.senderSigningPublicKeyPem) return false;
    return verifyPayload(unsignedEnvelope(envelope), envelope.signature, envelope.senderSigningPublicKeyPem);
  } catch { return false; }
}

/** Creates a recipient-signed acknowledgement for a bounded set of queue items. */
export function createSocialMessageAcknowledgement({ recipientId, queueIds, recipientSigningPrivateKeyPem, createdAt = Date.now() }) {
  requiredString(recipientId, 'recipientId');
  if (!exactArray(queueIds) || queueIds.length < 1 || queueIds.length > 500 || queueIds.some(id => typeof id !== 'string' || !/^[a-f0-9]{32}$/.test(id))) {
    throw new TypeError('queueIds must contain 1 to 500 valid queue identifiers');
  }
  if (!Number.isSafeInteger(createdAt) || createdAt < 0) throw new TypeError('createdAt must be a non-negative safe integer');
  const uniqueQueueIds = [...new Set(queueIds)].sort();
  const payload = { version: VERSION, recipientId, queueIds: uniqueQueueIds, createdAt };
  return Object.freeze({ ...payload, signature: signPayload(payload, recipientSigningPrivateKeyPem) });
}

/** Verifies a recipient acknowledgement against a previously trusted profile key. */
export function verifySocialMessageAcknowledgement(ack, { trustedRecipientSigningPublicKeyPem, now = Date.now(), maxAgeMs = 5 * 60 * 1000 } = {}) {
  try {
    if (!exactFields(ack, ACK_FIELDS) || ack.version !== VERSION) return false;
    if (!publicKeyOfType(trustedRecipientSigningPublicKeyPem, 'ed25519')) return false;
    requiredString(ack.recipientId, 'ack.recipientId');
    requiredString(ack.signature, 'ack.signature', MAX_SIGNATURE_CHARS);
    if (!exactArray(ack.queueIds) || ack.queueIds.length < 1 || ack.queueIds.length > 500 || ack.queueIds.some(id => typeof id !== 'string' || !/^[a-f0-9]{32}$/.test(id))) return false;
    if (new Set(ack.queueIds).size !== ack.queueIds.length || [...ack.queueIds].sort().some((id, i) => id !== ack.queueIds[i])) return false;
    if (!Number.isSafeInteger(ack.createdAt) || ack.createdAt > now + 30_000 || now - ack.createdAt > maxAgeMs) return false;
    const { signature, ...payload } = ack;
    return verifyPayload(payload, signature, trustedRecipientSigningPublicKeyPem);
  } catch { return false; }
}

/** Verifies sender signature and decrypts only for the intended recipient. */
export function decryptSocialMessage({
  envelope, recipientId, recipientEncryptionPrivateKeyPem,
  trustedSenderSigningPublicKeyPem,
}) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) throw new TypeError('envelope must be an object');
  if (envelope.version !== VERSION) throw new Error('Unsupported Zion social message version');
  if (!validEnvelopeShape(envelope)) throw new Error('Invalid Zion social message envelope');
  if (envelope.recipientId !== recipientId) throw new Error('Message is addressed to a different recipient');
  if (trustedSenderSigningPublicKeyPem && trustedSenderSigningPublicKeyPem !== envelope.senderSigningPublicKeyPem) {
    throw new Error('Sender signing key does not match the trusted profile key');
  }
  if (!verifyPayload(unsignedEnvelope(envelope), envelope.signature, envelope.senderSigningPublicKeyPem)) {
    throw new Error('Invalid sender signature');
  }
  const key = deriveKey(recipientEncryptionPrivateKeyPem, envelope.ephemeralPublicKeyPem, envelope.salt);
  try {
    const nonce = Buffer.from(envelope.nonce, 'base64');
    const tag = Buffer.from(envelope.tag, 'base64');
    const ciphertext = Buffer.from(envelope.ciphertext, 'base64');
    if (nonce.length !== 12 || tag.length !== 16 || ciphertext.length > MAX_MESSAGE_BYTES) throw new Error('Invalid encrypted message dimensions');
    const decipher = createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(Buffer.from(`${VERSION}:${envelope.id}:${envelope.senderId}:${envelope.recipientId}`));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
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
