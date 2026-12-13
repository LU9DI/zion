import { createHash, sign, verify, createPublicKey } from 'node:crypto';

const MAX_CHUNKS = 100_000;
const MAX_TOTAL_BYTES = Number.MAX_SAFE_INTEGER;
// Same bounds as the peer envelope verifier (src/peer-security.js): an
// Ed25519 SPKI PEM is ~113 chars and a signature is 64 bytes (88 base64
// chars). Bounding before parsing keeps hostile manifests from turning key
// parsing or base64 decoding into unbounded work.
const MAX_PUBLIC_KEY_PEM_CHARS = 512;
const MAX_SIGNATURE_CHARS = 128;
const HEX64 = /^[a-f0-9]{64}$/;
const MANIFEST_FIELDS = ['version', 'ownerNodeId', 'publicKeyPem', 'createdAt', 'fileId', 'totalBytes', 'chunks', 'signature'];
const CHUNK_FIELDS = ['id', 'bytes'];
const canonical = value => {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) throw new TypeError('Manifest numbers must be safe non-negative integers');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object' && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  throw new TypeError('Unsupported manifest value');
};
// Closed v1 schema (docs/WHITEPAPER.md section 12: limit extensions),
// mirroring the MANIFEST operation validator: exact field sets, plain
// objects only. Unknown fields are rejected even when the owner signed
// them, so two implementations cannot disagree about what was authorised.
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const nodeIdFor = publicKey => createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
// Canonical base64 only: Buffer.from(..., 'base64') silently ignores
// whitespace and junk and tolerates missing padding, which would make the
// same signature verify under many different wire encodings.
function decodeSignature(signature) {
  if (typeof signature !== 'string' || signature.length === 0 || signature.length > MAX_SIGNATURE_CHARS) return null;
  const decoded = Buffer.from(signature, 'base64');
  return decoded.length === 64 && decoded.toString('base64') === signature ? decoded : null;
}

/** Creates a signed, immutable description of encrypted chunks. It never includes file plaintext or encryption keys. */
export function createSignedManifest(identity, chunks, { createdAt = Date.now(), fileId } = {}) {
  if (!identity?.privateKey || typeof identity.publicKeyPem !== 'string' || identity.publicKeyPem.length > MAX_PUBLIC_KEY_PEM_CHARS) throw new TypeError('A valid node identity is required');
  // Refuse to mint a manifest verifySignedManifest would reject: the key
  // must be Ed25519, the PEM must be that key's public half, and nodeId
  // must be derived from it.
  let publicKey;
  try { publicKey = createPublicKey(identity.publicKeyPem); } catch { throw new TypeError('A valid node identity is required'); }
  if (publicKey.asymmetricKeyType !== 'ed25519' || identity.privateKey.asymmetricKeyType !== 'ed25519' ||
    !createPublicKey(identity.privateKey).export({ type: 'spki', format: 'der' }).equals(publicKey.export({ type: 'spki', format: 'der' })) ||
    identity.nodeId !== nodeIdFor(publicKey)) throw new TypeError('Identity key, publicKeyPem and nodeId do not agree');
  if (fileId !== undefined && (typeof fileId !== 'string' || !HEX64.test(fileId))) throw new TypeError('Invalid fileId');
  if (!Array.isArray(chunks) || chunks.length > MAX_CHUNKS) throw new RangeError('Invalid chunk list');
  if (!Number.isSafeInteger(createdAt) || createdAt < 0) throw new TypeError('Invalid creation time');
  const normalized = chunks.map(c => {
    if (!c || !HEX64.test(c.id ?? '') || !Number.isSafeInteger(c.bytes) || c.bytes < 0) throw new TypeError('Invalid chunk descriptor');
    return { id: c.id, bytes: c.bytes };
  });
  if (new Set(normalized.map(c => c.id)).size !== normalized.length) throw new TypeError('Duplicate chunk IDs are forbidden');
  const totalBytes = normalized.reduce((sum, c) => sum + c.bytes, 0);
  if (!Number.isSafeInteger(totalBytes) || totalBytes > MAX_TOTAL_BYTES) throw new RangeError('Manifest size overflow');
  const core = { version: 1, ownerNodeId: identity.nodeId, publicKeyPem: identity.publicKeyPem, createdAt, fileId: fileId ?? createHash('sha256').update(canonical(normalized)).digest('hex'), totalBytes, chunks: normalized };
  const signature = sign(null, Buffer.from(canonical(core)), identity.privateKey).toString('base64');
  return Object.freeze({ ...core, signature });
}

export function verifySignedManifest(manifest, { maxChunks = MAX_CHUNKS, maxTotalBytes = MAX_TOTAL_BYTES } = {}) {
  try {
    // Fail closed on invalid limits first: NaN/Infinity/string limits make
    // every `>` ceiling comparison false, silently disabling the chunk and
    // size bounds before peer-supplied chunks are looped/canonicalised.
    if (!Number.isSafeInteger(maxChunks) || maxChunks < 0 ||
      !Number.isSafeInteger(maxTotalBytes) || maxTotalBytes < 0) return { ok: false, reason: 'invalid-limits' };
    if (!exactFields(manifest, MANIFEST_FIELDS) || manifest.version !== 1 || !Array.isArray(manifest.chunks) || manifest.chunks.length > maxChunks) return { ok: false, reason: 'invalid-manifest' };
    if (typeof manifest.publicKeyPem !== 'string' || manifest.publicKeyPem.length > MAX_PUBLIC_KEY_PEM_CHARS || typeof manifest.ownerNodeId !== 'string' || !HEX64.test(manifest.ownerNodeId)) return { ok: false, reason: 'invalid-identity' };
    if (!Number.isSafeInteger(manifest.createdAt) || manifest.createdAt < 0 || typeof manifest.fileId !== 'string' || !HEX64.test(manifest.fileId)) return { ok: false, reason: 'invalid-metadata' };
    if (!Number.isSafeInteger(manifest.totalBytes) || manifest.totalBytes < 0 || manifest.totalBytes > maxTotalBytes) return { ok: false, reason: 'invalid-size' };
    const ids = new Set(); let total = 0;
    for (const chunk of manifest.chunks) {
      if (!exactFields(chunk, CHUNK_FIELDS) || !HEX64.test(chunk.id ?? '') || !Number.isSafeInteger(chunk.bytes) || chunk.bytes < 0 || ids.has(chunk.id)) return { ok: false, reason: 'invalid-chunk' };
      ids.add(chunk.id); total += chunk.bytes;
      if (!Number.isSafeInteger(total) || total > maxTotalBytes) return { ok: false, reason: 'invalid-size' };
    }
    if (total !== manifest.totalBytes) return { ok: false, reason: 'size-mismatch' };
    const publicKey = createPublicKey(manifest.publicKeyPem);
    if (publicKey.asymmetricKeyType !== 'ed25519') return { ok: false, reason: 'invalid-key-type' };
    const signature = decodeSignature(manifest.signature);
    if (!signature) return { ok: false, reason: 'bad-signature' };
    if (nodeIdFor(publicKey) !== manifest.ownerNodeId) return { ok: false, reason: 'identity-mismatch' };
    const { signature: _signature, ...core } = manifest;
    if (!verify(null, Buffer.from(canonical(core)), publicKey, signature)) return { ok: false, reason: 'bad-signature' };
    return { ok: true, ownerNodeId: manifest.ownerNodeId, totalBytes: total, chunkCount: manifest.chunks.length };
  } catch { return { ok: false, reason: 'malformed-manifest' }; }
}
