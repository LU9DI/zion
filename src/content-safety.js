// Content Safety Layer (experimental, opt-in; docs/CONTENT_SAFETY_LAYER.md).
// Deterministic format/policy hygiene only: no AI classifier decides
// crime/illegality, no central authority, no hash/content transmission.
// Inspection is client-side pre-encryption and receiver-side
// post-decryption; storage nodes only ever see ciphertext.
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto';

const sha256 = data => createHash('sha256').update(data).digest('hex');
const SHA256_RE = /^[a-f0-9]{64}$/;
function exactSubset(value, known, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Reflect.ownKeys(value).some(k => !known.includes(k))) {
    throw new TypeError(`Unknown ${label} option`);
  }
  return value;
}

// ---------- content-inspector ----------
const EXT_TYPE = {
  png: 'png', jpg: 'jpeg', jpeg: 'jpeg', gif: 'gif', webp: 'webp', pdf: 'pdf',
  zip: 'zip', docx: 'zip', xlsx: 'zip', pptx: 'zip', jar: 'zip', apk: 'zip',
  gz: 'gzip', tgz: 'gzip', mp4: 'mp4', m4v: 'mp4', txt: 'text', md: 'text',
  json: 'text', csv: 'text', log: 'text', exe: 'pe', dll: 'pe', elf: 'elf',
  bin: 'unknown', dat: 'unknown', sh: 'script', bash: 'script',
};
const MIME_TYPE = {
  'image/png': 'png', 'image/jpeg': 'jpeg', 'image/gif': 'gif', 'image/webp': 'webp',
  'application/pdf': 'pdf', 'application/zip': 'zip', 'application/gzip': 'gzip',
  'video/mp4': 'mp4', 'text/plain': 'text', 'application/json': 'text',
  'application/octet-stream': 'unknown', 'application/x-executable': 'elf',
  'application/x-msdownload': 'pe',
};
const EXECUTABLE_TYPES = new Set(['elf', 'pe', 'mach-o', 'script']);
const startsWith = (buf, bytes, offset = 0) =>
  buf.length >= offset + bytes.length && bytes.every((b, i) => buf[offset + i] === b);

// CRC-32 (IEEE) for PNG chunk validation; table built once.
const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function detectType(buf) {
  if (startsWith(buf, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'png';
  if (startsWith(buf, [0xff, 0xd8, 0xff])) return 'jpeg';
  if (startsWith(buf, [...Buffer.from('GIF87a')]) || startsWith(buf, [...Buffer.from('GIF89a')])) return 'gif';
  if (buf.length >= 12 && buf.subarray(0, 4).toString('latin1') === 'RIFF' &&
      buf.subarray(8, 12).toString('latin1') === 'WEBP') return 'webp';
  if (startsWith(buf, [...Buffer.from('%PDF-')])) return 'pdf';
  if (startsWith(buf, [0x50, 0x4b, 0x03, 0x04]) || startsWith(buf, [0x50, 0x4b, 0x05, 0x06]) ||
      startsWith(buf, [0x50, 0x4b, 0x07, 0x08])) return 'zip';
  if (startsWith(buf, [0x1f, 0x8b])) return 'gzip';
  if (buf.length >= 12 && buf.subarray(4, 8).toString('latin1') === 'ftyp') return 'mp4';
  if (startsWith(buf, [0x7f, 0x45, 0x4c, 0x46])) return 'elf';
  if (startsWith(buf, [0x4d, 0x5a])) return 'pe';
  if (startsWith(buf, [0xfe, 0xed, 0xfa, 0xce]) || startsWith(buf, [0xfe, 0xed, 0xfa, 0xcf]) ||
      startsWith(buf, [0xce, 0xfa, 0xed, 0xfe]) || startsWith(buf, [0xcf, 0xfa, 0xed, 0xfe]) ||
      startsWith(buf, [0xca, 0xfe, 0xba, 0xbe])) return 'mach-o';
  if (startsWith(buf, [0x23, 0x21])) return 'script'; // shebang
  // UTF-8 text: no NUL, decodes cleanly (bounded sample for large files).
  const sample = buf.subarray(0, Math.min(buf.length, 64 * 1024));
  if (!sample.includes(0)) {
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(
        buf.length > sample.length ? sample.subarray(0, sample.length - 3) : sample);
      return 'text';
    } catch { /* not text */ }
  }
  return 'unknown';
}

// Structural sanity per known type; returns finding codes (empty = sound).
function structuralFindings(buf, type) {
  const findings = [];
  if (type === 'png') {
    // First chunk must be a 13-byte IHDR with valid CRC; IEND must exist.
    if (buf.length < 8 + 4 + 4 + 13 + 4) findings.push('truncated');
    else {
      const len = buf.readUInt32BE(8);
      const name = buf.subarray(12, 16).toString('latin1');
      if (name !== 'IHDR' || len !== 13) findings.push('malformed-structure');
      else if (crc32(buf.subarray(12, 16 + 13)) !== buf.readUInt32BE(16 + 13)) {
        findings.push('malformed-structure');
      }
      if (!buf.includes(Buffer.from('IEND'))) findings.push('truncated');
    }
  } else if (type === 'jpeg') {
    if (buf.length < 4 || buf[buf.length - 2] !== 0xff || buf[buf.length - 1] !== 0xd9) {
      findings.push('truncated');
    }
  } else if (type === 'gif') {
    if (buf.length < 14 || buf[buf.length - 1] !== 0x3b) findings.push('truncated');
  } else if (type === 'webp') {
    if (buf.length < 20 || buf.readUInt32LE(4) + 8 > buf.length) findings.push('malformed-structure');
  } else if (type === 'pdf') {
    if (!buf.subarray(Math.max(0, buf.length - 1024)).includes(Buffer.from('%%EOF'))) {
      findings.push('truncated');
    }
  } else if (type === 'zip') {
    const tail = buf.subarray(Math.max(0, buf.length - (65557)));
    if (!tail.includes(Buffer.from([0x50, 0x4b, 0x05, 0x06]))) findings.push('truncated');
  } else if (type === 'gzip') {
    if (buf.length < 18 || buf[2] !== 8) findings.push('malformed-structure');
  } else if (type === 'mp4') {
    const boxSize = buf.readUInt32BE(0);
    if (boxSize < 8 || boxSize > buf.length) findings.push('malformed-structure');
  } else if (type === 'elf') {
    if (buf.length < 52 || ![1, 2].includes(buf[4]) || ![1, 2].includes(buf[5]) || buf[6] !== 1) {
      findings.push('malformed-structure');
    }
  } else if (type === 'pe') {
    if (buf.length < 64) findings.push('truncated');
    else {
      const peOffset = buf.readUInt32LE(0x3c);
      if (peOffset + 4 > buf.length ||
          buf.subarray(peOffset, peOffset + 4).toString('latin1') !== 'PE\0\0') {
        findings.push('malformed-structure');
      }
    }
  }
  return findings;
}

// Embedded second-format signatures inside image/PDF containers
// (polyglot / appended payload). Offset > header so the primary magic
// itself never counts.
function polyglotFindings(buf, type) {
  if (!['png', 'jpeg', 'gif', 'webp', 'pdf'].includes(type)) return [];
  const signatures = [
    Buffer.from([0x7f, 0x45, 0x4c, 0x46]),               // ELF
    Buffer.from([0x50, 0x4b, 0x03, 0x04]),               // ZIP local header
    Buffer.from([0x4d, 0x5a, 0x90, 0x00]),               // PE (MZ + typical stub)
    Buffer.from('#!/'),                                   // shebang
  ];
  const body = buf.subarray(8);
  return signatures.some(sig => body.includes(sig)) ? ['polyglot-suspect'] : [];
}

export function inspectContent(content, options = {}) {
  exactSubset(options, ['fileName', 'declaredMimeType', 'maxBytes'], 'content inspection');
  const { fileName, declaredMimeType, maxBytes = 256 * 1024 * 1024 } = options;
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content ?? []);
  const findings = [];
  if (buf.length === 0) findings.push('empty');
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || buf.length > maxBytes) {
    findings.push('oversize');
  }
  const detectedType = buf.length ? detectType(buf) : 'unknown';
  if (buf.length) findings.push(...structuralFindings(buf, detectedType));
  findings.push(...polyglotFindings(buf, detectedType));
  const ext = typeof fileName === 'string' && fileName.includes('.')
    ? fileName.split('.').at(-1).toLowerCase() : null;
  const extensionType = ext ? (EXT_TYPE[ext] ?? null) : null;
  const mimeType = typeof declaredMimeType === 'string'
    ? (MIME_TYPE[declaredMimeType.toLowerCase().split(';')[0].trim()] ?? null) : null;
  const claimedType = extensionType ?? mimeType;
  const executable = EXECUTABLE_TYPES.has(detectedType);
  if (executable && claimedType && !EXECUTABLE_TYPES.has(claimedType)) {
    findings.push('executable-disguised');
  } else if (executable) {
    findings.push('executable-content');
  }
  if (claimedType && claimedType !== 'unknown' && detectedType !== claimedType &&
      !findings.includes('executable-disguised')) {
    findings.push('type-mismatch');
  }
  if (extensionType && mimeType && extensionType !== mimeType &&
      extensionType !== 'unknown' && mimeType !== 'unknown') {
    findings.push('declared-mime-mismatch');
  }
  return Object.freeze({
    detectedType, extensionType, mimeType, executable,
    bytes: buf.length, findings: Object.freeze([...new Set(findings)]),
  });
}

// ---------- policy-engine (fail-closed admission) ----------
export function evaluateSafetyPolicy(inspection, options = {}) {
  exactSubset(options, ['blocklistHit', 'revokedHit'], 'safety policy');
  const { blocklistHit = false, revokedHit = false } = options;
  const reasons = [...(inspection?.findings ?? ['inspector-error'])];
  if (blocklistHit) reasons.push('blocklisted-hash');
  if (revokedHit) reasons.push('revoked-content');
  let decision;
  if (!inspection || blocklistHit || revokedHit ||
      reasons.includes('empty') || reasons.includes('oversize')) {
    decision = 'reject';
  } else if (reasons.length > 0) {
    decision = 'quarantine';
  } else {
    decision = 'admit';
  }
  return Object.freeze({ decision, reasons: Object.freeze([...new Set(reasons)]) });
}

// ---------- local hash blocklist (injectable, never transmitted) ----------
export class LocalHashBlocklist {
  #hashes = new Set();
  constructor(hashes = []) {
    if (!Array.isArray(hashes) || hashes.length > 1_000_000) {
      throw new TypeError('blocklist must be an array of at most 1000000 SHA-256 digests');
    }
    for (const h of hashes) this.add(h);
  }
  add(hash) {
    if (typeof hash !== 'string' || !SHA256_RE.test(hash)) {
      throw new TypeError('blocklist entry must be a lowercase SHA-256 hex digest');
    }
    this.#hashes.add(hash);
  }
  remove(hash) { return this.#hashes.delete(hash); }
  hasHash(hash) { return this.#hashes.has(hash); }
  /** Computes the digest locally; content and hash never leave this process. */
  has(content) {
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content ?? []);
    return this.#hashes.has(sha256(buf));
  }
  get size() { return this.#hashes.size; }
}

// ---------- quarantine-manager (isolated, no egress) ----------
export class QuarantineManager {
  #items = new Map(); // id -> {buffer, reasons, detectedType, bytes, quarantinedAt, expiresAt}
  constructor(options = {}) {
    exactSubset(options, ['ttlMs', 'maxItems', 'maxBytes', 'now'], 'quarantine manager');
    const { ttlMs = 7 * 24 * 60 * 60 * 1000, maxItems = 1000,
      maxBytes = 64 * 1024 * 1024, now = () => Date.now() } = options;
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1) throw new RangeError('ttlMs must be a positive safe integer');
    if (!Number.isSafeInteger(maxItems) || maxItems < 1) throw new RangeError('maxItems must be a positive safe integer');
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new RangeError('maxBytes must be a positive safe integer');
    if (typeof now !== 'function') throw new TypeError('now must be a function');
    this.ttlMs = ttlMs; this.maxItems = maxItems; this.maxBytes = maxBytes; this.now = now;
  }
  #totalBytes() {
    let total = 0;
    for (const item of this.#items.values()) total += item.bytes;
    return total;
  }
  /** Hold content in isolation. Returns metadata only — never content. */
  quarantine(content, { reasons = [], detectedType = 'unknown' } = {}) {
    this.sweepExpired();
    const buf = Buffer.from(Buffer.isBuffer(content) ? content : Buffer.from(content ?? []));
    if (this.#items.size >= this.maxItems || this.#totalBytes() + buf.length > this.maxBytes) {
      buf.fill(0);
      throw Object.assign(new Error('quarantine-capacity-exceeded'),
        { code: 'ZION_QUARANTINE_FULL' });
    }
    const id = randomBytes(16).toString('hex');
    const at = this.now();
    this.#items.set(id, { buffer: buf, reasons: [...reasons], detectedType,
      bytes: buf.length, quarantinedAt: at, expiresAt: at + this.ttlMs });
    return Object.freeze({ quarantineId: id, expiresAt: at + this.ttlMs });
  }
  /** Metadata listing only: no content, no hash, no filename. */
  list() {
    this.sweepExpired();
    return Object.freeze([...this.#items.entries()].map(([id, item]) => Object.freeze({
      quarantineId: id, reasons: Object.freeze([...item.reasons]),
      detectedType: item.detectedType, bytes: item.bytes, expiresAt: item.expiresAt,
    })));
  }
  has(id) { this.sweepExpired(); return this.#items.has(id); }
  get size() { this.sweepExpired(); return this.#items.size; }
  /** Secure elimination: zero the buffer, then drop the entry. */
  dispose(id) {
    const item = this.#items.get(id);
    if (!item) return false;
    item.buffer.fill(0);
    this.#items.delete(id);
    return true;
  }
  sweepExpired(now = this.now()) {
    let removed = 0;
    for (const [id, item] of this.#items) {
      if (item.expiresAt <= now) { item.buffer.fill(0); this.#items.delete(id); removed++; }
    }
    return removed;
  }
  // Deliberately NO get/download/catalog/replicate/release API:
  // quarantined content has no egress path in this layer.
}

// ---------- safety-audit (minimal, no content/hash/filename) ----------
export class SafetyAuditLog {
  #entries = [];
  constructor(options = {}) {
    exactSubset(options, ['maxEntries', 'now'], 'safety audit log');
    const { maxEntries = 10_000, now = () => Date.now() } = options;
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) throw new RangeError('maxEntries must be a positive safe integer');
    this.maxEntries = maxEntries; this.now = now;
  }
  record({ event, decision, reasons = [], detectedType = 'unknown', bytes = 0 }) {
    const entry = Object.freeze({
      at: this.now(), event: String(event), decision: String(decision),
      reasons: Object.freeze([...reasons].map(String)),
      detectedType: String(detectedType),
      bytes: Number.isSafeInteger(bytes) ? bytes : 0,
    });
    this.#entries.push(entry);
    while (this.#entries.length > this.maxEntries) this.#entries.shift();
    return entry;
  }
  entries() { return Object.freeze([...this.#entries]); }
  get size() { return this.#entries.length; }
}

// ---------- distributed content revocation (signed, local scope) ----------
const REVOCATION_FIELDS = ['schemaVersion', 'protocol', 'cid', 'contentSha256', 'scope',
  'reasonCode', 'issuedAt', 'expiresAt', 'nonce', 'revokerPublicKeyPem', 'signature'];
const canonical = value => Array.isArray(value) ? `[${value.map(canonical).join(',')}]`
  : value && typeof value === 'object'
    ? `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`
    : JSON.stringify(value);
function ed25519PublicKey(pem) {
  if (typeof pem !== 'string' || pem.length > 512) return null;
  try {
    const key = createPublicKey(pem);
    return key.asymmetricKeyType === 'ed25519' ? key : null;
  } catch { return null; }
}
const keyFingerprint = pem => sha256(ed25519PublicKey(pem).export({ type: 'spki', format: 'der' }));

export function createContentRevocation(args = {}) {
  exactSubset(args, ['cid', 'contentSha256', 'reasonCode', 'issuedAt', 'expiresAt',
    'nonce', 'revokerPublicKeyPem', 'privateKeyPem'], 'content revocation creation');
  const { cid, contentSha256, reasonCode = 'policy', issuedAt = Date.now(),
    expiresAt, nonce = randomBytes(16).toString('hex'),
    revokerPublicKeyPem, privateKeyPem } = args;
  if (cid !== undefined && (typeof cid !== 'string' || !SHA256_RE.test(cid))) {
    throw new TypeError('cid must be a SHA-256 hex digest');
  }
  if (contentSha256 !== undefined &&
      (typeof contentSha256 !== 'string' || !SHA256_RE.test(contentSha256))) {
    throw new TypeError('contentSha256 must be a SHA-256 hex digest');
  }
  if (cid === undefined && contentSha256 === undefined) {
    throw new TypeError('revocation must name a cid and/or contentSha256');
  }
  if (typeof reasonCode !== 'string' || !/^[a-z0-9-]{1,64}$/.test(reasonCode)) {
    throw new TypeError('reasonCode must be a short lowercase code');
  }
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0 ||
      !Number.isSafeInteger(expiresAt) || expiresAt <= issuedAt) {
    throw new TypeError('invalid revocation timestamps');
  }
  if (typeof nonce !== 'string' || !/^[a-f0-9]{32,128}$/.test(nonce)) {
    throw new TypeError('nonce must be 32-128 hex chars');
  }
  const publicKey = ed25519PublicKey(revokerPublicKeyPem);
  if (!publicKey) throw new TypeError('revokerPublicKeyPem must be an Ed25519 PEM public key');
  let privateKey;
  try { privateKey = createPrivateKey(privateKeyPem); } catch { throw new TypeError('privateKeyPem is invalid'); }
  if (privateKey.asymmetricKeyType !== 'ed25519' ||
      !createPublicKey(privateKey).export({ type: 'spki', format: 'der' })
        .equals(publicKey.export({ type: 'spki', format: 'der' }))) {
    throw new TypeError('privateKeyPem does not match revokerPublicKeyPem');
  }
  const payload = { schemaVersion: 1, protocol: 'zion-content-revocation-v1',
    cid: cid ?? null, contentSha256: contentSha256 ?? null, scope: 'local-node',
    reasonCode, issuedAt, expiresAt, nonce, revokerPublicKeyPem };
  return Object.freeze({ ...payload,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString('base64') });
}

/**
 * Local revocation registry. Trust = operator-configured revoker keys
 * (no central authority). Forged/untrusted/expired/replayed/wrong-scope
 * revocations change no state. Unverified reports are counted only.
 */
export class ContentRevocationRegistry {
  #trusted = new Set(); // key fingerprints
  #byCid = new Map();
  #byHash = new Map();
  #seenNonces = new Set();
  #reports = 0;
  constructor(options = {}) {
    exactSubset(options, ['trustedRevokerPublicKeyPems', 'now'], 'revocation registry');
    const { trustedRevokerPublicKeyPems = [], now = () => Date.now() } = options;
    if (!Array.isArray(trustedRevokerPublicKeyPems)) throw new TypeError('trustedRevokerPublicKeyPems must be an array');
    for (const pem of trustedRevokerPublicKeyPems) {
      if (!ed25519PublicKey(pem)) throw new TypeError('trusted revoker key must be Ed25519 PEM');
      this.#trusted.add(keyFingerprint(pem));
    }
    if (typeof now !== 'function') throw new TypeError('now must be a function');
    this.now = now;
  }
  apply(revocation) {
    const fail = reason => Object.freeze({ valid: false, applied: false, reason });
    if (!revocation || typeof revocation !== 'object' || Array.isArray(revocation) ||
        Reflect.ownKeys(revocation).length !== REVOCATION_FIELDS.length ||
        Reflect.ownKeys(revocation).some(k => !REVOCATION_FIELDS.includes(k)) ||
        revocation.schemaVersion !== 1 ||
        revocation.protocol !== 'zion-content-revocation-v1') return fail('invalid-revocation');
    if (revocation.scope !== 'local-node') return fail('scope-not-local');
    if ((revocation.cid !== null && !SHA256_RE.test(revocation.cid ?? '')) ||
        (revocation.contentSha256 !== null && !SHA256_RE.test(revocation.contentSha256 ?? '')) ||
        (revocation.cid === null && revocation.contentSha256 === null)) return fail('invalid-target');
    const now = this.now();
    if (!Number.isSafeInteger(now) || !Number.isSafeInteger(revocation.issuedAt) ||
        !Number.isSafeInteger(revocation.expiresAt) ||
        revocation.issuedAt > now + 5 * 60_000 || revocation.expiresAt <= now ||
        revocation.expiresAt <= revocation.issuedAt) return fail('expired-or-time-invalid');
    if (typeof revocation.nonce !== 'string' || !/^[a-f0-9]{32,128}$/.test(revocation.nonce)) {
      return fail('invalid-nonce');
    }
    const publicKey = ed25519PublicKey(revocation.revokerPublicKeyPem);
    if (!publicKey) return fail('invalid-revoker-key');
    if (!this.#trusted.has(keyFingerprint(revocation.revokerPublicKeyPem))) {
      return fail('untrusted-revoker');
    }
    const signature = typeof revocation.signature === 'string' && revocation.signature.length <= 128
      ? Buffer.from(revocation.signature, 'base64') : null;
    if (!signature || signature.length !== 64 ||
        signature.toString('base64') !== revocation.signature) return fail('invalid-signature');
    const { signature: _s, ...payload } = revocation;
    let valid = false;
    try { valid = verify(null, Buffer.from(canonical(payload)), publicKey, signature); }
    catch { valid = false; }
    if (!valid) return fail('invalid-signature');
    const nonceKey = `${keyFingerprint(revocation.revokerPublicKeyPem)}:${revocation.nonce}`;
    if (this.#seenNonces.has(nonceKey)) return fail('replayed-nonce');
    this.#seenNonces.add(nonceKey);
    const entry = { reasonCode: revocation.reasonCode, expiresAt: revocation.expiresAt };
    if (revocation.cid) this.#byCid.set(revocation.cid, entry);
    if (revocation.contentSha256) this.#byHash.set(revocation.contentSha256, entry);
    return Object.freeze({ valid: true, applied: true, scope: 'local-node',
      cid: revocation.cid, contentSha256: revocation.contentSha256 });
  }
  /** Unverified report (denúncia): counted, never blocks or deletes. */
  reportContent(_report = {}) {
    this.#reports++;
    return Object.freeze({ recorded: true, verified: false, action: 'none' });
  }
  get reportCount() { return this.#reports; }
  #live(map, key) {
    const entry = map.get(key);
    if (!entry) return false;
    if (entry.expiresAt <= this.now()) { map.delete(key); return false; }
    return true;
  }
  isRevokedCid(cid) { return typeof cid === 'string' && this.#live(this.#byCid, cid); }
  isRevokedContent(content) {
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content ?? []);
    return this.#live(this.#byHash, sha256(buf));
  }
}

// ---------- facade ----------
export class ContentSafetyLayer {
  constructor(options = {}) {
    exactSubset(options, ['blocklist', 'quarantine', 'audit', 'revocations', 'maxBytes'],
      'content safety layer');
    const { blocklist = new LocalHashBlocklist(), quarantine = new QuarantineManager(),
      audit = new SafetyAuditLog(), revocations = null, maxBytes } = options;
    this.blocklist = blocklist;
    this.quarantine = quarantine;
    this.audit = audit;
    this.revocations = revocations;
    this.maxBytes = maxBytes;
  }
  #decide(content, { fileName, declaredMimeType, event }) {
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content ?? []);
    let inspection = null;
    let policy;
    try {
      inspection = inspectContent(buf, { fileName, declaredMimeType, maxBytes: this.maxBytes });
      policy = evaluateSafetyPolicy(inspection, {
        blocklistHit: this.blocklist.has(buf),
        revokedHit: this.revocations?.isRevokedContent(buf) ?? false,
      });
    } catch {
      policy = evaluateSafetyPolicy(null, {}); // fail-closed
    }
    let quarantineId = null;
    if (policy.decision === 'quarantine') {
      ({ quarantineId } = this.quarantine.quarantine(buf, {
        reasons: policy.reasons, detectedType: inspection?.detectedType ?? 'unknown',
      }));
    }
    this.audit.record({ event, decision: policy.decision, reasons: policy.reasons,
      detectedType: inspection?.detectedType ?? 'unknown', bytes: buf.length });
    return Object.freeze({ decision: policy.decision, reasons: policy.reasons,
      detectedType: inspection?.detectedType ?? 'unknown', quarantineId });
  }
  /** Pre-encryption admission (uploader side). */
  inspectBeforeEncryption(content, options = {}) {
    exactSubset(options, ['fileName', 'declaredMimeType'], 'safety inspection');
    return this.#decide(content, { ...options, event: 'pre-encryption' });
  }
  /** Post-decryption rescan (receiver side), before releasing content. */
  rescanAfterDecryption(content, options = {}) {
    exactSubset(options, ['fileName', 'declaredMimeType'], 'safety rescan');
    const result = this.#decide(content, { ...options, event: 'post-decryption' });
    return Object.freeze({ ...result, release: result.decision === 'admit' });
  }
  isRevokedCid(cid) { return this.revocations?.isRevokedCid(cid) ?? false; }
}
