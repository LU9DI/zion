import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { closeSync, constants as fsConstants, fstatSync, openSync, readSync } from 'node:fs';
import { resolve } from 'node:path';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const canonical = value => JSON.stringify({
  schemaVersion: value.schemaVersion,
  registryRevision: value.registryRevision,
  registryStateSha256: value.registryStateSha256,
  auditHeadSha256: value.auditHeadSha256,
  signerKeyId: value.signerKeyId,
  issuedAt: value.issuedAt,
  previousCheckpointSha256: value.previousCheckpointSha256 ?? null,
});
const fail = (code, message) => Object.assign(new Error(message), { code });
const HASH_RE = /^[a-f0-9]{64}$/;
// Strict v1 wire conformance (docs/WHITEPAPER.md section 12;
// AUDIT_CURRENT_ZION P2-17): closed field set, canonical base64
// signature of 64 bytes.
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const MAX_REGISTRY_BYTES = 16 * 1024 * 1024;
function readRegistryStateSync(registryPath) {
  let fd;
  try {
    fd = openSync(registryPath, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  } catch (error) {
    if (error?.code === 'ELOOP') throw fail('NOTIFICATION_AUDIT_ANCHOR_UNSAFE_REGISTRY', 'Registry must be a regular non-symlink file');
    throw error;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw fail('NOTIFICATION_AUDIT_ANCHOR_UNSAFE_REGISTRY', 'Registry must be a regular non-symlink file');
    if (stat.size > MAX_REGISTRY_BYTES) throw fail('NOTIFICATION_AUDIT_ANCHOR_INVALID_REGISTRY', 'Registry exceeds size limit');
    const chunks = [];
    let total = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(64 * 1024, MAX_REGISTRY_BYTES + 1 - total));
      const bytesRead = readSync(fd, buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > MAX_REGISTRY_BYTES) throw fail('NOTIFICATION_AUDIT_ANCHOR_INVALID_REGISTRY', 'Registry exceeds size limit');
      chunks.push(buffer.subarray(0, bytesRead));
    }
    try { return JSON.parse(Buffer.concat(chunks, total).toString('utf8')); }
    catch { throw fail('NOTIFICATION_AUDIT_ANCHOR_INVALID_REGISTRY', 'Registry JSON is invalid'); }
  } finally { closeSync(fd); }
}
function decodeCanonicalSignature(value) {
  if (typeof value !== 'string' || value.length > 128) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 64 && decoded.toString('base64') === value ? decoded : null;
}


/**
 * Creates and verifies signed checkpoints for a trust registry. Persistence is intentionally
 * delegated to an independent anchor adapter; writing a checkpoint beside the registry alone
 * does not protect against an administrator who can rewrite both files.
 */
export class NotificationRecoveryAuditAnchor {
  static createCheckpoint({ registryPath, signerKeyId, privateKey, issuedAt = Date.now(), previousCheckpoint } = {}) {
    if (typeof registryPath !== 'string' || !registryPath.trim()) throw new TypeError('registryPath is required');
    if (typeof signerKeyId !== 'string' || !/^[a-zA-Z0-9._:-]{1,128}$/.test(signerKeyId)) throw new TypeError('Invalid signerKeyId');
    if (!Number.isSafeInteger(issuedAt) || issuedAt < 0) throw new TypeError('Invalid issuedAt');
    const state = readRegistryStateSync(resolve(registryPath));
    if (!exactFields(state, ['schemaVersion', 'revision', 'keys', 'events', 'stateSha256']) ||
        state.schemaVersion !== 1 || !Number.isSafeInteger(state.revision) || state.revision < 0 ||
        !HASH_RE.test(state.stateSha256 ?? '') ||
        !state.keys || typeof state.keys !== 'object' || Array.isArray(state.keys) ||
        Object.keys(state.keys).length > 100_000 ||
        !Array.isArray(state.events) || state.events.length > 100_000) {
      throw fail('NOTIFICATION_AUDIT_ANCHOR_INVALID_REGISTRY', 'Registry state is invalid');
    }
    const registryCanonical = JSON.stringify({ schemaVersion: state.schemaVersion, revision: state.revision, keys: state.keys, events: state.events });
    if (sha256(registryCanonical) !== state.stateSha256) throw fail('NOTIFICATION_AUDIT_ANCHOR_INVALID_REGISTRY', 'Registry digest verification failed');
    const previousHash = previousCheckpoint ? NotificationRecoveryAuditAnchor.checkpointSha256(previousCheckpoint) : null;
    if (previousCheckpoint && !NotificationRecoveryAuditAnchor.verifyCheckpointShape(previousCheckpoint)) throw fail('NOTIFICATION_AUDIT_ANCHOR_INVALID_PREVIOUS', 'Previous checkpoint is malformed');
    const checkpoint = {
      schemaVersion: 1,
      registryRevision: state.revision,
      registryStateSha256: state.stateSha256,
      auditHeadSha256: state.events.at(-1)?.eventHash ?? '0'.repeat(64),
      signerKeyId,
      issuedAt,
      previousCheckpointSha256: previousHash,
    };
    const key = privateKey?.type === 'private' ? privateKey : createPrivateKey(privateKey);
    if (key.asymmetricKeyType !== 'ed25519') throw new TypeError('Audit anchor signing key must be Ed25519');
    const payload = Buffer.from(canonical(checkpoint));
    return Object.freeze({ ...checkpoint, signature: sign(null, payload, key).toString('base64') });
  }

  static verifyCheckpoint(checkpoint, { publicKey, expectedSignerKeyId, now = Date.now(), maxAgeMs = Infinity } = {}) {
    if (!NotificationRecoveryAuditAnchor.verifyCheckpointShape(checkpoint)) return { valid: false, code: 'malformed-checkpoint' };
    if (expectedSignerKeyId !== undefined && checkpoint.signerKeyId !== expectedSignerKeyId) return { valid: false, code: 'unexpected-signer' };
    if (!Number.isSafeInteger(now) || now < 0 || !(maxAgeMs === Infinity || (Number.isSafeInteger(maxAgeMs) && maxAgeMs >= 0))) throw new TypeError('Invalid verification time policy');
    if (checkpoint.issuedAt > now) return { valid: false, code: 'issued-in-future' };
    if (now - checkpoint.issuedAt > maxAgeMs) return { valid: false, code: 'checkpoint-too-old' };
    try {
      const key = publicKey?.type === 'public' ? publicKey : createPublicKey(publicKey);
      if (key.asymmetricKeyType !== 'ed25519') return { valid: false, code: 'wrong-key-type' };
      const valid = verify(null, Buffer.from(canonical(checkpoint)), key, decodeCanonicalSignature(checkpoint.signature));
      return valid ? { valid: true, checkpointSha256: NotificationRecoveryAuditAnchor.checkpointSha256(checkpoint) } : { valid: false, code: 'signature-invalid' };
    } catch { return { valid: false, code: 'invalid-public-key' }; }
  }

  static compareWithTrustedCheckpoint({ trusted, observed } = {}) {
    if (!NotificationRecoveryAuditAnchor.verifyCheckpointShape(trusted) || !NotificationRecoveryAuditAnchor.verifyCheckpointShape(observed)) return { consistent: false, code: 'malformed-checkpoint' };
    if (observed.registryRevision < trusted.registryRevision) return { consistent: false, code: 'rollback-detected' };
    if (observed.registryRevision === trusted.registryRevision) {
      if (observed.registryStateSha256 !== trusted.registryStateSha256 || observed.auditHeadSha256 !== trusted.auditHeadSha256) return { consistent: false, code: 'same-revision-fork' };
      return { consistent: true, code: 'same-state' };
    }
    if (observed.previousCheckpointSha256 !== NotificationRecoveryAuditAnchor.checkpointSha256(trusted)) return { consistent: false, code: 'checkpoint-chain-break' };
    return { consistent: true, code: 'advanced' };
  }

  static checkpointSha256(checkpoint) {
    if (!NotificationRecoveryAuditAnchor.verifyCheckpointShape(checkpoint)) throw new TypeError('Malformed checkpoint');
    return sha256(JSON.stringify({ ...JSON.parse(canonical(checkpoint)), signature: checkpoint.signature }));
  }

  static verifyCheckpointShape(checkpoint) {
    return Boolean(exactFields(checkpoint, ['schemaVersion','registryRevision','registryStateSha256','auditHeadSha256','signerKeyId','issuedAt','previousCheckpointSha256','signature']) && checkpoint.schemaVersion === 1 && Number.isSafeInteger(checkpoint.registryRevision) && checkpoint.registryRevision >= 0 && HASH_RE.test(checkpoint.registryStateSha256 ?? '') && HASH_RE.test(checkpoint.auditHeadSha256 ?? '') && typeof checkpoint.signerKeyId === 'string' && /^[a-zA-Z0-9._:-]{1,128}$/.test(checkpoint.signerKeyId) && Number.isSafeInteger(checkpoint.issuedAt) && checkpoint.issuedAt >= 0 && (checkpoint.previousCheckpointSha256 === null || HASH_RE.test(checkpoint.previousCheckpointSha256 ?? '')) && !!decodeCanonicalSignature(checkpoint.signature));
  }
}
