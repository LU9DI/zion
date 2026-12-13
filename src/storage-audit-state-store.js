import { createHash, randomBytes } from 'node:crypto';
import { closeSync, fsyncSync, mkdirSync, openSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, resolve, basename } from 'node:path';
import { readBoundedFileSync } from './bounded-file-read.js';
import { validStorageChallengeShape } from './storage-challenge.js';
const VERSION = 1;
const DEFAULT_MAX_BYTES = 8 * 1024 * 1024;
const hash = value => createHash('sha256').update(value).digest('hex');
const payloadFor = state => JSON.stringify({ version: VERSION, state });
const emptyState = () => ({ pending: [], consumed: [] });
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const CHALLENGE_ID = /^[a-f0-9]{32}$/;
const NODE_ID = /^[a-f0-9]{64}$/;
const MAX_PENDING = 1_000_000;
const MAX_CONSUMED = 10_000_000;

// One closed schema for both directions, mirroring what StorageAuditSessions
// accepts on restart: save() must never persist a snapshot that load() (or
// the sessions constructor) would reject as corrupt, or a single bad write
// bricks the anti-replay state instead of failing at the write.
function validState(state) {
  if (!exactFields(state, ['pending', 'consumed']) ||
      !Array.isArray(state.pending) || state.pending.length > MAX_PENDING ||
      !Array.isArray(state.consumed) || state.consumed.length > MAX_CONSUMED) return false;
  const pendingIds = new Set();
  for (const item of state.pending) {
    if (!exactFields(item, ['id', 'peerNodeId', 'issuedAt', 'expiresAt', 'challenge']) ||
        typeof item.id !== 'string' || !CHALLENGE_ID.test(item.id) || pendingIds.has(item.id) ||
        typeof item.peerNodeId !== 'string' || !NODE_ID.test(item.peerNodeId) ||
        !Number.isSafeInteger(item.issuedAt) || !Number.isSafeInteger(item.expiresAt) ||
        !validStorageChallengeShape(item.challenge) || item.challenge.challengeId !== item.id) return false;
    pendingIds.add(item.id);
  }
  const consumedIds = new Set();
  for (const item of state.consumed) {
    if (!Array.isArray(item) || item.length !== 2 ||
        typeof item[0] !== 'string' || !CHALLENGE_ID.test(item[0]) ||
        consumedIds.has(item[0]) || pendingIds.has(item[0]) ||
        !Number.isSafeInteger(item[1])) return false;
    consumedIds.add(item[0]);
  }
  return true;
}
const normalize = state => ({
  pending: state.pending.map(item => ({
    id: item.id, peerNodeId: item.peerNodeId, issuedAt: item.issuedAt, expiresAt: item.expiresAt,
    challenge: { ...item.challenge, indices: [...item.challenge.indices] },
  })),
  consumed: state.consumed.map(item => [item[0], item[1]]),
});


/** Atomic, fsync-backed snapshots for a single local auditor process. */
export class FileStorageAuditStateStore {
  constructor(path, options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => k !== 'maxBytes')) {
      throw new TypeError('Unknown audit state store option');
    }
    const { maxBytes = DEFAULT_MAX_BYTES } = options;
    if (typeof path !== 'string' || !path.trim() || !Number.isSafeInteger(maxBytes) || maxBytes < 1024 || maxBytes > 64 * 1024 * 1024) throw new TypeError('Invalid audit state store configuration');
    this.path = resolve(path);
    this.maxBytes = maxBytes;
  }
  load() {
    let bytes;
    try { bytes = readBoundedFileSync(this.path, this.maxBytes); }
    catch (error) {
      if (error?.code === 'ENOENT') return emptyState();
      if (error?.code === 'REA_FILE_TOO_LARGE') throw Object.assign(new Error('Audit state snapshot exceeds configured limit'), { code: 'ZION_AUDIT_STATE_TOO_LARGE' });
      throw Object.assign(new Error('Audit state snapshot failed integrity validation'), { code: 'ZION_AUDIT_STATE_CORRUPT' });
    }
    let parsed;
    try { parsed = JSON.parse(bytes.toString('utf8')); }
    catch { throw Object.assign(new Error('Audit state snapshot is not valid JSON'), { code: 'ZION_AUDIT_STATE_CORRUPT' }); }
    if (!exactFields(parsed, ['version', 'state', 'checksum']) || parsed.version !== VERSION ||
        !validState(parsed.state) ||
        typeof parsed.checksum !== 'string' || hash(payloadFor(parsed.state)) !== parsed.checksum) {
      throw Object.assign(new Error('Audit state snapshot failed integrity validation'), { code: 'ZION_AUDIT_STATE_CORRUPT' });
    }
    return normalize(parsed.state);
  }
  save(state) {
    if (!validState(state)) throw new TypeError('Invalid audit state');
    const normalized = normalize(state);
    const bytes = Buffer.from(JSON.stringify({ version: VERSION, state: normalized, checksum: hash(payloadFor(normalized)) }) + '\n');
    if (bytes.length > this.maxBytes) throw Object.assign(new Error('Audit state snapshot exceeds configured limit'), { code: 'ZION_AUDIT_STATE_TOO_LARGE' });
    const dir = dirname(this.path);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const temp = resolve(dir, `.${basename(this.path)}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`);
    let fd;
    try {
      fd = openSync(temp, 'wx', 0o600);
      writeFileSync(fd, bytes);
      fsyncSync(fd);
      closeSync(fd); fd = undefined;
      renameSync(temp, this.path);
      const dirFd = openSync(dir, 'r');
      try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
    } catch (error) {
      if (fd !== undefined) { try { closeSync(fd); } catch {} }
      try { unlinkSync(temp); } catch {}
      throw error;
    }
  }
}
