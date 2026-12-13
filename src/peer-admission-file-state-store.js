import { createHash, randomBytes } from 'node:crypto';
import { closeSync, fsyncSync, mkdirSync, openSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';
import { readBoundedFileSync } from './bounded-file-read.js';

const VERSION = 1;
const DEFAULT_MAX_BYTES = 16 * 1024 * 1024;
const MAX_RECORDS = 100_000;
const CONSUMED_INVITATION = /^[a-f0-9]{64}:[a-f0-9]{32}$/;
const hash = value => createHash('sha256').update(value).digest('hex');
const payloadFor = state => JSON.stringify({ version: VERSION, state });
const emptyState = () => ({ version: 1, consumed: [], admissions: [] });
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
// Extra props on an array are presented content normalization would
// silently drop; refuse instead of persisting a different state.
const exactArray = value => Array.isArray(value) &&
  Reflect.ownKeys(value).length === value.length + 1;


function validState(state) {
  if (!exactFields(state, ['version', 'consumed', 'admissions']) || state.version !== 1 ||
    !exactArray(state.consumed) || state.consumed.length > MAX_RECORDS ||
    !state.consumed.every(x => typeof x === 'string' && CONSUMED_INVITATION.test(x)) ||
    new Set(state.consumed).size !== state.consumed.length ||
    !exactArray(state.admissions) || state.admissions.length > MAX_RECORDS ||
    !state.admissions.every(x => exactFields(x, ['subjectNodeId', 'issuerNodeIds']) && typeof x.subjectNodeId === 'string' &&
      /^[a-f0-9]{64}$/.test(x.subjectNodeId) && exactArray(x.issuerNodeIds) &&
      x.issuerNodeIds.length > 0 && x.issuerNodeIds.length <= 64 &&
      x.issuerNodeIds.every(id => typeof id === 'string' && /^[a-f0-9]{64}$/.test(id)) &&
      new Set(x.issuerNodeIds).size === x.issuerNodeIds.length)) return false;
  return new Set(state.admissions.map(x => x.subjectNodeId)).size === state.admissions.length;
}

/**
 * Durable, atomic local snapshots for PeerAdmissionController.
 * This store is for one coordinating process only; atomic rename is not a cross-process transaction.
 * SHA-256 detects accidental corruption, not hostile edits or rollback.
 */
export class FilePeerAdmissionStateStore {
  constructor(path, options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => k !== 'maxBytes')) {
      throw new TypeError('Unknown peer admission state store option');
    }
    const { maxBytes = DEFAULT_MAX_BYTES } = options;
    if (typeof path !== 'string' || !path.trim() ||
      !Number.isSafeInteger(maxBytes) || maxBytes < 1024 || maxBytes > 64 * 1024 * 1024) {
      throw new TypeError('Invalid peer admission state store configuration');
    }
    this.path = resolve(path);
    this.maxBytes = maxBytes;
  }

  load() {
    let bytes;
    try { bytes = readBoundedFileSync(this.path, this.maxBytes); }
    catch (error) {
      if (error?.code === 'ENOENT') return emptyState();
      if (error?.code === 'REA_FILE_TOO_LARGE') {
        throw Object.assign(new Error('Peer admission snapshot exceeds configured limit'), { code: 'ZION_ADMISSION_STATE_TOO_LARGE' });
      }
      throw Object.assign(new Error('Peer admission snapshot failed integrity validation'), { code: 'ZION_ADMISSION_STATE_CORRUPT' });
    }
    let parsed;
    try { parsed = JSON.parse(bytes.toString('utf8')); }
    catch {
      throw Object.assign(new Error('Peer admission snapshot is not valid JSON'), { code: 'ZION_ADMISSION_STATE_CORRUPT' });
    }
    if (!exactFields(parsed, ['version', 'state', 'checksum']) || parsed.version !== VERSION || !validState(parsed.state) ||
      typeof parsed.checksum !== 'string' || hash(payloadFor(parsed.state)) !== parsed.checksum) {
      throw Object.assign(new Error('Peer admission snapshot failed integrity validation'), { code: 'ZION_ADMISSION_STATE_CORRUPT' });
    }
    return {
      version: 1,
      consumed: [...parsed.state.consumed],
      admissions: parsed.state.admissions.map(x => ({
        subjectNodeId: x.subjectNodeId, issuerNodeIds: [...x.issuerNodeIds],
      })),
    };
  }

  save(state) {
    if (!validState(state)) throw new TypeError('Invalid peer admission state');
    const normalized = {
      version: 1,
      consumed: [...state.consumed],
      admissions: state.admissions.map(x => ({
        subjectNodeId: x.subjectNodeId, issuerNodeIds: [...x.issuerNodeIds],
      })),
    };
    const bytes = Buffer.from(JSON.stringify({
      version: VERSION, state: normalized, checksum: hash(payloadFor(normalized)),
    }) + '\n');
    if (bytes.length > this.maxBytes) {
      throw Object.assign(new Error('Peer admission snapshot exceeds configured limit'), { code: 'ZION_ADMISSION_STATE_TOO_LARGE' });
    }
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
