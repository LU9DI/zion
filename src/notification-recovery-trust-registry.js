import { closeSync, constants as fsConstants, existsSync, fsyncSync, fstatSync, lstatSync, mkdirSync, openSync, readSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { createHash, randomUUID, createPublicKey } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { readBoundedFileSync } from './bounded-file-read.js';

const KEY_ID_RE = /^[a-zA-Z0-9._:-]{1,128}$/;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const fail = (code, message) => Object.assign(new Error(message), { code });
const canonical = state => JSON.stringify({ schemaVersion: state.schemaVersion, revision: state.revision, keys: state.keys, events: state.events });
// Bounded, closed persisted shape (AUDIT_CURRENT_ZION P2-17).
const MAX_STATE_BYTES = 16 * 1024 * 1024;
// Largest millisecond value Date can represent; beyond it toISOString()
// throws RangeError instead of stamping the event.
const MAX_DATE_MS = 8_640_000_000_000_000;
const eventTimestamp = now => {
  if (!Number.isSafeInteger(now) || now < 0 || now > MAX_DATE_MS) throw new TypeError('Invalid event timestamp');
  return new Date(now).toISOString();
};
const MAX_LOCK_BYTES = 4096;
const LOCK_TOKEN_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
function syncDirectory(path) { const fd = openSync(path, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); } }
function readLockSync(lockPath) {
  const fd = openSync(lockPath, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > MAX_LOCK_BYTES) throw new Error('Invalid trust registry lock file');
    const chunks = [];
    let total = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(64 * 1024, MAX_LOCK_BYTES + 1 - total));
      const bytesRead = readSync(fd, buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > MAX_LOCK_BYTES) throw new Error('Invalid trust registry lock file');
      chunks.push(buffer.subarray(0, bytesRead));
    }
    const lock = JSON.parse(Buffer.concat(chunks, total).toString('utf8'));
    if (!exactFields(lock, ['pid', 'createdAt', 'token']) ||
        !Number.isSafeInteger(lock.pid) || lock.pid < 1 ||
        !Number.isSafeInteger(lock.createdAt) || lock.createdAt < 0 ||
        typeof lock.token !== 'string' || !LOCK_TOKEN_RE.test(lock.token)) {
      throw new Error('Invalid trust registry lock shape');
    }
    return lock;
  } finally { closeSync(fd); }
}
function validatePublicKey(publicKey) {
  const key = createPublicKey(publicKey);
  if (key.asymmetricKeyType !== 'ed25519') throw new TypeError('Trusted recovery keys must be Ed25519 public keys');
  return key.export({ type: 'spki', format: 'pem' });
}

/** Persistent local trust registry. File integrity is checked, but the registry is not tamper-proof against its filesystem administrator. */
export class NotificationRecoveryTrustRegistry {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => k !== 'statePath')) throw new TypeError('Unknown trust registry option');
    const { statePath } = options;
    if (typeof statePath !== 'string' || !statePath.trim()) throw new TypeError('Trust registry statePath is required');
    this.statePath = resolve(statePath);
    this.directory = dirname(this.statePath);
    this.lockPath = `${this.statePath}.lock`;
    this.lockTimeoutMs = 5000;
    this.state = this.#load();
  }

  #withLock(operation) {
    mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    const deadline = Date.now() + this.lockTimeoutMs;
    const token = randomUUID();
    let lockFd;
    while (lockFd === undefined) {
      try {
        lockFd = openSync(this.lockPath, 'wx', 0o600);
        writeFileSync(lockFd, JSON.stringify({ pid: process.pid, createdAt: Date.now(), token }));
        fsyncSync(lockFd);
      } catch (error) {
        if (lockFd !== undefined) {
          try { closeSync(lockFd); } catch {}
          lockFd = undefined;
          try { unlinkSync(this.lockPath); } catch {}
        }
        if (error?.code !== 'EEXIST') throw error;
        // Only reclaim a lock when its recorded owner is demonstrably gone.
        try {
          const lock = readLockSync(this.lockPath);
          let alive = true;
          try { process.kill(lock.pid, 0); } catch (probe) { if (probe?.code === 'ESRCH') alive = false; }
          if (!alive) { try { unlinkSync(this.lockPath); } catch (removeError) { if (removeError?.code !== 'ENOENT') throw removeError; } continue; }
        } catch (inspectError) { if (inspectError?.code !== 'ENOENT') { /* malformed locks time out rather than being unsafely stolen */ } }
        if (Date.now() >= deadline) throw fail('NOTIFICATION_TRUST_REGISTRY_LOCK_TIMEOUT', 'Timed out waiting for trust registry lock');
        // Synchronous API: short bounded wait without spinning at full CPU.
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
      }
    }
    try {
      this.#refresh();
      return operation();
    } finally {
      try { closeSync(lockFd); } catch {}
      try {
        const lock = readLockSync(this.lockPath);
        if (lock.pid === process.pid && lock.token === token) unlinkSync(this.lockPath);
      } catch {}
    }
  }

  #appendEvent(next, event) {
    const previous = [...next.events].reverse().find(item => typeof item.eventHash === 'string')?.eventHash ?? '0'.repeat(64);
    const body = { ...event, previousEventHash: previous };
    body.eventHash = sha256(JSON.stringify(body));
    next.events.push(body);
  }

  #validateEventChain(events) {
    let previous = '0'.repeat(64);
    for (const event of events) {
      if (typeof event.eventHash !== 'string' && typeof event.previousEventHash !== 'string') continue; // legacy events remain readable
      if (typeof event.eventHash !== 'string' || event.previousEventHash !== previous) throw fail('NOTIFICATION_TRUST_REGISTRY_AUDIT_CHAIN_FAILURE', 'Trust registry audit chain is invalid');
      const { eventHash, ...body } = event;
      if (sha256(JSON.stringify(body)) !== eventHash) throw fail('NOTIFICATION_TRUST_REGISTRY_AUDIT_CHAIN_FAILURE', 'Trust registry audit event hash mismatch');
      previous = eventHash;
    }
  }

  #empty() { return { schemaVersion: 1, revision: 0, keys: {}, events: [], stateSha256: '' }; }

  #load() {
    let stat;
    try { stat = lstatSync(this.statePath); } catch (error) { if (error?.code === 'ENOENT') return this.#empty(); throw error; }
    if (stat.isSymbolicLink() || !stat.isFile()) throw fail('NOTIFICATION_TRUST_REGISTRY_UNSAFE_FILE', 'Trust registry must be a regular file');
    if (stat.size > MAX_STATE_BYTES) throw fail('NOTIFICATION_TRUST_REGISTRY_CORRUPT', 'Trust registry exceeds size limit');
    let state;
    try { state = JSON.parse(readBoundedFileSync(this.statePath, MAX_STATE_BYTES).toString('utf8')); } catch { throw fail('NOTIFICATION_TRUST_REGISTRY_CORRUPT', 'Trust registry JSON is invalid'); }
    return this.#validateState(state);
  }

  // One closed schema for both directions: #save reuses this exact validator
  // so a mutation (revision overflow, key/event ceiling, oversized snapshot)
  // fails at the write instead of persisting a registry the next restart
  // would refuse as corrupt, bricking trust/revocation.
  #validateState(state) {
    if (!exactFields(state, ['schemaVersion', 'revision', 'keys', 'events', 'stateSha256']) || state.schemaVersion !== 1 || !Number.isSafeInteger(state.revision) || state.revision < 0 || !state.keys || typeof state.keys !== 'object' || Array.isArray(state.keys) || Object.keys(state.keys).length > 100_000 || !Array.isArray(state.events) || state.events.length > 100_000 || !/^[a-f0-9]{64}$/.test(state.stateSha256 ?? '')) throw fail('NOTIFICATION_TRUST_REGISTRY_CORRUPT', 'Trust registry schema is invalid');
    if (sha256(canonical(state)) !== state.stateSha256) throw fail('NOTIFICATION_TRUST_REGISTRY_INTEGRITY_FAILURE', 'Trust registry digest mismatch');
    this.#validateEventChain(state.events);
    for (const [keyId, entry] of Object.entries(state.keys)) {
      const entryFields = entry?.revoked
        ? ['publicKey', 'revoked', 'permissions', 'trustedAt', 'trustedBy', 'revokedAt', 'revokedBy']
        : ['publicKey', 'revoked', 'permissions', 'trustedAt', 'trustedBy'];
      if (!KEY_ID_RE.test(keyId) || !exactFields(entry, entryFields) || typeof entry.publicKey !== 'string' || entry.publicKey.length > 512 ||
          typeof entry.revoked !== 'boolean' || !Array.isArray(entry.permissions) || entry.permissions.length === 0 ||
          entry.permissions.some(permission => permission !== 'sign_recovery_decision') ||
          typeof entry.trustedAt !== 'string' || typeof entry.trustedBy !== 'string' || !entry.trustedBy ||
          (entry.revoked && (typeof entry.revokedAt !== 'string' || typeof entry.revokedBy !== 'string' || !entry.revokedBy))) {
        throw fail('NOTIFICATION_TRUST_REGISTRY_CORRUPT', 'Trust registry key entry is invalid');
      }
      try { validatePublicKey(entry.publicKey); } catch { throw fail('NOTIFICATION_TRUST_REGISTRY_CORRUPT', 'Trust registry contains an invalid public key'); }
    }
    return state;
  }

  #save(next) {
    // Mirror the load schema (and its size bound) on write, before touching
    // disk: throwing here leaves the previous snapshot byte-identical.
    next.stateSha256 = sha256(canonical(next));
    try { this.#validateState(next); }
    catch { throw fail('NOTIFICATION_TRUST_REGISTRY_WRITE_VALIDATION', 'Refusing to persist trust registry state its restart load would reject'); }
    const serialized = `${JSON.stringify(next, null, 2)}\n`;
    if (Buffer.byteLength(serialized, 'utf8') > MAX_STATE_BYTES) {
      throw fail('NOTIFICATION_TRUST_REGISTRY_WRITE_VALIDATION', 'Refusing to persist oversized trust registry state its restart load would reject');
    }
    mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    const dirStat = lstatSync(this.directory);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) throw fail('NOTIFICATION_TRUST_REGISTRY_UNSAFE_DIRECTORY', 'Trust registry directory must be a real directory');
    const temp = `${this.statePath}.${randomUUID()}.tmp`;
    let fd;
    try {
      fd = openSync(temp, 'wx', 0o600);
      writeFileSync(fd, serialized, 'utf8'); fsyncSync(fd); closeSync(fd); fd = undefined;
      renameSync(temp, this.statePath);
      syncDirectory(this.directory);
      this.state = next;
    } catch (error) {
      if (fd !== undefined) { try { closeSync(fd); } catch {} }
      try { unlinkSync(temp); } catch {}
      throw error;
    }
  }

  #refresh() { this.state = this.#load(); return this.state; }

  trustKey({ keyId, publicKey, permissions = ['sign_recovery_decision'], actor, reason, now = Date.now() } = {}) {
    if (!KEY_ID_RE.test(keyId ?? '')) throw new TypeError('Invalid key ID');
    if (typeof actor !== 'string' || !actor.trim() || actor.length > 200) throw new TypeError('Trust registry actor is required');
    if (typeof reason !== 'string' || reason.trim().length < 8 || reason.length > 1000) throw new TypeError('A trust reason of 8–1000 characters is required');
    const at = eventTimestamp(now);
    if (!Array.isArray(permissions) || permissions.length === 0 || permissions.some(p => p !== 'sign_recovery_decision')) throw new TypeError('Unsupported trust permission');
    const normalizedKey = validatePublicKey(publicKey);
    return this.#withLock(() => {
    const previous = this.state.keys[keyId];
    if (previous && previous.publicKey !== normalizedKey) throw fail('NOTIFICATION_TRUST_REGISTRY_KEY_ID_CONFLICT', 'Key ID is already bound to a different public key; use a new key ID');
    if (previous?.revoked) throw fail('NOTIFICATION_TRUST_REGISTRY_KEY_REVOKED', 'A revoked key ID cannot be reactivated; use a new key ID');
    if (previous) throw fail('NOTIFICATION_TRUST_REGISTRY_KEY_EXISTS', 'Key ID is already trusted');
    const next = structuredClone(this.state);
    next.revision++;
    next.keys[keyId] = { publicKey: normalizedKey, revoked: false, permissions: [...new Set(permissions)], trustedAt: at, trustedBy: actor.trim() };
    this.#appendEvent(next, { revision: next.revision, type: 'key-trusted', keyId, actor: actor.trim(), reason: reason.trim(), at });
    this.#save(next);
    return this.getKey(keyId);
    });
  }

  revokeKey({ keyId, actor, reason, now = Date.now() } = {}) {
    if (!KEY_ID_RE.test(keyId ?? '')) throw new TypeError('Invalid key ID');
    if (typeof actor !== 'string' || !actor.trim() || actor.length > 200) throw new TypeError('Trust registry actor is required');
    if (typeof reason !== 'string' || reason.trim().length < 8 || reason.length > 1000) throw new TypeError('A revocation reason of 8–1000 characters is required');
    const at = eventTimestamp(now);
    return this.#withLock(() => {
    const entry = this.state.keys[keyId];
    if (!entry) throw fail('NOTIFICATION_TRUST_REGISTRY_KEY_NOT_FOUND', 'Key ID is not registered');
    if (entry.revoked) return this.getKey(keyId);
    const next = structuredClone(this.state);
    next.revision++;
    next.keys[keyId] = { ...entry, revoked: true, revokedAt: at, revokedBy: actor.trim() };
    this.#appendEvent(next, { revision: next.revision, type: 'key-revoked', keyId, actor: actor.trim(), reason: reason.trim(), at });
    this.#save(next);
    return this.getKey(keyId);
    });
  }

  getKey(keyId) {
    this.#refresh();
    const entry = this.state.keys[keyId];
    return entry ? Object.freeze({ keyId, ...structuredClone(entry) }) : null;
  }

  getPublicKey(keyId, permission = 'sign_recovery_decision') {
    const entry = this.getKey(keyId);
    if (!entry || entry.revoked || !entry.permissions.includes(permission)) return null;
    return entry.publicKey;
  }

  isRevoked(keyId) { const entry = this.getKey(keyId); return Boolean(entry?.revoked); }
  list() { this.#refresh(); return Object.entries(this.state.keys).map(([keyId, entry]) => Object.freeze({ keyId, ...structuredClone(entry) })); }
  auditEvents() { this.#refresh(); return structuredClone(this.state.events); }
  get revision() { this.#refresh(); return this.state.revision; }
}
