import { closeSync, constants as fsConstants, fsyncSync, fstatSync, lstatSync, mkdirSync, openSync, opendirSync, readSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { basename, dirname, join, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { readBoundedFileSync } from './bounded-file-read.js';

const MAX_RECORDS = 5000;
const MAX_MESSAGE = 1000;
const MAX_EVENT_KEY = 180;
const MAX_STATE_BYTES_PER_RECORD = 16 * 1024;
const TYPES = new Set(['pause-warning', 'contribution-paused', 'capacity-reduction-warning', 'capacity-reduction-pending', 'capacity-reduced']);
const METADATA_FIELDS = new Set(['deadlineAt', 'idleMs', 'targetBytes', 'usedBytes', 'previousCapacityBytes', 'capacityBytes']);
const RECORD_FIELDS = new Set([
  'id', 'ownerIdentityId', 'type', 'message', 'createdAt', 'eventKey', 'metadata',
  'deliveryStatus', 'attempts', 'lastAttemptAt', 'deliveredAt', 'deliveryReceipt', 'viewedAt',
  'deliveryClaimToken', 'deliveryLeaseUntil', 'deliveryStartedAt',
  'deliveryAmbiguousAt', 'deliveryAmbiguityReason',
]);
const REQUIRED_RECORD_FIELDS = [
  'id', 'ownerIdentityId', 'type', 'message', 'createdAt', 'eventKey', 'metadata',
  'deliveryStatus', 'attempts', 'lastAttemptAt', 'deliveredAt', 'deliveryReceipt', 'viewedAt',
];
const stateByteLimit = maxRecords => 4096 + maxRecords * MAX_STATE_BYTES_PER_RECORD;
const isPlainObject = value => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
const isTimestamp = value => typeof value === 'string' && value.length > 0 && value.length <= 64 &&
  Number.isFinite(Date.parse(value));
const isNullableTimestamp = value => value === null || isTimestamp(value);

function openRegularFileNoFollow(path) {
  const fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw new Error('Notification state must be a regular non-symlink file');
    return { fd, stat };
  } catch (error) {
    closeSync(fd);
    throw error;
  }
}

function readBoundedStateFileSync(path, maxBytes) {
  const { fd, stat } = openRegularFileNoFollow(path);
  try {
    if (stat.size > maxBytes) {
      throw Object.assign(new Error('Persisted notification state exceeds the configured size limit; original file was preserved'), {
        code: 'NOTIFICATION_STORE_TOO_LARGE', statePath: path,
      });
    }
    const chunks = [];
    let total = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(64 * 1024, maxBytes + 1 - total));
      const bytesRead = readSync(fd, buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw Object.assign(new Error('Persisted notification state exceeds the configured size limit; original file was preserved'), {
          code: 'NOTIFICATION_STORE_TOO_LARGE', statePath: path,
        });
      }
      chunks.push(buffer.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks, total).toString('utf8');
  } finally { closeSync(fd); }
}

function sha256FileSync(path) {
  const { fd } = openRegularFileNoFollow(path);
  try {
    const hash = createHash('sha256');
    const buffer = Buffer.alloc(64 * 1024);
    for (;;) {
      const bytesRead = readSync(fd, buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      hash.update(buffer.subarray(0, bytesRead));
    }
    return hash.digest('hex');
  } finally { closeSync(fd); }
}
const nowIso = () => new Date().toISOString();
const sleep = ms => new Promise(resolveSleep => setTimeout(resolveSleep, ms));

function syncDirectoryEntry(directory) {
  const dirFd = openSync(directory, 'r');
  try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
}

function cleanText(value, max, label) {
  if (typeof value !== 'string' || !value.trim() || value.length > max) throw new TypeError(`Invalid ${label}`);
  return value.trim();
}

// Write side of the persisted timestamp schema (AUDIT_CURRENT_ZION P2-17):
// a clock returning unparseable text must fail at the mutation, not persist
// a record #load would reject as corrupt and brick the outbox on restart.
function cleanTimestamp(value) {
  const timestamp = cleanText(value, 64, 'timestamp');
  if (!isTimestamp(timestamp)) throw new TypeError('Invalid timestamp');
  return timestamp;
}

/** Durable owner-scoped notification outbox. Delivery is only confirmed by an adapter receipt. */
export class InactivityNotificationStore {
  /**
   * Read-only recovery assessment. It never restores, rewrites, or removes files.
   * The result deliberately exposes hashes and record IDs, not notification bodies.
   */
  static inspectRecovery({ statePath, maxRecords = MAX_RECORDS } = {}) {
    if (typeof statePath !== 'string' || !statePath.trim() || !Number.isSafeInteger(maxRecords) || maxRecords < 1 || maxRecords > MAX_RECORDS) {
      throw new TypeError('Invalid notification recovery inspection configuration');
    }
    const canonicalPath = resolve(statePath);
    const backupPath = `${canonicalPath}.last-good`;
    // Construct a branded instance so the private schema validator can be reused.
    // The probe path is intentionally unique and is never written by inspection.
    const validator = new InactivityNotificationStore({
      statePath: `${canonicalPath}.inspection-${randomUUID()}`, maxRecords,
    });
    validator.statePath = canonicalPath;

    const inspectFile = path => {
      let stat;
      try { stat = lstatSync(path); }
      catch (error) {
        if (error?.code === 'ENOENT') return { exists: false, valid: false, errorCode: 'NOT_FOUND' };
        throw error;
      }
      if (stat.isSymbolicLink() || !stat.isFile()) {
        return { exists: true, valid: false, errorCode: 'NOTIFICATION_RECOVERY_UNSAFE_FILE_TYPE' };
      }
      if (stat.size > stateByteLimit(maxRecords)) {
        return { exists: true, valid: false, sha256: sha256FileSync(path),
          errorCode: 'NOTIFICATION_STORE_TOO_LARGE' };
      }
      const raw = readBoundedStateFileSync(path, stateByteLimit(maxRecords));
      const sha256 = createHash('sha256').update(raw).digest('hex');
      try {
        const parsed = validator.#validatePersistedState(raw);
        return { exists: true, valid: true, sha256, recordCount: parsed.notifications.length,
          notificationIds: parsed.notifications.map(item => item.id) };
      } catch (error) {
        return { exists: true, valid: false, sha256, errorCode: error?.code || 'NOTIFICATION_RECOVERY_VALIDATION_FAILED' };
      }
    };

    const canonical = inspectFile(canonicalPath);
    const lastGood = inspectFile(backupPath);
    const ids = item => new Set(item.valid ? item.notificationIds : []);
    const canonicalIds = ids(canonical);
    const backupIds = ids(lastGood);
    const difference = canonical.valid && lastGood.valid ? {
      canonicalOnlyIds: [...canonicalIds].filter(id => !backupIds.has(id)),
      lastGoodOnlyIds: [...backupIds].filter(id => !canonicalIds.has(id)),
      canonicalOnlyCount: [...canonicalIds].filter(id => !backupIds.has(id)).length,
      lastGoodOnlyCount: [...backupIds].filter(id => !canonicalIds.has(id)).length,
    } : null;
    return Object.freeze({
      status: canonical.valid ? (lastGood.valid ? 'both-valid' : 'canonical-only-valid')
        : (lastGood.valid ? 'last-good-only-valid' : 'no-valid-snapshot'),
      canonical: Object.freeze({ exists: canonical.exists, valid: canonical.valid,
        ...(canonical.sha256 ? { sha256: canonical.sha256 } : {}),
        ...(canonical.recordCount !== undefined ? { recordCount: canonical.recordCount } : {}),
        ...(canonical.errorCode ? { errorCode: canonical.errorCode } : {}) }),
      lastGood: Object.freeze({ exists: lastGood.exists, valid: lastGood.valid,
        ...(lastGood.sha256 ? { sha256: lastGood.sha256 } : {}),
        ...(lastGood.recordCount !== undefined ? { recordCount: lastGood.recordCount } : {}),
        ...(lastGood.errorCode ? { errorCode: lastGood.errorCode } : {}) }),
      difference: difference ? Object.freeze(difference) : null,
      automaticRestorePerformed: false,
    });
  }

  /**
   * Explicit, optimistic-concurrency-checked recovery from the validated last-good snapshot.
   * Refuses to replace a valid canonical state and preserves corrupt bytes before replacement.
   */
  static async recoverLastGood({ statePath, confirmRestore = false, expectedCanonicalSha256, expectedLastGoodSha256,
    maxRecords = MAX_RECORDS, lockTimeoutMs = 10_000, staleLockMs = 30_000, syncDirectory = syncDirectoryEntry } = {}) {
    if (typeof statePath !== 'string' || !statePath.trim() || confirmRestore !== true ||
      !(expectedCanonicalSha256 === null || (typeof expectedCanonicalSha256 === 'string' && /^[a-f0-9]{64}$/i.test(expectedCanonicalSha256))) ||
      typeof expectedLastGoodSha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(expectedLastGoodSha256)) {
      throw Object.assign(new Error('Explicit confirmation and current inspection hashes are required for recovery'), {
        code: 'NOTIFICATION_RECOVERY_CONFIRMATION_REQUIRED',
      });
    }
    const canonicalPath = resolve(statePath);
    const probe = new InactivityNotificationStore({ statePath: `${canonicalPath}.recovery-probe-${randomUUID()}`,
      maxRecords, lockTimeoutMs, staleLockMs, syncDirectory });
    probe.statePath = canonicalPath;
    probe.lockPath = `${canonicalPath}.lock`;
    return probe.#withRecoveryLock(async () => {
      const backupPath = `${canonicalPath}.last-good`;
      const inspectRaw = path => {
        let stat;
        try { stat = lstatSync(path); }
        catch (error) { if (error?.code === 'ENOENT') return { exists: false, raw: null, sha256: null, oversized: false }; throw error; }
        if (stat.isSymbolicLink() || !stat.isFile()) throw Object.assign(new Error('Recovery only accepts regular, non-symlink files'), {
          code: 'NOTIFICATION_RECOVERY_UNSAFE_FILE_TYPE',
        });
        if (stat.size > stateByteLimit(maxRecords)) {
          // Hash by streaming so an oversized corrupt canonical file can still
          // be identified and preserved exactly without loading it in memory.
          return { exists: true, raw: null, sha256: sha256FileSync(path), oversized: true };
        }
        const raw = readBoundedStateFileSync(path, stateByteLimit(maxRecords));
        return { exists: true, raw, sha256: createHash('sha256').update(raw).digest('hex'), oversized: false };
      };
      const canonical = inspectRaw(canonicalPath);
      const backup = inspectRaw(backupPath);
      if (canonical.sha256 !== expectedCanonicalSha256 || backup.sha256 !== expectedLastGoodSha256) {
        throw Object.assign(new Error('Recovery files changed since inspection; inspect again before retrying'), {
          code: 'NOTIFICATION_RECOVERY_STALE_INSPECTION',
        });
      }
      if (!backup.exists) throw Object.assign(new Error('Last-good recovery snapshot does not exist'), { code: 'NOTIFICATION_RECOVERY_SNAPSHOT_MISSING' });
      let validatedBackup;
      try {
        if (backup.oversized) throw Object.assign(new Error('Last-good snapshot exceeds the configured size limit'), {
          code: 'NOTIFICATION_STORE_TOO_LARGE', statePath: backupPath,
        });
        validatedBackup = probe.#validatePersistedState(backup.raw);
      }
      catch (cause) { throw Object.assign(new Error('Last-good snapshot failed schema validation; canonical state was not changed', { cause }), {
        code: 'NOTIFICATION_RECOVERY_SNAPSHOT_INVALID',
      }); }
      if (canonical.exists) {
        try {
          if (canonical.oversized) throw Object.assign(new Error('Canonical state exceeds the configured size limit'), {
            code: 'NOTIFICATION_STORE_TOO_LARGE', statePath: canonicalPath,
          });
          probe.#validatePersistedState(canonical.raw);
          throw Object.assign(new Error('Refusing to overwrite a valid canonical notification state'), {
            code: 'NOTIFICATION_RECOVERY_CANONICAL_VALID',
          });
        } catch (error) {
          if (error?.code === 'NOTIFICATION_RECOVERY_CANONICAL_VALID') throw error;
          // Invalid canonical bytes must be preserved exactly before recovery.
        }
      }
      let preservedPath = null;
      const directory = dirname(canonicalPath);
      mkdirSync(directory, { recursive: true, mode: 0o700 });
      if (canonical.exists) {
        preservedPath = `${canonicalPath}.corrupt-${Date.now()}-${randomUUID()}`;
        let preserveFd;
        try {
          preserveFd = openSync(preservedPath, 'wx', 0o600);
          if (canonical.oversized) {
            const { fd: sourceFd } = openRegularFileNoFollow(canonicalPath);
            try {
              const hash = createHash('sha256');
              const buffer = Buffer.alloc(64 * 1024);
              for (;;) {
                const bytesRead = readSync(sourceFd, buffer, 0, buffer.length, null);
                if (bytesRead === 0) break;
                hash.update(buffer.subarray(0, bytesRead));
                writeFileSync(preserveFd, buffer.subarray(0, bytesRead));
              }
              if (hash.digest('hex') !== canonical.sha256) {
                throw Object.assign(new Error('Canonical state changed while preserving it; recovery aborted'), {
                  code: 'NOTIFICATION_RECOVERY_STALE_INSPECTION',
                });
              }
            } finally { closeSync(sourceFd); }
          } else {
            writeFileSync(preserveFd, canonical.raw, 'utf8');
          }
          fsyncSync(preserveFd);
          closeSync(preserveFd);
          preserveFd = undefined;
          syncDirectory(directory);
        } catch (error) {
          if (preserveFd !== undefined) { try { closeSync(preserveFd); } catch {} }
          try { unlinkSync(preservedPath); } catch {}
          throw Object.assign(new Error('Could not preserve corrupt canonical state; recovery aborted', { cause: error }), {
            code: 'NOTIFICATION_RECOVERY_PRESERVATION_FAILED', commitVisible: false,
          });
        }
      }
      const temp = `${canonicalPath}.${randomUUID()}.tmp`;
      let fd;
      try {
        fd = openSync(temp, 'wx', 0o600);
        writeFileSync(fd, `${JSON.stringify(validatedBackup)}\n`, 'utf8');
        fsyncSync(fd);
        closeSync(fd);
        fd = undefined;
        renameSync(temp, canonicalPath);
        try { syncDirectory(directory); }
        catch (cause) { throw Object.assign(new Error('Recovery file is visible but directory durability could not be confirmed', { cause }), {
          code: 'NOTIFICATION_RECOVERY_DURABILITY_UNCONFIRMED', commitVisible: true,
        }); }
      } catch (error) {
        if (fd !== undefined) { try { closeSync(fd); } catch {} }
        try { unlinkSync(temp); } catch {}
        throw error;
      }
      const restoredRaw = readBoundedStateFileSync(canonicalPath, stateByteLimit(maxRecords));
      probe.#validatePersistedState(restoredRaw);
      const restoredSha256 = createHash('sha256').update(restoredRaw).digest('hex');
      const audit = Object.freeze({ schemaVersion: 1, operation: 'notification-store-recovery', status: 'restored',
        confirmed: true, source: 'last-good', canonicalPath, previousCanonicalSha256: expectedCanonicalSha256,
        sourceSnapshotSha256: expectedLastGoodSha256, restoredSha256,
        restoredRecordCount: validatedBackup.notifications.length, preservedCorruptPath: preservedPath,
        automaticRestorePerformed: false, restoredAt: nowIso() });
      const auditPath = `${canonicalPath}.recovery-audit-${Date.now()}-${randomUUID()}.json`;
      let auditFd;
      try {
        auditFd = openSync(auditPath, 'wx', 0o600);
        writeFileSync(auditFd, `${JSON.stringify(audit, null, 2)}\n`, 'utf8');
        fsyncSync(auditFd);
        closeSync(auditFd);
        auditFd = undefined;
        syncDirectory(directory);
      } catch (cause) {
        if (auditFd !== undefined) { try { closeSync(auditFd); } catch {} }
        throw Object.assign(new Error('Recovery is visible and verified, but the durable audit record could not be confirmed', { cause }), {
          code: 'NOTIFICATION_RECOVERY_AUDIT_UNCONFIRMED', commitVisible: true, restoredSha256,
          preservedCorruptPath: preservedPath, auditPath,
        });
      }
      return Object.freeze({ status: 'restored', restoredSha256,
        restoredRecordCount: validatedBackup.notifications.length, preservedCorruptPath: preservedPath,
        auditPath, source: 'last-good', automaticRestorePerformed: false, audit });
    });
  }

  constructor(options = {}) {
    const known = ['statePath', 'now', 'maxRecords', 'lockTimeoutMs', 'staleLockMs', 'syncDirectory'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !known.includes(k))) throw new TypeError('Unknown inactivity notification store option');
    const { statePath, now = nowIso, maxRecords = MAX_RECORDS, lockTimeoutMs = 10_000, staleLockMs = 30_000, syncDirectory = syncDirectoryEntry } = options;
    if (typeof statePath !== 'string' || !statePath.trim() || typeof now !== 'function' || typeof syncDirectory !== 'function' || !Number.isSafeInteger(maxRecords) || maxRecords < 1 || maxRecords > MAX_RECORDS || !Number.isSafeInteger(lockTimeoutMs) || lockTimeoutMs < 100 || lockTimeoutMs > 120_000 || !Number.isSafeInteger(staleLockMs) || staleLockMs < 1_000 || staleLockMs > 24 * 60 * 60 * 1000) {
      throw new TypeError('Invalid inactivity notification store configuration');
    }
    this.statePath = resolve(statePath);
    this.now = now;
    this.maxRecords = maxRecords;
    this.lockTimeoutMs = lockTimeoutMs;
    this.staleLockMs = staleLockMs;
    this.syncDirectory = syncDirectory;
    this.lockPath = `${this.statePath}.lock`;
    this.queue = Promise.resolve();
    this.state = this.#load();
    this.persistedStateSnapshot = structuredClone(this.state);
  }

  async #withRecoveryLock(operation) {
    const next = this.queue.then(async () => {
      const release = await this.#acquireFileLock();
      try { return await operation(); } finally { release(); }
    });
    this.queue = next.then(() => undefined, () => undefined);
    return next;
  }

  async #exclusive(operation) {
    const next = this.queue.then(async () => {
      const release = await this.#acquireFileLock();
      try {
        // Validate/reload the canonical snapshot before cleanup. If it is corrupt,
        // preserve temp files as forensic/recovery evidence rather than deleting them.
        this.state = this.#load();
        this.persistedStateSnapshot = structuredClone(this.state);
        // A previous process may have died before renaming its temp snapshot.
        // Clean only exact store-generated UUID temp names after canonical validation.
        this.#cleanupAbandonedTempFiles();
        return await operation();
      } finally {
        release();
      }
    });
    this.queue = next.then(() => undefined, () => undefined);
    return next;
  }

  async #acquireFileLock() {
    mkdirSync(dirname(this.statePath), { recursive: true, mode: 0o700 });
    const startedAt = Date.now();
    const token = randomUUID();
    while (Date.now() - startedAt <= this.lockTimeoutMs) {
      let fd;
      try {
        fd = openSync(this.lockPath, 'wx', 0o600);
        writeFileSync(fd, `${JSON.stringify({ pid: process.pid, token, createdAt: Date.now() })}\n`, 'utf8');
        fsyncSync(fd);
        closeSync(fd);
        fd = undefined;
        return () => {
          try {
            const lockStat = lstatSync(this.lockPath);
            if (lockStat.isSymbolicLink() || !lockStat.isFile() || lockStat.size > 4096) {
              throw new Error('Notification lock must be a bounded regular non-symlink file');
            }
            const current = JSON.parse(readBoundedFileSync(this.lockPath, 4096).toString('utf8'));
            if (current?.token === token && current?.pid === process.pid) unlinkSync(this.lockPath);
          } catch (error) {
            if (error?.code !== 'ENOENT') throw error;
          }
        };
      } catch (error) {
        if (fd !== undefined) { try { closeSync(fd); } catch {} }
        if (error?.code !== 'EEXIST') throw error;
        this.#removeStaleLockIfSafe();
        await sleep(10 + Math.floor(Math.random() * 20));
      }
    }
    throw Object.assign(new Error('Timed out waiting for notification outbox file lock'), { code: 'NOTIFICATION_STORE_LOCK_TIMEOUT' });
  }

  #cleanupAbandonedTempFiles() {
    const directory = dirname(this.statePath);
    const prefix = `${basename(this.statePath)}.`;
    const suffixPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.tmp$/i;
    const dir = opendirSync(directory);
    let scanned = 0;
    try {
    for (let entry = dir.readSync(); entry; entry = dir.readSync()) {
      scanned += 1;
      if (scanned > 1_000_000) throw new Error('Notification directory exceeds scan limit');
      const name = entry.name;
      if (!name.startsWith(prefix)) continue;
      const tail = name.slice(prefix.length);
      const backupTempPattern = /^last-good\.[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.tmp$/i;
      if (!suffixPattern.test(tail) && !backupTempPattern.test(tail)) continue;
      const candidate = join(directory, `${prefix}${tail}`);
      let stat;
      try { stat = lstatSync(candidate); }
      catch (error) { if (error?.code === 'ENOENT') continue; throw error; }
      // Never recurse into directories or follow symlinks during crash cleanup.
      if (stat.isFile() || stat.isSymbolicLink()) {
        try { unlinkSync(candidate); } catch (error) { if (error?.code !== 'ENOENT') throw error; }
      }
    }
    } finally { dir.closeSync(); }
  }

  #removeStaleLockIfSafe() {
    let stat;
    try { stat = lstatSync(this.lockPath); }
    catch (error) { if (error?.code === 'ENOENT') return; throw error; }
    if (stat.isSymbolicLink() || !stat.isFile()) throw new Error('Notification lock must be a regular non-symlink file');
    let lock;
    try { lock = stat.size <= 4096 ? JSON.parse(readBoundedFileSync(this.lockPath, 4096).toString('utf8')) : null; } catch { lock = null; }
    if (lock && Number.isSafeInteger(lock.pid) && lock.pid > 0) {
      try { process.kill(lock.pid, 0); return; }
      catch (error) {
        if (error?.code !== 'ESRCH') return; // EPERM means the process may still be alive.
      }
      try {
        const currentStat = lstatSync(this.lockPath);
        const current = currentStat.isFile() && !currentStat.isSymbolicLink() && currentStat.size <= 4096
          ? JSON.parse(readBoundedFileSync(this.lockPath, 4096).toString('utf8')) : null;
        if (current?.pid === lock.pid && current?.token === lock.token) unlinkSync(this.lockPath);
      } catch (error) { if (error?.code !== 'ENOENT') throw error; }
      return;
    }
    // An incomplete lock write is recoverable only after the full stale window.
    if (Date.now() - stat.mtimeMs > this.staleLockMs) {
      try { unlinkSync(this.lockPath); } catch (error) { if (error?.code !== 'ENOENT') throw error; }
    }
  }

  enqueue(args = {}) {
    if (!args || typeof args !== 'object' || Array.isArray(args) ||
        Reflect.ownKeys(args).some(k => !['ownerIdentityId', 'event', 'eventKey'].includes(k))) throw new TypeError('Unknown notification enqueue option');
    const { ownerIdentityId, event, eventKey = null } = args;
    const owner = cleanText(ownerIdentityId, 256, 'owner identity');
    if (!event || typeof event !== 'object' || !TYPES.has(event.type)) throw new TypeError('Invalid inactivity notification event');
    const type = event.type;
    const message = cleanText(event.message, MAX_MESSAGE, 'notification message');
    const key = eventKey === null ? null : cleanText(eventKey, MAX_EVENT_KEY, 'notification event key');
    return this.#exclusive(async () => {
      if (key) {
        const existing = this.state.notifications.find(item => item.ownerIdentityId === owner && item.eventKey === key);
        if (existing) return Object.freeze({ created: false, notification: Object.freeze({ ...existing }) });
      }
      if (this.state.notifications.length >= this.maxRecords) {
        // Evict only old delivered records; pending notifications are never silently dropped.
        const removable = this.state.notifications.findIndex(item => item.deliveryStatus === 'delivered');
        if (removable < 0) throw Object.assign(new Error('Notification outbox is full; pending notifications were preserved'), { code: 'NOTIFICATION_OUTBOX_FULL' });
        this.state.notifications.splice(removable, 1);
      }
      const record = {
        id: randomUUID(), ownerIdentityId: owner, type, message,
        createdAt: cleanTimestamp(this.now()), eventKey: key,
        metadata: this.#safeMetadata(event), deliveryStatus: 'pending', attempts: 0,
        lastAttemptAt: null, deliveredAt: null, deliveryReceipt: null, viewedAt: null,
      };
      this.state.notifications.push(record);
      this.#save();
      return Object.freeze({ created: true, notification: Object.freeze({ ...record }) });
    });
  }

  list(ownerIdentityId, args = {}) {
    if (!args || typeof args !== 'object' || Array.isArray(args) ||
        Reflect.ownKeys(args).some(k => !['status', 'limit'].includes(k))) throw new TypeError('Unknown notification list option');
    const { status = 'all', limit = 100 } = args;
    const owner = cleanText(ownerIdentityId, 256, 'owner identity');
    if (!['all', 'pending', 'delivered', 'ambiguous'].includes(status) || !Number.isSafeInteger(limit) || limit < 1 || limit > 500) throw new TypeError('Invalid notification list options');
    return this.#exclusive(async () => Object.freeze(this.state.notifications
      .filter(item => item.ownerIdentityId === owner && (status === 'all' || item.deliveryStatus === status))
      .slice(-limit).reverse().map(item => Object.freeze({ ...item }))));
  }

  claimDelivery(ownerIdentityId, notificationId, args = {}) {
    if (!args || typeof args !== 'object' || Array.isArray(args) ||
        Reflect.ownKeys(args).some(k => !['leaseMs'].includes(k))) throw new TypeError('Unknown notification claim option');
    const { leaseMs = 120_000 } = args;
    const owner = cleanText(ownerIdentityId, 256, 'owner identity');
    const id = cleanText(notificationId, 64, 'notification ID');
    if (!Number.isSafeInteger(leaseMs) || leaseMs < 1_000 || leaseMs > 15 * 60 * 1000) throw new TypeError('Invalid delivery lease duration');
    return this.#exclusive(async () => {
      const record = this.#findOwned(owner, id);
      if (record.deliveryStatus === 'delivered') return null;
      const nowMs = Date.parse(cleanTimestamp(this.now()));
      const leaseUntilMs = Date.parse(record.deliveryLeaseUntil ?? '');
      if (Number.isFinite(leaseUntilMs) && leaseUntilMs > nowMs) return null;
      // A process that died after persisting dispatch intent may have reached the provider.
      // Never blindly resend it: convert the expired in-flight attempt to ambiguous.
      if (record.deliveryStatus === 'pending' && record.deliveryStartedAt !== undefined) {
        record.deliveryStatus = 'ambiguous';
        record.deliveryAmbiguousAt = cleanTimestamp(this.now());
        record.deliveryAmbiguityReason = 'worker-crash-during-delivery';
        delete record.deliveryStartedAt;
        delete record.deliveryClaimToken;
        delete record.deliveryLeaseUntil;
        this.#save();
        return null;
      }
      const claimToken = randomUUID();
      // Compute before mutating so an out-of-range clock cannot leave a
      // claim token without its lease in memory.
      const leaseUntil = new Date(nowMs + leaseMs).toISOString();
      record.deliveryClaimToken = claimToken;
      record.deliveryLeaseUntil = leaseUntil;
      this.#save();
      return Object.freeze({ claimToken, leaseUntil: record.deliveryLeaseUntil, id: record.id });
    });
  }

  markDeliveryStarted(ownerIdentityId, notificationId, claimToken) {
    const owner = cleanText(ownerIdentityId, 256, 'owner identity');
    const id = cleanText(notificationId, 64, 'notification ID');
    const token = cleanText(claimToken, 64, 'delivery claim token');
    return this.#exclusive(async () => {
      const record = this.#findOwned(owner, id);
      if (record.deliveryClaimToken !== token) throw new Error('Delivery claim is no longer valid');
      if (record.deliveryStatus !== 'pending') throw new Error('Notification is not pending delivery');
      record.deliveryStartedAt = cleanTimestamp(this.now());
      this.#save();
      return Object.freeze({ ...record });
    });
  }

  markDeliveryAmbiguous(ownerIdentityId, notificationId, claimToken, reason = 'provider-outcome-unknown') {
    const owner = cleanText(ownerIdentityId, 256, 'owner identity');
    const id = cleanText(notificationId, 64, 'notification ID');
    const token = cleanText(claimToken, 64, 'delivery claim token');
    const safeReason = cleanText(reason, 120, 'ambiguity reason').replace(/[^a-zA-Z0-9._:-]/gu, '-');
    return this.#exclusive(async () => {
      const record = this.#findOwned(owner, id);
      if (record.deliveryClaimToken !== token) throw new Error('Delivery claim is no longer valid');
      if (record.deliveryStatus === 'delivered') return Object.freeze({ ...record });
      record.deliveryStatus = 'ambiguous';
      record.deliveryAmbiguousAt = cleanTimestamp(this.now());
      record.deliveryAmbiguityReason = safeReason;
      delete record.deliveryClaimToken;
      delete record.deliveryLeaseUntil;
      delete record.deliveryStartedAt;
      this.#save();
      return Object.freeze({ ...record });
    });
  }

  resolveDeliveryAmbiguity(ownerIdentityId, notificationId, claimToken, outcome, receipt = null) {
    const owner = cleanText(ownerIdentityId, 256, 'owner identity');
    const id = cleanText(notificationId, 64, 'notification ID');
    const token = cleanText(claimToken, 64, 'delivery claim token');
    if (!['delivered', 'not-delivered', 'unknown'].includes(outcome)) throw new TypeError('Invalid ambiguity resolution outcome');
    const safeReceipt = outcome === 'delivered' ? cleanText(receipt, 256, 'provider delivery receipt') : null;
    return this.#exclusive(async () => {
      const record = this.#findOwned(owner, id);
      if (record.deliveryClaimToken !== token) throw new Error('Delivery claim is no longer valid');
      if (record.deliveryStatus !== 'ambiguous') throw new Error('Notification is not awaiting reconciliation');
      if (outcome === 'delivered') {
        record.deliveryStatus = 'delivered';
        record.deliveryReceipt = safeReceipt;
        record.deliveredAt = cleanTimestamp(this.now());
        delete record.deliveryAmbiguousAt;
        delete record.deliveryAmbiguityReason;
      } else if (outcome === 'not-delivered') {
        record.deliveryStatus = 'pending';
        record.lastAttemptAt = cleanTimestamp(this.now());
        delete record.deliveryAmbiguousAt;
        delete record.deliveryAmbiguityReason;
      } else {
        record.deliveryAmbiguousAt = cleanTimestamp(this.now());
      }
      delete record.deliveryClaimToken;
      delete record.deliveryLeaseUntil;
      this.#save();
      return Object.freeze({ ...record });
    });
  }

  releaseDeliveryClaim(ownerIdentityId, notificationId, claimToken) {
    const owner = cleanText(ownerIdentityId, 256, 'owner identity');
    const id = cleanText(notificationId, 64, 'notification ID');
    const token = cleanText(claimToken, 64, 'delivery claim token');
    return this.#exclusive(async () => {
      const record = this.#findOwned(owner, id);
      if (record.deliveryClaimToken !== token) return false;
      delete record.deliveryClaimToken;
      delete record.deliveryLeaseUntil;
      delete record.deliveryStartedAt;
      this.#save();
      return true;
    });
  }

  recordAttempt(ownerIdentityId, notificationId, claimToken = null) {
    const owner = cleanText(ownerIdentityId, 256, 'owner identity');
    const id = cleanText(notificationId, 64, 'notification ID');
    return this.#exclusive(async () => {
      const record = this.#findOwned(owner, id);
      if (claimToken !== null && record.deliveryClaimToken !== claimToken) throw new Error('Delivery claim is no longer valid');
      if (record.deliveryStatus === 'delivered') return Object.freeze({ ...record });
      record.attempts += 1;
      record.lastAttemptAt = cleanTimestamp(this.now());
      this.#save();
      return Object.freeze({ ...record });
    });
  }

  confirmDelivered(ownerIdentityId, notificationId, providerReceipt, claimToken = null) {
    const owner = cleanText(ownerIdentityId, 256, 'owner identity');
    const id = cleanText(notificationId, 64, 'notification ID');
    const receipt = cleanText(providerReceipt, 256, 'provider delivery receipt');
    return this.#exclusive(async () => {
      const record = this.#findOwned(owner, id);
      if (claimToken !== null && record.deliveryClaimToken !== claimToken) throw new Error('Delivery claim is no longer valid');
      if (record.deliveryStatus === 'delivered') {
        if (record.deliveryReceipt !== receipt) throw new Error('Conflicting delivery receipt for an already delivered notification');
        return Object.freeze({ ...record });
      }
      record.deliveryStatus = 'delivered';
      record.deliveredAt = cleanTimestamp(this.now());
      record.deliveryReceipt = receipt;
      delete record.deliveryClaimToken;
      delete record.deliveryLeaseUntil;
      delete record.deliveryStartedAt;
      this.#save();
      return Object.freeze({ ...record });
    });
  }

  markViewed(ownerIdentityId, notificationId) {
    const owner = cleanText(ownerIdentityId, 256, 'owner identity');
    const id = cleanText(notificationId, 64, 'notification ID');
    return this.#exclusive(async () => {
      const record = this.#findOwned(owner, id);
      if (!record.viewedAt) { record.viewedAt = cleanTimestamp(this.now()); this.#save(); }
      return Object.freeze({ ...record });
    });
  }

  #findOwned(owner, id) {
    const record = this.state.notifications.find(item => item.id === id && item.ownerIdentityId === owner);
    if (!record) throw Object.assign(new Error('Notification not found for authenticated owner'), { code: 'NOTIFICATION_NOT_FOUND' });
    return record;
  }

  #safeMetadata(event) {
    const allowed = ['deadlineAt', 'idleMs', 'targetBytes', 'usedBytes', 'previousCapacityBytes', 'capacityBytes'];
    return Object.fromEntries(allowed.filter(key => Number.isSafeInteger(event[key]) && event[key] >= 0).map(key => [key, event[key]]));
  }

  #load() {
    let stat;
    try { stat = lstatSync(this.statePath); }
    catch (error) { if (error?.code === 'ENOENT') return { version: 1, notifications: [] }; throw error; }
    if (stat.isSymbolicLink() || !stat.isFile()) throw new Error('Notification state must be a regular non-symlink file');
    if (stat.size > stateByteLimit(this.maxRecords)) {
      throw Object.assign(new Error('Persisted notification state exceeds the configured size limit; original file was preserved'), {
        code: 'NOTIFICATION_STORE_TOO_LARGE', statePath: this.statePath,
      });
    }
    return this.#validatePersistedState(readBoundedStateFileSync(this.statePath, stateByteLimit(this.maxRecords)));
  }

  #validateStateObject(value) {
    // Closed v1 persisted shape (docs/WHITEPAPER.md section 12;
    // AUDIT_CURRENT_ZION P2-17): unknown fields, unbounded metadata and
    // oversized receipts/reasons fail closed instead of being carried
    // forward into every subsequent rewrite.
    if (!isPlainObject(value) || Object.keys(value).length !== 2 ||
      !Object.hasOwn(value, 'version') || !Object.hasOwn(value, 'notifications') ||
      value.version !== 1 || !Array.isArray(value.notifications) || value.notifications.length > this.maxRecords) {
      throw Object.assign(new Error('Invalid persisted notification state; original file was preserved'), {
        code: 'NOTIFICATION_STORE_INVALID_STATE', statePath: this.statePath,
      });
    }
    const seenIds = new Set();
    const seenOwnerEventKeys = new Set();
    for (const item of value.notifications) {
      if (!isPlainObject(item) ||
        !Object.keys(item).every(field => RECORD_FIELDS.has(field)) ||
        !REQUIRED_RECORD_FIELDS.every(field => Object.hasOwn(item, field)) ||
        typeof item.id !== 'string' || !item.id.trim() || item.id.length > 64 ||
        typeof item.ownerIdentityId !== 'string' || !item.ownerIdentityId.trim() || item.ownerIdentityId.length > 256 ||
        !TYPES.has(item.type) || typeof item.message !== 'string' || !item.message.trim() || item.message.length > MAX_MESSAGE ||
        !['pending', 'delivered', 'ambiguous'].includes(item.deliveryStatus) || !Number.isSafeInteger(item.attempts) || item.attempts < 0 ||
        !isPlainObject(item.metadata) ||
        !Object.entries(item.metadata).every(([field, fieldValue]) => METADATA_FIELDS.has(field) &&
          Number.isSafeInteger(fieldValue) && fieldValue >= 0) ||
        !isTimestamp(item.createdAt) ||
        !(item.eventKey === null || (typeof item.eventKey === 'string' && item.eventKey.trim() &&
          item.eventKey.length <= MAX_EVENT_KEY)) ||
        !isNullableTimestamp(item.lastAttemptAt) || !isNullableTimestamp(item.viewedAt) ||
        (item.deliveryStatus === 'delivered'
          ? (typeof item.deliveryReceipt !== 'string' || !item.deliveryReceipt.trim() ||
            item.deliveryReceipt.length > 256 || !isTimestamp(item.deliveredAt))
          : (item.deliveryReceipt !== null || item.deliveredAt !== null)) ||
        (item.deliveryStartedAt !== undefined && (item.deliveryStatus !== 'pending' ||
          item.deliveryClaimToken === undefined || !isTimestamp(item.deliveryStartedAt))) ||
        ((item.deliveryClaimToken === undefined) !== (item.deliveryLeaseUntil === undefined)) ||
        (item.deliveryClaimToken !== undefined && (typeof item.deliveryClaimToken !== 'string' || !item.deliveryClaimToken.trim() ||
          item.deliveryClaimToken.length > 64 || !isTimestamp(item.deliveryLeaseUntil))) ||
        (item.deliveryStatus === 'delivered' && item.deliveryClaimToken !== undefined) ||
        (item.deliveryStatus === 'ambiguous'
          ? (!isTimestamp(item.deliveryAmbiguousAt) || typeof item.deliveryAmbiguityReason !== 'string' ||
            item.deliveryAmbiguityReason.length > 120 || !/^[a-zA-Z0-9._:-]+$/.test(item.deliveryAmbiguityReason))
          : (item.deliveryAmbiguousAt !== undefined || item.deliveryAmbiguityReason !== undefined))) {
        throw Object.assign(new Error('Invalid persisted notification record; original file was preserved'), {
          code: 'NOTIFICATION_STORE_INVALID_RECORD', statePath: this.statePath,
        });
      }
      if (seenIds.has(item.id)) throw Object.assign(new Error('Duplicate notification ID in persisted state; original file was preserved'), {
        code: 'NOTIFICATION_STORE_DUPLICATE_ID', statePath: this.statePath,
      });
      seenIds.add(item.id);
      if (typeof item.eventKey === 'string' && item.eventKey.length > 0) {
        const ownerEventKey = `${item.ownerIdentityId}\u0000${item.eventKey}`;
        if (seenOwnerEventKeys.has(ownerEventKey)) throw Object.assign(new Error('Duplicate owner-scoped event key in persisted state; original file was preserved'), {
          code: 'NOTIFICATION_STORE_DUPLICATE_EVENT_KEY', statePath: this.statePath,
        });
        seenOwnerEventKeys.add(ownerEventKey);
      }
    }
    return value;
  }

  #writeLastGoodSnapshot(directory) {
    // Preserve the last canonical state before replacing it. This is a recovery
    // artifact only: startup never restores it automatically because it may be stale.
    let canonical;
    try {
      const stat = lstatSync(this.statePath);
      if (stat.isSymbolicLink() || !stat.isFile()) throw new Error('Notification state must be a regular non-symlink file');
      canonical = readBoundedStateFileSync(this.statePath, stateByteLimit(this.maxRecords));
    }
    catch (error) { if (error?.code === 'ENOENT') return; throw error; }
    const parsed = this.#validatePersistedState(canonical);
    const backupPath = `${this.statePath}.last-good`;
    const backupTemp = `${backupPath}.${randomUUID()}.tmp`;
    let backupFd;
    try {
      backupFd = openSync(backupTemp, 'wx', 0o600);
      writeFileSync(backupFd, `${JSON.stringify(parsed)}\n`, 'utf8');
      fsyncSync(backupFd);
      closeSync(backupFd);
      backupFd = undefined;
      renameSync(backupTemp, backupPath);
      this.syncDirectory(directory);
    } catch (error) {
      if (backupFd !== undefined) { try { closeSync(backupFd); } catch {} }
      try { unlinkSync(backupTemp); } catch {}
      throw Object.assign(new Error('Could not persist last-good recovery snapshot; canonical state was not changed', { cause: error }), {
        code: 'NOTIFICATION_STORE_RECOVERY_SNAPSHOT_FAILED', commitVisible: false,
      });
    }
  }

  #validatePersistedState(serialized) {
    let value;
    try { value = typeof serialized === 'string' ? JSON.parse(serialized) : serialized; }
    catch (cause) {
      throw Object.assign(new Error('Persisted notification state is not valid JSON; original file was preserved', { cause }), {
        code: 'NOTIFICATION_STORE_CORRUPT', statePath: this.statePath,
      });
    }
    // Reuse the exact validation path for canonical and recovery snapshots by
    // temporarily validating the parsed object through a pure schema helper.
    return this.#validateStateObject(value);
  }

  #save() {
    const directory = dirname(this.statePath);
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const temp = `${this.statePath}.${randomUUID()}.tmp`;
    let fd;
    try {
      // Mirror the load schema on write: never persist a snapshot the next
      // restart would refuse as corrupt. Throwing here leaves the canonical
      // file untouched and restores in-memory state from the last snapshot.
      const serialized = `${JSON.stringify(this.state)}\n`;
      if (Buffer.byteLength(serialized, 'utf8') > stateByteLimit(this.maxRecords)) {
        throw Object.assign(new Error('Refusing to persist oversized notification state; original file was preserved'), {
          code: 'NOTIFICATION_STORE_TOO_LARGE', statePath: this.statePath,
        });
      }
      this.#validatePersistedState(serialized);
      this.#writeLastGoodSnapshot(directory);
      fd = openSync(temp, 'wx', 0o600);
      writeFileSync(fd, serialized, 'utf8');
      fsyncSync(fd);
      closeSync(fd);
      fd = undefined;
      renameSync(temp, this.statePath);
    } catch (error) {
      if (fd !== undefined) { try { closeSync(fd); } catch {} }
      try { unlinkSync(temp); } catch {}
      // Before rename, no commit is visible at the canonical path: restore memory.
      this.state = structuredClone(this.persistedStateSnapshot);
      throw error;
    }

    // After rename the new snapshot is visible. Do not roll memory back if directory
    // fsync fails: that would disagree with the canonical file currently on disk.
    // Surface the durability uncertainty so callers can avoid external side effects;
    // the next operation reloads the canonical file under the lock.
    this.persistedStateSnapshot = structuredClone(this.state);
    try {
      this.syncDirectory(directory);
    } catch (cause) {
      throw Object.assign(new Error('Notification state was atomically replaced, but directory durability could not be confirmed', { cause }), {
        code: 'NOTIFICATION_STORE_DURABILITY_UNCONFIRMED',
        commitVisible: true,
      });
    }
  }
}

/** Bridges policy events to the durable outbox. Optional inline delivery is fenced
 * with the same claim/intent/ambiguity protocol as the background worker. */
export function createInactivityNotificationAdapter(options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
    Reflect.ownKeys(options).some(k => !['store','ownerIdentityId','deliver'].includes(k))) throw new TypeError('Unknown inactivity notification adapter option');
  const { store, ownerIdentityId, deliver = null } = options;
  if (!store || typeof store.enqueue !== 'function' || typeof store.list !== 'function' ||
      typeof store.claimDelivery !== 'function' || typeof store.recordAttempt !== 'function' ||
      typeof store.markDeliveryStarted !== 'function' || typeof store.markDeliveryAmbiguous !== 'function' ||
      typeof store.releaseDeliveryClaim !== 'function' || typeof store.confirmDelivered !== 'function' ||
      typeof ownerIdentityId !== 'string' || !ownerIdentityId.trim() ||
      (deliver !== null && typeof deliver !== 'function')) throw new TypeError('Invalid inactivity notification adapter configuration');
  return async event => {
    const eventKey = event?.type && Number.isSafeInteger(event.deadlineAt) ? `${event.type}:${event.deadlineAt}` : null;
    const result = await store.enqueue({ ownerIdentityId, event, eventKey });
    const notification = result.notification;
    if (!deliver) return Object.freeze({ queued: true, delivered: notification.deliveryStatus === 'delivered', id: notification.id });
    if (notification.deliveryStatus === 'delivered') return Object.freeze({ queued: true, delivered: true, id: notification.id });
    if (notification.deliveryStatus === 'ambiguous') return Object.freeze({ queued: true, delivered: false, ambiguous: true, id: notification.id });

    const claim = await store.claimDelivery(ownerIdentityId, notification.id);
    if (!claim) {
      const current = (await store.list(ownerIdentityId, { limit: 500 })).find(item => item.id === notification.id);
      return Object.freeze({ queued: true, delivered: current?.deliveryStatus === 'delivered',
        ambiguous: current?.deliveryStatus === 'ambiguous', id: notification.id });
    }
    let dispatchStarted = false;
    try {
      await store.recordAttempt(ownerIdentityId, notification.id, claim.claimToken);
      await store.markDeliveryStarted(ownerIdentityId, notification.id, claim.claimToken);
      dispatchStarted = true;
      let delivery;
      try {
        delivery = await deliver(Object.freeze({ ...notification,
          idempotencyKey: `zion-inactivity-notification:${notification.id}` }));
      } catch (error) {
        await store.markDeliveryAmbiguous(ownerIdentityId, notification.id, claim.claimToken,
          error?.code || 'provider-outcome-unknown');
        dispatchStarted = false;
        return Object.freeze({ queued: true, delivered: false, ambiguous: true, id: notification.id });
      }
      if (delivery?.delivered === true && typeof delivery.receipt === 'string' && delivery.receipt.trim()) {
        try {
          await store.confirmDelivered(ownerIdentityId, notification.id, delivery.receipt, claim.claimToken);
          dispatchStarted = false;
          return Object.freeze({ queued: true, delivered: true, id: notification.id });
        } catch {
          try {
            await store.markDeliveryAmbiguous(ownerIdentityId, notification.id, claim.claimToken, 'receipt-persistence-failed');
            dispatchStarted = false;
          } catch { /* Keep durable intent + lease so expiry recovery fences a resend. */ }
          return Object.freeze({ queued: true, delivered: false, ambiguous: true, id: notification.id });
        }
      }
      // An explicit negative response is the adapter contract for a known non-delivery.
      await store.releaseDeliveryClaim(ownerIdentityId, notification.id, claim.claimToken);
      dispatchStarted = false;
      return Object.freeze({ queued: true, delivered: false, id: notification.id });
    } catch {
      if (dispatchStarted) {
        try { await store.markDeliveryAmbiguous(ownerIdentityId, notification.id, claim.claimToken, 'delivery-state-persistence-failed'); } catch {}
      } else {
        try { await store.releaseDeliveryClaim(ownerIdentityId, notification.id, claim.claimToken); } catch {}
      }
      return Object.freeze({ queued: true, delivered: false, ambiguous: dispatchStarted, id: notification.id });
    }
  };
}
