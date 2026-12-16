import { randomBytes } from 'node:crypto';
import {
  chmodSync, closeSync, constants as fsConstants, fsyncSync, lstatSync,
  mkdirSync, openSync, readFileSync, renameSync, rmSync, unlinkSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';

// Transactional nullifier+lease+manifest store for voucher store admission
// (docs/voucher-admission-store.md). Same-host / shared-filesystem only:
// a lock file serializes check-and-commit across processes, and the state
// file is replaced by atomic rename (the commit point). Synchronous by
// design so VoucherStoreAdmission.redeem() stays synchronous. This proves
// nothing about multi-host/NFS locking or public-network behavior.

const ID = /^[a-f0-9]{64}$/;
const SAMPLE_KEY = /^[a-f0-9]{64}:\d{1,6}:\d{1,6}:[a-f0-9]{64}$/;
const VERSION = 7; // v1 (no accounting) / v2 (no manifests) / v3 (no issuer attribution) / v4 (no repair attempts) / v5 (no revoked subjects) / v6 (no revoked issuers) migrate on write
const MAX_DATA_BYTES = 4 * 1024 * 1024;
const SAMPLE_BYTES = 256;
const MANIFEST_FIELDS = ['manifestId', 'ownerNodeId', 'k', 'n', 'originalLength',
  'shardBytes', 'originalDigest', 'epoch', 'shards'];
const SHARD_FIELDS = ['index', 'nodeId', 'failureDomain', 'digest', 'bytes', 'segmentDigests'];
const MAX_FILE_BYTES = 32 * 1024 * 1024;
const LEASE_FIELDS = ['leaseId', 'subjectNodeId', 'failureDomain', 'quotaBytes', 'issuedAt', 'expiresAt', 'usedBytes', 'creditedBytes', 'issuerNodeId'];
const LEASE_FIELDS_V23 = LEASE_FIELDS.slice(0, 8);
const LEASE_FIELDS_V1 = LEASE_FIELDS.slice(0, 6);
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const sleepSync = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

export class AdmissionStoreBusyError extends Error {
  constructor() { super('Admission store lock is busy; refusing unsafe concurrent redemption'); this.code = 'admission-store-busy'; }
}
export class AdmissionStoreUnavailableError extends Error {
  constructor(message) { super(message); this.code = 'admission-store-unavailable'; }
}

// A persisted manifest must be internally consistent enough that a
// restarted instance can recover/repair from it without trusting the
// writer: content-addressed id, exact erasure geometry, one shard per
// index/node/failure domain, and a segment digest per sampled segment.
function validManifest(manifestId, m) {
  if (!ID.test(manifestId) || !exactFields(m, MANIFEST_FIELDS) ||
      m.manifestId !== manifestId || m.originalDigest !== manifestId ||
      !ID.test(m.ownerNodeId ?? '') ||
      !Number.isSafeInteger(m.k) || !Number.isSafeInteger(m.n) ||
      m.k < 1 || m.n <= m.k || m.n > 64 ||
      !Number.isSafeInteger(m.originalLength) ||
      m.originalLength < 1 || m.originalLength > MAX_DATA_BYTES ||
      m.shardBytes !== Math.max(1, Math.ceil(m.originalLength / m.k)) ||
      !Number.isSafeInteger(m.epoch) || m.epoch < 0 ||
      !Array.isArray(m.shards) || m.shards.length !== m.n) return false;
  const segments = Math.ceil(m.shardBytes / SAMPLE_BYTES);
  const indices = new Set(), nodes = new Set(), domains = new Set();
  for (const shard of m.shards) {
    if (!exactFields(shard, SHARD_FIELDS) ||
        !Number.isSafeInteger(shard.index) || shard.index < 0 || shard.index >= m.n ||
        indices.has(shard.index) || !ID.test(shard.nodeId ?? '') || nodes.has(shard.nodeId) ||
        typeof shard.failureDomain !== 'string' || !shard.failureDomain ||
        shard.failureDomain.length > 128 || domains.has(shard.failureDomain) ||
        !ID.test(shard.digest ?? '') || shard.bytes !== m.shardBytes ||
        !Array.isArray(shard.segmentDigests) || shard.segmentDigests.length !== segments ||
        shard.segmentDigests.some(d => !ID.test(d ?? ''))) return false;
    indices.add(shard.index); nodes.add(shard.nodeId); domains.add(shard.failureDomain);
  }
  return true;
}

export class VoucherAdmissionStore {
  constructor(dir, options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !['lockWaitMs', 'lockStaleMs', 'lockDeadGraceMs', 'maxEntries'].includes(k))) {
      throw new TypeError('Unknown voucher admission store option');
    }
    const { lockWaitMs = 10_000, lockStaleMs = 30_000, lockDeadGraceMs = 1_000, maxEntries = 100_000 } = options;
    if (typeof dir !== 'string' || !dir ||
        !Number.isSafeInteger(lockWaitMs) || lockWaitMs < 50 || lockWaitMs > 600_000 ||
        !Number.isSafeInteger(lockStaleMs) || lockStaleMs < 1_000 || lockStaleMs > 600_000 ||
        !Number.isSafeInteger(lockDeadGraceMs) || lockDeadGraceMs < 0 || lockDeadGraceMs > 60_000 ||
        !Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 1_000_000) {
      throw new TypeError('Invalid voucher admission store configuration');
    }
    this.root = path.resolve(dir);
    this.file = path.join(this.root, 'admission.json');
    this.lock = path.join(this.root, '.admission.lock');
    this.lockWaitMs = lockWaitMs;
    this.lockStaleMs = lockStaleMs;
    this.lockDeadGraceMs = lockDeadGraceMs;
    this.maxEntries = maxEntries;
  }

  #ensureRoot() {
    try {
      mkdirSync(this.root, { recursive: true, mode: 0o700 });
      const st = lstatSync(this.root);
      if (!st.isDirectory() || st.isSymbolicLink()) {
        throw new AdmissionStoreUnavailableError('Admission store root must be a real directory');
      }
      try { chmodSync(this.root, 0o700); } catch (e) {
        if (!['EPERM', 'ENOTSUP', 'EINVAL', 'ENOSYS'].includes(e.code)) throw e;
      }
    } catch (e) {
      if (e instanceof AdmissionStoreUnavailableError) throw e;
      throw new AdmissionStoreUnavailableError(`Admission store root unavailable: ${e.code ?? e.message}`);
    }
  }

  /** Validated snapshot; empty state when nothing was ever committed. */
  read() {
    let st;
    try { st = lstatSync(this.file); }
    catch (e) {
      if (e.code === 'ENOENT') return { version: VERSION, nullifiers: [], leases: {}, creditedSamples: [], manifests: {}, repairAttempts: {}, revokedSubjects: [], revokedIssuers: [] };
      throw new AdmissionStoreUnavailableError(`Admission store unreadable: ${e.code ?? e.message}`);
    }
    if (!st.isFile() || st.isSymbolicLink() || st.size > MAX_FILE_BYTES) {
      throw new AdmissionStoreUnavailableError('Invalid or oversized admission store file');
    }
    let state;
    try { state = JSON.parse(readFileSync(this.file, 'utf8')); }
    catch { throw new AdmissionStoreUnavailableError('Admission store is corrupt; refusing to overwrite it'); }
    const fields = state?.version === 1 ? ['version', 'nullifiers', 'leases']
      : state?.version === 2 ? ['version', 'nullifiers', 'leases', 'creditedSamples']
      : state?.version === VERSION
        ? ['version', 'nullifiers', 'leases', 'creditedSamples', 'manifests', 'repairAttempts', 'revokedSubjects', 'revokedIssuers']
        : state?.version === 6
          ? ['version', 'nullifiers', 'leases', 'creditedSamples', 'manifests', 'repairAttempts', 'revokedSubjects']
          : state?.version === 5
          ? ['version', 'nullifiers', 'leases', 'creditedSamples', 'manifests', 'repairAttempts']
          : ['version', 'nullifiers', 'leases', 'creditedSamples', 'manifests'];
    if (!exactFields(state, fields) || ![1, 2, 3, 4, 5, 6, VERSION].includes(state.version) ||
        !Array.isArray(state.nullifiers) || state.nullifiers.length > this.maxEntries ||
        !state.leases || typeof state.leases !== 'object' || Array.isArray(state.leases) ||
        Object.keys(state.leases).length > this.maxEntries ||
        (state.version >= 2 &&
          (!Array.isArray(state.creditedSamples) ||
           state.creditedSamples.length > this.maxEntries * 20)) ||
        (state.version >= 3 &&
          (!state.manifests || typeof state.manifests !== 'object' ||
           Array.isArray(state.manifests) ||
           Object.keys(state.manifests).length > this.maxEntries)) ||
        (state.version >= 5 &&
          (!state.repairAttempts || typeof state.repairAttempts !== 'object' ||
           Array.isArray(state.repairAttempts) ||
           Object.keys(state.repairAttempts).length > this.maxEntries)) ||
        (state.version >= 6 &&
          (!Array.isArray(state.revokedSubjects) ||
           state.revokedSubjects.length > this.maxEntries)) ||
        (state.version === VERSION &&
          (!Array.isArray(state.revokedIssuers) ||
           state.revokedIssuers.length > this.maxEntries))) {
      throw new AdmissionStoreUnavailableError('Unsupported or invalid admission store schema');
    }
    const seen = new Set();
    for (const nullifier of state.nullifiers) {
      if (!ID.test(nullifier ?? '') || seen.has(nullifier)) {
        throw new AdmissionStoreUnavailableError('Admission store nullifier validation failed');
      }
      seen.add(nullifier);
    }
    for (const [leaseId, lease] of Object.entries(state.leases)) {
      if (!ID.test(leaseId) ||
          !exactFields(lease, state.version === 1 ? LEASE_FIELDS_V1 : state.version >= 4 ? LEASE_FIELDS : LEASE_FIELDS_V23) ||
          lease.leaseId !== leaseId ||
          !ID.test(lease.subjectNodeId ?? '') ||
          typeof lease.failureDomain !== 'string' || !lease.failureDomain || lease.failureDomain.length > 128 ||
          !Number.isSafeInteger(lease.quotaBytes) || lease.quotaBytes < 1 ||
          !Number.isSafeInteger(lease.issuedAt) || lease.issuedAt < 0 ||
          !Number.isSafeInteger(lease.expiresAt) || lease.expiresAt <= lease.issuedAt ||
          (state.version >= 2 &&
            (!Number.isSafeInteger(lease.usedBytes) || lease.usedBytes < 0 ||
             lease.usedBytes > lease.quotaBytes ||
             !Number.isSafeInteger(lease.creditedBytes) || lease.creditedBytes < 0)) ||
          (state.version >= 4 &&
            lease.issuerNodeId !== null && !ID.test(lease.issuerNodeId ?? ''))) {
        throw new AdmissionStoreUnavailableError('Admission store lease validation failed');
      }
      if (state.version === 1) { lease.usedBytes = 0; lease.creditedBytes = 0; }
      // Pre-v4 leases carry no issuer attribution; null means unknown,
      // never silently attributed to a current issuer.
      if (state.version < 4) lease.issuerNodeId = null;
    }
    const samples = state.version === 1 ? [] : state.creditedSamples;
    const manifests = state.version >= 3 ? state.manifests : {};
    for (const [manifestId, manifest] of Object.entries(manifests)) {
      if (!validManifest(manifestId, manifest)) {
        throw new AdmissionStoreUnavailableError('Admission store manifest validation failed');
      }
    }
    const seenSamples = new Set();
    for (const sample of samples) {
      if (!SAMPLE_KEY.test(sample ?? '') || seenSamples.has(sample)) {
        throw new AdmissionStoreUnavailableError('Admission store credited-sample validation failed');
      }
      seenSamples.add(sample);
    }
    const repairAttempts = state.version >= 5 ? state.repairAttempts : {};
    let attemptTotal = 0;
    for (const [manifestId, attempts] of Object.entries(repairAttempts)) {
      if (!ID.test(manifestId) || !Array.isArray(attempts) || attempts.length > 100_000 ||
          attempts.some((t, i) => !Number.isSafeInteger(t) || t < 0 ||
            (i > 0 && t < attempts[i - 1]))) {
        throw new AdmissionStoreUnavailableError('Admission store repair-attempt validation failed');
      }
      attemptTotal += attempts.length;
    }
    if (attemptTotal > this.maxEntries * 20) {
      throw new AdmissionStoreUnavailableError('Admission store repair-attempt validation failed');
    }
    const revokedSubjects = state.version >= 6 ? state.revokedSubjects : [];
    const revokedIssuers = state.version === VERSION ? state.revokedIssuers : [];
    for (const [list, label] of [[revokedSubjects, 'subject'], [revokedIssuers, 'issuer']]) {
      const seenRevoked = new Set();
      for (const nodeId of list) {
        if (!ID.test(nodeId ?? '') || seenRevoked.has(nodeId)) {
          throw new AdmissionStoreUnavailableError(`Admission store revoked-${label} validation failed`);
        }
        seenRevoked.add(nodeId);
      }
    }
    // Normalize to the current schema; the next commit rewrites as v7.
    return { version: VERSION, nullifiers: state.nullifiers, leases: state.leases,
      creditedSamples: samples, manifests, repairAttempts, revokedSubjects, revokedIssuers };
  }

  /**
   * Run fn(state) under the cross-process lock. fn returns
   * { commit, result }: commit=true persists the (mutated) state before
   * returning; commit=false persists nothing. Throws
   * AdmissionStoreBusyError / AdmissionStoreUnavailableError fail-closed.
   */
  transact(fn) {
    this.#ensureRoot();
    const release = this.#acquireLock();
    try {
      const state = this.read();
      const { commit, result } = fn(state);
      if (commit) this.#write(state);
      return result;
    } finally { release(); }
  }

  #acquireLock() {
    const token = randomBytes(16).toString('hex');
    const deadline = Date.now() + this.lockWaitMs;
    while (true) {
      let fd;
      try { fd = openSync(this.lock, 'wx', 0o600); }
      catch (e) {
        if (e.code !== 'EEXIST') {
          throw new AdmissionStoreUnavailableError(`Admission store lock unavailable: ${e.code ?? e.message}`);
        }
        this.#reapDeadLock();
        if (Date.now() >= deadline) throw new AdmissionStoreBusyError();
        sleepSync(10 + Math.floor(Math.random() * 20));
        continue;
      }
      try {
        writeFileSync(fd, JSON.stringify({ pid: process.pid, token, createdAt: Date.now() }));
        fsyncSync(fd);
      } catch (e) {
        try { closeSync(fd); } catch { /* ignore */ }
        try { unlinkSync(this.lock); } catch { /* fail closed */ }
        throw new AdmissionStoreUnavailableError(`Admission store lock write failed: ${e.code ?? e.message}`);
      }
      closeSync(fd);
      let released = false;
      return () => {
        if (released) return;
        released = true;
        try {
          const owner = JSON.parse(readFileSync(this.lock, 'utf8'));
          if (owner?.pid === process.pid && owner?.token === token) unlinkSync(this.lock);
        } catch { /* fail closed: never unlink a replaced lock */ }
      };
    }
  }

  // Reclaim only when the owner is provably gone: dead pid (ESRCH) past the
  // grace, or an unreadable owner record older than lockStaleMs (crash
  // between create and owner write). Rename is atomic, so exactly one
  // contender reclaims. A symlink lock fails closed; a live owner is
  // never stolen from (pid reuse therefore means busy, never unsafe).
  #reapDeadLock() {
    let info;
    try { info = lstatSync(this.lock); }
    catch (e) { if (e.code === 'ENOENT') return; throw new AdmissionStoreUnavailableError(`Admission store lock unreadable: ${e.code ?? e.message}`); }
    if (info.isSymbolicLink()) {
      throw new AdmissionStoreUnavailableError('Admission store lock is not a real file; refusing to follow it');
    }
    if (!info.isFile()) return; // planted directory etc.: never reclaimed, waiter fails closed
    const ageMs = Date.now() - info.mtimeMs;
    let owner = null;
    try { owner = JSON.parse(readFileSync(this.lock, 'utf8')); } catch { owner = null; }
    if (owner && Number.isSafeInteger(owner.pid) && owner.pid >= 1 && typeof owner.token === 'string') {
      if (ageMs < this.lockDeadGraceMs) return;
      try { process.kill(owner.pid, 0); return; }
      catch (e) { if (e.code !== 'ESRCH') return; }
    } else if (ageMs < this.lockStaleMs) return;
    const quarantine = `${this.lock}.stale-${process.pid}-${randomBytes(6).toString('hex')}`;
    try {
      renameSync(this.lock, quarantine);
      rmSync(quarantine, { force: true });
    } catch (e) {
      if (!['ENOENT', 'EEXIST', 'ENOTEMPTY'].includes(e.code)) {
        throw new AdmissionStoreUnavailableError(`Admission store lock reclaim failed: ${e.code ?? e.message}`);
      }
    }
  }

  #write(state) {
    if (state.nullifiers.length > this.maxEntries || Object.keys(state.leases).length > this.maxEntries ||
        state.creditedSamples.length > this.maxEntries * 20 ||
        Object.keys(state.manifests ?? {}).length > this.maxEntries ||
        Object.keys(state.repairAttempts ?? {}).length > this.maxEntries ||
        (state.revokedSubjects ?? []).length > this.maxEntries ||
        (state.revokedIssuers ?? []).length > this.maxEntries ||
        Object.values(state.repairAttempts ?? {})
          .reduce((sum, attempts) => sum + attempts.length, 0) > this.maxEntries * 20) {
      throw new AdmissionStoreUnavailableError('Admission store capacity reached; refusing redemption');
    }
    const serialized = `${JSON.stringify(state)}\n`;
    if (Buffer.byteLength(serialized, 'utf8') > MAX_FILE_BYTES) {
      throw new AdmissionStoreUnavailableError('Admission store exceeds size limit; refusing redemption');
    }
    const temp = path.join(this.root, `.admission-${randomBytes(16).toString('hex')}.tmp`);
    let fd;
    try {
      fd = openSync(temp, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, 0o600);
      writeFileSync(fd, serialized, 'utf8');
      fsyncSync(fd);
      closeSync(fd); fd = undefined;
      renameSync(temp, this.file); // commit point
    } catch (e) {
      if (fd !== undefined) try { closeSync(fd); } catch { /* ignore */ }
      try { unlinkSync(temp); } catch { /* ignore */ }
      throw new AdmissionStoreUnavailableError(`Admission store commit failed: ${e.code ?? e.message}`);
    }
    // Past the commit point the nullifier is burned on disk; a dir-fsync
    // failure degrades crash durability but must not report a rejection
    // the disk contradicts.
    try {
      const dir = openSync(this.root, fsConstants.O_RDONLY);
      try { fsyncSync(dir); } finally { closeSync(dir); }
    } catch { /* committed; see above */ }
  }
}
