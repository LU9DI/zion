import { createHash, randomBytes } from 'node:crypto';
import { mkdir, open, link, unlink, lstat, chmod, readdir, rename, rm } from 'node:fs/promises';
import { constants as fsConstants } from 'node:fs';
import path from 'node:path';
import { createStoreReceipt, validateStoreRequest } from './replication-receipts.js';
import { PeerAbuseGuard } from './fair-share-policy.js';
import { readBoundedFile, readLockOwnerFile } from './bounded-file-read.js';
import { parseShardBlobHeader } from './erasure-wire.js';

const SHA256 = /^[a-f0-9]{64}$/;
const MAX_REVOKED_PEERS = 10_000;
const TRANSFER_ID = /^[a-f0-9]{32}$/;
const ENVELOPE_MAGIC = Buffer.from('REAC1');
const DEFAULT_MAX_CHUNK_BYTES = 4 * 1024 * 1024;
const DEFAULT_MAX_STORAGE_BYTES = 1024 * 1024 * 1024;
const DEFAULT_PART_BYTES = 96 * 1024;
const DEFAULT_MAX_CHECKPOINT_BYTES = 16 * 1024 * 1024;
const exactKeys = (value, keys) => !!value && typeof value === 'object' &&
  !Array.isArray(value) && Reflect.ownKeys(value).length === keys.length &&
  keys.every(key => Object.hasOwn(value, key));

/** Stores already-encrypted REAC1 envelopes without possessing users' encryption keys. */
export class OpaqueReplicaStore {
  constructor(root, options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !['maxChunkBytes', 'maxStorageBytes'].includes(k))) {
      throw new TypeError('Unknown opaque replica store option');
    }
    const { maxChunkBytes = DEFAULT_MAX_CHUNK_BYTES, maxStorageBytes = DEFAULT_MAX_STORAGE_BYTES } = options;
    if (!Number.isSafeInteger(maxChunkBytes) || maxChunkBytes < 33 || maxChunkBytes > 64 * 1024 * 1024) throw new RangeError('Invalid opaque chunk limit');
    if (!Number.isSafeInteger(maxStorageBytes) || maxStorageBytes < maxChunkBytes || maxStorageBytes > Number.MAX_SAFE_INTEGER) throw new RangeError('Invalid opaque storage quota');
    this.root = path.resolve(root); this.maxChunkBytes = maxChunkBytes; this.maxStorageBytes = maxStorageBytes;
    this.queue = Promise.resolve(); this.lockPath = path.join(this.root, '.rea-replica-write-lock');
    this.quotaConfigPath = path.join(this.root, '.rea-storage-config.json');
    this.lockWaitMs = 5000; this.lockStaleMs = 30_000;
  }
  async init() {
    await mkdir(this.root, { recursive: true, mode: 0o700 });
    const st = await lstat(this.root);
    if (!st.isDirectory() || st.isSymbolicLink()) throw new Error('Replica root must be a real directory');
    try { await chmod(this.root, 0o700); } catch (e) { if (!['EPERM','ENOTSUP','EINVAL','ENOSYS'].includes(e.code)) throw e; }
    await this.#withProcessLock(async () => { await this.#syncQuotaConfigLocked(); });
  }
  async #syncQuotaConfigLocked() {
    let stat;
    try { stat = await lstat(this.quotaConfigPath); }
    catch (error) {
      if (error.code !== 'ENOENT') throw error;
      await this.#writeQuotaConfigLocked(this.maxStorageBytes);
      return this.maxStorageBytes;
    }
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 4096) throw new Error('Storage quota config must be a bounded regular non-symlink file');
    const saved = JSON.parse((await readBoundedFile(this.quotaConfigPath, 4096)).toString('utf8'));
    if (!saved || typeof saved !== 'object' || Array.isArray(saved) ||
        Object.keys(saved).length !== 2 || !['version', 'capacityBytes'].every(k => Object.hasOwn(saved, k)) ||
        saved.version !== 1 || !Number.isSafeInteger(saved.capacityBytes) || saved.capacityBytes < this.maxChunkBytes || saved.capacityBytes > Number.MAX_SAFE_INTEGER) {
      throw new Error('Invalid persisted storage quota configuration');
    }
    this.maxStorageBytes = saved.capacityBytes;
    return this.maxStorageBytes;
  }
  async #writeQuotaConfigLocked(capacityBytes) {
    const temp = path.join(this.root, `.tmp-quota-${randomBytes(12).toString('hex')}`);
    let handle;
    try {
      handle = await open(temp, 'wx', 0o600);
      await handle.writeFile(JSON.stringify({ version: 1, capacityBytes }));
      await handle.sync(); await handle.close(); handle = null;
      await rename(temp, this.quotaConfigPath);
      this.maxStorageBytes = capacityBytes;
    } finally {
      if (handle) await handle.close().catch(() => {});
      await unlink(temp).catch(error => { if (error.code !== 'ENOENT') throw error; });
    }
  }
  #path(id) {
    if (!SHA256.test(id ?? '')) throw new TypeError('Invalid chunk id');
    return path.join(this.root, id.slice(0, 2), id.slice(2));
  }
  async put(id, envelope) {
    if (!Buffer.isBuffer(envelope)) throw new TypeError('Opaque chunk must be a Buffer');
    if (envelope.length < 33 || envelope.length > this.maxChunkBytes) throw new RangeError('Opaque chunk size is outside configured limits');
    if (!envelope.subarray(0, ENVELOPE_MAGIC.length).equals(ENVELOPE_MAGIC)) throw new Error('Invalid encrypted chunk envelope');
    const actual = createHash('sha256').update(envelope).digest('hex');
    if (actual !== id) throw new Error('Chunk digest mismatch');
    const operation = this.queue.then(() => this.#withProcessLock(() => this.#putLocked(id, envelope)));
    this.queue = operation.catch(() => {});
    return operation;
  }
  async #withProcessLock(operation) {
    const started = Date.now(); const token = randomBytes(16).toString('hex');
    while (true) {
      try {
        await mkdir(this.lockPath, { mode: 0o700 });
        try {
          const ownerPath = path.join(this.lockPath, 'owner.json');
          const handle = await open(ownerPath, 'wx', 0o600);
          try { await handle.writeFile(JSON.stringify({ pid: process.pid, token, createdAt: Date.now() })); await handle.sync(); }
          finally { await handle.close(); }
        } catch (error) { await rm(this.lockPath, { recursive: true, force: true }).catch(() => {}); throw error; }
        break;
      } catch (error) {
        if (error.code !== 'EEXIST') throw error;
        await this.#reapDeadLockIfSafe();
        if (Date.now() - started >= this.lockWaitMs) { const timeout = new Error('Replica storage lock busy; refusing unsafe concurrent write'); timeout.code = 'REA_LOCK_TIMEOUT'; throw timeout; }
        await new Promise(resolve => setTimeout(resolve, 20 + Math.floor(Math.random() * 30)));
      }
    }
    try { return await operation(); }
    finally {
      try { const owner = await readLockOwnerFile(path.join(this.lockPath, 'owner.json'));
        if (owner.pid === process.pid && owner.token === token) await rm(this.lockPath, { recursive: true, force: true });
      } catch { /* fail closed if ownership cannot be verified */ }
    }
  }
  async #reapDeadLockIfSafe() {
    let info; let owner;
    try {
      info = await lstat(this.lockPath);
      if (!info.isDirectory() || info.isSymbolicLink()) throw new Error('Replica storage lock is not a real directory');
      owner = await readLockOwnerFile(path.join(this.lockPath, 'owner.json'));
    } catch (error) {
      if (error.code === 'ENOENT') return;
      if (Date.now() - (info?.mtimeMs ?? Date.now()) < this.lockStaleMs) return;
      owner = null;
    }
    if (owner) {
      if (!Number.isSafeInteger(owner.pid) || owner.pid < 1 || typeof owner.token !== 'string' || !Number.isFinite(owner.createdAt) || Date.now() - owner.createdAt < this.lockStaleMs) return;
      try { process.kill(owner.pid, 0); return; } catch (error) { if (error.code !== 'ESRCH') return; }
    }
    const quarantine = `${this.lockPath}.stale-${process.pid}-${randomBytes(6).toString('hex')}`;
    try { await rename(this.lockPath, quarantine); await rm(quarantine, { recursive: true, force: true }); }
    catch (error) { if (!['ENOENT', 'EEXIST', 'ENOTEMPTY'].includes(error.code)) throw error; }
  }
  async #putLocked(id, envelope) {
    await this.#syncQuotaConfigLocked();
    const target = this.#path(id); const dir = path.dirname(target);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const dirStat = await lstat(dir);
    if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) throw new Error('Invalid replica shard directory');
    try {
      const existing = await this.get(id);
      if (!existing.equals(envelope)) throw new Error('Existing replica content mismatch');
      return Object.freeze({ id, bytes: existing.length, alreadyPresent: true });
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
    const used = await this.sizeBytes();
    if (used + envelope.length > this.maxStorageBytes) { const error = new Error('Replica storage quota exceeded'); error.code = 'REA_CAPACITY_EXHAUSTED'; error.availableBytes = Math.max(0, this.maxStorageBytes - used); throw error; }
    const temp = path.join(dir, `.tmp-${randomBytes(16).toString('hex')}`);
    let handle;
    try {
      handle = await open(temp, 'wx', 0o600);
      await handle.writeFile(envelope); await handle.sync(); await handle.close(); handle = null;
      try { await link(temp, target); }
      catch (error) {
        if (error.code !== 'EEXIST') throw error;
        const existing = await this.get(id);
        if (!existing.equals(envelope)) throw new Error('Conflicting replica already exists');
        return Object.freeze({ id, bytes: existing.length, alreadyPresent: true });
      }
    } finally { if (handle) await handle.close().catch(() => {}); await unlink(temp).catch(() => {}); }
    return Object.freeze({ id, bytes: envelope.length, alreadyPresent: false });
  }
  async get(id) {
    const file = this.#path(id);
    const bytes = await readBoundedFile(file, this.maxChunkBytes);
    if (bytes.length < 33 || createHash('sha256').update(bytes).digest('hex') !== id || !bytes.subarray(0, 5).equals(ENVELOPE_MAGIC)) throw new Error('Stored replica integrity check failed');
    return bytes;
  }
  /**
   * Have/want probe (optimization cycle 3): true only when the chunk
   * is present AND its content hash verifies locally, so a corrupt
   * same-size file never suppresses a needed re-upload. Any error
   * answers false (send it), never throws into the dedup path.
   */
  async hasVerified(id) {
    if (!SHA256.test(id ?? '')) return false;
    try { await this.get(id); return true; } catch { return false; }
  }
  /** Bounded size probe so GET admission can charge its byte budget before reading the chunk. */
  async chunkSize(id) {
    const file = this.#path(id); const noFollow = fsConstants.O_NOFOLLOW ?? 0;
    const handle = await open(file, fsConstants.O_RDONLY | noFollow);
    try {
      const st = await handle.stat();
      if (!st.isFile() || st.size < 33 || st.size > this.maxChunkBytes) throw new Error('Invalid stored replica file');
      return st.size;
    } finally { await handle.close(); }
  }
  /**
   * Audits the actual local replica inventory before it is used as contribution credit.
   * Every file is re-read and content-address verified; any unexpected entry or corrupt
   * chunk aborts the audit so callers cannot grant credits from stale size metadata.
   */
  async auditInventory({ maxEntries = 100_000, batchSize = 128, shouldContinue = null, checkpointPath = null, maxCheckpointBytes = DEFAULT_MAX_CHECKPOINT_BYTES } = {}) {
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) throw new TypeError('Invalid inventory audit limit');
    if (!Number.isSafeInteger(batchSize) || batchSize < 1 || batchSize > 4096) throw new TypeError('Invalid inventory audit batch size');
    if (shouldContinue !== null && typeof shouldContinue !== 'function') throw new TypeError('Invalid inventory audit continuation gate');
    if (!Number.isSafeInteger(maxCheckpointBytes) || maxCheckpointBytes < 1024 || maxCheckpointBytes > 64 * 1024 * 1024) throw new TypeError('Invalid inventory audit checkpoint limit');
    const checkpoint = checkpointPath === null ? null : path.resolve(checkpointPath);
    if (checkpoint && (checkpoint === this.root || checkpoint.startsWith(`${this.root}${path.sep}`))) {
      throw new TypeError('Audit checkpoint must be outside the replica storage root');
    }
    const operation = this.queue.then(() => this.#withProcessLock(async () => {
      const checkContinuation = async () => {
        if (shouldContinue && await shouldContinue() !== true) {
          const error = new Error('Replica inventory audit paused because local resource budget is unavailable');
          error.code = 'REA_AUDIT_PAUSED';
          throw error;
        }
      };
      await checkContinuation();

      // Enumerate a bounded, deterministic inventory first. The writer lock prevents
      // cooperating REA writers from changing it during this audit.
      const ids = [];
      const walk = async (dir, prefix = '', depth = 0) => {
        const entries = await readdir(dir, { withFileTypes: true });
        for (const ent of entries) {
          if (ent.name === '.rea-replica-write-lock' || ent.name.startsWith('.rea-replica-write-lock.stale-') || ent.name === '.rea-storage-config.json') continue;
          if (ent.isSymbolicLink()) throw new Error('Symlinks are forbidden in replica inventory');
          const full = path.join(dir, ent.name);
          if (ent.isDirectory()) {
            if (depth !== 0 || !/^[a-f0-9]{2}$/.test(ent.name)) throw new Error('Unexpected directory in replica inventory');
            await walk(full, ent.name, 1); continue;
          }
          if (!ent.isFile()) throw new Error('Unexpected filesystem entry in replica inventory');
          if (ent.name.startsWith('.tmp-')) continue;
          if (depth !== 1 || !/^[a-f0-9]{62}$/.test(ent.name)) throw new Error('Unexpected file in replica inventory');
          if (ids.length >= maxEntries) throw new Error('Replica inventory audit entry limit exceeded');
          ids.push(prefix + ent.name);
        }
      };
      let roots;
      try { roots = await readdir(this.root, { withFileTypes: true }); }
      catch (error) {
        if (error.code === 'ENOENT') return Object.freeze({ verifiedBytes: 0, chunkCount: 0, chunks: Object.freeze([]), resumed: false });
        throw error;
      }
      for (const ent of roots) {
        if (ent.name === '.rea-replica-write-lock' || ent.name.startsWith('.rea-replica-write-lock.stale-') || ent.name === '.rea-storage-config.json') continue;
        if (!ent.isDirectory() || ent.isSymbolicLink() || !/^[a-f0-9]{2}$/.test(ent.name)) throw new Error('Unexpected entry in replica inventory root');
        await walk(path.join(this.root, ent.name), ent.name, 1);
      }
      ids.sort();
      // Mirror the checkpoint load ceiling on write: with a raised maxEntries the
      // serialized id list alone can exceed it, and a checkpoint written past the
      // ceiling would be rejected as unbounded on every later resume. Fail closed
      // before verifying or touching any existing checkpoint; auditing without a
      // checkpoint, or with a raised maxCheckpointBytes, remains available.
      if (checkpoint && Buffer.byteLength(JSON.stringify({ version: 1, ids, nextIndex: ids.length }), 'utf8') > maxCheckpointBytes) {
        const error = new Error('Replica inventory audit checkpoint would exceed the configured size ceiling; raise maxCheckpointBytes or audit without a checkpoint');
        error.code = 'REA_AUDIT_CHECKPOINT_TOO_LARGE';
        throw error;
      }

      let nextIndex = 0;
      let resumed = false;
      if (checkpoint) {
        try {
          const st = await lstat(checkpoint);
          if (!st.isFile() || st.isSymbolicLink() || st.size > maxCheckpointBytes) throw new Error('Audit checkpoint is not a bounded regular file');
          const state = JSON.parse((await readBoundedFile(checkpoint, maxCheckpointBytes)).toString('utf8'));
          if (!state || typeof state !== 'object' || Array.isArray(state) ||
              Object.keys(state).length !== 3 || !['version', 'ids', 'nextIndex'].every(k => Object.hasOwn(state, k)) ||
              state.version !== 1 || !Array.isArray(state.ids) || !Number.isSafeInteger(state.nextIndex) ||
              state.nextIndex < 0 || state.nextIndex > state.ids.length || state.ids.length > maxEntries ||
              state.ids.some(id => typeof id !== 'string' || !SHA256.test(id)) ||
              state.ids.some((id, i) => i > 0 && state.ids[i - 1] >= id)) {
            throw new Error('Audit checkpoint schema is invalid');
          }
          if (state.ids.length !== ids.length || state.ids.some((id, i) => id !== ids[i])) {
            const error = new Error('Replica inventory changed since the saved audit checkpoint');
            error.code = 'REA_AUDIT_INVENTORY_CHANGED';
            throw error;
          }
          nextIndex = state.nextIndex;
          resumed = nextIndex > 0;
        } catch (error) {
          if (error.code !== 'ENOENT') throw error;
        }
      }

      const saveCheckpoint = async index => {
        if (!checkpoint) return;
        const serialized = JSON.stringify({ version: 1, ids, nextIndex: index });
        if (Buffer.byteLength(serialized, 'utf8') > maxCheckpointBytes) {
          const error = new Error('Replica inventory audit checkpoint would exceed the configured size ceiling; raise maxCheckpointBytes or audit without a checkpoint');
          error.code = 'REA_AUDIT_CHECKPOINT_TOO_LARGE';
          throw error;
        }
        const parent = path.dirname(checkpoint);
        await mkdir(parent, { recursive: true, mode: 0o700 });
        const parentStat = await lstat(parent);
        if (!parentStat.isDirectory() || parentStat.isSymbolicLink()) throw new Error('Audit checkpoint parent must be a real directory');
        const temp = `${checkpoint}.tmp-${process.pid}-${randomBytes(8).toString('hex')}`;
        let handle;
        try {
          handle = await open(temp, 'wx', 0o600);
          await handle.writeFile(serialized);
          await handle.sync(); await handle.close(); handle = null;
          try { await rename(temp, checkpoint); }
          catch (error) { if (error.code !== 'ENOENT') throw error; throw error; }
        } finally {
          if (handle) await handle.close().catch(() => {});
          await unlink(temp).catch(error => { if (error.code !== 'ENOENT') throw error; });
        }
      };

      // A checkpoint is progress metadata, never trusted contribution. On restart,
      // re-hash the completed prefix before continuing at the saved cursor. The
      // storage lock blocks cooperating REA writers throughout both phases.
      const chunks = []; let verifiedBytes = 0; let sinceYield = 0;
      const verifyAt = async i => {
        const bytes = await this.get(ids[i]);
        verifiedBytes += bytes.length;
        chunks.push(Object.freeze({ id: ids[i], bytes: bytes.length }));
      };
      for (let i = 0; i < nextIndex; i++) {
        await verifyAt(i);
        sinceYield++;
        if (sinceYield >= batchSize || i === nextIndex - 1) {
          sinceYield = 0;
          await new Promise(resolve => setImmediate(resolve));
          await checkContinuation();
        }
      }
      for (let i = nextIndex; i < ids.length; i++) {
        await verifyAt(i);
        sinceYield++;
        if (sinceYield >= batchSize || i === ids.length - 1) {
          sinceYield = 0;
          await saveCheckpoint(i + 1);
          await new Promise(resolve => setImmediate(resolve));
          await checkContinuation();
        }
      }
      if (checkpoint) {
        try {
          const st = await lstat(checkpoint);
          if (!st.isFile() || st.isSymbolicLink()) throw new Error('Audit checkpoint changed to a non-regular file');
          await unlink(checkpoint);
        } catch (error) { if (error.code !== 'ENOENT') throw error; }
      }
      return Object.freeze({ verifiedBytes, chunkCount: chunks.length, chunks: Object.freeze(chunks), resumed });
    }));
    this.queue = operation.catch(() => {});
    return operation;
  }

  async getCapacityBytes() {
    const operation = this.queue.then(() => this.#withProcessLock(() => this.#syncQuotaConfigLocked()));
    this.queue = operation.catch(() => {});
    return operation;
  }

  /**
   * Atomically changes this store instance's admission quota only when the actual
   * on-disk inventory fits. This does not evict or delete replicas. The host must
   * persist/reload quota configuration if it needs to survive process restarts.
   */
  async setCapacityBytes(targetBytes) {
    if (!Number.isSafeInteger(targetBytes) || targetBytes < this.maxChunkBytes || targetBytes > Number.MAX_SAFE_INTEGER) {
      throw new RangeError('Storage quota must be a safe integer at least as large as maxChunkBytes');
    }
    const operation = this.queue.then(() => this.#withProcessLock(async () => {
      await this.#syncQuotaConfigLocked();
      const usedBytes = await this.sizeBytes();
      if (usedBytes > targetBytes) {
        const error = new Error('Cannot lower storage quota below currently occupied replica bytes');
        error.code = 'REA_QUOTA_REDUCTION_UNSAFE';
        error.usedBytes = usedBytes;
        error.targetBytes = targetBytes;
        throw error;
      }
      await this.#writeQuotaConfigLocked(targetBytes);
      return Object.freeze({ capacityBytes: this.maxStorageBytes, usedBytes });
    }));
    this.queue = operation.catch(() => {});
    return operation;
  }

  async sizeBytes() {
    let total = 0;
    const walk = async (dir, depth = 0) => {
      let entries; try { entries = await readdir(dir, { withFileTypes: true }); } catch (e) { if (e.code === 'ENOENT') return; throw e; }
      for (const ent of entries) {
        if (depth === 0 && ent.name === '.rea-storage-config.json') continue;
        const full = path.join(dir, ent.name);
        if (ent.isSymbolicLink()) throw new Error('Symlinks are forbidden in replica storage');
        if (ent.isDirectory()) {
          if (depth === 0 && /^[a-f0-9]{2}$/.test(ent.name)) await walk(full, depth + 1);
          else if (depth > 0) throw new Error('Unexpected nested directory in replica storage');
        } else if (ent.isFile()) {
          if (depth !== 1 || !/^[a-f0-9]{62}$/.test(ent.name)) { if (!ent.name.startsWith('.tmp-')) throw new Error('Unexpected file in replica storage'); continue; }
          total += (await lstat(full)).size;
        }
      }
    };
    await walk(this.root); return total;
  }
}

/** Bounded segmented transfer handler. Call from PeerTransport.onMessage. */
export class PeerStorageService {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !['identity', 'store', 'maxChunkBytes', 'partBytes', 'maxTransfers', 'maxBufferedBytes', 'transferTtlMs', 'abuseGuard', 'integrityGuard', 'now', 'maxTransfersPerPeer', 'maxBufferedBytesPerPeer', 'maxConcurrentGets', 'maxConcurrentGetsPerPeer', 'maxPendingGets', 'maxPendingGetsPerPeer', 'getByteBudgetPerPeerPerMinute', 'allowHaveWant', 'haveWantProbeByteBudgetPerPeerPerMinute', 'revocationRegistry', 'authorizePeer', 'revokedNodeIds'].includes(k))) {
      throw new TypeError('Unknown peer storage service option');
    }
    let { identity, store, maxChunkBytes = DEFAULT_MAX_CHUNK_BYTES, partBytes = DEFAULT_PART_BYTES,
    maxTransfers = 8, maxBufferedBytes = 16 * 1024 * 1024, transferTtlMs = 30_000, abuseGuard = new PeerAbuseGuard(), integrityGuard = null, now = () => Date.now(),
    // Fair-share (M4): no single authenticated peer may occupy the whole global
    // transfer/buffer pool or drain reads unbounded. Per-peer defaults are half
    // the global pool (at least one max-size chunk), so other peers always keep
    // headroom; owners running higher per-peer parallelism must raise these
    // together with the global caps. getByteBudgetPerPeerPerMinute is a token
    // bucket (burst = one minute of budget, at least one chunk); 0 disables it.
    maxTransfersPerPeer = null, maxBufferedBytesPerPeer = null,
    maxConcurrentGets = null, maxConcurrentGetsPerPeer = null,
    maxPendingGets = 64, maxPendingGetsPerPeer = 16,
    getByteBudgetPerPeerPerMinute = 128 * 1024 * 1024, allowHaveWant = false,
    // Have/want probe budget (optimization cycle 7): hasVerified reads+hashes
    // the whole chunk, so probes are charged by chunk bytes per peer per
    // minute (same default as GET). 0 disables (cycle-5 behaviour).
    haveWantProbeByteBudgetPerPeerPerMinute = 128 * 1024 * 1024, revocationRegistry = null, authorizePeer = null, revokedNodeIds = null } = options;
    if (!identity?.privateKey || !store || !Number.isSafeInteger(maxChunkBytes) || maxChunkBytes < 33 ||
      !Number.isSafeInteger(partBytes) || partBytes < 1024 || partBytes > 128 * 1024 ||
      !Number.isSafeInteger(maxTransfers) || maxTransfers < 1 || !Number.isSafeInteger(maxBufferedBytes) || maxBufferedBytes < maxChunkBytes ||
      !Number.isSafeInteger(transferTtlMs) || transferTtlMs < 1000 || typeof now !== 'function' || typeof allowHaveWant !== 'boolean') throw new TypeError('Invalid peer storage service configuration');
    const perPeerCap = (value, global, floor) => value === null ? Math.max(floor, Math.ceil(global / 2)) : value;
    maxTransfersPerPeer = perPeerCap(maxTransfersPerPeer, maxTransfers, 1);
    maxBufferedBytesPerPeer = perPeerCap(maxBufferedBytesPerPeer, maxBufferedBytes, Math.min(maxChunkBytes, maxBufferedBytes));
    maxConcurrentGets = maxConcurrentGets === null ? maxTransfers : maxConcurrentGets;
    maxConcurrentGetsPerPeer = perPeerCap(maxConcurrentGetsPerPeer, maxConcurrentGets, 1);
    if (!Number.isSafeInteger(maxTransfersPerPeer) || maxTransfersPerPeer < 1 || maxTransfersPerPeer > maxTransfers ||
      !Number.isSafeInteger(maxBufferedBytesPerPeer) || maxBufferedBytesPerPeer < 33 || maxBufferedBytesPerPeer > maxBufferedBytes ||
      !Number.isSafeInteger(maxConcurrentGets) || maxConcurrentGets < 1 ||
      !Number.isSafeInteger(maxConcurrentGetsPerPeer) || maxConcurrentGetsPerPeer < 1 || maxConcurrentGetsPerPeer > maxConcurrentGets ||
      !Number.isSafeInteger(maxPendingGets) || maxPendingGets < 1 ||
      !Number.isSafeInteger(maxPendingGetsPerPeer) || maxPendingGetsPerPeer < 1 || maxPendingGetsPerPeer > maxPendingGets ||
      !Number.isSafeInteger(getByteBudgetPerPeerPerMinute) || getByteBudgetPerPeerPerMinute < 0 ||
      !Number.isSafeInteger(haveWantProbeByteBudgetPerPeerPerMinute) || haveWantProbeByteBudgetPerPeerPerMinute < 0) throw new TypeError('Invalid peer storage fair-share configuration');
    this.identity = identity; this.store = store; this.maxChunkBytes = maxChunkBytes; this.partBytes = partBytes;
    if (abuseGuard !== null && typeof abuseGuard.reserve !== 'function') throw new TypeError('Invalid peer abuse guard');
    if (integrityGuard !== null && typeof integrityGuard.assertHealthy !== 'function') throw new TypeError('Invalid integrity guard');
    if (revocationRegistry !== null && typeof revocationRegistry.isRevokedCid !== 'function') throw new TypeError('Invalid revocation registry');
    if (authorizePeer !== null && typeof authorizePeer !== 'function') throw new TypeError('Invalid peer authorizer');
    // Optional revokedNodeIds seed/live Set (docs/storage-tombstone-seeds.md):
    // tombstones win over authorizePeer; absent = previous behavior.
    if (revokedNodeIds !== null && (!(revokedNodeIds instanceof Set || Array.isArray(revokedNodeIds)) ||
        revokedNodeIds.size > 4096 || revokedNodeIds.length > 4096 ||
        [...revokedNodeIds].some(id => typeof id !== 'string' || id.length < 1 ||
          id.length > 256 || /[\r\n\0]/.test(id)))) {
      throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 peer IDs');
    }
    this.authorizePeer = authorizePeer;
    this.revokedPeers = revokedNodeIds instanceof Set ? revokedNodeIds
      : new Set(revokedNodeIds ?? []);
    this.revocationRegistry = revocationRegistry;
    this.maxTransfers = maxTransfers; this.maxBufferedBytes = maxBufferedBytes; this.transferTtlMs = transferTtlMs; this.abuseGuard = abuseGuard; this.integrityGuard = integrityGuard; this.now = now;
    this.maxTransfersPerPeer = maxTransfersPerPeer; this.maxBufferedBytesPerPeer = maxBufferedBytesPerPeer;
    this.maxConcurrentGets = maxConcurrentGets; this.maxConcurrentGetsPerPeer = maxConcurrentGetsPerPeer;
    this.getByteBudgetPerPeerPerMinute = getByteBudgetPerPeerPerMinute;
    this.maxPendingGets = maxPendingGets; this.maxPendingGetsPerPeer = maxPendingGetsPerPeer;
    this.allowHaveWant = allowHaveWant; this.pendingProbes = new Map();
    this.haveWantProbeByteBudgetPerPeerPerMinute = haveWantProbeByteBudgetPerPeerPerMinute;
    this.probeBudgets = new Map(); this.probeStats = { served: 0, budgetRejected: 0, chargedBytes: 0 };
    this.transfers = new Map(); this.bufferedBytes = 0; this.pendingGets = new Map(); this.cancelledGets = new Map();
    this.activeGets = 0; this.activeGetsByPeer = new Map(); this.getBudgets = new Map();
    this.removeQuarantineListener = typeof integrityGuard?.addQuarantineListener === 'function'
      ? integrityGuard.addQuarantineListener(report => this.#enterQuarantine(report?.reason ?? 'Zion integrity quarantine'))
      : null;
    if (integrityGuard?.status?.quarantined) this.#enterQuarantine(integrityGuard.status.reason ?? 'Zion integrity quarantine');
  }
  // Opt-in local revocation enforcement: when the operator wires a
  // ContentRevocationRegistry, this node refuses to store or serve a chunk
  // whose id is revoked, and any erasure shard blob whose parent chunkId is
  // revoked (header names it; no decoding needed). Default null = previous
  // behaviour (registry only informed content-safety admission).
  #isRevoked(chunkId, blob = null) {
    if (!this.revocationRegistry) return false;
    const parent = blob ? parseShardBlobHeader(blob)?.chunkId : null;
    return [chunkId, parent].some(id => id &&
      (this.revocationRegistry.isRevokedCid(id) === true ||
       this.revocationRegistry.isRevokedHash?.(id) === true));
  }
  // Optional authorizePeer(nodeId): synchronous voucher-admission gate
  // (exact true, default off) for inbound STORE/GET/HAVE frames and
  // outbound fetch/store/probe; a revokePeer tombstone wins over the
  // authorizer, purges in-flight transfers and rejects pending
  // gets/probes. See docs/peer-storage-authorizer.md.
  #admitted(nodeId) {
    if (this.revokedPeers.has(nodeId)) return false;
    if (!this.authorizePeer) return true;
    try { return this.authorizePeer(nodeId) === true; } catch { return false; }
  }
  #assertAdmitted(nodeId) {
    if (!this.#admitted(nodeId)) {
      throw Object.assign(new Error('Peer is not admitted'), { code: 'ZION_STORAGE_NOT_ADMITTED' });
    }
  }
  /** Tombstone a peer: frames dropped, transfers purged, pending rejected. */
  revokePeer(nodeId) {
    if (typeof nodeId !== 'string' || nodeId.length < 1 || nodeId.length > 256 || /[\r\n\0]/.test(nodeId)) {
      throw new TypeError('nodeId must be a peer id');
    }
    if (!this.revokedPeers.has(nodeId) && this.revokedPeers.size >= MAX_REVOKED_PEERS) {
      throw new RangeError('Revoked-peer tombstone capacity reached');
    }
    this.revokedPeers.add(nodeId);
    for (const [key, transfer] of this.transfers) {
      if (transfer.nodeId !== nodeId) continue;
      for (const part of transfer.parts ?? []) if (Buffer.isBuffer(part)) part.fill(0);
      this.transfers.delete(key); this.bufferedBytes -= transfer.totalBytes;
    }
    const error = Object.assign(new Error('Peer is not admitted'), { code: 'ZION_STORAGE_NOT_ADMITTED' });
    for (const pending of [this.pendingGets, this.pendingProbes]) {
      for (const [key, entry] of pending) {
        if (!key.startsWith(`${nodeId}:`)) continue;
        pending.delete(key); clearTimeout(entry.timeout); entry.reject(error);
      }
    }
  }
  async handle({ nodeId, payload }, socket, transport) {
    // Not-admitted/tombstoned peers are dropped silently before any
    // slot, budget, or store work -- no error oracle.
    if (['STORE_CHUNK', 'GET_CHUNK', 'CHUNK_DATA', 'HAVE_CHUNK', 'HAVE_CHUNK_RESULT'].includes(payload?.type) &&
        !this.#admitted(nodeId)) return;
    await this.#assertIntegrity();
    this.#prune();
    if (payload.type === 'STORE_CHUNK') return this.#acceptPart(nodeId, payload, socket, transport, false);
    if (payload.type === 'GET_CHUNK') return this.#serveGet(nodeId, payload, socket, transport);
    if (payload.type === 'CHUNK_DATA') return this.#acceptPart(nodeId, payload, socket, transport, true);
    // Have/want (optimization cycle 5, opt-in both sides): the probe
    // reveals the chunk hash to the peer, so it stays off by default.
    if (this.allowHaveWant && payload.type === 'HAVE_CHUNK') return this.#serveHave(nodeId, payload, socket, transport);
    if (this.allowHaveWant && payload.type === 'HAVE_CHUNK_RESULT') return this.#acceptHaveResult(nodeId, payload);
    throw new Error('Unsupported storage operation');
  }
  // Token bucket per peer for served GET bytes. Refill is continuous; a clock
  // rollback grants nothing. The peer table is bounded and fails closed when
  // full of peers that still hold a deficit, like the other admission guards.
  #chargeGetBudget(nodeId, bytes) {
    if (this.getByteBudgetPerPeerPerMinute === 0) return true;
    const capacity = Math.max(this.getByteBudgetPerPeerPerMinute, this.maxChunkBytes);
    const now = this.now();
    let bucket = this.getBudgets.get(nodeId);
    if (!bucket) {
      if (this.getBudgets.size >= 10_000) {
        for (const [peer, entry] of this.getBudgets) {
          const refilled = Math.min(capacity, entry.tokens + Math.max(0, now - entry.at) * this.getByteBudgetPerPeerPerMinute / 60_000);
          if (refilled >= capacity) this.getBudgets.delete(peer);
        }
        if (this.getBudgets.size >= 10_000) return false;
      }
      bucket = { tokens: capacity, at: now };
      this.getBudgets.set(nodeId, bucket);
    }
    bucket.tokens = Math.min(capacity, bucket.tokens + Math.max(0, now - bucket.at) * this.getByteBudgetPerPeerPerMinute / 60_000);
    bucket.at = Math.max(bucket.at, now);
    if (bucket.tokens < bytes) return false;
    bucket.tokens -= bytes;
    return true;
  }
  #refundGetBudget(nodeId, bytes) {
    if (this.getByteBudgetPerPeerPerMinute === 0 || bytes <= 0) return;
    const bucket = this.getBudgets.get(nodeId);
    if (!bucket) return;
    const capacity = Math.max(this.getByteBudgetPerPeerPerMinute, this.maxChunkBytes);
    bucket.tokens = Math.min(capacity, bucket.tokens + bytes);
  }

  #chargeProbeBudget(nodeId, bytes) {
    const budget = this.haveWantProbeByteBudgetPerPeerPerMinute;
    if (budget === 0) return true;
    const capacity = Math.max(budget, this.maxChunkBytes);
    const now = this.now();
    let bucket = this.probeBudgets.get(nodeId);
    if (!bucket) {
      if (this.probeBudgets.size >= 10_000) {
        for (const [peer, entry] of this.probeBudgets) {
          const refilled = Math.min(capacity, entry.tokens +
            Math.max(0, now - entry.at) * budget / 60_000);
          if (refilled >= capacity) this.probeBudgets.delete(peer);
        }
        if (this.probeBudgets.size >= 10_000) return false; // fail closed
      }
      bucket = { tokens: capacity, at: now };
      this.probeBudgets.set(nodeId, bucket);
    }
    bucket.tokens = Math.min(capacity, bucket.tokens +
      Math.max(0, now - bucket.at) * budget / 60_000);
    bucket.at = Math.max(bucket.at, now); // clock rollback grants nothing
    if (bucket.tokens < bytes) return false;
    bucket.tokens -= bytes;
    return true;
  }

  async #serveHave(nodeId, payload, socket, transport) {
    if (!SHA256.test(nodeId ?? '') || !exactKeys(payload, ['type', 'requestId', 'chunkId']) ||
        !TRANSFER_ID.test(payload.requestId ?? '') || !SHA256.test(payload.chunkId ?? '')) {
      throw new Error('Invalid have/want probe');
    }
    // Charge the probe budget before any read+hash: real chunk size when
    // the store can report it, a 64 KiB floor for absent/invalid chunks
    // (bounds probe count), maxChunkBytes when size is unknowable.
    // Over budget answers present:false without reading — the client
    // falls back to sending, so dedup never loses data.
    let charge = this.maxChunkBytes;
    if (typeof this.store.chunkSize === 'function') {
      try { const size = await this.store.chunkSize(payload.chunkId);
        charge = Number.isSafeInteger(size) && size >= 33 && size <= this.maxChunkBytes
          ? Math.max(size, 64 * 1024) : 64 * 1024;
      } catch { charge = 64 * 1024; }
    }
    if (!this.#chargeProbeBudget(nodeId, charge)) {
      this.probeStats.budgetRejected++;
      transport.send(socket, { type: 'HAVE_CHUNK_RESULT',
        requestId: payload.requestId, chunkId: payload.chunkId, present: false });
      return;
    }
    this.probeStats.served++; this.probeStats.chargedBytes += charge;
    // Only an integrity-verified presence claim counts; a store that
    // cannot verify answers false rather than asserting possession.
    const present = typeof this.store.hasVerified === 'function'
      ? await this.store.hasVerified(payload.chunkId) === true : false;
    if (!this.#admitted(nodeId)) return; // revoked/flipped mid-probe: no answer
    transport.send(socket, { type: 'HAVE_CHUNK_RESULT',
      requestId: payload.requestId, chunkId: payload.chunkId, present });
  }

  #acceptHaveResult(nodeId, payload) {
    // Unsolicited, duplicated or mismatched results are dropped
    // silently (same posture as late CHUNK_DATA): they must not
    // resolve a probe they do not belong to or allocate state.
    if (!SHA256.test(nodeId ?? '') ||
        !exactKeys(payload, ['type', 'requestId', 'chunkId', 'present']) ||
        !TRANSFER_ID.test(payload.requestId ?? '') ||
        !SHA256.test(payload.chunkId ?? '') ||
        typeof payload.present !== 'boolean') return;
    const key = `${nodeId}:${payload.requestId}`;
    const pending = this.pendingProbes.get(key);
    if (!pending || pending.chunkId !== payload.chunkId) return;
    this.pendingProbes.delete(key); clearTimeout(pending.timeout);
    pending.resolve(payload.present);
  }

  async #serveGet(nodeId, payload, socket, transport) {
    if (!SHA256.test(nodeId ?? '') || !SHA256.test(payload.chunkId ?? '') || !TRANSFER_ID.test(payload.requestId ?? '')) throw new Error('Invalid chunk request');
    // Reserve read concurrency synchronously, before any await, so a burst of
    // GET frames cannot each allocate a max-size chunk buffer at once.
    if (this.activeGets >= this.maxConcurrentGets || (this.activeGetsByPeer.get(nodeId) ?? 0) >= this.maxConcurrentGetsPerPeer) {
      const error = new Error('Chunk read capacity exceeded'); error.code = 'REA_GET_CAPACITY_EXCEEDED'; throw error;
    }
    this.activeGets++; this.activeGetsByPeer.set(nodeId, (this.activeGetsByPeer.get(nodeId) ?? 0) + 1);
    let charged = 0; let sending = false;
    try {
      // Charge the byte budget before reading when the store can report the
      // size; adapters without chunkSize are charged a full max-size chunk
      // up front and refunded the difference, so the budget still bounds
      // bytes actually sent.
      let estimate = this.maxChunkBytes;
      if (typeof this.store.chunkSize === 'function') estimate = await this.store.chunkSize(payload.chunkId);
      if (!Number.isSafeInteger(estimate) || estimate < 33 || estimate > this.maxChunkBytes) throw new Error('Invalid stored replica file');
      if (!this.#chargeGetBudget(nodeId, estimate)) {
        const error = new Error('Chunk read byte budget exceeded for peer'); error.code = 'REA_GET_BUDGET_EXCEEDED'; throw error;
      }
      charged = estimate;
      if (this.#isRevoked(payload.chunkId)) throw new Error('Chunk revoked locally');
      const bytes = await this.store.get(payload.chunkId);
      if (!Buffer.isBuffer(bytes) || bytes.length < 33 || bytes.length > this.maxChunkBytes) throw new Error('Invalid stored replica file');
      if (this.#isRevoked(payload.chunkId, bytes)) throw new Error('Chunk revoked locally');
      if (bytes.length > charged) {
        if (!this.#chargeGetBudget(nodeId, bytes.length - charged)) {
          const error = new Error('Chunk read byte budget exceeded for peer'); error.code = 'REA_GET_BUDGET_EXCEEDED'; throw error;
        }
        charged = bytes.length;
      } else if (bytes.length < charged) {
        this.#refundGetBudget(nodeId, charged - bytes.length); charged = bytes.length;
      }
      this.#assertAdmitted(nodeId); // revoked/flipped during read: send nothing
      const transferId = randomBytes(16).toString('hex');
      const partCount = Math.ceil(bytes.length / this.partBytes);
      sending = true;
      for (let partIndex = 0; partIndex < partCount; partIndex++) {
        transport.send(socket, { type: 'CHUNK_DATA', transferId, requestId: payload.requestId, chunkId: payload.chunkId, totalBytes: bytes.length,
          partIndex, partCount, data: bytes.subarray(partIndex * this.partBytes, (partIndex + 1) * this.partBytes).toString('base64') });
      }
    } catch (error) {
      // Nothing (or, once sending started, only part) left the node: refund
      // only when no frame was handed to the transport.
      if (!sending) this.#refundGetBudget(nodeId, charged);
      throw error;
    } finally {
      this.activeGets--;
      const remaining = (this.activeGetsByPeer.get(nodeId) ?? 1) - 1;
      if (remaining <= 0) this.activeGetsByPeer.delete(nodeId); else this.activeGetsByPeer.set(nodeId, remaining);
    }
  }

  async #acceptPart(nodeId, payload, socket, transport, response) {
    const expectedType = response ? 'CHUNK_DATA' : 'STORE_CHUNK';
    if (payload.type !== expectedType || !TRANSFER_ID.test(payload.transferId ?? '') || !SHA256.test(payload.chunkId ?? '') ||
      !Number.isSafeInteger(payload.totalBytes) || payload.totalBytes < 33 || payload.totalBytes > this.maxChunkBytes ||
      !Number.isSafeInteger(payload.partCount) || payload.partCount < 1 || payload.partCount > Math.ceil(this.maxChunkBytes / this.partBytes) ||
      !Number.isSafeInteger(payload.partIndex) || payload.partIndex < 0 || payload.partIndex >= payload.partCount ||
      typeof payload.data !== 'string' || payload.data.length > this.partBytes * 2 || (response && !TRANSFER_ID.test(payload.requestId ?? ''))) throw new Error('Invalid chunk transfer segment');
    const part = Buffer.from(payload.data, 'base64');
    if (part.length === 0 || part.length > this.partBytes || part.toString('base64') !== payload.data) throw new Error('Invalid base64 chunk segment');
    const transferKey = `${nodeId}:${payload.transferId}:${response ? 'get' : 'put'}`;
    if (response) {
      // Frames already on the wire for a cancelled/timed-out request are dropped
      // silently: treating them as unsolicited would destroy a socket that may
      // carry other parallel requests. The requestId is a random 128-bit value
      // only the asked peer knows, so a mismatched chunkId is dropped too
      // instead of allocating transfer buffer for it.
      const cancelled = this.cancelledGets.get(`${nodeId}:${payload.requestId}`);
      if (cancelled && cancelled.expiresAt > this.now()) return;
      if (cancelled) this.cancelledGets.delete(`${nodeId}:${payload.requestId}`);
    }
    let transfer = this.transfers.get(transferKey);
    if (!transfer) {
      if (this.transfers.size >= this.maxTransfers || this.bufferedBytes + payload.totalBytes > this.maxBufferedBytes) throw new Error('Transfer capacity exceeded');
      // Fair-share: one peer holding partial transfers until the TTL must not
      // starve the rest. The transfers map is globally bounded, so counting
      // this peer's share by scan cannot drift from prune/quarantine state.
      let peerTransfers = 0; let peerBytes = 0;
      for (const held of this.transfers.values()) if (held.nodeId === nodeId) { peerTransfers++; peerBytes += held.totalBytes; }
      if (peerTransfers >= this.maxTransfersPerPeer || peerBytes + payload.totalBytes > this.maxBufferedBytesPerPeer) {
        const error = new Error('Per-peer transfer capacity exceeded'); error.code = 'REA_PEER_TRANSFER_CAPACITY'; throw error;
      }
      if (payload.partCount !== Math.ceil(payload.totalBytes / this.partBytes)) throw new Error('Inconsistent chunk segmentation');
      if (!response) {
        const req = payload.request;
        const requestCheck = validateStoreRequest(req, { now: this.now(), expectedTargetNodeId: this.identity.nodeId,
          expectedChunkId: payload.chunkId, expectedBytes: payload.totalBytes });
        if (!requestCheck.ok) { const error = new Error(`Invalid or expired store request: ${requestCheck.reason}`); error.code = 'REA_INVALID_STORE_REQUEST'; throw error; }
      }
      transfer = { nodeId, chunkId: payload.chunkId, requestId: response ? payload.requestId : undefined, totalBytes: payload.totalBytes, partCount: payload.partCount, parts: new Array(payload.partCount), received: 0, bytes: 0, expiresAt: this.now() + this.transferTtlMs, request: payload.request };
      this.transfers.set(transferKey, transfer); this.bufferedBytes += payload.totalBytes;
    } else if (transfer.chunkId !== payload.chunkId || transfer.totalBytes !== payload.totalBytes || transfer.partCount !== payload.partCount || (response && transfer.requestId !== payload.requestId)) throw new Error('Chunk transfer metadata changed');
    if (transfer.parts[payload.partIndex]) throw new Error('Duplicate chunk transfer segment');
    const expectedLen = payload.partIndex === payload.partCount - 1 ? payload.totalBytes - this.partBytes * (payload.partCount - 1) : this.partBytes;
    if (part.length !== expectedLen) throw new Error('Chunk segment has unexpected length');
    transfer.parts[payload.partIndex] = part; transfer.received++; transfer.bytes += part.length;
    if (transfer.received !== transfer.partCount) return;
    this.transfers.delete(transferKey); this.bufferedBytes -= transfer.totalBytes;
    const complete = Buffer.concat(transfer.parts, transfer.totalBytes);
    if (complete.length !== transfer.totalBytes || createHash('sha256').update(complete).digest('hex') !== transfer.chunkId) throw new Error('Transferred chunk digest mismatch');
    if (response) {
      const key = `${nodeId}:${transfer.requestId}`;
      const pending = this.pendingGets.get(key);
      if (!pending) throw new Error('Unsolicited chunk response');
      if (pending.chunkId !== transfer.chunkId) throw new Error('Chunk response does not match request');
      this.pendingGets.delete(key); clearTimeout(pending.timeout); pending.resolve(Buffer.from(complete)); return;
    }
    if (this.#isRevoked(transfer.chunkId, complete)) {
      transport.send(socket, { type: 'STORE_REJECTED', requestId: transfer.request?.requestId, chunkId: transfer.chunkId, code: 'CONTENT_REVOKED', availableBytes: 0 });
      return;
    }
    if (!this.#admitted(nodeId)) return; // revoked/flipped mid-transfer: no store, no receipt
    const admission = await this.abuseGuard?.reserve(nodeId, complete.length);
    if (admission && !admission.ok) {
      transport.send(socket, { type: 'STORE_REJECTED', requestId: transfer.request?.requestId, chunkId: transfer.chunkId, code: 'FAIR_USE_LIMIT', availableBytes: 0 });
      return;
    }
    let result;
    try { await this.#assertIntegrity(); result = await this.store.put(transfer.chunkId, complete); }
    catch (error) {
      await admission?.release();
      if (error?.code === 'REA_CAPACITY_EXHAUSTED') {
        transport.send(socket, { type: 'STORE_REJECTED', requestId: transfer.request?.requestId, chunkId: transfer.chunkId, code: 'CAPACITY_EXHAUSTED', availableBytes: error.availableBytes ?? 0 });
        return;
      }
      throw error;
    }
    // A successful put() result is not sufficient evidence for a receipt: adapters and
    // filesystems can fail after reporting success. Read back the committed object and
    // verify both its content address and byte count before granting credit or signing.
    try {
      // Both OpaqueReplicaStore ({ id }) and the optional RustStorageAdapter
      // ({ chunkId }) implement the same persistence contract.
      const storedId = result?.id ?? result?.chunkId;
      if (!result || storedId !== transfer.chunkId || result.bytes !== complete.length ||
          typeof this.store.get !== 'function') {
        throw new Error('Storage adapter did not provide verifiable persistence evidence');
      }
      const persisted = await this.store.get(transfer.chunkId);
      if (!Buffer.isBuffer(persisted) || persisted.length !== complete.length ||
          createHash('sha256').update(persisted).digest('hex') !== transfer.chunkId ||
          !persisted.equals(complete)) {
        throw new Error('Persisted replica read-back verification failed');
      }
      await this.#assertIntegrity();
      const verifiedAt = this.now();
      if (verifiedAt > transfer.request.expiresAt) throw new Error('Store request expired before persistence verification completed');
      // Build the signed acknowledgement while the reservation can still be released
      // if signing or request validation fails. It is not sent until commit succeeds.
      var receipt = createStoreReceipt(this.identity, transfer.request, { storedBytes: complete.length, now: verifiedAt });
      await admission?.commit();
    } catch (error) {
      await admission?.release();
      throw error;
    }
    await this.#assertIntegrity();
    if (!this.#admitted(nodeId)) return; // committed but never receipted to a revoked peer
    transport.send(socket, receipt.payload);
  }
  /** Refresh contribution credit from a fresh local integrity audit, never from peer claims. */
  async refreshVerifiedContribution(fairSharePolicy, { maxEntries = 10_000, batchSize = 128, shouldContinue = null, checkpointPath = null, maxCheckpointBytes = null } = {}) {
    await this.#assertIntegrity();
    if (!fairSharePolicy || typeof fairSharePolicy.setVerifiedContributionBytes !== 'function' || typeof this.store.auditInventory !== 'function') {
      throw new TypeError('A fair-share policy and an auditable replica store are required');
    }
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) throw new TypeError('Invalid contribution audit entry limit');
    // Validate here, before the audit, with auditInventory's bounds and message:
    // silently dropping the ceiling would run checkpointed audits under the
    // default limit the caller explicitly tried to change.
    if (maxCheckpointBytes !== null &&
        (!Number.isSafeInteger(maxCheckpointBytes) || maxCheckpointBytes < 1024 || maxCheckpointBytes > 64 * 1024 * 1024)) {
      throw new TypeError('Invalid inventory audit checkpoint limit');
    }
    try {
      const auditOptions = { maxEntries, batchSize, shouldContinue, checkpointPath };
      if (maxCheckpointBytes !== null) auditOptions.maxCheckpointBytes = maxCheckpointBytes;
      const inventory = await this.store.auditInventory(auditOptions);
      await this.#assertIntegrity();
      if (!Number.isSafeInteger(inventory?.verifiedBytes) || inventory.verifiedBytes < 0) throw new Error('Invalid verified contribution inventory');
      const personalQuotaBytes = fairSharePolicy.setVerifiedContributionBytes(inventory.verifiedBytes);
      return Object.freeze({ ...inventory, personalQuotaBytes });
    } catch (error) {
      // A cooperative pause is not an integrity failure; old evidence remains usable only until its normal TTL.
      if (error?.code !== 'REA_AUDIT_PAUSED') {
        // Failed audits must revoke old credit; stale credit must not survive evidence failure.
        fairSharePolicy.revokeVerifiedContribution?.();
      }
      throw error;
    }
  }

  #enterQuarantine(reason = 'Zion integrity quarantine') {
    // Shed volatile data immediately; never delete persisted user chunks.
    for (const transfer of this.transfers.values()) {
      for (const part of transfer.parts ?? []) if (Buffer.isBuffer(part)) part.fill(0);
    }
    this.transfers.clear();
    this.bufferedBytes = 0;
    this.closePendingGets(reason);
    this.closePendingProbes(reason);
  }

  async #assertIntegrity() {
    if (!this.integrityGuard) return;
    try {
      if (typeof this.integrityGuard.checkHealthy === 'function') return await this.integrityGuard.checkHealthy();
      if (typeof this.integrityGuard.assertHealthy === 'function') return this.integrityGuard.assertHealthy();
      throw new Error('Invalid integrity guard');
    } catch (error) {
      if (error?.code === 'ZION_INTEGRITY_QUARANTINED' || this.integrityGuard.status?.quarantined) this.#enterQuarantine(error.message);
      throw error;
    }
  }

  #rememberCancelledGet(key, timeoutMs) {
    const now = this.now();
    for (const [cancelledKey, cancelled] of this.cancelledGets) if (cancelled.expiresAt <= now) this.cancelledGets.delete(cancelledKey);
    // Bound tombstones even if a caller repeatedly aborts without receiving late network frames.
    while (this.cancelledGets.size >= 10_000) this.cancelledGets.delete(this.cancelledGets.keys().next().value);
    this.cancelledGets.set(key, { expiresAt: now + timeoutMs + this.transferTtlMs });
  }

  // Free a partially received response transfer for a request that will never
  // complete, instead of holding its buffered bytes until the transfer TTL.
  #dropResponseTransfer(peerNodeId, requestId) {
    for (const [transferKey, transfer] of this.transfers) {
      if (transfer.nodeId === peerNodeId && transfer.requestId === requestId) {
        this.transfers.delete(transferKey); this.bufferedBytes -= transfer.totalBytes;
      }
    }
  }

  #prune() {
    const now = this.now();
    for (const [key, transfer] of this.transfers) if (transfer.expiresAt <= now) { this.transfers.delete(key); this.bufferedBytes -= transfer.totalBytes; }
    for (const [key, cancelled] of this.cancelledGets) if (cancelled.expiresAt <= now) this.cancelledGets.delete(key);
  }

  /** Fetch one chunk from a specific authenticated peer; rejects on timeout or integrity failure. */
  async fetchChunk(transport, socket, peerNodeId, chunkId, { timeoutMs = 10_000, signal } = {}) {
    if (typeof peerNodeId !== 'string' || !SHA256.test(peerNodeId) || !SHA256.test(chunkId ?? '') ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000 ||
      (signal !== undefined && (!signal || typeof signal.aborted !== 'boolean' ||
        typeof signal.addEventListener !== 'function' || typeof signal.removeEventListener !== 'function'))) throw new TypeError('Invalid chunk fetch request');
    this.#assertAdmitted(peerNodeId);
    // Cancellation must remain prompt even if the integrity guard is slow or unavailable.
    if (signal?.aborted) throw Object.assign(new Error('Chunk fetch aborted'), { name: 'AbortError' });
    if (!signal) {
      await this.#assertIntegrity();
    } else {
      let onIntegrityAbort;
      const aborted = new Promise((_, reject) => {
        onIntegrityAbort = () => reject(Object.assign(new Error('Chunk fetch aborted'), { name: 'AbortError' }));
      });
      signal.addEventListener('abort', onIntegrityAbort, { once: true });
      try {
        // Cover aborts that race with listener registration, and don't wait forever on a stuck guard.
        if (signal.aborted) onIntegrityAbort();
        await Promise.race([this.#assertIntegrity(), aborted]);
      } finally {
        signal.removeEventListener('abort', onIntegrityAbort);
      }
    }
    if (signal?.aborted) throw Object.assign(new Error('Chunk fetch aborted'), { name: 'AbortError' });
    // Close/abort cleanup below needs an EventEmitter-shaped socket; reject
    // anything else up front instead of leaking a pending request.
    if (!socket || typeof socket.once !== 'function' || typeof socket.off !== 'function') throw new TypeError('Invalid chunk fetch request');
    if (socket.destroyed || !socket.writable) return Promise.reject(new Error('Peer socket is not writable'));
    const requestId = randomBytes(16).toString('hex');
    const key = `${peerNodeId}:${requestId}`;
    return new Promise((outerResolve, outerReject) => {
      // Revoked/flipped during the integrity await: never register or send.
      if (!this.#admitted(peerNodeId)) {
        outerReject(Object.assign(new Error('Peer is not admitted'), { code: 'ZION_STORAGE_NOT_ADMITTED' })); return;
      }
      // Bound outstanding client-side requests (B4) at registration time, so
      // concurrent callers cannot race past the check during integrity awaits.
      let peerPending = 0;
      for (const pendingKey of this.pendingGets.keys()) if (pendingKey.startsWith(`${peerNodeId}:`)) peerPending++;
      if (this.pendingGets.size >= this.maxPendingGets || peerPending >= this.maxPendingGetsPerPeer) {
        const error = new Error('Pending chunk fetch capacity exceeded'); error.code = 'REA_PENDING_GET_CAPACITY';
        outerReject(error); return;
      }
      // Fail as soon as the peer connection closes (rate limit, quarantine, remote exit) instead of
      // waiting for the full timeout; listeners are always removed when the request settles.
      const cleanup = () => {
        socket.off('close', onClose);
        signal?.removeEventListener('abort', onAbort);
      };
      const resolve = value => { cleanup(); outerResolve(value); };
      const reject = error => { cleanup(); outerReject(error); };
      const onClose = () => {
        if (!this.pendingGets.delete(key)) return;
        clearTimeout(timeout); this.#dropResponseTransfer(peerNodeId, requestId);
        reject(new Error('Peer connection closed before chunk fetch completed'));
      };
      const onAbort = () => {
        if (!this.pendingGets.delete(key)) return;
        clearTimeout(timeout); this.#dropResponseTransfer(peerNodeId, requestId);
        this.#rememberCancelledGet(key, timeoutMs);
        reject(Object.assign(new Error('Chunk fetch aborted'), { name: 'AbortError' }));
      };
      const timeout = setTimeout(() => {
        this.pendingGets.delete(key); this.#dropResponseTransfer(peerNodeId, requestId);
        this.#rememberCancelledGet(key, timeoutMs);
        reject(new Error('Chunk fetch timed out'));
      }, timeoutMs);
      // No unref: an awaited pending request must keep the process alive
      // until it settles or times out (bounded); otherwise the event loop
      // can drain with the promise still pending (Node 20 test runner
      // cancels, a CLI awaiting only this would exit silently).
      this.pendingGets.set(key, { chunkId, resolve, reject, timeout });
      socket.once('close', onClose);
      signal?.addEventListener('abort', onAbort, { once: true });
      // Avoid missing an abort between the initial check and listener registration.
      if (signal?.aborted) { onAbort(); return; }
      try { transport.send(socket, { type: 'GET_CHUNK', requestId, chunkId }); }
      catch (error) { clearTimeout(timeout); this.pendingGets.delete(key); reject(error); }
    });
  }

  closePendingProbes(reason = 'Storage service closed') {
    for (const pending of this.pendingProbes.values()) { clearTimeout(pending.timeout); pending.reject(new Error(reason)); }
    this.pendingProbes.clear();
  }

  closePendingGets(reason = 'Storage service closed') {
    for (const pending of this.pendingGets.values()) { clearTimeout(pending.timeout); pending.reject(new Error(reason)); }
    this.pendingGets.clear();
  }

  /** Send one encrypted envelope as bounded signed protocol messages. */
  async sendStoreChunk(transport, socket, envelope, targetNodeId, requestFactory) {
    this.#assertAdmitted(targetNodeId);
    await this.#assertIntegrity();
    this.#assertAdmitted(targetNodeId);
    if (!Buffer.isBuffer(envelope) || envelope.length < 33 || envelope.length > this.maxChunkBytes) throw new RangeError('Invalid encrypted chunk size');
    const chunkId = createHash('sha256').update(envelope).digest('hex');
    const request = requestFactory({ chunkId, bytes: envelope.length, targetNodeId });
    if (request.chunkId !== chunkId || request.bytes !== envelope.length || request.targetNodeId !== targetNodeId) throw new Error('Store request does not match chunk');
    const transferId = randomBytes(16).toString('hex'); const partCount = Math.ceil(envelope.length / this.partBytes);
    for (let partIndex = 0; partIndex < partCount; partIndex++) {
      const data = envelope.subarray(partIndex * this.partBytes, (partIndex + 1) * this.partBytes).toString('base64');
      transport.send(socket, { type: 'STORE_CHUNK', transferId, chunkId, totalBytes: envelope.length, partIndex, partCount, data, ...(partIndex === 0 ? { request } : {}) });
    }
    return Object.freeze({ chunkId, bytes: envelope.length, request, transferId });
  }

  /**
   * Have/want dedup before transfer (optimization cycle 3, opt-in):
   * asks `peerHas(chunkId, bytes, targetNodeId)` whether the target
   * already holds this exact chunk; if so, zero data frames are sent.
   * Only call this for a peer already authorized for the content —
   * the probe reveals the chunk hash to that peer. A probe error
   * falls back to a normal send: dedup must never lose data.
   * `sendStoreChunk` (default) is unchanged.
   */
  async sendStoreChunkIfWanted(transport, socket, envelope, targetNodeId, requestFactory, { peerHas } = {}) {
    if (typeof peerHas !== 'function') throw new TypeError('peerHas have/want probe is required');
    this.#assertAdmitted(targetNodeId); // before the probe reveals the chunkId
    await this.#assertIntegrity();
    if (!Buffer.isBuffer(envelope) || envelope.length < 33 || envelope.length > this.maxChunkBytes) throw new RangeError('Invalid encrypted chunk size');
    const chunkId = createHash('sha256').update(envelope).digest('hex');
    let probeFailed = false;
    try {
      if (await peerHas(chunkId, envelope.length, targetNodeId) === true) {
        return Object.freeze({ chunkId, bytes: envelope.length,
          alreadyPresent: true, framesSent: 0, probeFailed: false });
      }
    } catch { probeFailed = true; }
    const sent = await this.sendStoreChunk(transport, socket, envelope, targetNodeId, requestFactory);
    return Object.freeze({ ...sent, alreadyPresent: false,
      framesSent: Math.ceil(envelope.length / this.partBytes), probeFailed });
  }

  /**
   * Have/want probe over the wire (optimization cycle 5, opt-in):
   * asks an authenticated peer whether it already holds chunkId with
   * integrity verified. Rejects on timeout/close; callers fall back
   * to sending. Only probe peers authorized for the content — the
   * frame reveals the chunk hash.
   */
  async probePeerHas(transport, socket, peerNodeId, chunkId, { timeoutMs = 5_000 } = {}) {
    if (!this.allowHaveWant) throw new TypeError('have/want probe not enabled');
    await this.#assertIntegrity();
    if (!SHA256.test(peerNodeId ?? '') || !SHA256.test(chunkId ?? '') ||
        !Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000 ||
        !socket || typeof socket.once !== 'function' || typeof socket.off !== 'function') {
      throw new TypeError('Invalid have/want probe request');
    }
    this.#assertAdmitted(peerNodeId);
    if (socket.destroyed || !socket.writable) throw new Error('Peer socket is not writable');
    const requestId = randomBytes(16).toString('hex');
    const key = `${peerNodeId}:${requestId}`;
    return new Promise((outerResolve, outerReject) => {
      if (!this.#admitted(peerNodeId)) {
        outerReject(Object.assign(new Error('Peer is not admitted'), { code: 'ZION_STORAGE_NOT_ADMITTED' })); return;
      }
      let peerPending = 0;
      for (const pendingKey of this.pendingProbes.keys()) {
        if (pendingKey.startsWith(`${peerNodeId}:`)) peerPending++;
      }
      if (this.pendingProbes.size >= this.maxPendingGets ||
          peerPending >= this.maxPendingGetsPerPeer) {
        const error = new Error('Pending have/want probe capacity exceeded');
        error.code = 'REA_PENDING_PROBE_CAPACITY';
        outerReject(error); return;
      }
      const cleanup = () => socket.off('close', onClose);
      const resolve = value => { cleanup(); outerResolve(value); };
      const reject = error => { cleanup(); outerReject(error); };
      const onClose = () => {
        if (!this.pendingProbes.delete(key)) return;
        clearTimeout(timeout);
        reject(new Error('Peer connection closed before have/want probe completed'));
      };
      const timeout = setTimeout(() => {
        this.pendingProbes.delete(key);
        reject(new Error('Have/want probe timed out'));
      }, timeoutMs);
      // No unref: an awaited pending request must keep the process alive
      // until it settles or times out (bounded); otherwise the event loop
      // can drain with the promise still pending (Node 20 test runner
      // cancels, a CLI awaiting only this would exit silently).
      this.pendingProbes.set(key, { chunkId, resolve, reject, timeout });
      socket.once('close', onClose);
      try { transport.send(socket, { type: 'HAVE_CHUNK', requestId, chunkId }); }
      catch (error) { clearTimeout(timeout); this.pendingProbes.delete(key); reject(error); }
    });
  }

  /** sendStoreChunkIfWanted wired to the wire probe (opt-in). */
  async sendStoreChunkWithHaveWant(transport, socket, envelope, targetNodeId,
    requestFactory, { timeoutMs = 5_000 } = {}) {
    return this.sendStoreChunkIfWanted(transport, socket, envelope, targetNodeId,
      requestFactory, { peerHas: chunkId =>
        this.probePeerHas(transport, socket, targetNodeId, chunkId, { timeoutMs }) });
  }
}
