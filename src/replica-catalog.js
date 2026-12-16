import { randomBytes, createHash } from 'node:crypto';
import { mkdir, lstat, open, rename, unlink, chmod, rm } from 'node:fs/promises';
import { readBoundedFile } from './bounded-file-read.js';
import { constants as fsConstants } from 'node:fs';
import path from 'node:path';

const HASH = /^[a-f0-9]{64}$/;
const NODE = /^[a-f0-9]{64}$/;
const REQUEST_ID = /^[a-f0-9]{32}$/;
const VERSION = 1;
// Read ceiling for the persisted catalog. #write mirrors it so a catalog
// grown entry by entry (100 receipts per entry, up to maxEntries entries)
// is rejected on write instead of being persisted past the ceiling and
// then bricking every subsequent read/list/mutate as "oversized".
const MAX_FILE_BYTES = 64 * 1024 * 1024;
// Closed persisted shape (AUDIT_CURRENT_ZION P2-17): unknown fields in a
// planted/corrupted catalog fail closed instead of being carried forward
// into every rewrite.
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const subsetFields = (value, fields, required) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).every(k => fields.includes(k)) && required.every(f => Object.hasOwn(value, f));
const exactArray = value => Array.isArray(value) &&
  Reflect.ownKeys(value).every(k => k === 'length' || (typeof k === 'string' && /^(0|[1-9]\d*)$/.test(k) && Number(k) < value.length));

/** Durable local metadata catalog. Stored receipts are historical claims, not proof of current availability. */
export class ReplicaCatalog {
  constructor(root, options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !['maxEntries', 'lockTimeoutMs', 'now', 'maxFileBytes',
          'chunkLeaseWaitMs', 'chunkLeaseStaleMs', 'lockDeadGraceMs'].includes(k))) {
      throw new TypeError('Unknown replica catalog option');
    }
    const { maxEntries = 100_000, lockTimeoutMs = 2_000, now = () => Date.now(), maxFileBytes = MAX_FILE_BYTES,
      chunkLeaseWaitMs = 120_000, chunkLeaseStaleMs = 30_000, lockDeadGraceMs = 1_000 } = options;
    if (typeof root !== 'string' || !root || !Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 1_000_000 ||
      !Number.isSafeInteger(lockTimeoutMs) || lockTimeoutMs < 50 || lockTimeoutMs > 30_000 || typeof now !== 'function' ||
      !Number.isSafeInteger(maxFileBytes) || maxFileBytes < 1024 || maxFileBytes > MAX_FILE_BYTES ||
      !Number.isSafeInteger(chunkLeaseWaitMs) || chunkLeaseWaitMs < 50 || chunkLeaseWaitMs > 600_000 ||
      !Number.isSafeInteger(chunkLeaseStaleMs) || chunkLeaseStaleMs < 1_000 || chunkLeaseStaleMs > 600_000 ||
      !Number.isSafeInteger(lockDeadGraceMs) || lockDeadGraceMs < 0 || lockDeadGraceMs > 60_000) throw new TypeError('Invalid replica catalog configuration');
    this.root = path.resolve(root); this.file = path.join(this.root, 'catalog.json'); this.lock = path.join(this.root, '.catalog.lock');
    this.maxEntries = maxEntries; this.lockTimeoutMs = lockTimeoutMs; this.now = now; this.maxFileBytes = maxFileBytes; this.queue = Promise.resolve();
    this.chunkLeaseWaitMs = chunkLeaseWaitMs; this.chunkLeaseStaleMs = chunkLeaseStaleMs; this.lockDeadGraceMs = lockDeadGraceMs;
    this.leaseDir = path.join(this.root, '.chunk-leases');
  }

  async init() {
    await mkdir(this.root, { recursive: true, mode: 0o700 });
    const st = await lstat(this.root);
    if (!st.isDirectory() || st.isSymbolicLink()) throw new Error('Catalog root must be a real directory');
    try { await chmod(this.root, 0o700); } catch (e) { if (!['EPERM', 'ENOTSUP', 'EINVAL', 'ENOSYS'].includes(e.code)) throw e; }
    try { await this.#read(); } catch (e) { if (e.code !== 'ENOENT') throw e; await this.#mutate(state => state); }
  }

  async get(chunkId) {
    this.#assertHash(chunkId);
    const state = await this.#read();
    const item = state.entries[chunkId];
    return item ? structuredClone(item) : null;
  }

  async list(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => k !== 'limit')) {
      throw new TypeError('Unknown replica catalog list option');
    }
    const { limit = 1000 } = options;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 10_000) throw new RangeError('Invalid catalog list limit');
    const state = await this.#read();
    return Object.values(state.entries).slice(0, limit).map(item => structuredClone(item));
  }

  async recordReplication(args = {}) {
    if (!subsetFields(args, ['chunkId', 'bytes', 'desiredReplicas', 'receipts'], ['chunkId', 'bytes'])) throw new TypeError('Invalid replication metadata');
    const { chunkId, bytes, desiredReplicas = 3, receipts = [] } = args;
    this.#assertHash(chunkId);
    if (!Number.isSafeInteger(bytes) || bytes < 33 || bytes > 64 * 1024 * 1024 || !Number.isSafeInteger(desiredReplicas) || desiredReplicas < 1 || desiredReplicas > 100 || !exactArray(receipts) || receipts.length > 100) throw new TypeError('Invalid replication metadata');
    const unique = new Map();
    for (const receipt of receipts) {
      if (!subsetFields(receipt, ['chunkId', 'nodeId', 'storedBytes', 'storedAt', 'requestId'], ['chunkId', 'nodeId', 'storedBytes', 'storedAt']) || !NODE.test(receipt.nodeId ?? '') || receipt.chunkId !== chunkId || receipt.storedBytes !== bytes || !Number.isSafeInteger(receipt.storedAt) || receipt.storedAt < 0 || !(receipt.requestId === undefined || REQUEST_ID.test(receipt.requestId ?? ''))) throw new TypeError('Invalid replication receipt metadata');
      if (unique.has(receipt.nodeId)) throw new Error('Duplicate node receipt');
      unique.set(receipt.nodeId, { nodeId: receipt.nodeId, storedBytes: receipt.storedBytes, storedAt: receipt.storedAt, requestId: receipt.requestId });
    }
    const timestamp = this.#timestamp();
    return this.#mutate(state => {
      if (!state.entries[chunkId] && Object.keys(state.entries).length >= this.maxEntries) throw new Error('Replica catalog capacity reached');
      const previous = state.entries[chunkId];
      state.entries[chunkId] = {
        chunkId, bytes, desiredReplicas,
        receipts: [...unique.values()],
        createdAt: previous?.createdAt ?? timestamp, updatedAt: timestamp,
        status: unique.size >= desiredReplicas ? 'replication-confirmed' : 'under-replicated',
        availability: previous?.availability ?? { status: 'unverified', checkedAt: null, observations: {} }
      };
      return structuredClone(state.entries[chunkId]);
    });
  }

  /** Store fresh availability observations separately from historical signed receipts. */
  async recordAvailability(args = {}) {
    if (!exactFields(args, ['chunkId', 'observations'])) throw new TypeError('Invalid availability observations');
    const { chunkId, observations } = args;
    this.#assertHash(chunkId);
    if (!exactArray(observations) || observations.length > 100) throw new TypeError('Invalid availability observations');
    const unique = new Map();
    for (const item of observations) {
      if (!exactFields(item, ['nodeId', 'available', 'checkedAt', 'reason']) || !NODE.test(item.nodeId ?? '') || typeof item.available !== 'boolean' || !Number.isSafeInteger(item.checkedAt) ||
        item.checkedAt < 0 || !['verified', 'unavailable-or-invalid', 'timeout', 'not-connected'].includes(item.reason)) throw new TypeError('Invalid availability observation');
      if (unique.has(item.nodeId)) throw new Error('Duplicate availability observation');
      unique.set(item.nodeId, { nodeId: item.nodeId, available: item.available, checkedAt: item.checkedAt, reason: item.reason });
    }
    const timestamp = this.#timestamp();
    return this.#mutate(state => {
      const entry = state.entries[chunkId];
      if (!entry) throw new Error('Chunk is not in replica catalog');
      const previous = entry.availability?.observations ?? {};
      const merged = { ...previous };
      for (const [nodeId, observation] of unique) {
        if (entry.receipts.some(receipt => receipt.nodeId === nodeId)) merged[nodeId] = observation;
      }
      const receiptIds = entry.receipts.map(receipt => receipt.nodeId);
      const checked = receiptIds.map(id => merged[id]).filter(Boolean);
      const availableCount = checked.filter(item => item.available).length;
      const allChecked = receiptIds.length > 0 && checked.length === receiptIds.length;
      entry.availability = {
        status: availableCount >= entry.desiredReplicas ? 'verified-available' : allChecked ? 'under-replicated' : checked.length ? 'partially-verified' : 'unverified',
        checkedAt: checked.length ? Math.max(...checked.map(item => item.checkedAt)) : null,
        observations: merged
      };
      entry.updatedAt = timestamp;
      return structuredClone(entry.availability);
    });
  }

  /** Record current unavailability without rewriting the historical receipt ledger. */
  async markNodeUnavailable(nodeId, { reason = 'not-connected' } = {}) {
    if (!NODE.test(nodeId ?? '') || !['not-connected', 'unavailable-or-invalid', 'timeout'].includes(reason)) throw new TypeError('Invalid node unavailability');
    const checkedAt = this.#timestamp();
    return this.#mutate(state => {
      let changed = 0;
      for (const item of Object.values(state.entries)) {
        if (!item.receipts.some(receipt => receipt.nodeId === nodeId)) continue;
        const previous = item.availability?.observations ?? {};
        const merged = { ...previous, [nodeId]: { nodeId, available: false, checkedAt, reason } };
        const receiptIds = item.receipts.map(receipt => receipt.nodeId);
        const checked = receiptIds.map(id => merged[id]).filter(Boolean);
        const availableCount = checked.filter(observation => observation.available).length;
        const allChecked = receiptIds.length > 0 && checked.length === receiptIds.length;
        item.availability = {
          status: availableCount >= item.desiredReplicas ? 'verified-available' : allChecked ? 'under-replicated' : checked.length ? 'partially-verified' : 'unverified',
          checkedAt: checked.length ? Math.max(...checked.map(observation => observation.checkedAt)) : null,
          observations: merged
        };
        item.updatedAt = checkedAt;
        changed++;
      }
      return { changed };
    });
  }


  /** Persist erasure shard-set metadata: one shard per node AND per failure domain, enforced here. */
  async recordErasureSet(args = {}) {
    const fields = ['chunkId', 'bytes', 'k', 'n', 'shardBytes', 'shards'];
    if (!exactFields(args, fields)) throw new TypeError('Invalid erasure set metadata');
    const { chunkId, bytes, k, n, shardBytes, shards } = args;
    this.#assertHash(chunkId);
    if (!validErasureParams(bytes, k, n, shardBytes) || !exactArray(shards) || shards.length > n) throw new TypeError('Invalid erasure set metadata');
    const clean = validateShardRecords(shards, n, shardBytes);
    const timestamp = this.#timestamp();
    return this.#mutate(state => {
      state.erasureSets ??= {};
      if (!state.erasureSets[chunkId] && Object.keys(state.erasureSets).length >= this.maxEntries) throw new Error('Replica catalog capacity reached');
      const previous = state.erasureSets[chunkId];
      if (previous && (previous.bytes !== bytes || previous.k !== k || previous.n !== n || previous.shardBytes !== shardBytes)) {
        throw new Error('Erasure set parameters are immutable for a chunk');
      }
      state.erasureSets[chunkId] = {
        chunkId, bytes, k, n, shardBytes, originalDigest: chunkId, shards: clean,
        createdAt: previous?.createdAt ?? timestamp, updatedAt: timestamp,
        status: clean.length >= n ? 'erasure-confirmed' : 'under-placed'
      };
      return structuredClone(state.erasureSets[chunkId]);
    });
  }

  async getErasureSet(chunkId) {
    this.#assertHash(chunkId);
    const state = await this.#read();
    const item = state.erasureSets?.[chunkId];
    return item ? structuredClone(item) : null;
  }

  async listErasureSets(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => k !== 'limit')) throw new TypeError('Unknown erasure set list option');
    const { limit = 1000 } = options;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 10_000) throw new RangeError('Invalid catalog list limit');
    const state = await this.#read();
    return Object.values(state.erasureSets ?? {}).slice(0, limit).map(item => structuredClone(item));
  }

  /**
   * Cross-process per-chunk lease (docs/chunk-lease-lock.md): held across a
   * whole place/repair so two coordinators sharing this catalog root cannot
   * double-store shards or regress the set. Returns an async release
   * function, or null when the wait budget expires (caller fails closed).
   * A live owner is never stolen from; a dead owner's lease is reclaimed.
   */
  async acquireChunkLease(chunkId) {
    this.#assertHash(chunkId);
    await mkdir(this.root, { recursive: true, mode: 0o700 });
    await mkdir(this.leaseDir, { recursive: true, mode: 0o700 });
    for (const dir of [this.root, this.leaseDir]) {
      const st = await lstat(dir);
      if (!st.isDirectory() || st.isSymbolicLink()) throw new Error('Catalog lease path must be a real directory');
    }
    const leasePath = path.join(this.leaseDir, `${chunkId}.lease`);
    const token = randomBytes(16).toString('hex');
    const deadline = Date.now() + this.chunkLeaseWaitMs;
    while (true) {
      let handle;
      try { handle = await open(leasePath, 'wx', 0o600); }
      catch (e) {
        if (e.code !== 'EEXIST') throw e;
        await this.#reapDeadLock(leasePath, this.chunkLeaseStaleMs);
        if (Date.now() >= deadline) return null;
        await new Promise(resolve => setTimeout(resolve, 15 + Math.floor(Math.random() * 25)));
        continue;
      }
      try {
        await handle.writeFile(JSON.stringify({ pid: process.pid, token, createdAt: this.now() }));
        await handle.sync();
      } catch (e) {
        await handle.close().catch(() => {});
        await unlink(leasePath).catch(() => {});
        throw e;
      }
      await handle.close();
      let released = false;
      return async () => {
        if (released) return;
        released = true;
        try {
          const owner = JSON.parse((await readBoundedFile(leasePath, 4096)).toString('utf8'));
          if (owner?.pid === process.pid && owner?.token === token) await unlink(leasePath);
        } catch { /* fail closed: never unlink a replaced lease */ }
      };
    }
  }

  // Reclaim a lock/lease file only when its owner is provably gone: owner
  // pid dead (ESRCH) past the dead grace, or an unreadable owner record
  // older than staleMs (crash between create and owner write). Rename is
  // atomic, so exactly one contender reclaims. Symlink/non-file throws.
  async #reapDeadLock(lockPath, staleMs) {
    let info;
    try { info = await lstat(lockPath); } catch (e) { if (e.code === 'ENOENT') return; throw e; }
    if (info.isSymbolicLink()) throw new Error('Catalog lock is not a real file; refusing to follow it');
    if (!info.isFile()) return; // e.g. a planted directory: never reclaimed, waiter fails closed
    const ageMs = Date.now() - info.mtimeMs;
    let owner = null;
    try { owner = JSON.parse((await readBoundedFile(lockPath, 4096)).toString('utf8')); } catch { owner = null; }
    if (owner && Number.isSafeInteger(owner.pid) && owner.pid >= 1 && typeof owner.token === 'string') {
      if (ageMs < this.lockDeadGraceMs) return;
      try { process.kill(owner.pid, 0); return; }
      catch (e) { if (e.code !== 'ESRCH') return; }
    } else if (ageMs < staleMs) return;
    const quarantine = `${lockPath}.stale-${process.pid}-${randomBytes(6).toString('hex')}`;
    try {
      await rename(lockPath, quarantine);
      await rm(quarantine, { force: true });
    } catch (e) { if (!['ENOENT', 'EEXIST', 'ENOTEMPTY'].includes(e.code)) throw e; }
  }

  async #read() {
    let st;
    try { st = await lstat(this.file); } catch (e) { throw e; }
    if (!st.isFile() || st.isSymbolicLink() || st.size > this.maxFileBytes) throw new Error('Invalid or oversized replica catalog file');
    const text = (await readBoundedFile(this.file, this.maxFileBytes)).toString('utf8');
    let state; try { state = JSON.parse(text); } catch { throw new Error('Replica catalog is corrupt; refusing to overwrite it'); }
    if (!(exactFields(state, ['version', 'entries']) || exactFields(state, ['version', 'entries', 'erasureSets'])) || state.version !== VERSION || !state.entries || typeof state.entries !== 'object' || Array.isArray(state.entries) ||
        (state.erasureSets !== undefined && (!state.erasureSets || typeof state.erasureSets !== 'object' || Array.isArray(state.erasureSets)))) throw new Error('Unsupported or invalid replica catalog schema');
    const erasureSets = Object.entries(state.erasureSets ?? {});
    if (erasureSets.length > this.maxEntries) throw new Error('Replica catalog exceeds configured entry limit');
    for (const [id, item] of erasureSets) {
      if (!HASH.test(id) || !exactFields(item, ['chunkId', 'bytes', 'k', 'n', 'shardBytes', 'originalDigest', 'shards', 'createdAt', 'updatedAt', 'status']) ||
          item.chunkId !== id || item.originalDigest !== id || !validErasureParams(item.bytes, item.k, item.n, item.shardBytes) ||
          !Array.isArray(item.shards) || item.shards.length > item.n ||
          !Number.isSafeInteger(item.createdAt) || item.createdAt < 0 || !Number.isSafeInteger(item.updatedAt) || item.updatedAt < 0 ||
          item.status !== (item.shards.length >= item.n ? 'erasure-confirmed' : 'under-placed')) throw new Error('Replica catalog erasure set validation failed');
      try { validateShardRecords(item.shards, item.n, item.shardBytes); }
      catch { throw new Error('Replica catalog erasure set validation failed'); }
    }
    const entries = Object.entries(state.entries);
    if (entries.length > this.maxEntries) throw new Error('Replica catalog exceeds configured entry limit');
    for (const [id, item] of entries) {
      if (!HASH.test(id) || !exactFields(item, ['chunkId', 'bytes', 'desiredReplicas', 'receipts', 'createdAt', 'updatedAt', 'status', 'availability']) ||
          item.chunkId !== id || !Number.isSafeInteger(item.bytes) || item.bytes < 33 || item.bytes > 64 * 1024 * 1024 ||
          !Number.isSafeInteger(item.desiredReplicas) || item.desiredReplicas < 1 || item.desiredReplicas > 100 ||
          !Array.isArray(item.receipts) || item.receipts.length > 100 ||
          !Number.isSafeInteger(item.createdAt) || item.createdAt < 0 || !Number.isSafeInteger(item.updatedAt) || item.updatedAt < 0 ||
          !['replication-confirmed', 'under-replicated'].includes(item.status)) throw new Error('Replica catalog entry validation failed');
      const seen = new Set();
      for (const r of item.receipts) {
        if (!(exactFields(r, ['nodeId', 'storedBytes', 'storedAt', 'requestId']) || exactFields(r, ['nodeId', 'storedBytes', 'storedAt'])) || !NODE.test(r.nodeId ?? '') ||
            seen.has(r.nodeId) || r.storedBytes !== item.bytes || !Number.isSafeInteger(r.storedAt) || r.storedAt < 0 ||
            !(r.requestId === undefined || /^[a-f0-9]{32}$/.test(r.requestId ?? ''))) throw new Error('Replica catalog receipt validation failed');
        seen.add(r.nodeId);
      }
      if (item.availability !== undefined) {
        const a = item.availability;
        if (!exactFields(a, ['status', 'checkedAt', 'observations']) || !['unverified', 'verified-available', 'partially-verified', 'under-replicated'].includes(a.status) ||
          !(a.checkedAt === null || (Number.isSafeInteger(a.checkedAt) && a.checkedAt >= 0)) || !a.observations || typeof a.observations !== 'object' || Array.isArray(a.observations) ||
          Object.keys(a.observations).length > 100) throw new Error('Replica catalog availability validation failed');
        for (const [nodeId, observation] of Object.entries(a.observations)) if (!NODE.test(nodeId) || !exactFields(observation, ['nodeId', 'available', 'checkedAt', 'reason']) || observation.nodeId !== nodeId || typeof observation.available !== 'boolean' || !Number.isSafeInteger(observation.checkedAt) || observation.checkedAt < 0 || !['verified', 'unavailable-or-invalid', 'timeout', 'not-connected'].includes(observation.reason)) throw new Error('Replica catalog availability observation validation failed');
      }
    }
    return state;
  }

  #mutate(fn) {
    const operation = this.queue.then(() => this.#withLock(async () => {
      let state;
      try { state = await this.#read(); } catch (e) { if (e.code !== 'ENOENT') throw e; state = { version: VERSION, entries: {}, erasureSets: {} }; }
      state.erasureSets ??= {};
      const result = fn(state);
      await this.#write(state);
      return result;
    }));
    this.queue = operation.catch(() => {});
    return operation;
  }

  async #withLock(fn) {
    const deadline = this.now() + this.lockTimeoutMs;
    let handle;
    while (!handle) {
      try { handle = await open(this.lock, 'wx', 0o600); }
      catch (e) {
        if (e.code !== 'EEXIST') throw e;
        // A crashed owner's lock must not wedge the catalog forever.
        await this.#reapDeadLock(this.lock, this.chunkLeaseStaleMs);
        if (this.now() >= deadline) throw new Error('Replica catalog lock is busy; refusing unsafe concurrent update');
        await new Promise(resolve => setTimeout(resolve, 10));
      }
    }
    const token = randomBytes(16).toString('hex');
    try {
      await handle.writeFile(JSON.stringify({ pid: process.pid, token, createdAt: this.now() }));
      await handle.sync();
      return await fn();
    } finally {
      await handle.close().catch(() => {});
      try {
        const owner = JSON.parse((await readBoundedFile(this.lock, 4096)).toString('utf8'));
        if (owner?.pid === process.pid && owner?.token === token) await unlink(this.lock);
      } catch { /* fail closed: never unlink a replaced lock */ }
    }
  }

  async #write(state) {
    const serialized = `${JSON.stringify(state)}\n`;
    if (Buffer.byteLength(serialized, 'utf8') > this.maxFileBytes) {
      throw new Error('Replica catalog exceeds configured size limit; refusing to persist an unloadable catalog');
    }
    const temp = path.join(this.root, `.catalog-${randomBytes(16).toString('hex')}.tmp`);
    let handle;
    try {
      handle = await open(temp, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, 0o600);
      await handle.writeFile(serialized, 'utf8'); await handle.sync(); await handle.close(); handle = null;
      await rename(temp, this.file);
      const dir = await open(this.root, fsConstants.O_RDONLY); try { await dir.sync(); } finally { await dir.close(); }
    } finally { if (handle) await handle.close().catch(() => {}); await unlink(temp).catch(() => {}); }
  }

  #assertHash(id) { if (!HASH.test(id ?? '')) throw new TypeError('Invalid chunk id'); }

  // Persisted timestamps must satisfy the same schema #read enforces
  // (safe integer >= 0); a broken injected clock must fail the write
  // instead of bricking the catalog for the next load.
  #timestamp() {
    const timestamp = this.now();
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new TypeError('Invalid catalog timestamp');
    return timestamp;
  }
}


const DOMAIN = /^[^\u0000-\u001f\u007f]{1,256}$/;
function validErasureParams(bytes, k, n, shardBytes) {
  return Number.isSafeInteger(bytes) && bytes >= 33 && bytes <= 64 * 1024 * 1024 &&
    Number.isSafeInteger(k) && Number.isSafeInteger(n) && k >= 1 && n > k && n <= 64 &&
    shardBytes === Math.max(1, Math.ceil(bytes / k));
}
// One shard per index, node, and failure domain: a single domain loss can
// then destroy at most one shard of the set. Returns cleaned, index-sorted records.
function validateShardRecords(shards, n, shardBytes) {
  const indexes = new Set(), nodes = new Set(), domains = new Set(), clean = [];
  for (const shard of shards) {
    if (!(exactFields(shard, ['index', 'nodeId', 'failureDomain', 'digest', 'storedBytes', 'storedAt']) ||
          exactFields(shard, ['index', 'nodeId', 'failureDomain', 'digest', 'storedBytes', 'storedAt', 'blobId'])) ||
        (shard.blobId !== undefined && !HASH.test(shard.blobId ?? '')) ||
        !Number.isSafeInteger(shard.index) || shard.index < 0 || shard.index >= n ||
        !NODE.test(shard.nodeId ?? '') || typeof shard.failureDomain !== 'string' || !DOMAIN.test(shard.failureDomain) ||
        !HASH.test(shard.digest ?? '') || shard.storedBytes !== shardBytes ||
        !Number.isSafeInteger(shard.storedAt) || shard.storedAt < 0 ||
        indexes.has(shard.index) || nodes.has(shard.nodeId) || domains.has(shard.failureDomain)) {
      throw new TypeError('Invalid erasure shard record');
    }
    indexes.add(shard.index); nodes.add(shard.nodeId); domains.add(shard.failureDomain);
    clean.push({ index: shard.index, nodeId: shard.nodeId, failureDomain: shard.failureDomain,
      digest: shard.digest, storedBytes: shard.storedBytes, storedAt: shard.storedAt,
      ...(shard.blobId !== undefined ? { blobId: shard.blobId } : {}) });
  }
  return clean.sort((a, b) => a.index - b.index);
}

export function catalogDigest(value) { return createHash('sha256').update(JSON.stringify(value)).digest('hex'); }
