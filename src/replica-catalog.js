import { randomBytes, createHash } from 'node:crypto';
import { mkdir, lstat, open, rename, unlink, chmod } from 'node:fs/promises';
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
        Reflect.ownKeys(options).some(k => !['maxEntries', 'lockTimeoutMs', 'now', 'maxFileBytes'].includes(k))) {
      throw new TypeError('Unknown replica catalog option');
    }
    const { maxEntries = 100_000, lockTimeoutMs = 2_000, now = () => Date.now(), maxFileBytes = MAX_FILE_BYTES } = options;
    if (typeof root !== 'string' || !root || !Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 1_000_000 ||
      !Number.isSafeInteger(lockTimeoutMs) || lockTimeoutMs < 50 || lockTimeoutMs > 30_000 || typeof now !== 'function' ||
      !Number.isSafeInteger(maxFileBytes) || maxFileBytes < 1024 || maxFileBytes > MAX_FILE_BYTES) throw new TypeError('Invalid replica catalog configuration');
    this.root = path.resolve(root); this.file = path.join(this.root, 'catalog.json'); this.lock = path.join(this.root, '.catalog.lock');
    this.maxEntries = maxEntries; this.lockTimeoutMs = lockTimeoutMs; this.now = now; this.maxFileBytes = maxFileBytes; this.queue = Promise.resolve();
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

  async #read() {
    let st;
    try { st = await lstat(this.file); } catch (e) { throw e; }
    if (!st.isFile() || st.isSymbolicLink() || st.size > this.maxFileBytes) throw new Error('Invalid or oversized replica catalog file');
    const text = (await readBoundedFile(this.file, this.maxFileBytes)).toString('utf8');
    let state; try { state = JSON.parse(text); } catch { throw new Error('Replica catalog is corrupt; refusing to overwrite it'); }
    if (!exactFields(state, ['version', 'entries']) || state.version !== VERSION || !state.entries || typeof state.entries !== 'object' || Array.isArray(state.entries)) throw new Error('Unsupported or invalid replica catalog schema');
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
      try { state = await this.#read(); } catch (e) { if (e.code !== 'ENOENT') throw e; state = { version: VERSION, entries: {} }; }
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

export function catalogDigest(value) { return createHash('sha256').update(JSON.stringify(value)).digest('hex'); }
