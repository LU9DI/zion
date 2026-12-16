import { mkdir, rename, writeFile } from 'node:fs/promises';
import { readBoundedFile } from './bounded-file-read.js';
import { dirname, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';

const MAX_ID_LENGTH = 128;
const MAX_ENVELOPE_BYTES = 96 * 1024;
const DEFAULT_TTL_MS = 30 * 24 * 60 * 60 * 1000;

// Closed persisted-store shape (AUDIT_CURRENT_ZION P2-17): a planted or
// corrupted store file with unknown fields fails closed on load. The
// envelope itself stays opaque to this storage primitive.
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
function nonEmpty(value, field, max = MAX_ID_LENGTH) {
  if (typeof value !== 'string' || value.length < 1 || value.length > max) {
    throw new TypeError(`${field} must be a non-empty string of at most ${max} characters`);
  }
  return value;
}

// The envelope stays opaque (extra protocol fields allowed), but it is
// JSON-serialised for size accounting: bound depth, node count and total
// string length first so a planted extra field cannot force unbounded
// stringify work or a stack overflow before the byte check runs.
function assertBoundedEnvelopeValue(value, depth = 0, budget = { nodes: 0, chars: 0 }) {
  if (depth > 64) throw new TypeError('envelope exceeds maximum nesting depth');
  if (++budget.nodes > 100_000) throw new TypeError('envelope exceeds maximum node count');
  if (typeof value === 'string') {
    budget.chars += value.length;
    if (budget.chars > MAX_ENVELOPE_BYTES) throw new RangeError('encrypted envelope exceeds the maximum size');
    return;
  }
  if (Array.isArray(value)) {
    // Hidden/symbol fields would be silently dropped by JSON persistence:
    // presented content must equal stored content, so refuse fail-closed.
    if (Reflect.ownKeys(value).length !== value.length + 1) throw new TypeError('envelope hidden extra fields are forbidden');
    for (const item of value) assertBoundedEnvelopeValue(item, depth + 1, budget); return;
  }
  if (value && typeof value === 'object') {
    const keys = Object.keys(value);
    if (Reflect.ownKeys(value).length !== keys.length) throw new TypeError('envelope hidden extra fields are forbidden');
    if (keys.length > 1024) throw new TypeError('envelope exceeds maximum field count');
    for (const key of keys) { budget.chars += key.length; assertBoundedEnvelopeValue(value[key], depth + 1, budget); }
  }
}

const DUAL_ENVELOPE_FIELDS = ['senderMlDsaPublicKeyPem', 'senderMlDsaKeyId', 'mlDsaSignature'];
function validateDualEnvelopeFields(envelope, dualEnvelopePolicy) {
  const present = DUAL_ENVELOPE_FIELDS.filter(field => Object.hasOwn(envelope, field));
  if (dualEnvelopePolicy === 'forbid' && present.length > 0) {
    throw new TypeError('dual-signature envelope fields are forbidden by inbox policy');
  }
  if (dualEnvelopePolicy !== 'require') return;
  // Shape only: the inbox is an opaque store and never verifies
  // signatures, but a require-policy queue must not silently hold
  // plain/partial/malformed dual envelopes a downgrade could hide in.
  if (present.length !== DUAL_ENVELOPE_FIELDS.length) {
    throw new TypeError('dual-signature envelope required by inbox policy');
  }
  nonEmpty(envelope.senderMlDsaPublicKeyPem, 'envelope.senderMlDsaPublicKeyPem', 4096);
  if (!/^[a-f0-9]{64}$/.test(envelope.senderMlDsaKeyId ?? '')) {
    throw new TypeError('envelope.senderMlDsaKeyId must be a SHA-256 hex digest');
  }
  const signature = typeof envelope.mlDsaSignature === 'string' &&
    envelope.mlDsaSignature.length <= 4420
    ? Buffer.from(envelope.mlDsaSignature, 'base64') : null;
  if (!signature || signature.length !== 3309 ||
      signature.toString('base64') !== envelope.mlDsaSignature) {
    throw new TypeError('envelope.mlDsaSignature must be a canonical ML-DSA-65 signature');
  }
}
function validateEnvelope(envelope, now, maxTtlMs, dualEnvelopePolicy = 'any') {
  // A non-finite/fractional clock makes every window comparison below false,
  // which would wave any envelope through and persist a queuedAt the load
  // schema rejects forever. Fail closed on the clock itself.
  if (!Number.isSafeInteger(now) || now < 0) throw new TypeError('Invalid inbox clock timestamp');
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) throw new TypeError('envelope must be an object');
  // Version 2 is the hybrid-KEM envelope: opaque here, signature/KEM
  // verification is the caller's (node) job before enqueue.
  if (envelope.version !== 1 && envelope.version !== 2) throw new TypeError('unsupported envelope version');
  validateDualEnvelopeFields(envelope, dualEnvelopePolicy);
  nonEmpty(envelope.id, 'envelope.id');
  nonEmpty(envelope.senderId, 'envelope.senderId');
  nonEmpty(envelope.recipientId, 'envelope.recipientId');
  nonEmpty(envelope.ciphertext, 'envelope.ciphertext', MAX_ENVELOPE_BYTES);
  nonEmpty(envelope.signature, 'envelope.signature', 8192);
  if (!Number.isSafeInteger(envelope.createdAt) || envelope.createdAt < 0 || envelope.createdAt > now + 120_000 || now - envelope.createdAt > maxTtlMs) {
    throw new TypeError('envelope timestamp is outside the accepted window');
  }
  assertBoundedEnvelopeValue(envelope);
  const bytes = Buffer.byteLength(JSON.stringify(envelope), 'utf8');
  if (bytes > MAX_ENVELOPE_BYTES) throw new RangeError('encrypted envelope exceeds the maximum size');
  return bytes;
}

/**
 * Durable, bounded queue for opaque encrypted envelopes. This is a storage primitive,
 * not a network listener or an authenticated delivery service. Callers must authenticate
 * peers and verify envelope signatures before acknowledging delivery to an application.
 */
const EMPTY_STORE_BYTES = Buffer.byteLength(JSON.stringify({ schema: 1, records: [] }), 'utf8');

export class SocialMessageInbox {
  #records = [];
  #loaded = false;
  #writeChain = Promise.resolve();
  // Incremental indexes (M3): enqueue/list/stats must not re-serialize or
  // rescan the whole store to account bytes, duplicates or recipient quotas.
  #recordBytes = new Map();
  #recordsBytesTotal = 0;
  #recipientCounts = new Map();
  #envelopeKeys = new Set();

  constructor(options = {}) {
    const known = ['filePath', 'now', 'ttlMs', 'maxMessages', 'maxPerRecipient', 'maxBytes', 'dualEnvelopePolicy', 'revokedIdentityIds'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !known.includes(k))) throw new TypeError('Unknown social message inbox option');
    const { filePath, now = () => Date.now(), ttlMs = DEFAULT_TTL_MS, maxMessages = 10_000, maxPerRecipient = 500, maxBytes = 64 * 1024 * 1024, dualEnvelopePolicy = 'any', revokedIdentityIds = null } = options;
    if (!['any', 'require', 'forbid'].includes(dualEnvelopePolicy)) throw new TypeError("dualEnvelopePolicy must be 'any', 'require' or 'forbid'");
    this.dualEnvelopePolicy = dualEnvelopePolicy;
    if (typeof filePath !== 'string' || filePath.length === 0) throw new TypeError('filePath is required');
    if (typeof now !== 'function' || !Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 90 * 24 * 60 * 60 * 1000 || !Number.isSafeInteger(maxMessages) || maxMessages < 1 || maxMessages > 1_000_000 || !Number.isSafeInteger(maxPerRecipient) || maxPerRecipient < 1 || maxPerRecipient > 1_000_000 || !Number.isSafeInteger(maxBytes) || maxBytes < MAX_ENVELOPE_BYTES || maxBytes > 1024 * 1024 * 1024) throw new RangeError('invalid inbox limits');
    this.filePath = resolve(filePath);
    this.now = now;
    this.ttlMs = ttlMs;
    this.maxMessages = maxMessages;
    this.maxPerRecipient = maxPerRecipient;
    this.maxBytes = maxBytes;
    // Optional identity tombstone seed (array snapshot or live Set,
    // docs/inbox-tombstone-seed.md): persisted envelopes from/to a
    // revoked identity must not survive restart or be re-queued when
    // the inbox is used without the node's guard. Opt-in/default-off.
    if (revokedIdentityIds !== null) {
      const ids = revokedIdentityIds instanceof Set ? [...revokedIdentityIds] : revokedIdentityIds;
      if (!Array.isArray(ids) || ids.length > 4096 ||
          ids.some(id => typeof id !== 'string' || id.length < 1 || id.length > 128 || /[\r\n\0]/.test(id))) {
        throw new TypeError('revokedIdentityIds must be an array/Set of at most 4096 bounded identity ids');
      }
    }
    this.revokedIdentityIds = revokedIdentityIds instanceof Set ? revokedIdentityIds
      : revokedIdentityIds === null ? null : new Set(revokedIdentityIds);
  }
  #tombstoned(id) { return this.revokedIdentityIds?.has(id) === true; }
  #assertNotTombstoned(envelope) {
    for (const [id, error] of [[envelope.senderId, 'sender_forbidden'], [envelope.recipientId, 'recipient_forbidden']]) {
      if (this.#tombstoned(id)) { const e = new Error(error); e.statusCode = 403; throw e; }
    }
  }

  async init() {
    if (this.#loaded) return this;
    this.#nowMs(); // fail before touching state or disk on a bad clock
    await mkdir(dirname(this.filePath), { recursive: true });
    try {
      // The persisted form is bounded by maxBytes on write; enforce the same
      // ceiling before parsing on load (B5), and cap the record count before
      // validating entries.
      const raw = (await readBoundedFile(this.filePath, this.maxBytes, { noFollow: false })).toString('utf8');
      const parsed = JSON.parse(raw);
      if (!exactFields(parsed, ['schema', 'records']) || parsed.schema !== 1 || !Array.isArray(parsed.records)) throw new Error('invalid inbox store schema');
      if (parsed.records.length > this.maxMessages) throw new Error('inbox record limit exceeded');
      const now = this.#nowMs();
      for (const record of parsed.records) {
        if (!exactFields(record, ['queueId', 'queuedAt', 'envelope']) || !/^[a-f0-9]{32}$/.test(record.queueId ?? '') ||
          !Number.isSafeInteger(record.queuedAt) || record.queuedAt < 0 || !record.envelope) throw new Error('invalid inbox record');
      }
      this.#records = parsed.records.filter(record => record.queuedAt >= now - this.ttlMs && Number.isSafeInteger(record.envelope?.createdAt) && record.envelope.createdAt >= now - this.ttlMs);
      for (const record of this.#records) {
        validateEnvelope(record.envelope, now, this.ttlMs, this.dualEnvelopePolicy);
        if (this.#tombstoned(record.envelope.senderId) || this.#tombstoned(record.envelope.recipientId)) continue;
        if (this.#recordBytes.has(record.queueId) || this.#envelopeKeys.has(`${record.envelope.senderId}\0${record.envelope.id}`)) {
          throw new Error('duplicate inbox record');
        }
        this.#indexRecord(record);
      }
    } catch (error) {
      if (error.code !== 'ENOENT') throw new Error(`Unable to load social inbox: ${error.message}`);
    }
    this.#records = this.#records.filter(r => this.#recordBytes.has(r.queueId));
    await this.#pruneAndPersist();
    this.#loaded = true;
    return this;
  }

  async enqueue(envelope) {
    await this.init();
    // One validated sample for both the window check and queuedAt, so the
    // persisted record always mirrors the load schema (safe integer >= 0).
    const queuedAt = this.#nowMs();
    validateEnvelope(envelope, queuedAt, this.ttlMs, this.dualEnvelopePolicy);
    this.#assertNotTombstoned(envelope);
    return this.#mutate(() => {
      this.#assertNotTombstoned(envelope);
      if (this.#envelopeKeys.has(`${envelope.senderId}\0${envelope.id}`)) {
        const duplicate = this.#records.find(r => r.envelope.senderId === envelope.senderId && r.envelope.id === envelope.id);
        return { accepted: true, duplicate: true, queuedAt: duplicate.queuedAt };
      }
      if (this.#records.length >= this.maxMessages) throw new Error('inbox capacity reached');
      if ((this.#recipientCounts.get(envelope.recipientId) ?? 0) >= this.maxPerRecipient) throw new Error('recipient inbox capacity reached');
      const record = { queueId: randomBytes(16).toString('hex'), queuedAt, envelope: structuredClone(envelope) };
      const recordBytes = Buffer.byteLength(JSON.stringify(record), 'utf8');
      if (this.#serializedBytes() + recordBytes + (this.#records.length ? 1 : 0) > this.maxBytes) {
        throw new Error('inbox storage quota reached');
      }
      this.#records.push(record);
      this.#indexRecord(record, recordBytes);
      return { accepted: true, duplicate: false, queuedAt: record.queuedAt };
    });
  }

  async list(recipientId, { limit = 100, after = 0 } = {}) {
    await this.init();
    nonEmpty(recipientId, 'recipientId');
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 500 || !Number.isSafeInteger(after) || after < 0) throw new RangeError('invalid inbox query limits');
    // Reads must not rewrite the whole store file (M3 write amplification):
    // prune expiry in memory under the same chain that serializes mutations,
    // and let the next real mutation persist the pruned state.
    const task = this.#writeChain.then(async () => {
      await this.#prune();
      return this.#records.filter(r => r.envelope.recipientId === recipientId && !this.#tombstoned(recipientId) && !this.#tombstoned(r.envelope.senderId) && r.queuedAt > after)
        .sort((a, b) => a.queuedAt - b.queuedAt || a.queueId.localeCompare(b.queueId))
        .slice(0, limit).map(r => Object.freeze({ queueId: r.queueId, queuedAt: r.queuedAt, envelope: structuredClone(r.envelope) }));
    });
    this.#writeChain = task.catch(() => {});
    return task;
  }

  async acknowledge(recipientId, queueIds) {
    await this.init();
    nonEmpty(recipientId, 'recipientId');
    if (!Array.isArray(queueIds) || queueIds.length < 1 || queueIds.length > 500 || queueIds.some(id => typeof id !== 'string' || !/^[a-f0-9]{32}$/.test(id))) throw new TypeError('queueIds must contain 1 to 500 valid queue identifiers');
    return this.#mutate(() => {
      const ids = new Set(queueIds);
      const before = this.#records.length;
      this.#records = this.#records.filter(r => {
        const remove = r.envelope.recipientId === recipientId && ids.has(r.queueId);
        if (remove) this.#unindexRecord(r);
        return !remove;
      });
      return { acknowledged: before - this.#records.length };
    });
  }

  async stats() {
    await this.init();
    return Object.freeze({ messages: this.#records.length, recipients: this.#recipientCounts.size, bytes: this.#serializedBytes() });
  }

  #mutate(operation) {
    const task = this.#writeChain.then(async () => {
      await this.#prune();
      const result = operation();
      await this.#persist();
      return result;
    });
    this.#writeChain = task.catch(() => {});
    return task;
  }

  #nowMs() {
    const now = this.now();
    if (!Number.isSafeInteger(now) || now < 0) throw new TypeError('Invalid inbox clock timestamp');
    return now;
  }

  async #prune() {
    // Validated before filtering: a NaN cutoff would prune (and then persist)
    // every queued message instead of failing closed.
    const cutoff = this.#nowMs() - this.ttlMs;
    this.#records = this.#records.filter(r => {
      const keep = r.queuedAt >= cutoff && r.envelope.createdAt >= cutoff && !this.#tombstoned(r.envelope.senderId) && !this.#tombstoned(r.envelope.recipientId);
      if (!keep) this.#unindexRecord(r);
      return keep;
    });
  }
  async #pruneAndPersist() { await this.#prune(); await this.#persist(); }
  #indexRecord(record, recordBytes = Buffer.byteLength(JSON.stringify(record), 'utf8')) {
    this.#recordBytes.set(record.queueId, recordBytes);
    this.#recordsBytesTotal += recordBytes;
    this.#recipientCounts.set(record.envelope.recipientId, (this.#recipientCounts.get(record.envelope.recipientId) ?? 0) + 1);
    this.#envelopeKeys.add(`${record.envelope.senderId}\0${record.envelope.id}`);
  }
  #unindexRecord(record) {
    this.#recordsBytesTotal -= this.#recordBytes.get(record.queueId) ?? 0;
    this.#recordBytes.delete(record.queueId);
    const remaining = (this.#recipientCounts.get(record.envelope.recipientId) ?? 1) - 1;
    if (remaining <= 0) this.#recipientCounts.delete(record.envelope.recipientId);
    else this.#recipientCounts.set(record.envelope.recipientId, remaining);
    this.#envelopeKeys.delete(`${record.envelope.senderId}\0${record.envelope.id}`);
  }
  #serializedBytes() {
    return EMPTY_STORE_BYTES + this.#recordsBytesTotal + Math.max(0, this.#records.length - 1);
  }
  async #persist() {
    const temp = `${this.filePath}.${randomBytes(8).toString('hex')}.tmp`;
    await writeFile(temp, JSON.stringify({ schema: 1, records: this.#records }), { mode: 0o600, flag: 'wx' });
    await rename(temp, this.filePath);
  }
}
