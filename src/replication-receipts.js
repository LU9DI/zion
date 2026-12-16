import { randomBytes } from 'node:crypto';
import { signPeerMessage, verifyPeerMessage } from './peer-security.js';

const SHA256_HEX = /^[a-f0-9]{64}$/;
const REQUEST_ID = /^[a-f0-9]{32}$/;

// Optional tombstone seed (docs/replication-receipt-tombstone-seeds.md):
// array snapshot or live Set of node ids, at most 4096 entries.
// Absent/null = previous behavior. A malformed seed is fail-closed.
export function readNodeTombstoneSeed(seed) {
  if (seed === null || seed === undefined) return null;
  const entries = seed instanceof Set ? [...seed] : seed;
  if (!Array.isArray(entries) || entries.length > 4096 ||
      entries.some(e => typeof e !== 'string' || !SHA256_HEX.test(e))) return undefined;
  return seed instanceof Set ? seed : new Set(entries);
}

const STORE_REQUEST_KEYS = new Set(['type', 'requestId', 'chunkId', 'bytes', 'targetNodeId', 'createdAt', 'expiresAt']);

/** Validate the complete request commitment at the storage boundary, not just its envelope shape. */
export function validateStoreRequest(request, { now = Date.now(), maxTtlMs = 10 * 60_000, maxClockSkewMs = 120_000,
  expectedTargetNodeId, expectedChunkId, expectedBytes } = {}) {
  const fail = reason => ({ ok: false, reason });
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      Reflect.ownKeys(request).length !== STORE_REQUEST_KEYS.size || Reflect.ownKeys(request).some(key => !STORE_REQUEST_KEYS.has(key))) return fail('invalid-request-fields');
  if (request.type !== 'STORE_REQUEST' || !REQUEST_ID.test(request.requestId ?? '') || !SHA256_HEX.test(request.chunkId ?? '') ||
      !SHA256_HEX.test(request.targetNodeId ?? '')) return fail('invalid-request-identity');
  if (!Number.isSafeInteger(request.bytes) || request.bytes < 33 || request.bytes > 64 * 1024 * 1024) return fail('invalid-request-size');
  // Fail closed on invalid clock/limit options: NaN/Infinity/string limits
  // make the future-dated and TTL comparisons false, silently disabling
  // the request time window at the storage boundary.
  if (!Number.isSafeInteger(now) || now < 0 || !Number.isSafeInteger(maxTtlMs) || maxTtlMs < 0 ||
      !Number.isSafeInteger(maxClockSkewMs) || maxClockSkewMs < 0) return fail('invalid-request-time-options');
  if (!Number.isSafeInteger(request.createdAt) || !Number.isSafeInteger(request.expiresAt) ||
      request.createdAt < 0 || request.expiresAt < request.createdAt || request.createdAt > now + maxClockSkewMs ||
      request.expiresAt < now || request.expiresAt - request.createdAt > maxTtlMs) return fail('invalid-request-time-window');
  if (expectedTargetNodeId !== undefined && request.targetNodeId !== expectedTargetNodeId) return fail('wrong-request-target');
  if (expectedChunkId !== undefined && request.chunkId !== expectedChunkId) return fail('wrong-request-chunk');
  if (expectedBytes !== undefined && request.bytes !== expectedBytes) return fail('wrong-request-size');
  return { ok: true };
}

/** Create an unpredictable request identifier to bind a receipt to one store attempt. */
export function createStoreRequest({ chunkId, bytes, targetNodeId, now = Date.now(), ttlMs = 120_000 } = {}) {
  if (!SHA256_HEX.test(chunkId ?? '')) throw new TypeError('Invalid chunk id');
  // Same floor as validateStoreRequest (33 = minimum encrypted-chunk
  // envelope): never mint a request the storage boundary would reject.
  if (!Number.isSafeInteger(bytes) || bytes < 33 || bytes > 64 * 1024 * 1024) throw new RangeError('Invalid stored byte count');
  if (typeof targetNodeId !== 'string' || !SHA256_HEX.test(targetNodeId)) throw new TypeError('Invalid target node id');
  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 10 * 60_000) throw new RangeError('Invalid request time limits');
  return Object.freeze({ type: 'STORE_REQUEST', requestId: randomBytes(16).toString('hex'), chunkId, bytes, targetNodeId, createdAt: now, expiresAt: now + ttlMs });
}

/** A receiving node signs an acknowledgement only after its handler has completed local storage. */
export function createStoreReceipt(identity, request, { storedBytes, now = Date.now() } = {}) {
  const requestCheck = validateStoreRequest(request, { now, expectedTargetNodeId: identity?.nodeId });
  if (!requestCheck.ok) throw new TypeError(`Invalid store request: ${requestCheck.reason}`);
  if (!Number.isSafeInteger(storedBytes) || storedBytes !== request.bytes) throw new RangeError('Stored byte count does not match request');
  if (!Number.isSafeInteger(now) || now > request.expiresAt || now < request.createdAt) throw new Error('Store request is outside its validity window');
  return signPeerMessage(identity, { type: 'STORE_RECEIPT', requestId: request.requestId, chunkId: request.chunkId, storedBytes, storedAt: now }, { now });
}

/**
 * Stateless verification of a signed storage receipt against its original request.
 * This proves that the target identity signed a matching acknowledgement; it does not
 * prove that the peer still retains the bytes or will remain available.
 */
export function verifyStoreReceipt(message, request, options = {}) {
  const fail = reason => ({ ok: false, reason });
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !['now', 'revokedNodeIds'].includes(k))) return fail('invalid-verification-options');
  const revokedNodeIds = readNodeTombstoneSeed(options.revokedNodeIds ?? null);
  if (revokedNodeIds === undefined) return fail('invalid-verification-options');
  const envelopeKeys = ['version', 'nodeId', 'timestamp', 'nonce', 'payload', 'publicKeyPem', 'signature'];
  if (!message || typeof message !== 'object' || Array.isArray(message) ||
      Reflect.ownKeys(message).length !== envelopeKeys.length || Reflect.ownKeys(message).some(key => !envelopeKeys.includes(key))) {
    return fail('invalid-receipt-envelope');
  }
  // Historical receipts must remain independently verifiable after their original freshness
  // window. Freshness/replay protection belongs to ReplicaReceiptTracker.accept(), not here.
  if (!Number.isSafeInteger(message.timestamp) || message.timestamp < 0) return fail('invalid-receipt-timestamp');
  const checked = verifyPeerMessage(message, { now: message.timestamp, maxClockSkewMs: 0 });
  if (!checked.ok) return checked;
  // Tombstone wins over a valid signature from a revoked node.
  if (revokedNodeIds?.has(checked.nodeId)) return fail('node-revoked');
  const payload = checked.payload;
  const keys = ['type', 'requestId', 'chunkId', 'storedBytes', 'storedAt'];
  if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
      Reflect.ownKeys(payload).length !== keys.length || Reflect.ownKeys(payload).some(key => !keys.includes(key)) ||
      payload.type !== 'STORE_RECEIPT' || !REQUEST_ID.test(payload.requestId ?? '') ||
      !SHA256_HEX.test(payload.chunkId ?? '') || !Number.isSafeInteger(payload.storedBytes) ||
      payload.storedBytes < 1 || !Number.isSafeInteger(payload.storedAt)) return fail('invalid-receipt');
  if (!request || payload.requestId !== request.requestId) return fail('receipt-request-mismatch');
  if (message.timestamp !== payload.storedAt) return fail('receipt-timestamp-mismatch');
  const requestCheck = validateStoreRequest(request, {
    now: payload.storedAt,
    expectedTargetNodeId: checked.nodeId,
    expectedChunkId: payload.chunkId,
    expectedBytes: payload.storedBytes,
  });
  if (!requestCheck.ok) return fail(requestCheck.reason);
  if (payload.storedAt < request.createdAt || payload.storedAt > request.expiresAt) return fail('receipt-outside-request-window');
  return { ok: true, nodeId: checked.nodeId, receipt: Object.freeze({ ...payload }) };
}

/**
 * Tracks signed acknowledgements, not cryptographic proofs of durable storage.
 * Callers must only issue receipts after local persistence and integrity verification.
 */
export class ReplicaReceiptTracker {
  constructor(options = {}) {
    const known = ['now', 'maxPending', 'maxReceiptsPerChunk', 'maxClockSkewMs', 'maxTrackedChunks', 'revokedNodeIds'];
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) throw new TypeError('Unknown receipt tracker option');
    const { now = () => Date.now(), maxPending = 10_000, maxReceiptsPerChunk = 100, maxClockSkewMs = 120_000, maxTrackedChunks = 100_000, revokedNodeIds = null } = options;
    this.revokedNodeIds = readNodeTombstoneSeed(revokedNodeIds);
    if (this.revokedNodeIds === undefined) throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 node ids');
    if (typeof now !== 'function' || !Number.isSafeInteger(maxPending) || maxPending < 1 || maxPending > 1_000_000 || !Number.isSafeInteger(maxReceiptsPerChunk) || maxReceiptsPerChunk < 1 || maxReceiptsPerChunk > 10_000 || !Number.isSafeInteger(maxClockSkewMs) || maxClockSkewMs < 0 || maxClockSkewMs > 24 * 60 * 60_000 || !Number.isSafeInteger(maxTrackedChunks) || maxTrackedChunks < 1 || maxTrackedChunks > 1_000_000) throw new RangeError('Invalid receipt tracker limits');
    this.now = now; this.maxPending = maxPending; this.maxReceiptsPerChunk = maxReceiptsPerChunk; this.maxClockSkewMs = maxClockSkewMs; this.maxTrackedChunks = maxTrackedChunks;
    this.pending = new Map(); this.receipts = new Map();
  }

  // Re-read (and re-validate) the seed on every use so a live Set can
  // revoke/unrevoke at runtime; a seed turned malformed fails closed.
  #revoked() { return readNodeTombstoneSeed(this.revokedNodeIds); }

  register(request) {
    const revoked = this.#revoked();
    if (revoked === undefined) throw new TypeError('revokedNodeIds seed is malformed');
    if (revoked?.has(request?.targetNodeId)) throw new Error('node-revoked');
    const now = this.now();
    const requestCheck = validateStoreRequest(request, { now, maxTtlMs: 10 * 60_000, expectedBytes: request?.bytes });
    if (!requestCheck.ok) throw new TypeError(`Invalid or expired store request: ${requestCheck.reason}`);
    this.#prune(now);
    if (this.pending.size >= this.maxPending || this.pending.has(request.requestId)) throw new Error('Pending request capacity reached or duplicate request');
    this.pending.set(request.requestId, Object.freeze({ ...request }));
  }

  accept(message) {
    const now = this.now();
    this.#prune(now);
    const checked = verifyPeerMessage(message, { now, maxClockSkewMs: this.maxClockSkewMs });
    if (!checked.ok) return { ok: false, reason: checked.reason };
    const p = checked.payload;
    // Same closed receipt schema as verifyStoreReceipt
    // (docs/WHITEPAPER.md section 12). Note the envelope timestamp is NOT
    // bound to storedAt here: the transport re-signs the payload on send,
    // so its timestamp legitimately differs from the stored-at time; the
    // request window checks below bound storedAt instead.
    const receiptKeys = ['type', 'requestId', 'chunkId', 'storedBytes', 'storedAt'];
    if (!p || typeof p !== 'object' || Array.isArray(p) ||
        Reflect.ownKeys(p).length !== receiptKeys.length || Reflect.ownKeys(p).some(key => !receiptKeys.includes(key)) ||
        p.type !== 'STORE_RECEIPT' || !REQUEST_ID.test(p.requestId ?? '') || !SHA256_HEX.test(p.chunkId ?? '') ||
        !Number.isSafeInteger(p.storedBytes) || p.storedBytes < 33 || !Number.isSafeInteger(p.storedAt)) return { ok: false, reason: 'invalid-receipt' };
    const revoked = this.#revoked();
    if (revoked === undefined) return { ok: false, reason: 'invalid-revocation-seed' };
    // Tombstone wins over a valid signature; the pending request is kept
    // so lifting the seed within its window can still accept the receipt.
    if (revoked?.has(checked.nodeId)) return { ok: false, reason: 'node-revoked' };
    const request = this.pending.get(p.requestId);
    if (!request) return { ok: false, reason: 'unknown-or-consumed-request' };
    if (request.expiresAt < now) { this.pending.delete(p.requestId); return { ok: false, reason: 'expired-request' }; }
    if (checked.nodeId !== request.targetNodeId) return { ok: false, reason: 'unexpected-node' };
    if (p.chunkId !== request.chunkId || p.storedBytes !== request.bytes || p.storedAt < request.createdAt || p.storedAt > request.expiresAt) return { ok: false, reason: 'receipt-does-not-match-request' };
    // Receipts are retained per chunk indefinitely, so the per-chunk cap
    // alone does not bound total memory across many chunks.
    if (!this.receipts.has(request.chunkId) && this.receipts.size >= this.maxTrackedChunks) return { ok: false, reason: 'receipt-capacity-reached' };
    const list = this.receipts.get(request.chunkId) ?? [];
    if (list.some(r => r.nodeId === checked.nodeId)) return { ok: false, reason: 'duplicate-node-receipt' };
    if (list.length >= this.maxReceiptsPerChunk) return { ok: false, reason: 'receipt-capacity-reached' };
    const receipt = Object.freeze({ chunkId: request.chunkId, nodeId: checked.nodeId, storedBytes: p.storedBytes, storedAt: p.storedAt, requestId: p.requestId, acceptedAt: now });
    list.push(receipt); this.receipts.set(request.chunkId, list); this.pending.delete(p.requestId);
    return { ok: true, receipt };
  }

  // Receipts from nodes tombstoned after acceptance stop counting toward
  // replication while the seed lists them; entries are kept, so lifting
  // the seed restores them. A malformed live seed counts nothing.
  confirmedNodeIds(chunkId) {
    if (!SHA256_HEX.test(chunkId ?? '')) return Object.freeze([]);
    const revoked = this.#revoked();
    if (revoked === undefined) return Object.freeze([]);
    return Object.freeze((this.receipts.get(chunkId) ?? []).filter(r => !revoked?.has(r.nodeId)).map(r => r.nodeId));
  }
  confirmedCount(chunkId) { return this.confirmedNodeIds(chunkId).length; }
  isFullyReplicated(chunkId, desiredReplicas = 3) {
    if (!SHA256_HEX.test(chunkId ?? '') || !Number.isSafeInteger(desiredReplicas) || desiredReplicas < 1) throw new TypeError('Invalid replication query');
    return this.confirmedCount(chunkId) >= desiredReplicas;
  }

  #prune(now) {
    for (const [id, request] of this.pending) if (request.expiresAt < now) this.pending.delete(id);
  }
}
