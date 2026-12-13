import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity, signPeerMessage } from '../src/peer-security.js';
import { createStoreRequest, createStoreReceipt, validateStoreRequest, ReplicaReceiptTracker } from '../src/replication-receipts.js';

const hash = char => char.repeat(64);

 test('accepts only a signed receipt matching a registered request', () => {
  let now = 1000;
  const owner = createNodeIdentity();
  const storage = createNodeIdentity();
  const request = createStoreRequest({ chunkId: hash('a'), bytes: 2048, targetNodeId: storage.nodeId, now });
  const tracker = new ReplicaReceiptTracker({ now: () => now });
  tracker.register(request);
  const receipt = createStoreReceipt(storage, request, { storedBytes: 2048, now: 1001 });
  now = 1001;
  const accepted = tracker.accept(receipt);
  assert.equal(accepted.ok, true);
  assert.equal(tracker.confirmedCount(hash('a')), 1);
  assert.equal(tracker.isFullyReplicated(hash('a'), 1), true);
  assert.equal(tracker.isFullyReplicated(hash('a'), 3), false);
  assert.notEqual(owner.nodeId, storage.nodeId);
});

test('rejects a receipt signed by a node other than the requested target', () => {
  let now = 1000;
  const target = createNodeIdentity();
  const impostor = createNodeIdentity();
  const request = createStoreRequest({ chunkId: hash('b'), bytes: 100, targetNodeId: target.nodeId, now });
  const tracker = new ReplicaReceiptTracker({ now: () => now });
  tracker.register(request);
  const receipt = createStoreReceipt({ ...impostor }, { ...request, targetNodeId: impostor.nodeId }, { storedBytes: 100, now: 1001 });
  now = 1001;
  assert.deepEqual(tracker.accept(receipt), { ok: false, reason: 'unexpected-node' });
});

test('rejects duplicate receipts from one node and consumes request once', () => {
  let now = 1000;
  const storage = createNodeIdentity();
  const request = createStoreRequest({ chunkId: hash('c'), bytes: 50, targetNodeId: storage.nodeId, now });
  const tracker = new ReplicaReceiptTracker({ now: () => now });
  tracker.register(request);
  const receipt = createStoreReceipt(storage, request, { storedBytes: 50, now: 1001 });
  now = 1001;
  assert.equal(tracker.accept(receipt).ok, true);
  assert.equal(tracker.accept(receipt).reason, 'unknown-or-consumed-request');
});

test('rejects mismatched byte count before a receipt can be created', () => {
  const storage = createNodeIdentity();
  const request = createStoreRequest({ chunkId: hash('d'), bytes: 50, targetNodeId: storage.nodeId, now: 1000 });
  assert.throws(() => createStoreReceipt(storage, request, { storedBytes: 49, now: 1001 }), /does not match/);
});

test('expires pending requests and bounds tracker memory', () => {
  let now = 1000;
  const storage = createNodeIdentity();
  const tracker = new ReplicaReceiptTracker({ now: () => now, maxPending: 1 });
  const first = createStoreRequest({ chunkId: hash('e'), bytes: 50, targetNodeId: storage.nodeId, now, ttlMs: 10 });
  tracker.register(first);
  const second = createStoreRequest({ chunkId: hash('f'), bytes: 50, targetNodeId: storage.nodeId, now, ttlMs: 100 });
  assert.throws(() => tracker.register(second), /capacity/);
  now = 1011;
  tracker.register(second);
  assert.equal(tracker.pending.size, 1);
});


test('store request validator rejects extra fields and mismatched destination commitments', () => {
  const target = createNodeIdentity();
  const request = createStoreRequest({ chunkId: hash('a'), bytes: 100, targetNodeId: target.nodeId, now: 10_000 });
  assert.equal(validateStoreRequest(request, { now: 10_001, expectedTargetNodeId: target.nodeId, expectedChunkId: hash('a'), expectedBytes: 100 }).ok, true);
  assert.equal(validateStoreRequest({ ...request, admin: true }, { now: 10_001 }).reason, 'invalid-request-fields');
  assert.equal(validateStoreRequest(request, { now: 10_001, expectedTargetNodeId: hash('b') }).reason, 'wrong-request-target');
  assert.equal(validateStoreRequest(request, { now: 10_001, expectedChunkId: hash('c') }).reason, 'wrong-request-chunk');
});

test('store request validator rejects expired, future-dated and overlong requests', () => {
  const target = createNodeIdentity();
  const request = createStoreRequest({ chunkId: hash('d'), bytes: 100, targetNodeId: target.nodeId, now: 10_000, ttlMs: 100 });
  assert.equal(validateStoreRequest(request, { now: 10_101 }).reason, 'invalid-request-time-window');
  assert.equal(validateStoreRequest({ ...request, createdAt: 200_000, expiresAt: 200_100 }, { now: 10_000 }).reason, 'invalid-request-time-window');
  assert.equal(validateStoreRequest({ ...request, expiresAt: request.createdAt + 700_000 }, { now: 10_001 }).reason, 'invalid-request-time-window');
});


test('stateless SDK verifier validates signature and request binding', async () => {
  const { verifyStoreReceipt } = await import('../src/replication-receipts.js');
  const target = createNodeIdentity();
  const request = createStoreRequest({ chunkId: hash('f'), bytes: 100, targetNodeId: target.nodeId, now: 10_000 });
  const receipt = createStoreReceipt(target, request, { storedBytes: 100, now: 10_001 });
  assert.equal(verifyStoreReceipt(receipt, request).ok, true);
  assert.equal(verifyStoreReceipt(receipt, { ...request, bytes: 99 }).ok, false);
  assert.equal(verifyStoreReceipt({ ...receipt, signature: 'invalid' }, request).ok, false);
});


test('historical receipts remain verifiable after the live freshness window', async () => {
  const { verifyStoreReceipt } = await import('../src/replication-receipts.js');
  const target = createNodeIdentity();
  const request = createStoreRequest({ chunkId: hash('9'), bytes: 50, targetNodeId: target.nodeId, now: 1_000 });
  const receipt = createStoreReceipt(target, request, { storedBytes: 50, now: 1_001 });
  assert.equal(verifyStoreReceipt(receipt, request).ok, true);
  assert.equal(verifyStoreReceipt({ ...receipt, extra: true }, request).reason, 'invalid-receipt-envelope');
});

// Reproduced before fixing: createStoreRequest minted requests below the
// validator's 33-byte floor, and the tracker accepted signed receipts with
// unknown payload fields, a shape verifyStoreReceipt rejects
// (docs/WHITEPAPER.md section 12).
test('create refuses sub-floor sizes and tracker enforces the closed receipt schema', () => {
  const storage = createNodeIdentity();
  assert.throws(() => createStoreRequest({ chunkId: hash('a'), bytes: 32, targetNodeId: storage.nodeId, now: 1000 }), /byte count/);
  const request = createStoreRequest({ chunkId: hash('a'), bytes: 100, targetNodeId: storage.nodeId, now: 1000, ttlMs: 60_000 });
  const tracker = new ReplicaReceiptTracker({ now: () => 2000 });
  tracker.register(request);
  const extra = signPeerMessage(storage,
    { type: 'STORE_RECEIPT', requestId: request.requestId, chunkId: request.chunkId, storedBytes: 100, storedAt: 2000, admin: true },
    { now: 2000 });
  assert.equal(tracker.accept(extra).reason, 'invalid-receipt');
  // The well-formed receipt is still accepted afterwards (no consumption).
  // Envelope timestamp may differ from storedAt: the transport re-signs
  // the payload on send, so only the request window bounds storedAt.
  assert.equal(tracker.accept(createStoreReceipt(storage, request, { storedBytes: 100, now: 2000 })).ok, true);
});

// Clock/limit options fail closed: NaN/Infinity/string maxTtlMs or
// maxClockSkewMs made the TTL/future-dated comparisons false, disabling
// the store-request time window.
test('store request validator fails closed on invalid clock/limit options', () => {
  const target = createNodeIdentity();
  const request = createStoreRequest({ chunkId: hash('a'), bytes: 100, targetNodeId: target.nodeId, now: 10_000, ttlMs: 100 });
  for (const options of [
    { now: NaN }, { now: Infinity }, { now: '10001' }, { now: -1 },
    { now: 10_001, maxTtlMs: NaN }, { now: 10_001, maxTtlMs: Infinity },
    { now: 10_001, maxTtlMs: -1 }, { now: 10_001, maxTtlMs: 1.5 },
    { now: 10_001, maxClockSkewMs: NaN }, { now: 10_001, maxClockSkewMs: Infinity },
    { now: 10_001, maxClockSkewMs: -1 }, { now: 10_001, maxClockSkewMs: '120000' },
  ]) {
    assert.equal(validateStoreRequest(request, options).reason, 'invalid-request-time-options');
  }
  assert.equal(validateStoreRequest(request, { now: 10_001, maxTtlMs: 100, maxClockSkewMs: 0 }).ok, true);
  assert.equal(validateStoreRequest(request, { now: 10_001, maxTtlMs: 99 }).reason, 'invalid-request-time-window');
});

test('receipt tracker ceilings and total tracked-chunk cap fail closed', () => {
  for (const bad of [{ maxPending: 1_000_001 }, { maxReceiptsPerChunk: 10_001 },
    { maxClockSkewMs: 24 * 60 * 60_000 + 1 }, { maxTrackedChunks: 1_000_001 }, { maxTrackedChunks: 0 }]) {
    assert.throws(() => new ReplicaReceiptTracker(bad), /Invalid receipt tracker limits/);
  }
  let now = 1000;
  const storage = createNodeIdentity();
  const tracker = new ReplicaReceiptTracker({ now: () => now, maxTrackedChunks: 1 });
  const first = createStoreRequest({ chunkId: hash('a'), bytes: 100, targetNodeId: storage.nodeId, now });
  tracker.register(first);
  assert.equal(tracker.accept(createStoreReceipt(storage, first, { storedBytes: 100, now: 1001 })).ok, true);
  // A second distinct chunk would grow retained receipts past the total cap.
  const second = createStoreRequest({ chunkId: hash('b'), bytes: 100, targetNodeId: storage.nodeId, now });
  tracker.register(second);
  assert.deepEqual(tracker.accept(createStoreReceipt(storage, second, { storedBytes: 100, now: 1001 })),
    { ok: false, reason: 'receipt-capacity-reached' });
  assert.equal(tracker.confirmedCount(hash('b')), 0);
  assert.equal(tracker.confirmedCount('x'.repeat(1_000_000)), 0);
  assert.deepEqual(tracker.confirmedNodeIds('not-a-chunk'), []);
  // More receipts for the already-tracked chunk still work (new node).
  const other = createNodeIdentity();
  const again = createStoreRequest({ chunkId: hash('a'), bytes: 100, targetNodeId: other.nodeId, now });
  tracker.register(again);
  assert.equal(tracker.accept(createStoreReceipt(other, again, { storedBytes: 100, now: 1001 })).ok, true);
  assert.equal(tracker.confirmedCount(hash('a')), 2);
});

test('hidden extra fields refuse exact shape on request, envelope and payload', async () => {
  const { verifyStoreReceipt } = await import('../src/replication-receipts.js');
  const storage = createNodeIdentity();
  const request = createStoreRequest({ chunkId: hash('a'), bytes: 2048, targetNodeId: storage.nodeId, now: 1000 });
  const receipt = createStoreReceipt(storage, request, { storedBytes: 2048, now: 1001 });
  for (const hide of [o => Object.defineProperty(o, 'admin', { value: true, enumerable: false }),
                      o => { o[Symbol('admin')] = true; }]) {
    const hiddenRequest = { ...request }; hide(hiddenRequest);
    assert.equal(validateStoreRequest(hiddenRequest, { now: 1001 }).reason, 'invalid-request-fields');
    const hiddenEnvelope = { ...receipt }; hide(hiddenEnvelope);
    assert.equal(verifyStoreReceipt(hiddenEnvelope, request).reason, 'invalid-receipt-envelope');
    const hiddenPayload = { ...receipt, payload: { ...receipt.payload } }; hide(hiddenPayload.payload);
    assert.equal(verifyStoreReceipt(hiddenPayload, request).reason, 'malformed-message');
  }
  assert.equal(verifyStoreReceipt(receipt, request).ok, true);
});

test('receipt tracker refuses extra presented option fields', () => {
  for (const extra of [{ extra: 1 }, { [Symbol('x')]: 1 }]) {
    assert.throws(() => new ReplicaReceiptTracker(extra), /Unknown receipt tracker option/);
  }
  const hidden = {}; Object.defineProperty(hidden, 'hidden', { value: 1 });
  assert.throws(() => new ReplicaReceiptTracker(hidden), /Unknown receipt tracker option/);
  assert.ok(new ReplicaReceiptTracker({ maxPending: 5 }));
});
