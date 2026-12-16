import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createStoreRequest, createStoreReceipt, verifyStoreReceipt, ReplicaReceiptTracker } from '../src/replication-receipts.js';
import { PeerReputation } from '../src/peer-reputation.js';

const hash = char => char.repeat(64);
function fixture(seed) {
  let now = 1000;
  const storage = createNodeIdentity();
  const request = createStoreRequest({ chunkId: hash('a'), bytes: 2048, targetNodeId: storage.nodeId, now });
  const receipt = createStoreReceipt(storage, request, { storedBytes: 2048, now: 1001 });
  const tracker = new ReplicaReceiptTracker({ now: () => now, ...(seed === undefined ? {} : { revokedNodeIds: seed }) });
  return { storage, request, receipt, tracker, setNow: v => { now = v; } };
}

test('default-off: receipt verifies, accepts and counts exactly as before', () => {
  const { request, receipt, tracker, setNow } = fixture(undefined);
  assert.equal(verifyStoreReceipt(receipt, request).ok, true);
  tracker.register(request); setNow(1001);
  assert.equal(tracker.accept(receipt).ok, true);
  assert.equal(tracker.confirmedCount(hash('a')), 1);
  assert.equal(tracker.isFullyReplicated(hash('a'), 1), true);
});

test('revoked node id wins over a valid receipt signature', () => {
  const { storage, request, receipt } = fixture(undefined);
  assert.deepEqual(verifyStoreReceipt(receipt, request, { revokedNodeIds: [storage.nodeId] }),
    { ok: false, reason: 'node-revoked' });
  assert.equal(verifyStoreReceipt(receipt, request, { revokedNodeIds: [hash('f')] }).ok, true);
});

test('malformed seed fails closed in verification and constructors', () => {
  const { request, receipt } = fixture(undefined);
  for (const bad of ['x', [42], ['zz'], Array(4097).fill(hash('b'))]) {
    assert.equal(verifyStoreReceipt(receipt, request, { revokedNodeIds: bad }).reason, 'invalid-verification-options');
    assert.throws(() => new ReplicaReceiptTracker({ revokedNodeIds: bad }), /revokedNodeIds/);
    assert.throws(() => new PeerReputation({ revokedNodeIds: bad }), /revokedNodeIds/);
  }
  assert.equal(verifyStoreReceipt(receipt, request, { bogus: 1 }).reason, 'invalid-verification-options');
});

test('tracker refuses register/accept for revoked node, keeps pending, live Set unrevoke accepts', () => {
  const seed = new Set();
  const { storage, request, receipt, tracker, setNow } = fixture(seed);
  seed.add(storage.nodeId);
  assert.throws(() => tracker.register(request), /node-revoked/);
  seed.delete(storage.nodeId);
  tracker.register(request); setNow(1001);
  seed.add(storage.nodeId);
  assert.deepEqual(tracker.accept(receipt), { ok: false, reason: 'node-revoked' });
  seed.delete(storage.nodeId);
  assert.equal(tracker.accept(receipt).ok, true);
});

test('receipt accepted before revocation stops counting until seed lifts; array seed is a snapshot', () => {
  const seed = new Set();
  const { storage, request, receipt, tracker, setNow } = fixture(seed);
  tracker.register(request); setNow(1001);
  assert.equal(tracker.accept(receipt).ok, true);
  seed.add(storage.nodeId);
  assert.equal(tracker.confirmedCount(hash('a')), 0);
  assert.deepEqual(tracker.confirmedNodeIds(hash('a')), []);
  assert.equal(tracker.isFullyReplicated(hash('a'), 1), false);
  seed.delete(storage.nodeId);
  assert.equal(tracker.confirmedCount(hash('a')), 1);

  const arr = [];
  const f2 = fixture(arr);
  arr.push(f2.storage.nodeId); // snapshot: later array mutation has no effect
  f2.tracker.register(f2.request); f2.setNow(1001);
  assert.equal(f2.tracker.accept(f2.receipt).ok, true);
  assert.equal(f2.tracker.confirmedCount(hash('a')), 1);
});

test('live seed turned malformed fails closed on accept and counts', () => {
  const seed = new Set();
  const { request, receipt, tracker, setNow } = fixture(seed);
  tracker.register(request); setNow(1001);
  seed.add('not-a-node-id');
  assert.deepEqual(tracker.accept(receipt), { ok: false, reason: 'invalid-revocation-seed' });
  seed.clear();
  assert.equal(tracker.accept(receipt).ok, true);
  seed.add('not-a-node-id');
  assert.equal(tracker.confirmedCount(hash('a')), 0);
});

test('reputation: revoked node earns nothing and prior events stop counting until lift', async () => {
  const seed = new Set();
  const { storage, request, receipt } = fixture(undefined);
  const rep = new PeerReputation({ now: () => 1001, revokedNodeIds: seed, verifyAuditEvidence: async () => true });
  assert.equal(rep.recordReceipt({ message: receipt, request }).ok, true);
  assert.equal(rep.score(storage.nodeId), 1);
  seed.add(storage.nodeId);
  assert.equal(rep.score(storage.nodeId), 0);
  assert.equal(rep.summary(storage.nodeId).verifiedReceipts, 0);
  assert.deepEqual(await rep.recordAuditOutcome({ nodeId: storage.nodeId, outcome: 'success', evidenceId: 'e1', evidence: {} }),
    { ok: false, reason: 'node-revoked' });
  const request2 = createStoreRequest({ chunkId: hash('c'), bytes: 100, targetNodeId: storage.nodeId, now: 1000 });
  const receipt2 = createStoreReceipt(storage, request2, { storedBytes: 100, now: 1001 });
  assert.equal(rep.recordReceipt({ message: receipt2, request: request2 }).reason, 'node-revoked');
  seed.delete(storage.nodeId);
  assert.equal(rep.score(storage.nodeId), 1);
  assert.equal(rep.recordReceipt({ message: receipt2, request: request2 }).ok, true);
});
