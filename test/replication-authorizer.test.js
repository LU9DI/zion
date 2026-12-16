import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createHash } from 'node:crypto';
import { createNodeIdentity } from '../src/peer-security.js';
import { ReplicationCoordinator } from '../src/replication-coordinator.js';
import { createStoreReceipt } from '../src/replication-receipts.js';
import { planReplicas } from '../src/replica-scheduler.js';

const envelope = () => Buffer.concat([Buffer.from('REAC1'), randomBytes(12), randomBytes(16), randomBytes(1024)]);
const peerOf = identity => ({ nodeId: identity.nodeId, socket: { destroyed: false }, availableBytes: 2_000_000,
  online: true, acceptingStorage: true, resourceBudget: { enabled: true }, failureDomain: identity.nodeId });

// Fake storage service: records sends, answers with a signed receipt
// unless `onSend(targetNodeId)` returns 'fail' (send throws instead).
function harness({ authorizePeer = null, onSend = null } = {}) {
  const owner = createNodeIdentity();
  const sent = [];
  let coordinator;
  const storageService = {
    sendStoreChunk(_transport, _socket, envelopeBytes, targetNodeId, requestFactory) {
      sent.push(targetNodeId);
      const verdict = onSend?.(targetNodeId);
      if (verdict === 'fail') throw new Error('send failed');
      const request = requestFactory({ chunkId: createHash('sha256').update(envelopeBytes).digest('hex'),
        bytes: envelopeBytes.length, targetNodeId });
      queueMicrotask(() => {
        const signed = createStoreReceipt(harness.identities.get(targetNodeId), request, { storedBytes: request.bytes });
        void coordinator.handleMessage({ nodeId: targetNodeId, payload: signed.payload, envelope: signed }, {});
      });
    }
  };
  coordinator = new ReplicationCoordinator({ identity: owner, transport: {}, storageService,
    requestTimeoutMs: 1000, maxChunkBytes: 1_000_000, ...(authorizePeer ? { authorizePeer } : {}) });
  return { coordinator, sent };
}
harness.identities = new Map();
const identities = n => Array.from({ length: n }, () => {
  const identity = createNodeIdentity();
  harness.identities.set(identity.nodeId, identity);
  return identity;
});
// Peers in the order the coordinator's planner will rank them.
function ranked(ids, bytes) {
  const chunkId = createHash('sha256').update(bytes).digest('hex');
  const plan = planReplicas({ chunkId, nodes: ids.map(peerOf).map(p => ({ id: p.nodeId, online: true,
    acceptingStorage: true, availableBytes: p.availableBytes, resourceBudget: { enabled: true },
    failureDomain: p.nodeId })), replicaCount: ids.length });
  const byId = new Map(ids.map(i => [i.nodeId, i]));
  return plan.placements.map(p => byId.get(p.nodeId));
}

test('not-admitted peers are excluded pre-slot: never sent to, admitted peer behind them confirms', async () => {
  const ids = identities(4);
  const admitted = ids[3];
  const { coordinator, sent } = harness({ authorizePeer: id => id === admitted.nodeId });
  const result = await coordinator.replicate({ envelope: envelope(), peers: ids.map(peerOf), replicaCount: 1 });
  assert.equal(result.confirmedReplicas, 1);
  assert.equal(result.attempted, 1);
  assert.deepEqual(sent, [admitted.nodeId]);
  assert.deepEqual(result.receipts.map(r => r.nodeId), [admitted.nodeId]);
});

test('round with only not-admitted peers attempts nothing and reports under-replication', async () => {
  const ids = identities(3);
  const { coordinator, sent } = harness({ authorizePeer: () => false });
  const result = await coordinator.replicate({ envelope: envelope(), peers: ids.map(peerOf), replicaCount: 2 });
  assert.equal(result.confirmedReplicas, 0);
  assert.equal(result.attempted, 0);
  assert.equal(result.underReplicated, true);
  assert.deepEqual(sent, []);
});

test('revokePeer tombstone wins over an authorizer verdict of true', async () => {
  const ids = identities(2);
  const { coordinator, sent } = harness({ authorizePeer: () => true });
  coordinator.revokePeer(ids[0].nodeId);
  coordinator.revokePeer(ids[1].nodeId);
  const result = await coordinator.replicate({ envelope: envelope(), peers: ids.map(peerOf), replicaCount: 1 });
  assert.equal(result.attempted, 0);
  assert.deepEqual(sent, []);
  assert.throws(() => coordinator.revokePeer(''), TypeError);
  assert.throws(() => coordinator.revokePeer(42), TypeError);
});

test('re-check at send time: peer revoked after planning is never sent to in the fallback wave', async () => {
  const ids = identities(2);
  const bytes = envelope();
  const [first, second] = ranked(ids, bytes);
  let coordinatorRef;
  const { coordinator, sent } = harness({
    authorizePeer: () => true,
    onSend: target => {
      if (target === first.nodeId) { coordinatorRef.revokePeer(second.nodeId); return 'fail'; }
    }
  });
  coordinatorRef = coordinator;
  const result = await coordinator.replicate({ envelope: bytes, peers: ids.map(peerOf), replicaCount: 1 });
  assert.deepEqual(sent, [first.nodeId]);
  assert.equal(result.confirmedReplicas, 0);
  assert.ok(result.failures.some(f => f.nodeId === second.nodeId && f.reason === 'not-admitted'));
});

test('receipt arriving after mid-send revocation is discarded; round falls back to admitted peer', async () => {
  const ids = identities(2);
  const bytes = envelope();
  const [first, second] = ranked(ids, bytes);
  let coordinatorRef;
  const { coordinator, sent } = harness({
    authorizePeer: () => true,
    onSend: target => { if (target === first.nodeId) coordinatorRef.revokePeer(first.nodeId); }
  });
  coordinatorRef = coordinator;
  const result = await coordinator.replicate({ envelope: bytes, peers: ids.map(peerOf), replicaCount: 1 });
  assert.deepEqual(sent, [first.nodeId, second.nodeId]);
  assert.equal(result.confirmedReplicas, 1);
  assert.deepEqual(result.receipts.map(r => r.nodeId), [second.nodeId]);
  assert.ok(result.failures.some(f => f.nodeId === first.nodeId && f.reason === 'not-admitted'));
});

test('fail-closed authorizer sends to nobody; non-function authorizePeer throws', async () => {
  const ids = identities(2);
  for (const authorizePeer of [() => { throw new Error('down'); }, () => 'yes', () => Promise.resolve(true), () => 1]) {
    const { coordinator, sent } = harness({ authorizePeer });
    const result = await coordinator.replicate({ envelope: envelope(), peers: ids.map(peerOf), replicaCount: 1 });
    assert.equal(result.attempted, 0);
    assert.deepEqual(sent, []);
  }
  assert.throws(() => new ReplicationCoordinator({ identity: createNodeIdentity(), transport: {},
    storageService: {}, authorizePeer: 'yes' }), TypeError);
});
