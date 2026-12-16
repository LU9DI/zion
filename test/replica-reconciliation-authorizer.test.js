import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { ReplicaReconciliationService } from '../src/replica-reconciliation-service.js';

// Criteria: docs/replica-reconciliation-authorizer.md (registered before impl).
const sha = b => createHash('sha256').update(b).digest('hex');
const id = c => c.repeat(64);
const socket = () => ({ destroyed: false, writable: true });
const peer = nodeId => ({ nodeId, socket: socket() });

function harness(envelope, receiptIds, onCall) {
  const calls = []; const recorded = [];
  const catalog = {
    async list() {
      return [{ chunkId: sha(envelope), bytes: envelope.length,
        receipts: receiptIds.map(nodeId => ({ nodeId })) }];
    },
    async recordAvailability(args) { recorded.push(args); return { status: 'x' }; },
  };
  const storageService = {
    identity: { nodeId: id('0') },
    async fetchChunk(_t, _s, nodeId, chunkId) {
      calls.push({ nodeId, chunkId }); onCall?.(nodeId);
      return envelope;
    },
  };
  return { calls, recorded, catalog, transport: {}, storageService };
}

test('not-admitted peer never asked, consumes no check slot', async () => {
  const env = Buffer.from('chunk-a'); const bad = id('b'), good = id('9');
  const h = harness(env, [bad, good]);
  const svc = new ReplicaReconciliationService({ catalog: h.catalog, transport: h.transport, storageService: h.storageService, maxPeersPerChunk: 1,
    authorizePeer: nodeId => nodeId === good });
  const got = await svc.reconcile({ peers: [peer(bad), peer(good)] });
  assert.deepEqual(h.calls.map(c => c.nodeId), [good]);
  assert.equal(got.checkedPeers, 1);
  assert.equal(got.results[0].currentlyVerified, 1);
  assert.deepEqual(h.recorded[0].observations.map(o => o.nodeId), [good]);
});

test('not-admitted only: nothing dispatched, no observation fabricated', async () => {
  const env = Buffer.from('chunk-a'); const bad = id('b');
  const h = harness(env, [bad]);
  const svc = new ReplicaReconciliationService({ catalog: h.catalog, transport: h.transport, storageService: h.storageService, authorizePeer: () => false });
  const got = await svc.reconcile({ peers: [peer(bad)] });
  assert.equal(h.calls.length, 0);
  assert.equal(got.checkedPeers, 0);
  assert.deepEqual(h.recorded[0].observations, []);
});

test('peer revoked while earlier peer checked is never asked', async () => {
  const env = Buffer.from('chunk-a'); const first = id('a'), second = id('c');
  let secondAdmitted = true;
  const h = harness(env, [first, second],
    nodeId => { if (nodeId === first) secondAdmitted = false; });
  const svc = new ReplicaReconciliationService({ catalog: h.catalog, transport: h.transport, storageService: h.storageService,
    authorizePeer: nodeId => nodeId === first || secondAdmitted });
  const got = await svc.reconcile({ peers: [peer(first), peer(second)] });
  assert.deepEqual(h.calls.map(c => c.nodeId), [first]);
  assert.equal(got.checkedPeers, 1);
  assert.deepEqual(h.recorded[0].observations.map(o => o.nodeId), [first]);
});

test('peer revoked mid-fetch recorded unavailable, never verified', async () => {
  const env = Buffer.from('chunk-a'); const revoked = id('a');
  let admitted = true;
  const h = harness(env, [revoked], () => { admitted = false; });
  const svc = new ReplicaReconciliationService({ catalog: h.catalog, transport: h.transport, storageService: h.storageService,
    authorizePeer: () => admitted });
  const got = await svc.reconcile({ peers: [peer(revoked)] });
  assert.equal(got.results[0].currentlyVerified, 0);
  assert.deepEqual(h.recorded[0].observations.map(o => [o.available, o.reason]),
    [[false, 'unavailable-or-invalid']]);
});

test('fail-closed authorizer checks nobody; non-function throws', async () => {
  const env = Buffer.from('chunk-a'); const good = id('9');
  for (const authorizePeer of [() => { throw new Error('x'); }, () => 1,
    () => Promise.resolve(true), () => 'true']) {
    const h = harness(env, [good]);
    const svc = new ReplicaReconciliationService({ catalog: h.catalog, transport: h.transport, storageService: h.storageService, authorizePeer });
    const got = await svc.reconcile({ peers: [peer(good)] });
    assert.equal(h.calls.length, 0);
    assert.equal(got.checkedPeers, 0);
  }
  const h = harness(env, [good]);
  assert.throws(() => new ReplicaReconciliationService({ catalog: h.catalog, transport: h.transport, storageService: h.storageService, authorizePeer: 1 }),
    TypeError);
});
