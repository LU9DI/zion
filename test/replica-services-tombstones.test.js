import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { ReplicaRecoveryService } from '../src/replica-recovery-service.js';
import { ReplicaReconciliationService } from '../src/replica-reconciliation-service.js';
import { ErasurePlacementService } from '../src/erasure-placement-service.js';

// Criteria: docs/replica-services-tombstones.md (registered before impl).
const sha = b => createHash('sha256').update(b).digest('hex');
const id = c => c.repeat(64);
const peer = nodeId => ({ nodeId, socket: { destroyed: false, writable: true } });

function recoveryHarness(revokedNodeIds, onCall) {
  const calls = []; const chunk = Buffer.from('chunk-a');
  const storageService = { identity: { nodeId: id('0') },
    async fetchChunk(_t, _s, nodeId) { calls.push(nodeId); onCall?.(nodeId); return chunk; } };
  const svc = new ReplicaRecoveryService({ transport: {}, storageService,
    authorizePeer: () => true, revokedNodeIds });
  return { svc, calls, chunk };
}

test('recovery: tombstone wins over authorizePeer, no slot consumed', async () => {
  const { svc, calls, chunk } = recoveryHarness([id('b')]);
  const got = await svc.recover({ chunkId: sha(chunk), peers: [peer(id('b')), peer(id('9'))] });
  assert.equal(got.ok, true); assert.equal(got.sourceNodeId, id('9'));
  assert.deepEqual(calls, [id('9')]);
});

test('recovery: live Set + revokePeer mid-fetch discards envelope', async () => {
  const live = new Set(); let svc;
  const h = recoveryHarness(live, nodeId => { if (nodeId === id('b')) svc.revokePeer(id('b')); });
  svc = h.svc;
  const got = await svc.recover({ chunkId: sha(h.chunk), peers: [peer(id('b')), peer(id('9'))] });
  assert.equal(got.sourceNodeId, id('9')); assert.equal(live.has(id('b')), true);
  assert.equal(svc.revokePeer(id('b')), false); // idempotent
});

test('reconciliation: revoked peer never asked, no verified observation', async () => {
  const chunk = Buffer.from('chunk-a'); const calls = []; let observations = null;
  const catalog = { async list() { return [{ chunkId: sha(chunk), bytes: chunk.length,
      receipts: [{ nodeId: id('b') }, { nodeId: id('9') }] }]; },
    async recordAvailability({ observations: o }) { observations = o; return { status: 'ok' }; } };
  const storageService = { identity: { nodeId: id('0') },
    async fetchChunk(_t, _s, nodeId) { calls.push(nodeId); return chunk; } };
  const svc = new ReplicaReconciliationService({ catalog, transport: {}, storageService,
    authorizePeer: () => true, revokedNodeIds: new Set([id('b')]) });
  const got = await svc.reconcile({ peers: [peer(id('b')), peer(id('9'))] });
  assert.deepEqual(calls, [id('9')]); assert.equal(got.checkedPeers, 1);
  assert.deepEqual(observations.map(o => [o.nodeId, o.available]), [[id('9'), true]]);
});

test('erasure: revoked peer never stored to, consumes no domain slot', async () => {
  const storeCalls = []; let set = null;
  const catalog = { async recordErasureSet(a) { set = a; return a; }, async getErasureSet() { return set; } };
  const svc = new ErasurePlacementService({ catalog, authorizePeer: () => true,
    revokedNodeIds: [id('b')],
    storeShard: async ({ nodeId }) => { storeCalls.push(nodeId); },
    fetchShard: async () => null });
  const mk = (nodeId, domain) => ({ nodeId, failureDomain: domain, availableBytes: 10 * 1024 * 1024,
    online: true, acceptingStorage: true, resourceBudget: { enabled: true } });
  const placed = await svc.place({ envelope: Buffer.alloc(200, 7),
    peers: [mk(id('b'), 'bad'), mk(id('1'), 'd1'), mk(id('2'), 'd2'), mk(id('3'), 'd3')], k: 2, n: 3 });
  assert.equal(placed.ok, true); assert.equal(placed.placed, 3);
  assert.ok(!storeCalls.includes(id('b')));
});

test('invalid tombstone config/ids fail closed; default off unchanged', async () => {
  assert.throws(() => recoveryHarness(['nope']), TypeError);
  assert.throws(() => recoveryHarness(new Array(4097).fill(id('a'))), TypeError);
  const { svc, calls, chunk } = recoveryHarness(null);
  assert.throws(() => svc.revokePeer('nope'), TypeError);
  const got = await svc.recover({ chunkId: sha(chunk), peers: [peer(id('b'))] });
  assert.equal(got.ok, true); assert.deepEqual(calls, [id('b')]);
});
