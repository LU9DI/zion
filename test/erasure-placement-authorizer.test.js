import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { ErasurePlacementService } from '../src/erasure-placement-service.js';
import { ErasureWireService } from '../src/erasure-wire.js';

// Criteria: docs/erasure-placement-authorizer.md (registered before impl).
const id = n => createHash('sha256').update(n).digest('hex');
const peer = (name, domain = name) => ({ nodeId: id(name), failureDomain: domain,
  availableBytes: 10 * 1024 * 1024, online: true, acceptingStorage: true,
  resourceBudget: { enabled: true } });
const envelope = Buffer.alloc(200, 7);

function harness({ authorizePeer, onStore, onFetch } = {}) {
  const shards = new Map(); const storeCalls = []; const fetchCalls = [];
  let set = null;
  const catalog = {
    async recordErasureSet(args) { set = { ...args, shards: args.shards.map(s => ({ ...s })) }; return set; },
    async getErasureSet() { return set; },
  };
  const svc = new ErasurePlacementService({ catalog, authorizePeer,
    storeShard: async ({ nodeId, chunkId, index, data }) => {
      storeCalls.push(nodeId); onStore?.(nodeId);
      shards.set(`${nodeId}:${chunkId}:${index}`, Buffer.from(data));
    },
    fetchShard: async (nodeId, { chunkId, index }) => {
      fetchCalls.push(nodeId); onFetch?.(nodeId);
      return shards.get(`${nodeId}:${chunkId}:${index}`) ?? null;
    } });
  return { svc, catalog, storeCalls, fetchCalls, getSet: () => set };
}

test('not-admitted peer never stored to, consumes no failure-domain slot', async () => {
  const bad = peer('bad'); const goods = [peer('g1'), peer('g2'), peer('g3')];
  const h = harness({ authorizePeer: nodeId => nodeId !== bad.nodeId });
  const placed = await h.svc.place({ envelope, peers: [bad, ...goods], k: 2, n: 3 });
  assert.equal(placed.ok, true);
  assert.equal(placed.placed, 3);
  assert.ok(!h.storeCalls.includes(bad.nodeId));
  assert.equal(new Set(placed.failureDomains).size, 3);

  // Not-admitted domains do not count toward n: fail closed, store nothing.
  const h2 = harness({ authorizePeer: nodeId => nodeId !== bad.nodeId });
  const refused = await h2.svc.place({ envelope, peers: [bad, goods[0], goods[1]], k: 2, n: 3 });
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, 'insufficient-failure-domains');
  assert.equal(refused.placed, 0);
  assert.equal(h2.storeCalls.length, 0);
});

test('revocation after planning: store dispatch re-check, shard retries admitted', async () => {
  const peers = [peer('p1'), peer('p2'), peer('p3'), peer('p4'), peer('p5')];
  const admitted = new Set(peers.map(p => p.nodeId));
  let survivor = null;
  const h = harness({ authorizePeer: nodeId => admitted.has(nodeId),
    onStore: nodeId => {
      if (survivor) return;
      // After the first store, revoke everyone except one survivor.
      survivor = peers.find(p => p.nodeId !== nodeId).nodeId;
      for (const p of peers) if (p.nodeId !== nodeId && p.nodeId !== survivor) admitted.delete(p.nodeId);
    } });
  const placed = await h.svc.place({ envelope, peers, k: 2, n: 3 });
  assert.equal(placed.placed, 2, 'only first + survivor admitted stores land');
  assert.ok(h.storeCalls.every(nodeId => admitted.has(nodeId)), 'no store dispatched to revoked peer');
  assert.ok(placed.failures.some(f => f.reason === 'not-admitted'));
  assert.ok(placed.catalogRecord.shards.every(s => admitted.has(s.nodeId)));
});

test('revoked holder never asked, shard missing, repair replaces it admitted-only', async () => {
  const holders = [peer('h1'), peer('h2'), peer('h3')];
  const admitted = new Set(holders.map(p => p.nodeId));
  const h = harness({ authorizePeer: nodeId => admitted.has(nodeId) });
  const placed = await h.svc.place({ envelope, peers: holders, k: 2, n: 3 });
  assert.equal(placed.ok, true);
  const revoked = placed.catalogRecord.shards[0];
  admitted.delete(revoked.nodeId);
  h.fetchCalls.length = 0;

  const recovered = await h.svc.recover(placed.chunkId);
  assert.equal(recovered.ok, true, 'k admitted survivors reconstruct');
  assert.ok(recovered.envelope.equals(envelope));
  assert.deepEqual(recovered.missingIndexes, [revoked.index]);
  assert.ok(!h.fetchCalls.includes(revoked.nodeId), 'revoked holder never asked');

  const fresh = peer('fresh'); const badCandidate = peer('bad-candidate');
  admitted.add(fresh.nodeId);
  h.storeCalls.length = 0; h.fetchCalls.length = 0;
  const repaired = await h.svc.repair({ chunkId: placed.chunkId,
    peers: [...holders, badCandidate, fresh] });
  assert.equal(repaired.ok, true);
  assert.equal(repaired.repaired, 1);
  assert.deepEqual(h.storeCalls, [fresh.nodeId], 'replacement only on admitted fresh peer');
  assert.ok(!h.fetchCalls.includes(revoked.nodeId));
  assert.ok(!repaired.catalogRecord.shards.some(s => s.nodeId === revoked.nodeId),
    'merged set no longer rests on revoked holder');
});

test('holder revoked mid-fetch counts missing even with valid shard', async () => {
  const holders = [peer('m1'), peer('m2'), peer('m3')];
  const admitted = new Set(holders.map(p => p.nodeId));
  let armed = false;
  const h = harness({ authorizePeer: nodeId => admitted.has(nodeId),
    onFetch: nodeId => { if (armed) { armed = false; admitted.delete(nodeId); } } });
  const placed = await h.svc.place({ envelope, peers: holders, k: 2, n: 3 });
  assert.equal(placed.ok, true);
  armed = true;
  const recovered = await h.svc.recover(placed.chunkId);
  assert.equal(recovered.ok, true);
  assert.equal(recovered.validShards, 2);
  assert.equal(recovered.missingIndexes.length, 1);
});

test('fail-closed authorizer stores/fetches nothing; non-function throws', async () => {
  const peers = [peer('f1'), peer('f2'), peer('f3')];
  for (const authorizePeer of [() => { throw new Error('x'); }, () => 1, async () => true]) {
    const h = harness({ authorizePeer });
    const placed = await h.svc.place({ envelope, peers, k: 2, n: 3 });
    assert.equal(placed.ok, false);
    assert.equal(h.storeCalls.length, 0);
  }
  assert.throws(() => harness({ authorizePeer: 'yes' }), TypeError);
  assert.throws(() => new ErasureWireService({ coordinator: { replicate() {} },
    storageService: { fetchChunk() {} }, transport: {}, catalog: {},
    peersById: new Map(), authorizePeer: 'yes' }), TypeError);
  // Wire forwards the gate: not-admitted-only placement never reaches coordinator.
  let replicateCalls = 0;
  const wire = new ErasureWireService({
    coordinator: { async replicate() { replicateCalls++; return { confirmedReplicas: 1, chunkId: id('b'), receipts: [{}] }; } },
    storageService: { async fetchChunk() { throw new Error('unreachable'); } },
    transport: {}, catalog: { async recordErasureSet(a) { return a; }, async getErasureSet() { return null; } },
    peersById: new Map(), authorizePeer: () => false });
  const refused = await wire.place({ envelope, peers, k: 2, n: 3 });
  assert.equal(refused.ok, false);
  assert.equal(replicateCalls, 0);
});
