import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createHash } from 'node:crypto';
import { mkdtemp, rm, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { ReplicaCatalog } from '../src/replica-catalog.js';
import { ErasurePlacementService } from '../src/erasure-placement-service.js';

const id = n => createHash('sha256').update(n).digest('hex');
// In-memory node fleet: each node has its own failure domain and shard store.
function fleet(count, domainOf = i => `domain-${i}`) {
  const nodes = new Map();
  const peers = Array.from({ length: count }, (_, i) => {
    const nodeId = id(`node-${domainOf(i)}-${i}`);
    nodes.set(nodeId, { alive: true, shards: new Map() });
    return { nodeId, failureDomain: domainOf(i), availableBytes: 10 * 1024 * 1024,
      online: true, acceptingStorage: true, resourceBudget: { enabled: true } };
  });
  return { nodes, peers };
}
function service(catalog, nodes) {
  return new ErasurePlacementService({
    catalog,
    storeShard: async ({ nodeId, chunkId, index, data }) => {
      const node = nodes.get(nodeId);
      if (!node?.alive) throw new Error('node down');
      node.shards.set(`${chunkId}:${index}`, Buffer.from(data));
    },
    fetchShard: async (nodeId, { chunkId, index }) => {
      const node = nodes.get(nodeId);
      if (!node?.alive) throw new Error('node down');
      return node.shards.get(`${chunkId}:${index}`) ?? null;
    }
  });
}
async function setup(t) {
  const root = await mkdtemp(path.join(tmpdir(), 'zion-erasure-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const catalog = new ReplicaCatalog(root); await catalog.init();
  return { root, catalog };
}

test('E2E: place 20 shards in 20 domains, lose 10 nodes, repair onto fresh domains, recover', async t => {
  const { root, catalog } = await setup(t);
  const { nodes, peers } = fleet(20);
  const svc = service(catalog, nodes);
  const envelope = randomBytes(200_003); // ciphertext-envelope stand-in
  const placed = await svc.place({ envelope, peers });
  assert.equal(placed.ok, true);
  assert.equal(placed.placed, 20);
  assert.equal(new Set(placed.failureDomains).size, 20, 'one shard per failure domain');
  assert.equal(new Set(placed.catalogRecord.shards.map(s => s.nodeId)).size, 20);
  assert.equal(placed.catalogRecord.status, 'erasure-confirmed');
  const chunkId = placed.chunkId;
  const originalDigests = new Map(placed.catalogRecord.shards.map(s => [s.index, s.digest]));

  // Catalog survives restart with full shard metadata.
  const restarted = new ReplicaCatalog(root); await restarted.init();
  const set = await restarted.getErasureSet(chunkId);
  assert.deepEqual([set.k, set.n, set.bytes, set.shards.length], [10, 20, envelope.length, 20]);

  // Kill 9 shard holders outright and corrupt a 10th shard in place.
  const holders = set.shards;
  for (const shard of holders.slice(0, 9)) nodes.get(shard.nodeId).alive = false;
  const corruptNode = nodes.get(holders[9].nodeId);
  corruptNode.shards.get(`${chunkId}:${holders[9].index}`)[0] ^= 0xff;

  // Exactly k=10 valid shards remain: recovery still works.
  const recovered = await svc.recover(chunkId);
  assert.equal(recovered.ok, true);
  assert.ok(recovered.envelope.equals(envelope));
  assert.deepEqual(recovered.missingIndexes, holders.slice(0, 10).map(s => s.index).sort((a, b) => a - b));

  // Repair onto 10 fresh nodes/domains; rebuilt shards are byte-identical.
  const fresh = fleet(10, i => `fresh-${i}`);
  for (const [nodeId, node] of fresh.nodes) nodes.set(nodeId, node);
  const repaired = await svc.repair({ chunkId, peers: [...peers, ...fresh.peers] });
  assert.equal(repaired.ok, true);
  assert.equal(repaired.repaired, 10);
  assert.equal(repaired.validShards, 10);
  const after = repaired.catalogRecord;
  assert.equal(after.status, 'erasure-confirmed');
  assert.equal(new Set(after.shards.map(s => s.failureDomain)).size, 20);
  for (const shard of after.shards) assert.equal(shard.digest, originalDigests.get(shard.index));
  const repairedShards = after.shards.filter(s => fresh.peers.some(p => p.nodeId === s.nodeId));
  assert.equal(repairedShards.length, 10, 'every repaired shard landed on a fresh node');

  // Second repair is a no-op; recovery after repair returns the envelope.
  assert.equal((await svc.repair({ chunkId, peers: fresh.peers })).reason, 'erasure-set-complete');
  assert.ok((await svc.recover(chunkId)).envelope.equals(envelope));
});

test('placement fails closed with fewer than n failure domains and stores nothing', async t => {
  const { catalog } = await setup(t);
  const { nodes, peers } = fleet(30, i => `shared-${i % 12}`); // 30 nodes, only 12 domains
  const svc = service(catalog, nodes);
  const result = await svc.place({ envelope: randomBytes(50_000), peers });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'insufficient-failure-domains');
  assert.equal(result.availableDomains, 12);
  assert.equal(await catalog.getErasureSet(result.chunkId), null);
  assert.equal([...nodes.values()].reduce((a, n) => a + n.shards.size, 0), 0);
});

test('repair below k valid shards fails closed; partial store failure is catalogued under-placed then repaired', async t => {
  const { catalog } = await setup(t);
  const { nodes, peers } = fleet(20);
  const svc = service(catalog, nodes);
  const envelope = randomBytes(80_000);
  // One target node rejects its shard during placement.
  const flaky = new ErasurePlacementService({
    catalog,
    storeShard: async args => {
      if (args.index === 3) throw new Error('disk full');
      return service(catalog, nodes).storeShard(args);
    },
    fetchShard: service(catalog, nodes).fetchShard
  });
  const placed = await flaky.place({ envelope, peers });
  assert.equal(placed.ok, false);
  assert.equal(placed.placed, 19);
  assert.equal(placed.catalogRecord.status, 'under-placed');
  const chunkId = placed.chunkId;

  // Repair fills just the missing index onto a fresh domain.
  const fresh = fleet(1, () => 'fresh-0');
  for (const [nodeId, node] of fresh.nodes) nodes.set(nodeId, node);
  const repaired = await svc.repair({ chunkId, peers: fresh.peers });
  assert.equal(repaired.ok, true);
  assert.equal(repaired.repaired, 1);
  assert.ok((await svc.recover(chunkId)).envelope.equals(envelope));

  // Now lose 11 holders: 9 valid < k=10, repair and recover refuse.
  const set = await catalog.getErasureSet(chunkId);
  for (const shard of set.shards.slice(0, 11)) nodes.get(shard.nodeId).alive = false;
  const refused = await svc.repair({ chunkId, peers: fleet(11, i => `late-${i}`).peers });
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, 'insufficient-valid-shards');
  assert.equal(refused.validShards, 9);
  assert.equal((await svc.recover(chunkId)).ok, false);
});

test('catalog rejects duplicate domain/node/index and tampered persisted erasure sets', async t => {
  const { root, catalog } = await setup(t);
  const chunkId = id('chunk');
  const shard = (index, node, domain) => ({ index, nodeId: id(node), failureDomain: domain,
    digest: id(`digest-${index}`), storedBytes: 10, storedAt: 1 });
  const base = { chunkId, bytes: 100, k: 10, n: 20, shardBytes: 10 };
  await assert.rejects(catalog.recordErasureSet({ ...base, shards: [shard(0, 'a', 'd1'), shard(1, 'b', 'd1')] }), /Invalid erasure shard/);
  await assert.rejects(catalog.recordErasureSet({ ...base, shards: [shard(0, 'a', 'd1'), shard(0, 'b', 'd2')] }), /Invalid erasure shard/);
  await assert.rejects(catalog.recordErasureSet({ ...base, shardBytes: 11, shards: [] }), /Invalid erasure set/);
  await catalog.recordErasureSet({ ...base, shards: [shard(0, 'a', 'd1')] });
  await assert.rejects(catalog.recordErasureSet({ ...base, k: 5, shardBytes: 20, shards: [] }), /immutable/);

  // Tamper: duplicate a failure domain in the persisted file -> load fails closed.
  const file = path.join(root, 'catalog.json');
  const state = JSON.parse(await readFile(file, 'utf8'));
  state.erasureSets[chunkId].shards.push({ ...shard(1, 'b', 'd1') });
  state.erasureSets[chunkId].status = 'under-placed';
  await writeFile(file, JSON.stringify(state), { mode: 0o600 });
  await assert.rejects(new ReplicaCatalog(root).getErasureSet(chunkId), /erasure set validation failed/);
});

test('H4: probe fetches bounded-concurrency, parallel, index-ordered semantics', async t => {
  const { catalog } = await setup(t);
  const { nodes, peers } = fleet(20);
  const base = service(catalog, nodes);
  const envelope = randomBytes(60_000);
  const placed = await base.place({ envelope, peers });
  assert.equal(placed.ok, true);
  let inFlight = 0, maxInFlight = 0;
  const slow = new ErasurePlacementService({ catalog,
    storeShard: base.storeShard,
    fetchShard: async (nodeId, ref) => {
      inFlight++; maxInFlight = Math.max(maxInFlight, inFlight);
      try {
        await new Promise(r => setTimeout(r, 15));
        return await base.fetchShard(nodeId, ref);
      } finally { inFlight--; }
    } });
  const recovered = await slow.recover(placed.chunkId);
  assert.equal(recovered.ok, true);
  assert.ok(recovered.envelope.equals(envelope));
  assert.equal(recovered.validShards, 20);
  assert.deepEqual(recovered.missingIndexes, []);
  assert.ok(maxInFlight > 1, `probe must not be serial (max ${maxInFlight})`);
  assert.ok(maxInFlight <= 8, `probe must be bounded (max ${maxInFlight})`);
});

// Pre-registered criteria: docs/erasure-mutation-serialization.md (M1-M3).
test('M1: concurrent repairs of one chunk store missing shards exactly once', async t => {
  const { catalog } = await setup(t);
  const { nodes, peers } = fleet(20);
  const base = service(catalog, nodes);
  const envelope = randomBytes(60_000);
  const placed = await base.place({ envelope, peers });
  const set = await catalog.getErasureSet(placed.chunkId);
  for (const shard of set.shards.slice(0, 10)) nodes.get(shard.nodeId).alive = false;
  const fresh = fleet(10, i => `fresh-${i}`);
  for (const [nodeId, node] of fresh.nodes) nodes.set(nodeId, node);
  let stores = 0;
  const svc = new ErasurePlacementService({ catalog,
    storeShard: async args => { stores++; return base.storeShard(args); },
    fetchShard: base.fetchShard });
  const allPeers = [...peers, ...fresh.peers];
  const [a, b] = await Promise.all([
    svc.repair({ chunkId: placed.chunkId, peers: allPeers }),
    svc.repair({ chunkId: placed.chunkId, peers: allPeers })]);
  assert.deepEqual([a.repaired, b.repaired].sort((x, y) => x - y), [0, 10]);
  assert.equal([a, b].find(r => r.repaired === 0).reason, 'erasure-set-complete');
  assert.equal(stores, 10, 'missing shards stored once, not once per caller');
  const after = await catalog.getErasureSet(placed.chunkId);
  assert.equal(after.shards.length, 20);
  assert.equal(new Set(after.shards.map(s => s.failureDomain)).size, 20);
  assert.ok((await svc.recover(placed.chunkId)).envelope.equals(envelope));
});

test('M2: different chunks mutate concurrently; recover is not queued behind repair', async t => {
  const { catalog } = await setup(t);
  const { nodes, peers } = fleet(20);
  const base = service(catalog, nodes);
  const envA = randomBytes(40_000), envB = randomBytes(40_000);
  const a = await base.place({ envelope: envA, peers });
  const b = await base.place({ envelope: envB, peers });
  for (const chunkId of [a.chunkId, b.chunkId]) {
    const set = await catalog.getErasureSet(chunkId);
    for (const shard of set.shards.slice(0, 10)) {
      nodes.get(shard.nodeId).shards.delete(`${chunkId}:${shard.index}`);
    }
  }
  const fresh = fleet(10, i => `fresh-${i}`);
  for (const [nodeId, node] of fresh.nodes) nodes.set(nodeId, node);
  let gating = true, storeAttempted = false, release;
  const gate = new Promise(r => { release = r; });
  const svc = new ErasurePlacementService({ catalog,
    storeShard: async args => {
      if (gating && args.chunkId === a.chunkId) { storeAttempted = true; await gate; }
      return base.storeShard(args);
    },
    fetchShard: base.fetchShard });
  const repairA = svc.repair({ chunkId: a.chunkId, peers: fresh.peers });
  while (!storeAttempted) await new Promise(r => setTimeout(r, 2));
  // Chunk B repair and chunk A recover both complete while A repair is gated.
  const repairedB = await svc.repair({ chunkId: b.chunkId, peers: fresh.peers });
  assert.equal(repairedB.repaired, 10);
  const recoveredA = await svc.recover(a.chunkId);
  assert.equal(recoveredA.ok, true);
  assert.equal(recoveredA.validShards, 10);
  gating = false; release();
  assert.equal((await repairA).repaired, 10);
});

test('M3: per-chunk mutation queue is bounded and fails closed, then drains', async t => {
  const { catalog } = await setup(t);
  const { nodes, peers } = fleet(20);
  const base = service(catalog, nodes);
  const envelope = randomBytes(40_000);
  const placed = await base.place({ envelope, peers });
  const set = await catalog.getErasureSet(placed.chunkId);
  for (const shard of set.shards.slice(0, 10)) nodes.get(shard.nodeId).alive = false;
  const fresh = fleet(10, i => `fresh-${i}`);
  for (const [nodeId, node] of fresh.nodes) nodes.set(nodeId, node);
  let gating = true, stores = 0, release;
  const gate = new Promise(r => { release = r; });
  const svc = new ErasurePlacementService({ catalog,
    storeShard: async args => { stores++; return base.storeShard(args); },
    fetchShard: async (nodeId, ref) => { if (gating) await gate; return base.fetchShard(nodeId, ref); } });
  const calls = Array.from({ length: 9 }, () =>
    svc.repair({ chunkId: placed.chunkId, peers: fresh.peers }));
  const excess = await calls[8]; // resolves immediately despite the gate
  assert.equal(excess.ok, false);
  assert.equal(excess.reason, 'mutation-queue-full');
  assert.equal(excess.repaired, 0);
  gating = false; release();
  const results = await Promise.all(calls.slice(0, 8));
  assert.deepEqual(results.map(r => r.repaired).sort((x, y) => x - y),
    [0, 0, 0, 0, 0, 0, 0, 10]);
  assert.equal(stores, 10);
  const later = await svc.repair({ chunkId: placed.chunkId, peers: fresh.peers });
  assert.equal(later.reason, 'erasure-set-complete');
  assert.ok((await svc.recover(placed.chunkId)).envelope.equals(envelope));
});
