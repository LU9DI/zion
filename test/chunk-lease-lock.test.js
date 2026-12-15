import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, symlink, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ReplicaCatalog } from '../src/replica-catalog.js';
import { ErasurePlacementService } from '../src/erasure-placement-service.js';

// Pre-registered criteria: docs/chunk-lease-lock.md (L1-L6).
// Same host / shared filesystem, loopback/cooperative evidence only.
const id = n => createHash('sha256').update(n).digest('hex');
const fixture = fileURLToPath(new URL('./fixtures/chunk-lease-worker.mjs', import.meta.url));

async function setup(t, options = {}) {
  const root = await mkdtemp(path.join(tmpdir(), 'zion-lease-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const catalogRoot = path.join(root, 'catalog');
  const catalog = new ReplicaCatalog(catalogRoot, { lockDeadGraceMs: 50, ...options });
  await catalog.init();
  return { root, catalogRoot, catalog };
}
function runWorker(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [fixture, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '', err = '';
    child.stdout.on('data', d => { out += d; });
    child.stderr.on('data', d => { err += d; });
    child.on('error', reject);
    child.on('close', code => code === 0 ? resolve(out.trim()) : reject(new Error(`worker ${code}: ${err}`)));
  });
}
const peers40 = () => Array.from({ length: 40 }, (_, i) => ({
  nodeId: id(`lease-node-${i}`), failureDomain: `domain-${i}`,
  availableBytes: 10 * 1024 * 1024, online: true, acceptingStorage: true,
  resourceBudget: { enabled: true }
}));
function fsService(catalog, storeRoot) {
  return new ErasurePlacementService({
    catalog,
    storeShard: async ({ nodeId, index, data }) => {
      await mkdir(path.join(storeRoot, nodeId), { recursive: true });
      await writeFile(path.join(storeRoot, nodeId, String(index)), data);
    },
    fetchShard: async (nodeId, { index }) => {
      try { return await readFile(path.join(storeRoot, nodeId, String(index))); } catch { return null; }
    }
  });
}

test('L1: two processes repairing one degraded set store each missing shard once', async t => {
  const { root, catalogRoot, catalog } = await setup(t);
  const storeRoot = path.join(root, 'store');
  const peers = peers40();
  const envelope = randomBytes(50_001);
  const placed = await fsService(catalog, storeRoot).place({ envelope, peers });
  assert.equal(placed.ok, true);
  // Lose 10 of 20 holders.
  for (const shard of placed.catalogRecord.shards.slice(0, 10)) {
    await rm(path.join(storeRoot, shard.nodeId), { recursive: true, force: true });
  }
  const peersFile = path.join(root, 'peers.json');
  const countFile = path.join(root, 'stores.log');
  await writeFile(peersFile, JSON.stringify(peers));
  await writeFile(countFile, '');
  const args = ['repair', catalogRoot, storeRoot, peersFile, placed.chunkId, countFile];
  const [a, b] = (await Promise.all([runWorker(args), runWorker(args)])).map(JSON.parse);
  const stores = (await readFile(countFile, 'utf8')).trim().split('\n').filter(Boolean);
  assert.equal(stores.length, 10, 'exactly the 10 missing shards stored across both processes');
  assert.deepEqual([a.repaired, b.repaired].sort((x, y) => x - y), [0, 10]);
  const set = await catalog.getErasureSet(placed.chunkId);
  assert.equal(set.shards.length, 20);
  assert.equal(new Set(set.shards.map(s => s.failureDomain)).size, 20);
  const recovered = await fsService(catalog, storeRoot).recover(placed.chunkId);
  assert.equal(recovered.ok, true);
  assert.ok(recovered.envelope.equals(envelope), 'byte-identical recovery');
});

test('L2+L4: held lease fails repair closed; other chunks unaffected; release unblocks', async t => {
  const { root, catalogRoot, catalog } = await setup(t);
  const storeRoot = path.join(root, 'store');
  const peers = peers40();
  const placed = await fsService(catalog, storeRoot).place({ envelope: randomBytes(10_001), peers });
  for (const shard of placed.catalogRecord.shards.slice(0, 10)) {
    await rm(path.join(storeRoot, shard.nodeId), { recursive: true, force: true });
  }
  const release = await catalog.acquireChunkLease(placed.chunkId);
  assert.ok(release);
  // Different chunk lease is independent; same chunk times out (null).
  const impatient = new ReplicaCatalog(catalogRoot, { chunkLeaseWaitMs: 200, lockDeadGraceMs: 50 });
  const other = await impatient.acquireChunkLease(id('other-chunk'));
  assert.ok(other, 'different chunk not blocked');
  await other();
  assert.equal(await impatient.acquireChunkLease(placed.chunkId), null);
  let stores = 0;
  const svc = new ErasurePlacementService({
    catalog: impatient,
    storeShard: async () => { stores++; },
    fetchShard: async () => null
  });
  const busy = await svc.repair({ chunkId: placed.chunkId, peers });
  assert.equal(busy.ok, false);
  assert.equal(busy.reason, 'chunk-lease-busy');
  assert.equal(stores, 0, 'nothing stored while lease held');
  await release();
  const healed = await fsService(catalog, storeRoot).repair({ chunkId: placed.chunkId, peers });
  assert.equal(healed.ok, true);
  assert.equal(healed.repaired, 10);
});

test('L3: SIGKILLed lease owner is reclaimed by the next acquirer', async t => {
  const { catalogRoot, catalog } = await setup(t);
  const chunkId = id('crash-chunk');
  const child = spawn(process.execPath, [fixture, 'hold-lease', catalogRoot, chunkId],
    { stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(() => child.kill('SIGKILL'));
  await new Promise((resolve, reject) => {
    child.stdout.on('data', d => { if (String(d).includes('READY')) resolve(); });
    child.on('close', code => reject(new Error(`holder exited early: ${code}`)));
  });
  child.kill('SIGKILL');
  await new Promise(r => child.on('close', r));
  const release = await catalog.acquireChunkLease(chunkId);
  assert.ok(release, 'dead owner lease reclaimed');
  await release();
  const again = await catalog.acquireChunkLease(chunkId);
  assert.ok(again, 'lease reusable after reclaim + release');
  await again();
});

test('L5: dead-pid catalog lock reclaimed; live-pid lock never stolen', async t => {
  const { catalogRoot, catalog } = await setup(t, { lockTimeoutMs: 300 });
  const lockPath = path.join(catalogRoot, '.catalog.lock');
  const chunkId = id('lock-chunk');
  // Dead pid: a child that already exited.
  const dead = spawn(process.execPath, ['-e', ''], { stdio: 'ignore' });
  const deadPid = dead.pid;
  await new Promise(r => dead.on('close', r));
  await writeFile(lockPath, JSON.stringify({ pid: deadPid, token: 'x'.repeat(32), createdAt: Date.now() - 60_000 }));
  const old = new Date(Date.now() - 60_000);
  await utimes(lockPath, old, old);
  const record = await catalog.recordReplication({ chunkId, bytes: 100, desiredReplicas: 1, receipts: [] });
  assert.equal(record.chunkId, chunkId, 'mutation succeeds after reclaiming dead lock');
  // Live pid (this process): never stolen, fails closed, lock intact.
  const liveOwner = JSON.stringify({ pid: process.pid, token: 'y'.repeat(32), createdAt: Date.now() });
  await writeFile(lockPath, liveOwner);
  await assert.rejects(
    catalog.recordReplication({ chunkId: id('lock-chunk-2'), bytes: 100, desiredReplicas: 1, receipts: [] }),
    /lock is busy/);
  assert.equal(await readFile(lockPath, 'utf8'), liveOwner, 'live lock untouched');
  await rm(lockPath);
});

test('L6: symlinked lease path fails closed, target untouched', async t => {
  const { root, catalogRoot, catalog } = await setup(t);
  const chunkId = id('symlink-chunk');
  const target = path.join(root, 'target.txt');
  await writeFile(target, 'precious');
  await mkdir(path.join(catalogRoot, '.chunk-leases'), { recursive: true });
  await symlink(target, path.join(catalogRoot, '.chunk-leases', `${chunkId}.lease`));
  await assert.rejects(catalog.acquireChunkLease(chunkId), /not a real file/);
  assert.equal(await readFile(target, 'utf8'), 'precious');
});
