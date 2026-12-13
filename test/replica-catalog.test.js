import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { ReplicaCatalog } from '../src/replica-catalog.js';

const id = n => createHash('sha256').update(n).digest('hex');
const receipt = (chunkId, nodeId, bytes = 100) => ({ chunkId, nodeId, storedBytes: bytes, storedAt: Date.now(), requestId: 'ab'.repeat(16) });

 test('persists replication metadata and reloads it after constructing a new catalog instance', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-catalog-')); t.after(() => rm(root, { recursive: true, force: true }));
  const chunkId = id('chunk'), nodeId = id('node');
  const catalog = new ReplicaCatalog(root); await catalog.init();
  const saved = await catalog.recordReplication({ chunkId, bytes: 100, desiredReplicas: 1, receipts: [receipt(chunkId, nodeId)] });
  assert.equal(saved.status, 'replication-confirmed');
  const restarted = new ReplicaCatalog(root); await restarted.init();
  assert.equal((await restarted.get(chunkId)).receipts[0].nodeId, nodeId);
});

test('marks a node unavailable without deleting its historical receipt', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-catalog-')); t.after(() => rm(root, { recursive: true, force: true }));
  const chunkId = id('chunk'), secondChunkId = id('second-chunk'), nodeId = id('node');
  const catalog = new ReplicaCatalog(root); await catalog.init();
  await catalog.recordReplication({ chunkId, bytes: 100, desiredReplicas: 2, receipts: [receipt(chunkId, nodeId)] });
  await catalog.recordReplication({ chunkId: secondChunkId, bytes: 100, desiredReplicas: 1, receipts: [receipt(secondChunkId, nodeId)] });
  assert.equal((await catalog.get(chunkId)).status, 'under-replicated');
  assert.deepEqual(await catalog.markNodeUnavailable(nodeId), { changed: 2 });
  const restarted = new ReplicaCatalog(root); await restarted.init();
  for (const idToCheck of [chunkId, secondChunkId]) {
    const entry = await restarted.get(idToCheck);
    assert.equal(entry.receipts.length, 1, 'historical receipt must survive restart');
    assert.equal(entry.receipts[0].nodeId, nodeId);
    assert.equal(entry.availability.status, 'under-replicated');
    assert.equal(entry.availability.observations[nodeId].available, false);
    assert.equal(entry.availability.observations[nodeId].reason, 'not-connected');
  }
});

test('rejects duplicate node receipts and invalid metadata', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-catalog-')); t.after(() => rm(root, { recursive: true, force: true }));
  const chunkId = id('chunk'), nodeId = id('node'), r = receipt(chunkId, nodeId);
  const catalog = new ReplicaCatalog(root); await catalog.init();
  await assert.rejects(catalog.recordReplication({ chunkId, bytes: 100, receipts: [r, r] }), /Duplicate node receipt/);
  await assert.rejects(catalog.recordReplication({ chunkId: 'bad', bytes: 100 }), /Invalid chunk id/);
});

test('fails closed on a corrupt catalog instead of overwriting it', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-catalog-')); t.after(() => rm(root, { recursive: true, force: true }));
  const catalog = new ReplicaCatalog(root); await catalog.init();
  await writeFile(path.join(root, 'catalog.json'), '{broken', { mode: 0o600 });
  await assert.rejects(catalog.recordReplication({ chunkId: id('chunk'), bytes: 100 }), /corrupt/);
});

test('fails closed when a catalog lock is already held', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-catalog-')); t.after(() => rm(root, { recursive: true, force: true }));
  const catalog = new ReplicaCatalog(root, { lockTimeoutMs: 50 }); await catalog.init();
  await mkdir(path.join(root, '.catalog.lock'));
  await assert.rejects(catalog.recordReplication({ chunkId: id('chunk'), bytes: 100 }), /lock is busy/);
});

test('persisted catalog with unknown fields fails closed on load', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-catalog-')); t.after(() => rm(root, { recursive: true, force: true }));
  const chunkId = id('chunk'), nodeId = id('node');
  const catalog = new ReplicaCatalog(root); await catalog.init();
  await catalog.recordReplication({ chunkId, bytes: 100, desiredReplicas: 1, receipts: [receipt(chunkId, nodeId)] });
  const { readFile } = await import('node:fs/promises');
  const state = JSON.parse(await readFile(path.join(root, 'catalog.json'), 'utf8'));
  state.entries[chunkId].admin = true;
  await writeFile(path.join(root, 'catalog.json'), JSON.stringify(state));
  await assert.rejects(new ReplicaCatalog(root).init(), /entry validation failed/);
});

test('write validation mirrors the load schema so a bad receipt cannot brick the catalog', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-catalog-')); t.after(() => rm(root, { recursive: true, force: true }));
  const chunkId = id('chunk'), nodeId = id('node');
  const catalog = new ReplicaCatalog(root); await catalog.init();
  await catalog.recordReplication({ chunkId, bytes: 100, desiredReplicas: 1, receipts: [receipt(chunkId, nodeId)] });
  // Each of these was previously persisted and then rejected by #read on
  // the next load, failing the whole catalog closed.
  await assert.rejects(catalog.recordReplication({ chunkId, bytes: 100, receipts: [{ ...receipt(chunkId, nodeId), storedAt: -1 }] }), /Invalid replication receipt metadata/);
  await assert.rejects(catalog.recordReplication({ chunkId, bytes: 100, receipts: [{ ...receipt(chunkId, nodeId), requestId: 'not-a-request-id' }] }), /Invalid replication receipt metadata/);
  await assert.rejects(catalog.recordReplication({ chunkId, bytes: 100, receipts: [{ ...receipt(chunkId, nodeId), requestId: null }] }), /Invalid replication receipt metadata/);
  await assert.rejects(catalog.recordAvailability({ chunkId, observations: [{ nodeId, available: true, checkedAt: -5, reason: 'verified' }] }), /Invalid availability observation/);
  // The previously persisted entry is untouched and still reloadable.
  const restarted = new ReplicaCatalog(root); await restarted.init();
  assert.equal((await restarted.get(chunkId)).receipts[0].nodeId, nodeId);
  assert.equal((await restarted.get(chunkId)).availability.status, 'unverified');
});

test('a broken injected clock fails the write instead of persisting an unloadable timestamp', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-catalog-')); t.after(() => rm(root, { recursive: true, force: true }));
  const chunkId = id('chunk'), nodeId = id('node');
  const catalog = new ReplicaCatalog(root); await catalog.init();
  await catalog.recordReplication({ chunkId, bytes: 100, desiredReplicas: 1, receipts: [receipt(chunkId, nodeId)] });
  const broken = new ReplicaCatalog(root, { now: () => -1 });
  await assert.rejects(broken.recordReplication({ chunkId: id('other'), bytes: 100 }), /Invalid catalog timestamp/);
  await assert.rejects(broken.recordAvailability({ chunkId, observations: [{ nodeId, available: true, checkedAt: 1, reason: 'verified' }] }), /Invalid catalog timestamp/);
  await assert.rejects(broken.markNodeUnavailable(nodeId), /Invalid catalog timestamp/);
  const restarted = new ReplicaCatalog(root); await restarted.init();
  assert.equal((await restarted.get(chunkId)).receipts.length, 1);
  assert.equal(await restarted.get(id('other')), null);
});

test('write ceiling mirrors the read ceiling so growth cannot brick the catalog', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-catalog-')); t.after(() => rm(root, { recursive: true, force: true }));
  // Small injected ceiling: each 100-receipt entry serializes to ~16 KiB,
  // so the second entry would push the file past the read ceiling.
  const catalog = new ReplicaCatalog(root, { maxFileBytes: 20_000 }); await catalog.init();
  const receiptsFor = chunkId => Array.from({ length: 100 }, (_, j) => receipt(chunkId, id(`node-${chunkId}-${j}`)));
  const first = id('first');
  await catalog.recordReplication({ chunkId: first, bytes: 100, desiredReplicas: 1, receipts: receiptsFor(first) });
  await assert.rejects(
    catalog.recordReplication({ chunkId: id('second'), bytes: 100, desiredReplicas: 1, receipts: receiptsFor(id('second')) }),
    /exceeds configured size limit/);
  // Nothing oversized was persisted: the first entry still loads and lists.
  const restarted = new ReplicaCatalog(root, { maxFileBytes: 20_000 }); await restarted.init();
  assert.equal((await restarted.get(first)).receipts.length, 100);
  assert.equal(await restarted.get(id('second')), null);
  assert.equal((await restarted.list()).length, 1);
  // A ceiling above the read maximum is invalid configuration.
  assert.throws(() => new ReplicaCatalog(root, { maxFileBytes: 64 * 1024 * 1024 + 1 }), /Invalid replica catalog configuration/);
});

test('hidden or extra presented fields are refused, not silently dropped', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-catalog-')); t.after(() => rm(root, { recursive: true, force: true }));
  const catalog = new ReplicaCatalog(root); await catalog.init();
  const chunkId = id('chunk'), nodeId = id('node');
  const hidden = (obj) => { Object.defineProperty(obj, 'hidden', { value: 1 }); return obj; };
  await assert.rejects(catalog.recordReplication(hidden({ chunkId, bytes: 100 })), /Invalid replication metadata/);
  await assert.rejects(catalog.recordReplication({ chunkId, bytes: 100, extra: 1 }), /Invalid replication metadata/);
  await assert.rejects(catalog.recordReplication({ chunkId, bytes: 100, receipts: [hidden(receipt(chunkId, nodeId))] }), /Invalid replication receipt metadata/);
  const receipts = [receipt(chunkId, nodeId)]; receipts.extra = 1;
  await assert.rejects(catalog.recordReplication({ chunkId, bytes: 100, receipts }), /Invalid replication metadata/);
  await catalog.recordReplication({ chunkId, bytes: 100, desiredReplicas: 1, receipts: [receipt(chunkId, nodeId)] });
  await assert.rejects(catalog.recordAvailability(hidden({ chunkId, observations: [] })), /Invalid availability observations/);
  await assert.rejects(catalog.recordAvailability({ chunkId, observations: [hidden({ nodeId, available: true, checkedAt: 1, reason: 'verified' })] }), /Invalid availability observation/);
  const observations = [{ nodeId, available: true, checkedAt: 1, reason: 'verified' }]; observations[Symbol('x')] = 1;
  await assert.rejects(catalog.recordAvailability({ chunkId, observations }), /Invalid availability observations/);
});

test('replica catalog refuses extra presented option fields', async t => {
  const hidden = {};
  Object.defineProperty(hidden, 'bogus', { value: 1 });
  for (const options of [{ bogus: 1 }, hidden, { [Symbol('bogus')]: 1 }]) {
    assert.throws(() => new ReplicaCatalog('/tmp/zion-x', options),
      /Unknown replica catalog option/);
  }
  const root = await mkdtemp(path.join(tmpdir(), 'rea-catalog-')); t.after(() => rm(root, { recursive: true, force: true }));
  const catalog = new ReplicaCatalog(root); await catalog.init();
  const hiddenList = { limit: 5 };
  Object.defineProperty(hiddenList, 'bogus', { value: 1 });
  for (const options of [{ limit: 5, bogus: 1 }, hiddenList, { limit: 5, [Symbol('bogus')]: 1 }]) {
    await assert.rejects(catalog.list(options), /Unknown replica catalog list option/);
  }
  assert.deepEqual(await catalog.list({ limit: 5 }), []);
  assert.deepEqual(await catalog.list(), []);
});
