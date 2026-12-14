import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import { OpaqueReplicaStore, PeerStorageService } from '../src/peer-storage-service.js';
import { SafetyDecisionCache } from '../src/content-safety-decision-cache.js';
import { inspectContent } from '../src/content-safety.js';

// Optimization cycle 3: have/want dedup + safety decision cache.
const envelope = size => Buffer.concat(
  [Buffer.from('REAC1'), randomBytes(12), randomBytes(16), randomBytes(size)]);

test('have/want: duplicate sends 0 frames, wanted sends all, probe error falls back', async () => {
  const identity = createNodeIdentity();
  const service = new PeerStorageService(
    { identity, store: {}, maxChunkBytes: 1024 * 1024, partBytes: 16 * 1024 });
  const bytes = envelope(200_000);
  const chunkId = createHash('sha256').update(bytes).digest('hex');
  const frames = [];
  const transport = { send: (socket, frame) => frames.push(frame) };
  const factory = ({ chunkId: id, bytes: n, targetNodeId }) =>
    ({ chunkId: id, bytes: n, targetNodeId });

  const dup = await service.sendStoreChunkIfWanted(transport, null, bytes, 'peer-x',
    factory, { peerHas: async id => id === chunkId });
  assert.equal(dup.alreadyPresent, true);
  assert.equal(dup.framesSent, 0);
  assert.equal(frames.length, 0, 'duplicate must transfer 0 data frames');

  const wanted = await service.sendStoreChunkIfWanted(transport, null, bytes, 'peer-x',
    factory, { peerHas: async () => false });
  assert.equal(wanted.alreadyPresent, false);
  assert.equal(frames.length, Math.ceil(bytes.length / (16 * 1024)));
  const sentBytes = frames.reduce((sum, f) => sum + f.data.length, 0);
  console.log(`have/want: envelope=${bytes.length}B wantedWire=${sentBytes}B duplicateWire=0B`);
  assert.ok(sentBytes > bytes.length); // base64 overhead the dedup avoids

  frames.length = 0;
  const fallback = await service.sendStoreChunkIfWanted(transport, null, bytes, 'peer-x',
    factory, { peerHas: async () => { throw new Error('probe down'); } });
  assert.equal(fallback.probeFailed, true);
  assert.equal(fallback.alreadyPresent, false);
  assert.ok(frames.length > 0, 'probe error must fall back to sending');
});

test('hasVerified: present+intact only, corrupt or absent is false', async (t) => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-have-want-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const store = new OpaqueReplicaStore(root,
    { maxChunkBytes: 1024 * 1024, maxStorageBytes: 4 * 1024 * 1024 });
  await store.init();
  const bytes = envelope(5000);
  const id = createHash('sha256').update(bytes).digest('hex');
  assert.equal(await store.hasVerified(id), false);
  await store.put(id, bytes);
  assert.equal(await store.hasVerified(id), true);
  assert.equal(await store.hasVerified('f'.repeat(64)), false);
  assert.equal(await store.hasVerified('not-an-id'), false);
  // Corrupt the stored file in place (same size): must answer false.
  const file = path.join(root, id.slice(0, 2), id.slice(2));
  const corrupt = Buffer.from(bytes); corrupt[corrupt.length - 1] ^= 1;
  await writeFile(file, corrupt);
  assert.equal(await store.hasVerified(id), false);
});

function storedZip(entries) {
  const parts = []; const central = []; let off = 0;
  for (const [name, data] of entries) {
    const n = Buffer.from(name); const h = Buffer.alloc(30);
    h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4);
    h.writeUInt32LE(data.length, 18); h.writeUInt32LE(data.length, 22);
    h.writeUInt16LE(n.length, 26); parts.push(h, n, data);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6);
    c.writeUInt32LE(data.length, 20); c.writeUInt32LE(data.length, 24);
    c.writeUInt16LE(n.length, 28); c.writeUInt32LE(off, 42);
    central.push(c, n); off += 30 + n.length + data.length;
  }
  const cd = Buffer.concat(central); const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat([...parts, cd, end]);
}

test('safety decision cache: identical re-scan >=5x faster, context never mixed', () => {
  const zip = storedZip(Array.from({ length: 200 },
    (_, i) => [`f${i}.txt`, Buffer.alloc(5120, 97)]));
  // Process CPU time, best-of-N (equal N both sides): with parallel
  // test files, wall time includes other processes' scheduling delay
  // and compresses the ratio; CPU time measures this process's work.
  // Same workload and >=5x threshold as before.
  const cpuMs = (fn) => { const s = process.cpuUsage(); const r = fn();
    const d = process.cpuUsage(s); return { r, ms: (d.user + d.system) / 1000 }; };
  const coldTimes = [];
  for (let i = 0; i < 30; i++)
    coldTimes.push(cpuMs(() =>
      inspectContent(zip, { containerInteriorScan: true })).ms);
  const cache = new SafetyDecisionCache();
  const first = cache.inspect(zip, { containerInteriorScan: true });
  assert.deepEqual(first, inspectContent(zip, { containerInteriorScan: true }));
  const warmTimes = [];
  for (let i = 0; i < 30; i++) {
    const { r, ms } = cpuMs(() =>
      cache.inspect(zip, { containerInteriorScan: true }));
    assert.equal(r, first);
    warmTimes.push(ms);
  }
  const cold = Math.min(...coldTimes); const warm = Math.min(...warmTimes);
  console.log(`safety cache: coldBest=${cold.toFixed(2)}ms (${(cold / (zip.length / 1048576)).toFixed(2)}ms/MB) warmBest=${warm.toFixed(3)}ms speedup=${(cold / warm).toFixed(1)}x`);
  assert.ok(warm * 5 < cold, `speedup ${(cold / warm).toFixed(1)}x < 5x`);
  assert.equal(cache.stats.hits, 30);
  // Different options or content = miss, decision recomputed.
  const noInterior = cache.inspect(zip, {});
  assert.equal(cache.stats.misses, 2);
  assert.deepEqual(noInterior, inspectContent(zip, {}));
  const other = Buffer.from('hello world');
  assert.deepEqual(cache.inspect(other), inspectContent(other));
  assert.equal(cache.stats.misses, 3);
  assert.throws(() => cache.inspect(other, { bogus: 1 }), TypeError);
  // In-place mutation of a cached Buffer must never serve the stale
  // decision: identity fast path is snapshot-guarded, so this misses
  // and recomputes from the new bytes.
  other[0] = 0x4d; // 'M' -> different content, same Buffer object
  assert.deepEqual(cache.inspect(other), inspectContent(other));
  assert.equal(cache.stats.misses, 4);
});
