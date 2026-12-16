import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { ContentSafetyLayer, LocalHashBlocklist } from '../src/content-safety.js';
import { SafetyDecisionCache } from '../src/content-safety-decision-cache.js';

// Optimization cycle 8: SafetyDecisionCache integrated into ContentSafetyLayer.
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

test('layer cache: >=3x re-scan, identical decision, policy stays fresh', () => {
  const zip = storedZip(Array.from({ length: 200 },
    (_, i) => [`f${i}.txt`, Buffer.alloc(5120, 97)]));
  const opts = { containerInteriorScan: true };
  const plain = new ContentSafetyLayer(opts);
  // Process CPU time, best-of-N (equal N), as in have-want-dedup:
  // parallel test files make wall time measure scheduling, not work.
  // Same workload and >=3x threshold as before.
  const cpuMs = (fn) => { const s = process.cpuUsage(); const r = fn();
    const d = process.cpuUsage(s); return { r, ms: (d.user + d.system) / 1000 }; };
  const coldTimes = [];
  let cold;
  for (let i = 0; i < 30; i++) {
    const { r, ms } = cpuMs(() =>
      plain.inspectBeforeEncryption(zip, { fileName: 'a.zip' }));
    cold = r; coldTimes.push(ms);
  }
  const cache = new SafetyDecisionCache();
  const blocklist = new LocalHashBlocklist();
  const layer = new ContentSafetyLayer({ ...opts, decisionCache: cache, blocklist });
  const first = layer.inspectBeforeEncryption(zip, { fileName: 'a.zip' });
  assert.deepEqual(
    { decision: first.decision, reasons: first.reasons, detectedType: first.detectedType },
    { decision: cold.decision, reasons: cold.reasons, detectedType: cold.detectedType });
  const warmTimes = [];
  for (let i = 0; i < 30; i++) {
    const { r, ms } = cpuMs(() =>
      layer.inspectBeforeEncryption(zip, { fileName: 'a.zip' }));
    warmTimes.push(ms);
    assert.equal(r.decision, first.decision);
    assert.deepEqual(r.reasons, first.reasons);
  }
  const coldMs = Math.min(...coldTimes); const warmMs = Math.min(...warmTimes);
  console.log(`layer cache: coldBest=${coldMs.toFixed(2)}ms warmBest=${warmMs.toFixed(3)}ms speedup=${(coldMs / warmMs).toFixed(1)}x hits=${cache.stats.hits}`);
  assert.ok(warmMs * 3 < coldMs, `speedup ${(coldMs / warmMs).toFixed(1)}x < 3x`);
  assert.equal(cache.stats.hits, 30);
  assert.equal(layer.audit.size, 31); // audit runs fresh every call

  // Policy freshness: blocklisting after caching rejects immediately.
  blocklist.add(createHash('sha256').update(zip).digest('hex'));
  const blocked = layer.inspectBeforeEncryption(zip, { fileName: 'a.zip' });
  assert.equal(blocked.decision, 'reject');
  assert.ok(blocked.reasons.includes('blocklisted-hash'));
  assert.equal(cache.stats.hits, 31); // inspection served, policy fresh

  // Quarantine side effect not cached: new id each call.
  const script = Buffer.from('#!/bin/sh\necho hi\n');
  const q1 = layer.inspectBeforeEncryption(script, { fileName: 'x.sh' });
  const q2 = layer.inspectBeforeEncryption(script, { fileName: 'x.sh' });
  if (q1.decision === 'quarantine') {
    assert.ok(q1.quarantineId && q2.quarantineId);
    assert.notEqual(q1.quarantineId, q2.quarantineId);
  }

  // Cache error fails closed; bad config throws; default has no cache.
  const broken = new ContentSafetyLayer({
    decisionCache: { inspect: () => { throw new Error('cache down'); } } });
  assert.equal(broken.inspectBeforeEncryption(Buffer.from('hello')).decision, 'reject');
  assert.throws(() => new ContentSafetyLayer({ decisionCache: {} }), /decisionCache/);
  assert.equal(new ContentSafetyLayer().decisionCache, null);
});
