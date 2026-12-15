import test from 'node:test';
import assert from 'node:assert/strict';
import { allocateFairShare, FairResourceManager }
  from '../src/fair-resource-manager.js';
import { ContentSafetyLayer, LocalHashBlocklist } from '../src/content-safety.js';
import { createHash } from 'node:crypto';

// Simulation thresholds pre-fixed in docs/FAIR_RESOURCE_MANAGER.md.
const MB = 1000 * 1000;
const DAY = 24 * 60 * 60 * 1000;

test('fair allocation: monopolizer contained, legit intense full, newcomer base', t => {
  const users = [
    { userId: 'mono', demandBytes: 90 * MB, contributedBytes: 0, reliability: 0.5 },
    { userId: 'legit', demandBytes: 30 * MB, contributedBytes: 50 * MB, reliability: 0.99 },
    ...Array.from({ length: 7 }, (_, i) => ({ userId: `reg${i}`,
      demandBytes: 10 * MB, contributedBytes: 5 * MB, reliability: 0.8 })),
    { userId: 'new', demandBytes: 5 * MB, newcomer: true },
  ];
  const alloc = allocateFairShare(users, 100 * MB, { baseQuotaBytes: 2 * MB });
  const byId = Object.fromEntries(alloc.map(r => [r.userId, r.allocationBytes]));
  t.diagnostic(`alloc MB: ${alloc.map(r =>
    `${r.userId}=${(r.allocationBytes / MB).toFixed(2)}`).join(' ')}`);
  assert.ok(byId.mono <= 50 * MB, `mono ${byId.mono}`);
  assert.ok(byId.legit >= 0.95 * 30 * MB, `legit ${byId.legit}`);
  assert.ok(byId.new >= Math.min(5 * MB, 2 * MB));
  assert.ok(alloc.reduce((s, r) => s + r.allocationBytes, 0) <= 100 * MB);
  // Order independence: reversed input, identical allocations.
  const permuted = allocateFairShare([...users].reverse(), 100 * MB,
    { baseQuotaBytes: 2 * MB });
  assert.deepEqual(Object.fromEntries(permuted.map(r => [r.userId, r.allocationBytes])), byId);
  // Lone user may use everything; contended cap does not apply.
  const lone = allocateFairShare(
    [{ userId: 'solo', demandBytes: 90 * MB }], 100 * MB, { baseQuotaBytes: 2 * MB });
  assert.equal(lone[0].allocationBytes, 90 * MB);
});

test('fair allocation: Sybil newcomers split the base pool, single newcomer full base', t => {
  const sybils = allocateFairShare(
    Array.from({ length: 100 }, (_, i) => ({ userId: `s${i}`,
      demandBytes: 5 * MB, newcomer: true })),
    100 * MB, { baseQuotaBytes: 2 * MB });
  const baseSum = sybils.reduce((s, r) => s + r.baseBytes, 0);
  const allocSum = sybils.reduce((s, r) => s + r.allocationBytes, 0);
  t.diagnostic(`100 sybils: base=${baseSum / MB}MB alloc=${allocSum / MB}MB ` +
    `per-identity=${(allocSum / 100 / MB).toFixed(3)}MB`);
  assert.ok(baseSum <= 10 * MB); // newcomerBasePoolFraction default 0.1
  assert.ok(allocSum <= 10 * MB);
  const single = allocateFairShare(
    [{ userId: 'new', demandBytes: 5 * MB, newcomer: true },
     { userId: 'old', demandBytes: 50 * MB, contributedBytes: 50 * MB, reliability: 0.99 }],
    100 * MB, { baseQuotaBytes: 2 * MB });
  assert.equal(single.find(r => r.userId === 'new').allocationBytes, 2 * MB);
});

test('capacity: idle reservation trimmed after 7 days, files preserved, redistributed', t => {
  let now = 1_000_000;
  const mgr = new FairResourceManager({ capacityBytes: 100 * MB,
    baseQuotaBytes: 2 * MB, now: () => now });
  mgr.registerUser('alice');
  mgr.registerUser('bob');
  assert.equal(mgr.reserveCapacity('alice', 40 * MB).ok, true);
  now += 6 * DAY;
  assert.equal(mgr.sweepIdle().freedBytes, 0); // not yet idle 7 days
  now += 2 * DAY;
  const swept = mgr.sweepIdle();
  t.diagnostic(`idle sweep freed=${swept.freedBytes / MB}MB free=${swept.freeBytes / MB}MB`);
  assert.ok(swept.freedBytes >= 0.99 * 40 * MB); // nothing used yet
  assert.equal(mgr.reserveCapacity('bob', 40 * MB).ok, true); // redistributed
});

test('capacity: trim never goes below logical use', () => {
  let now = 5_000_000;
  const mgr = new FairResourceManager({ capacityBytes: 100 * MB,
    baseQuotaBytes: 50 * MB, chunkSizeBytes: 1024 * 1024, now: () => now });
  mgr.registerUser('alice');
  const content = Buffer.from('receita legitima\n'.repeat(1024)); // ~17KB
  const reg = mgr.registerContent('alice', content, { fileName: 'receita.txt' });
  assert.equal(reg.ok, true);
  mgr.reserveCapacity('alice', 40 * MB);
  now += 8 * DAY;
  const swept = mgr.sweepIdle();
  const snap = mgr.userSnapshot('alice');
  assert.equal(snap.logicalUsedBytes, reg.logicalBytes);
  assert.ok(snap.reservedBytes >= snap.logicalUsedBytes);
  assert.ok(swept.freedBytes >= 40 * MB - reg.logicalBytes - 1024);
  assert.equal(mgr.snapshot().storedBytes, reg.storedBytes); // file preserved
});

test('abuse: rate limits, classification archetypes, proportional measures, appeal', t => {
  let now = 9_000_000;
  const mgr = new FairResourceManager({ capacityBytes: 100 * MB,
    baseQuotaBytes: 2 * MB, now: () => now,
    rateLimits: { upload: { burstBytes: MB, refillBytesPerSec: 100 * 1000 } } });
  mgr.registerUser('new', { newcomer: true });
  assert.equal(mgr.tryConsume('new', 'upload', MB).ok, true); // base burst usable
  const throttled = mgr.tryConsume('new', 'upload', MB);
  assert.equal(throttled.ok, false);
  assert.ok(throttled.retryAfterMs > 0);
  now += 10_000; // 10s refill at base rate = 1MB
  assert.equal(mgr.tryConsume('new', 'upload', MB).ok, true);
  // Legitimate-intense: credit-covered, reliable -> 4x bucket, unthrottled.
  mgr.registerUser('legit', { reliability: 0.99 });
  const other = mgr.registerContent('new', Buffer.from('dados do novato\n'.repeat(64)),
    { fileName: 'dados.txt' });
  assert.equal(other.ok, true);
  // Give legit logical use + credit: host new's content repeatedly is
  // capped by unique bytes; instead classify with measured evidence via
  // a large unique file under a bigger base in a fresh manager below.
  const archetypes = [
    ['inefficient', { duplicateRatio: 0.9 }],
    ['abusive', { rateViolations: 9 }],
    ['malicious-proven', { safetyMaliciousEvents: 1 }],
    ['malicious-proven', { popFailures: 1 }],
  ];
  for (const [expected, evidence] of archetypes) {
    const c = mgr.classify('new', evidence);
    assert.equal(c.classification, expected, JSON.stringify(evidence));
    assert.equal(c.measures.preserveExistingFiles, true);
    assert.ok(c.reasons.length > 0);
  }
  assert.equal(mgr.classify('new', { duplicateRatio: 0.9 }).measures.suspendNewUploads, false);
  assert.equal(mgr.classify('new', { safetyMaliciousEvents: 1 }).measures.suspendNewUploads, true);
  assert.ok(mgr.classify('new', { rateViolations: 9 }).measures.rateMultiplier < 1);
  // Appeal with corrected evidence restores classification/rate.
  mgr.registerUser('appealer');
  for (let i = 0; i < 6; i++) mgr.tryConsume('appealer', 'upload', 10 * MB);
  assert.equal(mgr.classify('appealer').classification, 'abusive');
  const appealed = mgr.appeal('appealer', { rateViolations: 0 });
  assert.notEqual(appealed.classification, 'abusive');
  assert.ok(appealed.measures.rateMultiplier >= 1);
  // Newcomer reputation starts neutral, decays toward neutral.
  assert.equal(mgr.userSnapshot('new').reputationScore, 0);
  mgr.recordVerifiedEvent('new', -50);
  now += 30 * DAY;
  assert.ok(Math.abs(mgr.userSnapshot('new').reputationScore + 25) < 1);
  t.diagnostic('archetypes 4/4, appeal restores, reputation decays to neutral');
});

test('abuse: legitimate-intense classification from real credit + use', () => {
  const mgr = new FairResourceManager({ capacityBytes: 500 * MB,
    baseQuotaBytes: 90 * MB, chunkSizeBytes: 1024 * 1024 });
  mgr.registerUser('legit', { reliability: 0.99 });
  mgr.registerUser('owner');
  const theirs = Buffer.alloc(80 * MB, 0x64);
  for (let i = 0; i < 80; i++) theirs.fill((i * 7) % 251, i * MB, (i + 1) * MB);
  const reg2 = mgr.registerContent('owner', theirs, { fileName: 'deles.bin' });
  assert.equal(reg2.ok, true);
  const credit = mgr.recordReplica({ hostId: 'legit', contentId: reg2.contentId,
    proofPassed: true });
  assert.ok(credit.creditBytes >= 60 * MB);
  const mine = Buffer.alloc(120 * MB, 0x63);
  for (let i = 0; i < 120; i++) mine.fill(i % 251, i * MB, (i + 1) * MB);
  const reg = mgr.registerContent('legit', mine, { fileName: 'arquivo.bin' });
  assert.equal(reg.ok, true);
  assert.ok(reg.logicalBytes >= 100 * MB);
  const c = mgr.classify('legit');
  assert.equal(c.classification, 'legitimate-intense');
  assert.equal(c.measures.rateMultiplier, 4);
  assert.equal(mgr.tryConsume('legit', 'upload', 3 * MB).ok, true);
});

// --- Anti-farm ---
function farmManager() {
  return new FairResourceManager({ capacityBytes: 100 * MB,
    baseQuotaBytes: 10 * MB, chunkSizeBytes: 1024 });
}
const recipe = () => { // 64 KiB, every 1 KiB chunk distinct
  const buf = Buffer.alloc(64 * 1024);
  for (let i = 0; i < 64; i++) {
    buf.fill(0x41 + (i % 26), i * 1024, (i + 1) * 1024);
    buf.write(`chunk-${i}-unico`, i * 1024 + 512); // every chunk unique
  }
  buf.write('receita de bolo\n', 0);
  return buf;
};

test('anti-farm: 1000 copies = 1x stored, 1x logical, 0 extra credit', t => {
  const mgr = farmManager();
  mgr.registerUser('farmer');
  const file = recipe();
  let first;
  let extraStored = 0; let extraLogical = 0; let extraCredit = 0;
  for (let i = 0; i < 1000; i++) {
    const r = mgr.registerContent('farmer', file, { fileName: `receita${i}.txt` });
    assert.equal(r.ok, true);
    if (i === 0) first = r;
    else { extraStored += r.storedBytes; extraLogical += r.logicalBytes; }
    extraCredit += r.creditBytes;
  }
  const snap = mgr.snapshot();
  const user = mgr.userSnapshot('farmer');
  t.diagnostic(`1000 copies: stored=${snap.storedBytes} logical=${user.logicalUsedBytes} ` +
    `file=${file.length} extraStored=${extraStored} extraLogical=${extraLogical} credit=${extraCredit}`);
  assert.equal(snap.storedBytes, first.storedBytes);
  assert.equal(user.logicalUsedBytes, first.logicalBytes);
  assert.equal(extraStored, 0);
  assert.equal(extraLogical, 0);
  assert.equal(extraCredit, 0);
  assert.equal(mgr.creditBytes('farmer'), 0);
});

test('anti-farm: 100 padding variants add <=5% stored, no credit, no reservation', t => {
  const mgr = farmManager();
  mgr.registerUser('farmer');
  const file = recipe();
  const first = mgr.registerContent('farmer', file, { fileName: 'receita.txt' });
  let addedStored = 0; let addedReserved = 0; let credit = 0; let nearDup = 0;
  for (let i = 0; i < 100; i++) {
    const variant = i % 2 === 0
      ? Buffer.concat([file, Buffer.alloc(1024 * (1 + i / 2))]) // zero padding
      : Buffer.concat([file, file.subarray(0, 1024 * (1 + (i - 1) / 2))]); // repeated chunks
    const r = mgr.registerContent('farmer', variant, { fileName: `receita-v${i}.txt` });
    assert.equal(r.ok, true);
    addedStored += r.storedBytes;
    addedReserved += r.reservedBytes ?? 0;
    credit += r.creditBytes;
    if (r.nearDuplicate) nearDup++;
  }
  t.diagnostic(`100 padding variants: addedStored=${addedStored} ` +
    `(${(100 * addedStored / first.storedBytes).toFixed(2)}% of original) ` +
    `nearDuplicate=${nearDup}/100 credit=${credit}`);
  assert.ok(addedStored <= 0.05 * first.storedBytes);
  assert.equal(credit, 0);
  assert.ok(addedReserved <= addedStored);
  // Repeated-chunk filler file: stored once per unique chunk.
  const filler = Buffer.alloc(64 * 1024, 0x7a);
  const r = mgr.registerContent('farmer', filler, { fileName: 'enchimento.bin' });
  assert.equal(r.ok, true);
  assert.ok(r.storedBytes <= 1024, `filler stored ${r.storedBytes}`);
});

test('anti-farm: credit only for needed verified replica of another user', t => {
  const mgr = farmManager();
  mgr.registerUser('owner');
  mgr.registerUser('host');
  const file = recipe();
  const reg = mgr.registerContent('owner', file, { fileName: 'receita.txt',
    targetReplicas: 2 });
  assert.equal(reg.ok, true);
  // Own replica: no credit. No proof: no credit.
  assert.equal(mgr.recordReplica({ hostId: 'owner', contentId: reg.contentId,
    proofPassed: true }).creditBytes, 0);
  assert.equal(mgr.recordReplica({ hostId: 'host', contentId: reg.contentId,
    proofPassed: false }).creditBytes, 0);
  // Needed + proof: credit = unique bytes.
  const credited = mgr.recordReplica({ hostId: 'host', contentId: reg.contentId,
    proofPassed: true });
  assert.equal(credited.creditBytes, reg.uniqueBytes);
  assert.equal(mgr.creditBytes('host'), reg.uniqueBytes);
  // Duplicate replica and over-replication: no extra credit.
  assert.equal(mgr.recordReplica({ hostId: 'host', contentId: reg.contentId,
    proofPassed: true }).creditBytes, 0);
  mgr.registerUser('host2');
  assert.equal(mgr.recordReplica({ hostId: 'host2', contentId: reg.contentId,
    currentReplicaCount: 2, targetReplicaCount: 2, proofPassed: true }).creditBytes, 0);
  // PoP audit pass keeps credit; failure revokes it and flags the host.
  assert.equal(mgr.auditReplica({ hostId: 'host', contentId: reg.contentId,
    data: file }).ok, true);
  assert.equal(mgr.creditBytes('host'), reg.uniqueBytes);
  const failed = mgr.auditReplica({ hostId: 'host', contentId: reg.contentId,
    data: Buffer.alloc(file.length, 0x21) });
  assert.equal(failed.ok, false);
  assert.equal(failed.creditRevokedBytes, reg.uniqueBytes);
  assert.equal(mgr.creditBytes('host'), 0);
  assert.equal(mgr.classify('host').classification, 'malicious-proven');
  // Quota grows only from credit: host quota back to base after revoke.
  assert.equal(mgr.quotaBytes('host'), 10 * MB);
  t.diagnostic(`credit unique=${reg.uniqueBytes} own=0 unneeded=0 pop-fail revoked=${failed.creditRevokedBytes}`);
});

test('anti-farm: legit small unique file admitted; safety-quarantined earns nothing', () => {
  const mgr = farmManager();
  mgr.registerUser('ana', { newcomer: true });
  const small = Buffer.from('receita pequena e legitima\n'.repeat(8));
  const reg = mgr.registerContent('ana', small, { fileName: 'receita.txt' });
  assert.equal(reg.ok, true);
  assert.equal(reg.storedBytes, small.length);
  assert.equal(reg.logicalBytes, small.length);
  assert.equal(mgr.userSnapshot('ana').logicalUsedBytes, small.length);
  // Executable disguised as text: safety quarantines, nothing registered.
  const elf = Buffer.alloc(4096, 0x41);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(elf);
  const before = mgr.snapshot();
  const bad = mgr.registerContent('ana', elf, { fileName: 'receita.txt' });
  assert.equal(bad.ok, false);
  assert.equal(bad.reason, 'content-safety');
  assert.equal(mgr.snapshot().storedBytes, before.storedBytes);
  assert.equal(mgr.creditBytes('ana'), 0);
  // Blocklisted content: malicious-proven evidence.
  const blocked = Buffer.from('conteudo bloqueado\n'.repeat(16));
  const hash = createHash('sha256').update(blocked).digest('hex');
  const mgr2 = new FairResourceManager({ capacityBytes: 100 * MB,
    baseQuotaBytes: 10 * MB, chunkSizeBytes: 1024,
    safetyLayer: new ContentSafetyLayer(
      { blocklist: new LocalHashBlocklist([hash]) }) });
  mgr2.registerUser('mallory');
  assert.equal(mgr2.registerContent('mallory', blocked,
    { fileName: 'x.txt' }).ok, false);
  assert.equal(mgr2.classify('mallory').classification, 'malicious-proven');
  assert.equal(mgr2.registerContent('mallory', small,
    { fileName: 'receita.txt' }).reason, 'uploads-suspended');
});

test('quota drift audit: clean state ok, read-only, revocation over-quota surfaced', () => {
  const distinct = (n, seed) => Buffer.from(
    Array.from({ length: n }, (_, i) => (i * 31 + seed + (i >> 8)) % 251 + 1));
  const mgr = new FairResourceManager({ capacityBytes: 100 * MB,
    baseQuotaBytes: 10_000, chunkSizeBytes: 1024 });
  const alice = mgr.registerContent('alice', distinct(8000, 7), { fileName: 'a.bin' });
  assert.equal(alice.ok, true);
  assert.equal(mgr.recordReplica({ hostId: 'host', contentId: alice.contentId,
    proofPassed: true }).ok, true);
  const host = mgr.registerContent('host', distinct(13_000, 3), { fileName: 'h.bin' });
  assert.equal(host.ok, true, 'host upload fits credit-enlarged quota');
  const before = JSON.stringify(mgr.exportState());
  const clean = mgr.auditQuotaDrift();
  assert.equal(clean.ok, true, JSON.stringify(clean.drift));
  assert.equal(clean.totals.storedBytes, clean.totals.chunkBytes);
  assert.equal(JSON.stringify(mgr.exportState()), before, 'audit must not mutate');
  // Proof-of-possession failure revokes credit, quota shrinks below use:
  // drift is reported, files/credit are not silently rewritten by audit.
  assert.equal(mgr.auditReplica({ hostId: 'host', contentId: alice.contentId,
    data: distinct(8000, 99) }).ok, false);
  const drifted = mgr.auditQuotaDrift();
  assert.equal(drifted.ok, false);
  const over = drifted.drift.find(d => d.kind === 'over-quota');
  assert.equal(over.userId, 'host');
  assert.ok(over.bytes > 0);
  assert.equal(drifted.users.find(u => u.userId === 'host').creditDriftBytes, 0);
});

test('quota drift audit: tampered restored counters are detected, not trusted', () => {
  const mgr = new FairResourceManager({ capacityBytes: 100 * MB,
    baseQuotaBytes: 10_000, chunkSizeBytes: 1024 });
  const content = Buffer.from(Array.from({ length: 4000 },
    (_, i) => (i * 17 + (i >> 8)) % 251 + 1));
  assert.equal(mgr.registerContent('alice', content, { fileName: 'a.bin' }).ok, true);
  const state = JSON.parse(JSON.stringify(mgr.exportState()));
  state.users[0].creditBytes += 5000;      // unbacked credit
  state.users[0].logicalUsedBytes += 1234; // unbacked logical use
  const restored = new FairResourceManager({ capacityBytes: 100 * MB,
    baseQuotaBytes: 10_000, chunkSizeBytes: 1024 });
  restored.restoreState(state);
  const audit = restored.auditQuotaDrift();
  assert.equal(audit.ok, false);
  assert.deepEqual(Object.fromEntries(audit.drift.map(d => [d.kind, d.bytes])),
    { 'logical-mismatch': 1234, 'credit-mismatch': 5000 });
});
