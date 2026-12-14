import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { FairResourceManager } from '../src/fair-resource-manager.js';
import { loadOptState, restoreOptState, saveOptState }
  from '../src/opt-state-store.js';

// Optimization cycle 11: fair content/chunk registry persists (schema 2).
const config = now => ({ capacityBytes: 100_000_000,
  baseQuotaBytes: 2_000_000, chunkSizeBytes: 262_144, now });

test('fair registry: restart keeps dedup, replica credit, audit', async (t) => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-fair-registry-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = path.join(root, 'opt-state.json');
  const now = () => Date.now();

  const fair = new FairResourceManager(config(now));
  fair.registerUser('alice', { reliability: 0.95 });
  fair.registerUser('bob', { newcomer: true });
  fair.registerUser('carol', { reliability: 0.9 });
  const contentA = Buffer.from('conteudo legitimo\n'.repeat(4096));
  const contentB = Buffer.from('outro conteudo\n'.repeat(2048));
  const regA = fair.registerContent('alice', contentA, { fileName: 'a.txt' });
  const regB = fair.registerContent('bob', contentB, { fileName: 'b.txt' });
  assert.equal(regA.ok && regB.ok, true);
  // alice hosts bob's content (credited), carol hosts alice's (credited).
  const creditAlice = fair.recordReplica(
    { hostId: 'alice', contentId: regB.contentId, proofPassed: true }).creditBytes;
  const creditCarol = fair.recordReplica(
    { hostId: 'carol', contentId: regA.contentId, proofPassed: true }).creditBytes;
  assert.ok(creditAlice > 0 && creditCarol > 0);
  const before = fair.snapshot();
  const state = fair.exportState();
  assert.equal(state.schema, 2);
  const saved = await saveOptState(file, { revocations: [], fair: state });
  console.log(`fair registry: file=${saved.bytes}B contents=${before.contents} ` +
    `chunks=${before.chunks} stored=${before.storedBytes}`);

  // Restart via the opt-state file.
  const fair2 = new FairResourceManager(config(now));
  restoreOptState(await loadOptState(file), { fairManager: fair2 });
  assert.deepEqual(fair2.snapshot(), before);
  assert.equal(fair2.creditBytes('alice'), creditAlice);
  assert.equal(fair2.creditBytes('carol'), creditCarol);

  // Dedup survives: same content, same owner => 0 new logical/stored.
  const again = fair2.registerContent('alice', contentA, { fileName: 'a.txt' });
  assert.equal(again.ok, true);
  assert.equal(again.duplicate, true);
  assert.equal(again.logicalBytes, 0);
  assert.equal(again.storedBytes, 0);
  // Padding variant is still a near-duplicate, not new content.
  const padded = Buffer.concat([contentA, Buffer.alloc(4096)]);
  const variant = fair2.registerContent('alice', padded, { fileName: 'a2.txt' });
  assert.equal(variant.nearDuplicate, true);
  assert.equal(variant.logicalBytes, 0);
  assert.equal(fair2.snapshot().storedBytes, before.storedBytes);

  // No double credit for an already-credited replica after restart.
  const dupReplica = fair2.recordReplica(
    { hostId: 'alice', contentId: regB.contentId, proofPassed: true });
  assert.equal(dupReplica.creditBytes, 0);
  assert.equal(fair2.creditBytes('alice'), creditAlice);

  // Proof-of-possession audit works with the restored commitment:
  // correct data passes, wrong data revokes the credit.
  assert.equal(fair2.auditReplica(
    { hostId: 'carol', contentId: regA.contentId, data: contentA }).ok, true);
  const failed = fair2.auditReplica(
    { hostId: 'carol', contentId: regA.contentId, data: contentB });
  assert.equal(failed.ok, false);
  assert.equal(failed.creditRevokedBytes, creditCarol);
  assert.equal(fair2.creditBytes('carol'), 0);

  // Cross-validation: tampered registry restores nothing (atomic).
  const tamper = mutate => {
    const bad = structuredClone(state);
    mutate(bad);
    const fresh = new FairResourceManager(config(now));
    assert.throws(() => fresh.restoreState(bad), /invalid fair state/);
    assert.equal(fresh.snapshot().users, 0);
    assert.equal(fresh.snapshot().contents, 0);
  };
  tamper(bad => { bad.storedBytes += 1; });
  tamper(bad => { bad.chunks[0].bytes += 1; });
  tamper(bad => { bad.contents[0].owners = ['mallory']; });
  tamper(bad => { bad.contents[0].uniqueBytes += 1; });
  tamper(bad => { bad.contents[0].replicas[0].creditBytes += 1; });
  tamper(bad => { bad.users[0].logicalUsedBytes = 0; });
  tamper(bad => { bad.users[0].creditBytes = 0; });
  tamper(bad => { bad.contents[0].commitment.root = 'f'.repeat(64);
    bad.contents[0].commitment.byteLength += 1; });
  tamper(bad => { bad.chunks.push({ hash: 'e'.repeat(64), bytes: 10 });
    bad.storedBytes += 10; }); // phantom chunk

  // Schema 1 legacy (cycle 9) still restores users with empty registry.
  const legacy = { schema: 1, users: state.users.map(
    ({ contents, ...u }) => u) };
  const fair3 = new FairResourceManager(config(now));
  assert.equal(fair3.restoreState(structuredClone(legacy)), 3);
  assert.equal(fair3.snapshot().contents, 0);
  assert.equal(fair3.creditBytes('alice'), creditAlice);
});
