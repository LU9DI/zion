import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DualRegistrationVerifier } from '../src/dual-verify-cache.js';
import { FairResourceManager } from '../src/fair-resource-manager.js';
import { loadOptState, restoreOptState, saveOptState }
  from '../src/opt-state-store.js';
import { createSocialIdentityRegistrationDual }
  from '../src/social-identity-directory.js';
import { generateSocialIdentityKeys } from '../src/social-message-protocol.js';
import { skipWithoutMlDsa } from './helpers/pq-support.js';

// Optimization cycle 9: fair/revocation persistence across restart.
test('opt state: restart keeps revocation + fair credit/counters', skipWithoutMlDsa, async (t) => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-opt-state-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = path.join(root, 'opt-state.json');
  let clock = Date.now();
  const now = () => clock;

  const ml = generateKeyPairSync('ml-dsa-65');
  const reg = createSocialIdentityRegistrationDual({ username: 'dora_9',
    ...generateSocialIdentityKeys(),
    mlDsaPrivateKeyPem: ml.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    mlDsaPublicKeyPem: ml.publicKey.export({ type: 'spki', format: 'pem' }).toString() });
  const verifier = new DualRegistrationVerifier({ now });
  assert.equal(verifier.verify(reg, { peerId: 'p1' }), true); // cache warm
  verifier.revokeMlDsaKeyId(reg.mlDsaKeyId);
  assert.equal(verifier.verify(reg, { peerId: 'p1' }), false);

  const fair = new FairResourceManager({ capacityBytes: 100_000_000,
    baseQuotaBytes: 2_000_000, chunkSizeBytes: 262_144, now });
  fair.registerUser('alice', { reliability: 0.95 });
  fair.registerUser('bob', { newcomer: true });
  const content = Buffer.from('conteudo legitimo\n'.repeat(4096));
  assert.equal(fair.registerContent('alice', content,
    { fileName: 'nota.txt' }).ok, true);
  const contentId = fair.registerContent('bob',
    Buffer.from('outro conteudo\n'.repeat(2048)), { fileName: 'b.txt' }).contentId;
  fair.recordReplica({ hostId: 'alice', contentId, proofPassed: true });
  fair.reserveCapacity('alice', 5_000_000);
  fair.recordVerifiedEvent('alice', 10);
  fair.tryConsume('bob', 'upload', 10_000_000); // rate violation counter
  const before = { alice: fair.userSnapshot('alice'), bob: fair.userSnapshot('bob'),
    classifyAlice: fair.classify('alice').classification,
    snapshot: fair.snapshot() };
  assert.ok(before.alice.creditBytes > 0);

  const saved = await saveOptState(file,
    { revocations: verifier.exportRevocations(), fair: fair.exportState() });
  console.log(`opt state: file=${saved.bytes}B revocations=1 fairUsers=2 ` +
    `credit=${before.alice.creditBytes}`);

  // Restart: fresh instances, load + restore.
  const verifier2 = new DualRegistrationVerifier({ now });
  const fair2 = new FairResourceManager({ capacityBytes: 100_000_000,
    baseQuotaBytes: 2_000_000, chunkSizeBytes: 262_144, now });
  assert.equal(verifier2.verify(reg, { peerId: 'p1' }), true); // pre-restore control
  restoreOptState(await loadOptState(file),
    { verifier: verifier2, fairManager: fair2 });
  assert.equal(verifier2.isRevoked(reg.mlDsaKeyId), true);
  for (let i = 0; i < 25; i++) {
    assert.equal(verifier2.verify(reg, { peerId: 'p1' }), false);
  }
  assert.deepEqual(fair2.userSnapshot('alice'), before.alice);
  assert.deepEqual(fair2.userSnapshot('bob'), before.bob);
  assert.equal(fair2.classify('alice').classification, before.classifyAlice);
  assert.equal(fair2.snapshot().reservedBytes, before.snapshot.reservedBytes);
  assert.equal(fair2.snapshot().users, 2);
  // Cycle 11: content registry persists too (schema 2).
  assert.deepEqual(fair2.snapshot(), before.snapshot);

  // Corruption/tamper: load throws, nothing applied.
  const raw = await readFile(file, 'utf8');
  const tampered = raw.replace('alice', 'alicf');
  assert.notEqual(tampered, raw);
  await writeFile(file, tampered);
  await assert.rejects(loadOptState(file), /corrupt/);
  await writeFile(file, '{"schema":1}');
  await assert.rejects(loadOptState(file), /corrupt/);
  await assert.rejects(loadOptState(path.join(root, 'missing.json')),
    /ENOENT/);

  // Atomic invalid restores change nothing.
  const v3 = new DualRegistrationVerifier({ now });
  assert.throws(() => v3.restoreRevocations(['zz']), /invalid revocation/);
  assert.throws(() => v3.restoreRevocations(
    ['a'.repeat(64), 'a'.repeat(64)]), /invalid revocation/);
  assert.equal(v3.exportRevocations().length, 0);
  const fair3 = new FairResourceManager({ capacityBytes: 100_000_000, now });
  const badState = structuredClone(fair.exportState());
  badState.users[0].creditBytes = -1;
  assert.throws(() => fair3.restoreState(badState), /invalid fair state/);
  assert.equal(fair3.snapshot().users, 0);
  assert.throws(() => fair.restoreState(fair.exportState()), /empty manager/);
  await assert.rejects(saveOptState(file,
    { revocations: ['zz'], fair: fair.exportState() }), /invalid opt state/);
  void clock;
});
