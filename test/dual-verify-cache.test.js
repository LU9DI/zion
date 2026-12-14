import test from 'node:test';
import { skipWithoutMlDsa } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { DualRegistrationVerifier } from '../src/dual-verify-cache.js';
import {
  createSocialIdentityRegistrationDual, dualRegistrationShapeOk,
  verifySocialIdentityRegistrationDual,
} from '../src/social-identity-directory.js';
import { generateSocialIdentityKeys } from '../src/social-message-protocol.js';

// Optimization cycle 2: shape pre-check + verify cache + rate.
function reg(username = 'carol_3') {
  const ml = generateKeyPairSync('ml-dsa-65');
  const keys = { ...generateSocialIdentityKeys(),
    mlDsaPrivateKeyPem: ml.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    mlDsaPublicKeyPem: ml.publicKey.export({ type: 'spki', format: 'pem' }).toString() };
  return createSocialIdentityRegistrationDual({ username, ...keys });
}
const median = xs => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];

test('pre-check: bad shape rejected cheap, semantics unchanged', skipWithoutMlDsa, () => {
  const good = reg();
  assert.equal(dualRegistrationShapeOk(good, { now: Date.now() }), true);
  assert.equal(verifySocialIdentityRegistrationDual(good), true);
  const badShapes = [
    { ...good, mlDsaProof: 'A'.repeat(100_000) },
    { ...good, mlDsaPublicKeyPem: 'x'.repeat(100_000) },
    { ...good, proof: 'AAAA' },
    { ...good, mlDsaKeyId: 'zz' },
    { ...good, extra: 1 },
    { ...good, version: 1 },
    null, 'nope', [],
  ];
  for (const bad of badShapes) {
    assert.equal(dualRegistrationShapeOk(bad, { now: Date.now() }), false);
    assert.equal(verifySocialIdentityRegistrationDual(bad), false);
  }
  // Well-shaped but forged signature: shape passes, crypto rejects.
  const forged = { ...good, mlDsaProof: Buffer.alloc(3309, 7).toString('base64') };
  assert.equal(dualRegistrationShapeOk(forged, { now: Date.now() }), true);
  assert.equal(verifySocialIdentityRegistrationDual(forged), false);
  // Timing: bad-shape rejection vs full valid verify (relative bound
  // is machine-independent; absolute numbers logged for the record).
  const bad = badShapes[0];
  let t = performance.now();
  for (let i = 0; i < 2000; i++) verifySocialIdentityRegistrationDual(bad);
  const badMs = (performance.now() - t) / 2000;
  const validTimes = [];
  for (let i = 0; i < 15; i++) {
    t = performance.now(); verifySocialIdentityRegistrationDual(good);
    validTimes.push(performance.now() - t);
  }
  const validMs = median(validTimes);
  console.log(`precheck: badShape=${badMs.toFixed(4)}ms/rej validVerify=${validMs.toFixed(3)}ms ratio=${(validMs / badMs).toFixed(0)}x`);
  assert.ok(badMs < 0.072, `bad shape ${badMs}ms >= 0.072ms (10% of 0.717 baseline)`);
  assert.ok(badMs * 20 < validMs);
});

test('cache: 2nd verify >=10x faster, tamper/revoke/stale never served', skipWithoutMlDsa, () => {
  const good = reg();
  let clock = Date.now();
  const verifier = new DualRegistrationVerifier({ now: () => clock, ttlMs: 60_000 });
  let t = performance.now();
  assert.equal(verifier.verify(good, { peerId: 'peer-a' }), true);
  const firstMs = performance.now() - t;
  const cachedTimes = [];
  for (let i = 0; i < 50; i++) {
    t = performance.now();
    assert.equal(verifier.verify(good, { peerId: 'peer-a' }), true);
    cachedTimes.push(performance.now() - t);
  }
  const cachedMs = median(cachedTimes);
  console.log(`cache: first=${firstMs.toFixed(3)}ms cachedMedian=${cachedMs.toFixed(4)}ms speedup=${(firstMs / cachedMs).toFixed(0)}x`);
  assert.ok(cachedMs * 10 < firstMs, 'cache speedup < 10x');
  assert.equal(verifier.stats.hits, 50);
  // Tamper: different hash -> miss -> rejected, not cached.
  const tampered = { ...good, username: 'mallory_9' };
  for (let i = 0; i < 5; i++) assert.equal(verifier.verify(tampered, { peerId: 'peer-a' }), false);
  // Stale: freshness re-checked outside cache.
  clock += 11 * 60 * 1000;
  assert.equal(verifier.verify(good, { peerId: 'peer-a' }), false);
  clock -= 11 * 60 * 1000;
  // Revocation purges + denies despite warm cache.
  assert.equal(verifier.verify(good, { peerId: 'peer-a' }), true);
  verifier.revokeMlDsaKeyId(good.mlDsaKeyId);
  for (let i = 0; i < 25; i++) assert.equal(verifier.verify(good, { peerId: 'peer-a' }), false);
  assert.equal(verifier.stats.entries, 0);
});

test('rate: flood of well-shaped forgeries limited before verify', skipWithoutMlDsa, () => {
  const good = reg();
  const verifier = new DualRegistrationVerifier({ burst: 3, refillPerSecond: 0 });
  // Distinct well-shaped forgeries (username varies -> distinct hash).
  let accepted = 0;
  for (let i = 0; i < 30; i++) {
    const forged = { ...good, username: `flood_${i}` };
    if (verifier.verify(forged, { peerId: 'attacker' })) accepted++;
  }
  assert.equal(accepted, 0);
  assert.equal(verifier.stats.misses, 3, 'only burst reached full verify');
  assert.equal(verifier.stats.rateLimited, 27);
  // Another peer is unaffected.
  assert.equal(verifier.verify(good, { peerId: 'honest' }), true);
});
