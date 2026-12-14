import test from 'node:test';
import { skipWithoutMlDsa } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createSocialIdentityRegistration, createSocialIdentityRegistrationDual,
  SocialIdentityDirectory,
} from '../src/social-identity-directory.js';
import { createSocialIdentityRegistrationCompactDual }
  from '../src/social-identity-compact-dual.js';
import { DualRegistrationVerifier } from '../src/dual-verify-cache.js';
import { generateSocialIdentityKeys } from '../src/social-message-protocol.js';

// Optimization cycle 6: dual verify cache/rate/revocation in the directory.
function keys() {
  const base = generateSocialIdentityKeys();
  const ml = generateKeyPairSync('ml-dsa-65');
  return { ...base,
    mlDsaPrivateKeyPem: ml.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    mlDsaPublicKeyPem: ml.publicKey.export({ type: 'spki', format: 'pem' }).toString() };
}
async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'zion-verify-cache-directory-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return join(dir, 'profiles.json');
}
const median = values => [...values].sort((x, y) => x - y)[values.length >> 1];

test('directory verify cache: duplicate re-register >=3x faster than control', skipWithoutMlDsa, async (t) => {
  const k = keys();
  const reg = createSocialIdentityRegistrationDual({ username: 'alice_1', ...k });

  const control = new SocialIdentityDirectory(
    { filePath: await fixture(t), allowDualSignature: true });
  await control.register(reg);
  const controlTimes = [];
  for (let i = 0; i < 11; i++) {
    const start = performance.now();
    await control.register(reg);
    controlTimes.push(performance.now() - start);
  }

  const verifier = new DualRegistrationVerifier();
  const cached = new SocialIdentityDirectory(
    { filePath: await fixture(t), allowDualSignature: true, dualVerifier: verifier });
  await cached.register(reg, { peerId: 'peer-a' });
  const cachedTimes = [];
  for (let i = 0; i < 11; i++) {
    const start = performance.now();
    const again = await cached.register(reg, { peerId: 'peer-a' });
    cachedTimes.push(performance.now() - start);
    assert.equal(again.created, false);
  }
  const controlMedian = median(controlTimes);
  const cachedMedian = median(cachedTimes);
  console.log(`directory verify cache: control=${controlMedian.toFixed(2)}ms cached=${cachedMedian.toFixed(2)}ms speedup=${(controlMedian / cachedMedian).toFixed(1)}x hits=${verifier.stats.hits}`);
  assert.ok(verifier.stats.hits >= 11);
  assert.ok(cachedMedian * 3 <= controlMedian,
    `speedup ${(controlMedian / cachedMedian).toFixed(2)}x < 3x`);
});

test('directory verify cache: revocation blocks v2+v3, rate limits flood, tamper/stale rejected', skipWithoutMlDsa, async (t) => {
  const k = keys();
  const verifier = new DualRegistrationVerifier({ burst: 3, refillPerSecond: 0 });
  const directory = new SocialIdentityDirectory({ filePath: await fixture(t),
    allowDualSignature: true, allowCompactDual: true, dualVerifier: verifier });
  const reg = createSocialIdentityRegistrationDual({ username: 'bob_2', ...k });
  await directory.register(reg, { peerId: 'honest' });
  await directory.register(reg, { peerId: 'honest' }); // cache hit

  // Tamper never served from cache (hash differs -> full verify -> reject).
  const tampered = { ...reg, username: 'mallory' };
  await assert.rejects(directory.register(tampered, { peerId: 'honest' }),
    /invalid or expired/);
  // Stale rejected with warm cache (freshness is outside the cache).
  const stale = createSocialIdentityRegistrationDual(
    { username: 'bob_2', ...k, createdAt: Date.now() - 11 * 60 * 1000 });
  await assert.rejects(directory.register(stale, { peerId: 'honest' }),
    /invalid or expired/);

  // Flood from one peer: burst=3 forged-but-well-shaped, rest rate-limited
  // without reaching verify (misses stop rising); honest peer unaffected.
  const missesBefore = verifier.stats.misses;
  let rejected = 0;
  for (let i = 0; i < 10; i++) {
    const forged = createSocialIdentityRegistrationDual(
      { username: `flood_${i}`, ...keys() });
    const badProof = { ...forged, proof: reg.proof };
    try { await directory.register(badProof, { peerId: 'flooder' }); }
    catch { rejected++; }
  }
  assert.equal(rejected, 10);
  assert.ok(verifier.stats.rateLimited >= 7, `rateLimited=${verifier.stats.rateLimited}`);
  assert.ok(verifier.stats.misses - missesBefore <= 3, 'flood reached verify');
  const carol = keys();
  assert.equal((await directory.register(
    createSocialIdentityRegistrationDual({ username: 'carol_3', ...carol }),
    { peerId: 'honest' })).created, true);

  // Revocation: v2 and v3 with the revoked key both rejected.
  directory.revokeMlDsaKeyId(reg.mlDsaKeyId);
  await assert.rejects(directory.register(reg, { peerId: 'honest' }),
    /invalid or expired/);
  const frame = createSocialIdentityRegistrationCompactDual({ username: 'bob_2', ...k });
  await assert.rejects(directory.registerCompactDual(frame,
    { mlDsaPublicKeyPem: k.mlDsaPublicKeyPem }), /invalid or expired/);

  // Control: directory without verifier has no revocation entry point,
  // and v1 registration is untouched by the verifier.
  const plain = new SocialIdentityDirectory({ filePath: await fixture(t) });
  assert.throws(() => plain.revokeMlDsaKeyId(reg.mlDsaKeyId), /not enabled/);
  const dave = keys();
  const v1 = createSocialIdentityRegistration({ username: 'dave_4',
    signingPrivateKeyPem: dave.signingPrivateKeyPem,
    signingPublicKeyPem: dave.signingPublicKeyPem,
    encryptionPublicKeyPem: dave.encryptionPublicKeyPem });
  assert.equal((await directory.register(v1)).created, true);
});
