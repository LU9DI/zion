import test from 'node:test';
import { skipWithoutMlDsa } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createSocialIdentityRegistration, createSocialIdentityRegistrationDual,
  SocialIdentityDirectory,
} from '../src/social-identity-directory.js';
import { createSocialIdentityRegistrationCompactDual }
  from '../src/social-identity-compact-dual.js';
import { generateSocialIdentityKeys } from '../src/social-message-protocol.js';

// Optimization cycle 4: compact v3 integrated into the directory (opt-in).
function keys() {
  const base = generateSocialIdentityKeys();
  const ml = generateKeyPairSync('ml-dsa-65');
  return { ...base,
    mlDsaPrivateKeyPem: ml.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    mlDsaPublicKeyPem: ml.publicKey.export({ type: 'spki', format: 'pem' }).toString() };
}
async function fixture(t, options = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'zion-compact-directory-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return join(dir, 'profiles.json');
}
const v1 = (username, k) => createSocialIdentityRegistration({ username,
  signingPrivateKeyPem: k.signingPrivateKeyPem,
  signingPublicKeyPem: k.signingPublicKeyPem,
  encryptionPublicKeyPem: k.encryptionPublicKeyPem });

test('compact directory: register/persist/reload/re-export, wire vs v2', skipWithoutMlDsa, async (t) => {
  const filePath = await fixture(t);
  const k = keys();
  const frame = createSocialIdentityRegistrationCompactDual({ username: 'alice_1', ...k });
  const v2Bytes = Buffer.byteLength(JSON.stringify(
    createSocialIdentityRegistrationDual({ username: 'alice_1', ...k })));
  console.log(`compact directory: v2=${v2Bytes}B v3frame=${frame.length}B reduction=${(100 * (1 - frame.length / v2Bytes)).toFixed(1)}%`);
  assert.ok(frame.length <= 3600 && frame.length <= v2Bytes * 0.46);

  const directory = new SocialIdentityDirectory({ filePath, allowCompactDual: true });
  const created = await directory.registerCompactDual(frame,
    { mlDsaPublicKeyPem: k.mlDsaPublicKeyPem });
  assert.equal(created.created, true);
  assert.equal(created.profile.version, 3);
  assert.equal(created.profile.mlDsaPublicKeyPem, k.mlDsaPublicKeyPem);
  assert.equal(created.profile.compactFrame, undefined, 'frame not in public profile');
  assert.ok((await directory.getCompactDualFrame(created.profile.identityId)).equals(frame));
  assert.equal(await directory.getCompactDualFrame('zion:' + '0'.repeat(64)), null);
  // Idempotent re-register.
  assert.equal((await directory.registerCompactDual(frame,
    { mlDsaPublicKeyPem: k.mlDsaPublicKeyPem })).created, false);

  const restarted = new SocialIdentityDirectory({ filePath, allowCompactDual: true });
  assert.equal((await restarted.getByUsername('alice_1')).version, 3);
  assert.ok((await restarted.getCompactDualFrame(created.profile.identityId)).equals(frame),
    're-export byte-identical after reload');

  // Default directory refuses the v3 file and the v3 entry point.
  await assert.rejects(new SocialIdentityDirectory({ filePath }).init(), /Unable to load/);
  const plain = new SocialIdentityDirectory({ filePath: await fixture(t) });
  await assert.rejects(plain.registerCompactDual(frame,
    { mlDsaPublicKeyPem: k.mlDsaPublicKeyPem }), /not enabled/);
});

test('compact directory: tamper/stale/key-swap/downgrade/conflict rejected', skipWithoutMlDsa, async (t) => {
  const filePath = await fixture(t);
  const k = keys(); const other = keys();
  const directory = new SocialIdentityDirectory(
    { filePath, allowCompactDual: true, allowDualSignature: true });
  const frame = createSocialIdentityRegistrationCompactDual({ username: 'bob_2', ...k });
  const bad = Buffer.from(frame); bad[bad.length - 1] ^= 1;
  await assert.rejects(directory.registerCompactDual(bad,
    { mlDsaPublicKeyPem: k.mlDsaPublicKeyPem }), /invalid or expired/);
  await assert.rejects(directory.registerCompactDual(frame,
    { mlDsaPublicKeyPem: other.mlDsaPublicKeyPem }), /invalid or expired/);
  const stale = createSocialIdentityRegistrationCompactDual(
    { username: 'bob_2', ...k, createdAt: Date.now() - 11 * 60 * 1000 });
  await assert.rejects(directory.registerCompactDual(stale,
    { mlDsaPublicKeyPem: k.mlDsaPublicKeyPem }), /invalid or expired/);
  assert.equal((await directory.stats()).profiles, 0, 'nothing stored on rejection');

  await directory.registerCompactDual(frame, { mlDsaPublicKeyPem: k.mlDsaPublicKeyPem });
  // v1 downgrade after v3.
  await assert.rejects(directory.register(v1('bob_2', k)),
    error => error.code === 'DUAL_SIGNATURE_DOWNGRADE');
  // Same identity, different ML-DSA key (v3 and v2 forms).
  const swapped = createSocialIdentityRegistrationCompactDual(
    { username: 'bob_2', ...k, mlDsaPrivateKeyPem: other.mlDsaPrivateKeyPem,
      mlDsaPublicKeyPem: other.mlDsaPublicKeyPem });
  await assert.rejects(directory.registerCompactDual(swapped,
    { mlDsaPublicKeyPem: other.mlDsaPublicKeyPem }), /different profile data/);
  // Username taken by another identity.
  const thief = keys();
  await assert.rejects(directory.registerCompactDual(
    createSocialIdentityRegistrationCompactDual({ username: 'bob_2', ...thief }),
    { mlDsaPublicKeyPem: thief.mlDsaPublicKeyPem }),
    error => error.code === 'USERNAME_TAKEN');

  // Stored frame/key tamper: reload fails closed.
  const stored = JSON.parse(await readFile(filePath, 'utf8'));
  for (const mutate of [
    p => { p.compactFrame = (p.compactFrame[20] === 'A' ? 'B' : 'A') + p.compactFrame.slice(1); },
    p => { p.mlDsaPublicKeyPem = other.mlDsaPublicKeyPem; },
    p => { p.username = 'mallory'; },
  ]) {
    const copy = structuredClone(stored); mutate(copy.profiles[0]);
    const path2 = await fixture(t);
    await writeFile(path2, JSON.stringify(copy));
    await assert.rejects(
      new SocialIdentityDirectory({ filePath: path2, allowCompactDual: true }).init(),
      /Unable to load/);
  }
});

test('compact directory: v1 -> v3 upgrade, v2 same-key does not replace v3', skipWithoutMlDsa, async (t) => {
  const filePath = await fixture(t);
  const k = keys();
  const directory = new SocialIdentityDirectory(
    { filePath, allowCompactDual: true, allowDualSignature: true });
  assert.equal((await directory.register(v1('carol_3', k))).created, true);
  const frame = createSocialIdentityRegistrationCompactDual({ username: 'carol_3', ...k });
  const upgraded = await directory.registerCompactDual(frame,
    { mlDsaPublicKeyPem: k.mlDsaPublicKeyPem });
  assert.equal(upgraded.upgraded, true);
  assert.equal(upgraded.profile.version, 3);
  const v2 = createSocialIdentityRegistrationDual({ username: 'carol_3', ...k });
  const again = await directory.register(v2);
  assert.equal(again.created, false);
  assert.equal(again.profile.version, 3, 'stored v3 kept');
  assert.ok((await directory.getCompactDualFrame(again.profile.identityId)).equals(frame));
});
