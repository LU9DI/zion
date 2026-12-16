import test from 'node:test';
import { skipWithoutMlDsa } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createSocialIdentityRegistration, createSocialIdentityRegistrationDual,
  SocialIdentityDirectory,
} from '../src/social-identity-directory.js';
import { DualRegistrationVerifier } from '../src/dual-verify-cache.js';
import { generateSocialIdentityKeys } from '../src/social-message-protocol.js';

// Optimization cycle 12: revoked-profile delete policy (opt-in).
function keys() {
  const base = generateSocialIdentityKeys();
  const ml = generateKeyPairSync('ml-dsa-65');
  return { ...base,
    mlDsaPrivateKeyPem: ml.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    mlDsaPublicKeyPem: ml.publicKey.export({ type: 'spki', format: 'pem' }).toString() };
}
async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'zion-revoked-delete-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return join(dir, 'profiles.json');
}

test('directory revoked delete: keep control, delete purge, restart purge',
  skipWithoutMlDsa, async (t) => {
    assert.throws(() => new SocialIdentityDirectory(
      { filePath: '/tmp/x.json', revokedProfilePolicy: 'shred' }),
      /invalid revokedProfilePolicy/);

    // Control (default keep): revoked profile stays served.
    const keepFile = await fixture(t);
    const keepVerifier = new DualRegistrationVerifier();
    const keep = new SocialIdentityDirectory({ filePath: keepFile,
      allowDualSignature: true, dualVerifier: keepVerifier });
    const k1 = keys();
    const reg1 = createSocialIdentityRegistrationDual(
      { username: 'alice_1', ...k1 });
    await keep.register(reg1);
    const kept = await keep.revokeMlDsaKeyId(reg1.mlDsaKeyId);
    assert.equal(kept.deletedProfiles, 0);
    assert.equal((await keep.getById(reg1.identityId)).username, 'alice_1');
    await assert.rejects(keep.register(reg1), /invalid or expired/);

    // Delete policy: purge from memory + disk, username freed,
    // revoked key still cannot re-register, v1 untouched.
    const file = await fixture(t);
    const verifier = new DualRegistrationVerifier();
    const directory = new SocialIdentityDirectory({ filePath: file,
      allowDualSignature: true, dualVerifier: verifier,
      revokedProfilePolicy: 'delete' });
    const k2 = keys();
    const reg2 = createSocialIdentityRegistrationDual(
      { username: 'bob_2', ...k2 });
    await directory.register(reg2);
    const dave = generateSocialIdentityKeys();
    const v1 = createSocialIdentityRegistration({ username: 'dave_4',
      signingPrivateKeyPem: dave.signingPrivateKeyPem,
      signingPublicKeyPem: dave.signingPublicKeyPem,
      encryptionPublicKeyPem: dave.encryptionPublicKeyPem });
    await directory.register(v1);
    assert.equal((await directory.stats()).profiles, 2);

    const purged = await directory.revokeMlDsaKeyId(reg2.mlDsaKeyId);
    assert.equal(purged.deletedProfiles, 1);
    assert.equal(await directory.getById(reg2.identityId), null);
    assert.equal(await directory.getByUsername('bob_2'), null);
    assert.deepEqual((await directory.list()).map(p => p.username),
      ['dave_4']);
    assert.ok(!(await readFile(file, 'utf8')).includes('bob_2'));
    await assert.rejects(directory.register(reg2), /invalid or expired/);
    // Username reusable by a fresh identity.
    const k3 = keys();
    const reg3 = createSocialIdentityRegistrationDual(
      { username: 'bob_2', ...k3 });
    assert.equal((await directory.register(reg3)).created, true);
    // Idempotent second revoke deletes nothing more.
    assert.equal((await directory.revokeMlDsaKeyId(reg2.mlDsaKeyId))
      .deletedProfiles, 0);

    // Restart purge: profile stored under keep, then a new directory
    // with delete policy + verifier carrying the restored revocation
    // purges on init before serving.
    const verifier2 = new DualRegistrationVerifier();
    verifier2.restoreRevocations(keepVerifier.exportRevocations());
    const reopened = new SocialIdentityDirectory({ filePath: keepFile,
      allowDualSignature: true, dualVerifier: verifier2,
      revokedProfilePolicy: 'delete' });
    assert.equal(await reopened.getById(reg1.identityId), null);
    assert.equal((await reopened.stats()).profiles, 0);
    assert.ok(!(await readFile(keepFile, 'utf8')).includes('alice_1'));
    // And keep + restored revocation still serves (control).
    const verifier3 = new DualRegistrationVerifier();
    verifier3.restoreRevocations(keepVerifier.exportRevocations());
    const keepAgain = new SocialIdentityDirectory({ filePath: file,
      allowDualSignature: true, dualVerifier: verifier3 });
    assert.equal((await keepAgain.getByUsername('bob_2')).identityId,
      reg3.identityId);
    console.log('revoked delete: keep=served delete=1 purged ' +
      'restartPurge=1 usernameReused=1 v1Untouched=1');
  });
