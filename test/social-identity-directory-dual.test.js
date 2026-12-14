import test from 'node:test';
import { skipWithoutMlDsa } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createSocialIdentityRegistration, createSocialIdentityRegistrationDual,
  SocialIdentityDirectory, verifySocialIdentityRegistration,
  verifySocialIdentityRegistrationDual,
} from '../src/social-identity-directory.js';
import { generateSocialIdentityKeys } from '../src/social-message-protocol.js';

// Cycle 3 (docs/SAFETY_HARDENING_CYCLES.md): dual-signature directory opt-in.
function dualKeys() {
  const keys = generateSocialIdentityKeys();
  const ml = generateKeyPairSync('ml-dsa-65');
  return { ...keys,
    mlDsaPrivateKeyPem: ml.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    mlDsaPublicKeyPem: ml.publicKey.export({ type: 'spki', format: 'pem' }).toString() };
}
const dualReg = (username, keys, createdAt = Date.now()) =>
  createSocialIdentityRegistrationDual({ username, ...keys, createdAt });
const v1Reg = (username, keys, createdAt = Date.now()) =>
  createSocialIdentityRegistration({ username,
    signingPrivateKeyPem: keys.signingPrivateKeyPem,
    signingPublicKeyPem: keys.signingPublicKeyPem,
    encryptionPublicKeyPem: keys.encryptionPublicKeyPem, createdAt });
async function fixture(t, options = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'zion-dual-directory-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const filePath = join(dir, 'profiles.json');
  const directory = new SocialIdentityDirectory({ filePath, ...options });
  await directory.init();
  return { dir, filePath, directory };
}
const flipB64 = value => (value[10] === 'A' ? 'B' : 'A') === value[10]
  ? value : value.slice(0, 10) + (value[10] === 'A' ? 'B' : 'A') + value.slice(11);

test('dual directory: roundtrip 25/25, persist/reload, overhead reported', skipWithoutMlDsa, async (t) => {
  const { filePath, directory } = await fixture(t, { allowDualSignature: true });
  const regs = [];
  for (let i = 0; i < 25; i++) {
    const reg = dualReg(`user_${i}`, dualKeys());
    regs.push(reg);
    assert.equal(verifySocialIdentityRegistrationDual(reg), true);
    assert.equal((await directory.register(reg)).created, true);
  }
  const restarted = new SocialIdentityDirectory({ filePath, allowDualSignature: true });
  for (const reg of regs) {
    const byId = await restarted.getById(reg.identityId);
    assert.equal(byId.username, reg.username);
    assert.equal(byId.version, 2);
    assert.equal(byId.mlDsaKeyId, reg.mlDsaKeyId);
    assert.equal((await restarted.getByUsername(reg.username)).identityId, reg.identityId);
  }
  assert.equal((await restarted.stats()).profiles, 25);
  const keys = dualKeys();
  const v1Bytes = Buffer.byteLength(JSON.stringify(v1Reg('size_user', keys)));
  const v2Bytes = Buffer.byteLength(JSON.stringify(dualReg('size_user', keys)));
  const start = performance.now();
  for (let i = 0; i < 20; i++) verifySocialIdentityRegistrationDual(regs[0]);
  const verifyMs = (performance.now() - start) / 20;
  t.diagnostic(`dual record v1=${v1Bytes}B v2=${v2Bytes}B (+${v2Bytes - v1Bytes}B) dualVerify=${verifyMs.toFixed(2)}ms`);
});

test('dual directory: forgery/downgrade matrix 100% rejected, no state change', skipWithoutMlDsa, async (t) => {
  const { directory } = await fixture(t, { allowDualSignature: true });
  const keys = dualKeys(); const other = dualKeys();
  const reg = dualReg('alice_dual', keys);
  const { mlDsaPublicKeyPem, mlDsaKeyId, mlDsaProof, ...stripped } = reg;
  const cases = {
    'tampered-ed-proof': { ...reg, proof: flipB64(reg.proof) },
    'tampered-mldsa-proof': { ...reg, mlDsaProof: flipB64(reg.mlDsaProof) },
    'swapped-mldsa-key': { ...reg, mlDsaPublicKeyPem: other.mlDsaPublicKeyPem },
    'retargeted-username': { ...reg, username: 'mallory_1' },
    'retargeted-encryption-key': { ...reg, encryptionPublicKeyPem: other.encryptionPublicKeyPem },
    'stripped-mldsa-fields': { ...stripped, version: 2 },
    'v2-as-v1': reg,
    'expired-dual': dualReg('alice_dual', keys, Date.now() - 11 * 60 * 1000),
  };
  for (const [name, candidate] of Object.entries(cases)) {
    if (name !== 'v2-as-v1') {
      assert.equal(verifySocialIdentityRegistrationDual(candidate), false, name);
      await assert.rejects(directory.register(candidate), TypeError, name);
    }
  }
  // Version pin both ways.
  assert.equal(verifySocialIdentityRegistration(reg), false, 'v1 verifier rejects v2');
  assert.equal(verifySocialIdentityRegistrationDual(v1Reg('alice_dual', keys)), false,
    'dual verifier rejects v1');
  assert.equal((await directory.stats()).profiles, 0, 'no state change');
  // Genuine registration still works after the matrix.
  assert.equal((await directory.register(reg)).created, true);
  // v2 -> v1 downgrade re-register rejected.
  await assert.rejects(directory.register(v1Reg('alice_dual', keys)),
    error => error.code === 'DUAL_SIGNATURE_DOWNGRADE');
  assert.equal((await directory.getByUsername('alice_dual')).version, 2);
});

test('dual directory: policy gates (default rejects v2, require rejects v1, upgrade path)', skipWithoutMlDsa, async (t) => {
  const keys = dualKeys();
  const reg = dualReg('policy_user', keys);
  const v1 = v1Reg('policy_user', keys);
  // Default directory: v2 rejected, v1 fine (control).
  const def = await fixture(t);
  await assert.rejects(def.directory.register(reg), /dual-signature registration not enabled/);
  assert.equal((await def.directory.register(v1)).created, true);
  // Default directory refuses to load a file containing v2 (fail-closed).
  const dualDir = await fixture(t, { allowDualSignature: true });
  await dualDir.directory.register(reg);
  await assert.rejects(new SocialIdentityDirectory({ filePath: dualDir.filePath }).init(),
    /invalid stored identity profile/);
  // Require-dual: v1 rejected at register and at load.
  const req = await fixture(t, { requireDualSignature: true });
  await assert.rejects(req.directory.register(v1), /dual-signature registration required/);
  assert.equal((await req.directory.register(reg)).created, true);
  await assert.rejects(
    new SocialIdentityDirectory({ filePath: def.filePath, requireDualSignature: true }).init(),
    /invalid stored identity profile/);
  // Upgrade v1 -> v2 with same identity/keys when dual allowed.
  const up = await fixture(t, { allowDualSignature: true });
  await up.directory.register(v1);
  const upgraded = await up.directory.register(reg);
  assert.equal(upgraded.upgraded, true);
  assert.equal(upgraded.profile.version, 2);
  const restarted = new SocialIdentityDirectory(
    { filePath: up.filePath, allowDualSignature: true });
  assert.equal((await restarted.getByUsername('policy_user')).mlDsaKeyId, reg.mlDsaKeyId);
  // Conflicting config rejected.
  assert.throws(() => new SocialIdentityDirectory({ filePath: up.filePath,
    allowDualSignature: false, requireDualSignature: true }), TypeError);
});
