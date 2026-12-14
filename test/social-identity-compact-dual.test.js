import test from 'node:test';
import { skipWithoutMlDsa } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import {
  createSocialIdentityRegistrationCompactDual,
  verifySocialIdentityRegistrationCompactDual,
} from '../src/social-identity-compact-dual.js';
import {
  createSocialIdentityRegistration, createSocialIdentityRegistrationDual,
  verifySocialIdentityRegistration, verifySocialIdentityRegistrationDual,
} from '../src/social-identity-directory.js';
import { generateSocialIdentityKeys } from '../src/social-message-protocol.js';

// Optimization cycle 1: compact binary dual v3 (docs/OPTIMIZATION_CYCLES_2026-12-14.md).
function keys() {
  const base = generateSocialIdentityKeys();
  const ml = generateKeyPairSync('ml-dsa-65');
  return { ...base,
    mlDsaPrivateKeyPem: ml.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    mlDsaPublicKeyPem: ml.publicKey.export({ type: 'spki', format: 'pem' }).toString() };
}

test('compact dual v3: <=3600B, >=54% smaller than v2 JSON, roundtrip 25/25', skipWithoutMlDsa, () => {
  const k = keys();
  const v2 = createSocialIdentityRegistrationDual({ username: 'alice_1', ...k });
  const v2Bytes = Buffer.byteLength(JSON.stringify(v2));
  let frame;
  for (let i = 0; i < 25; i++) {
    frame = createSocialIdentityRegistrationCompactDual({ username: 'alice_1', ...k });
    const profile = verifySocialIdentityRegistrationCompactDual(frame,
      { resolveMlDsaPublicKeyPem: id => id === v2.mlDsaKeyId ? k.mlDsaPublicKeyPem : null });
    assert.ok(profile, `roundtrip ${i}`);
    assert.equal(profile.username, 'alice_1');
    assert.equal(profile.identityId, v2.identityId);
    assert.equal(profile.mlDsaKeyId, v2.mlDsaKeyId);
    assert.equal(profile.signingPublicKeyPem, k.signingPublicKeyPem);
    assert.equal(profile.encryptionPublicKeyPem, k.encryptionPublicKeyPem);
  }
  console.log(`compact dual v3: v2=${v2Bytes}B v3=${frame.length}B reduction=${(100 * (1 - frame.length / v2Bytes)).toFixed(1)}%`);
  assert.ok(frame.length <= 3600, `${frame.length} > 3600`);
  assert.ok(frame.length <= v2Bytes * 0.46, 'reduction < 54%');
});

test('compact dual v3: tamper, key swap, truncation, downgrade all rejected', skipWithoutMlDsa, () => {
  const k = keys(); const other = keys();
  const frame = createSocialIdentityRegistrationCompactDual({ username: 'bob_2', ...k });
  const resolve = () => k.mlDsaPublicKeyPem;
  assert.ok(verifySocialIdentityRegistrationCompactDual(frame, { resolveMlDsaPublicKeyPem: resolve }));
  // Tamper one byte in username, keyId, ed sig and ml-dsa sig regions.
  for (const at of [6, frame.length - 3309 - 64 - 1, frame.length - 3309 - 1, frame.length - 1]) {
    const bad = Buffer.from(frame); bad[at] ^= 1;
    assert.equal(verifySocialIdentityRegistrationCompactDual(bad,
      { resolveMlDsaPublicKeyPem: resolve }), null, `tamper@${at}`);
  }
  // Resolved key substitution (different ML-DSA key for same keyId).
  assert.equal(verifySocialIdentityRegistrationCompactDual(frame,
    { resolveMlDsaPublicKeyPem: () => other.mlDsaPublicKeyPem }), null);
  // Resolver missing / unknown id.
  assert.equal(verifySocialIdentityRegistrationCompactDual(frame, {}), null);
  assert.equal(verifySocialIdentityRegistrationCompactDual(frame,
    { resolveMlDsaPublicKeyPem: () => null }), null);
  // Truncated / trailing / stale.
  assert.equal(verifySocialIdentityRegistrationCompactDual(frame.subarray(0, -1),
    { resolveMlDsaPublicKeyPem: resolve }), null);
  assert.equal(verifySocialIdentityRegistrationCompactDual(Buffer.concat([frame, Buffer.from([0])]),
    { resolveMlDsaPublicKeyPem: resolve }), null);
  const stale = createSocialIdentityRegistrationCompactDual(
    { username: 'bob_2', ...k, createdAt: Date.now() - 11 * 60 * 1000 });
  assert.equal(verifySocialIdentityRegistrationCompactDual(stale,
    { resolveMlDsaPublicKeyPem: resolve }), null);
  // v1/v2 JSON records are not v3 frames, and vice versa.
  const v1 = createSocialIdentityRegistration({ username: 'bob_2',
    signingPrivateKeyPem: k.signingPrivateKeyPem,
    signingPublicKeyPem: k.signingPublicKeyPem,
    encryptionPublicKeyPem: k.encryptionPublicKeyPem });
  const v2 = createSocialIdentityRegistrationDual({ username: 'bob_2', ...k });
  assert.equal(verifySocialIdentityRegistrationCompactDual(Buffer.from(JSON.stringify(v2)),
    { resolveMlDsaPublicKeyPem: resolve }), null);
  assert.equal(verifySocialIdentityRegistrationDual(frame), false);
  // Control: defaults unchanged.
  assert.equal(verifySocialIdentityRegistration(v1), true);
  assert.equal(verifySocialIdentityRegistrationDual(v2), true);
});
