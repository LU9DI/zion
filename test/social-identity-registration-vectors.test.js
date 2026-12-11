import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createSocialIdentityRegistration, SocialIdentityDirectory, verifySocialIdentityRegistration,
} from '../src/social-identity-directory.js';
import { generateSocialIdentityKeys } from '../src/social-message-protocol.js';

// Strict v1 conformance + public vector for the identity/profile binding:
// docs/SOCIAL_MESSAGING_PROTOCOL.md next steps 1-2 (verify identity/profile
// keys; versioned canonical wire format with cross-implementation vectors),
// docs/WHITEPAPER.md section 12 (limit extensions, keep public vectors) and
// pesquisa/auditorias/AUDIT_CURRENT_ZION.md P2-17 (adversarial signed
// metadata). Seeds in the vector file are public test-only values.
const vector = JSON.parse(readFileSync(new URL('../docs/social-identity-registration-v1-test-vectors.json', import.meta.url), 'utf8'));

function privatePem(prefixHex, seedHex) {
  const der = Buffer.concat([Buffer.from(prefixHex, 'hex'), Buffer.from(seedHex, 'hex')]);
  return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }).export({ type: 'pkcs8', format: 'pem' });
}

test('identity registration v1 vector reproduces byte for byte and verifies', () => {
  const { registration } = vector;
  assert.equal(createHash('sha256').update(vector.canonicalPayload).digest('hex'), vector.canonicalPayloadSha256);
  // Proof verifies over the published canonical bytes directly, without
  // going through this implementation's serialiser.
  assert.equal(verify(null, Buffer.from(vector.canonicalPayload), registration.signingPublicKeyPem,
    Buffer.from(registration.proof, 'base64')), true);
  const der = createPublicKey(registration.signingPublicKeyPem).export({ type: 'spki', format: 'der' });
  assert.equal(registration.identityId, `zion:${createHash('sha256').update(der).digest('hex')}`);
  const reproduced = createSocialIdentityRegistration({
    username: registration.username,
    signingPrivateKeyPem: privatePem('302e020100300506032b657004220420', vector.signingSeedHex),
    signingPublicKeyPem: registration.signingPublicKeyPem,
    encryptionPublicKeyPem: registration.encryptionPublicKeyPem,
    createdAt: registration.createdAt,
  });
  assert.deepEqual({ ...reproduced }, registration);
  assert.equal(verifySocialIdentityRegistration(registration, { now: registration.createdAt }), true);
});

test('verify rejects unknown fields, wrong key types and non-canonical proof', () => {
  const { registration } = vector;
  const now = registration.createdAt;
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  for (const bad of [
    { ...registration, admin: true },
    { ...registration, proof: `${registration.proof.replace(/=+$/, '')} \n` },
    { ...registration, proof: 'A'.repeat(5000) },
    { ...registration, signingPublicKeyPem: `\n`.repeat(7000) + registration.signingPublicKeyPem },
    { ...registration, encryptionPublicKeyPem: rsa.publicKey.export({ type: 'spki', format: 'pem' }) },
    { ...registration, encryptionPublicKeyPem: registration.signingPublicKeyPem },
    { ...registration, signingPublicKeyPem: ec.publicKey.export({ type: 'spki', format: 'pem' }) },
    { ...registration, createdAt: -1 },
  ]) {
    assert.equal(verifySocialIdentityRegistration(bad, { now }), false);
  }
});

test('create refuses key pairs its own verifier would reject', () => {
  const keys = generateSocialIdentityKeys();
  const other = generateSocialIdentityKeys();
  const base = {
    username: 'alice_1', signingPrivateKeyPem: keys.signingPrivateKeyPem,
    signingPublicKeyPem: keys.signingPublicKeyPem, encryptionPublicKeyPem: keys.encryptionPublicKeyPem,
  };
  assert.throws(() => createSocialIdentityRegistration({ ...base, signingPrivateKeyPem: other.signingPrivateKeyPem }), /does not match/);
  assert.throws(() => createSocialIdentityRegistration({ ...base, encryptionPublicKeyPem: keys.signingPublicKeyPem }), /X25519/);
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.throws(() => createSocialIdentityRegistration({
    ...base,
    signingPrivateKeyPem: ec.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    signingPublicKeyPem: ec.publicKey.export({ type: 'spki', format: 'pem' }),
  }), /Ed25519/);
});

test('directory load fails closed on stored records outside strict v1 shape', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'zion-identity-strict-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const path = join(dir, 'profiles.json');
  await writeFile(path, JSON.stringify({ schema: 1, profiles: [{ ...vector.registration, admin: true }] }));
  await assert.rejects(new SocialIdentityDirectory({ filePath: path }).init(), /invalid stored identity profile/);
  await writeFile(path, JSON.stringify({ schema: 1, profiles: [], extra: true }));
  await assert.rejects(new SocialIdentityDirectory({ filePath: path }).init(), /invalid directory schema/);
  // The untouched vector record still loads (age alone does not reject).
  await writeFile(path, JSON.stringify({ schema: 1, profiles: [vector.registration] }));
  const directory = new SocialIdentityDirectory({ filePath: path });
  assert.equal((await directory.getByUsername('alice_1')).identityId, vector.registration.identityId);
});

test('seeded adversarial mutations of the registration never verify', () => {
  const { registration } = vector;
  let state = 0x2f6e2b1;
  const next = () => { state = (state * 1664525 + 1013904223) >>> 0; return state; };
  const fields = Object.keys(registration);
  for (let i = 0; i < 300; i += 1) {
    const mutated = { ...registration };
    const field = fields[next() % fields.length];
    const value = mutated[field];
    if (typeof value === 'string' && value.length > 0) {
      const at = next() % value.length;
      mutated[field] = value.slice(0, at) + (value[at] === 'A' ? 'B' : 'A') + value.slice(at + 1);
    } else if (typeof value === 'number') {
      mutated[field] = value + 1 + (next() % 1000);
    }
    assert.equal(verifySocialIdentityRegistration(mutated, { now: registration.createdAt }), false, `mutation ${i} on ${field}`);
  }
});
