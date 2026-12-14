import test from 'node:test';
import { skipWithoutPq } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SocialIdentityDirectory, createSocialIdentityRegistration,
  createSocialIdentityRegistrationDual } from '../src/social-identity-directory.js';
import { SocialMessageInbox } from '../src/social-message-inbox.js';
import { SocialMessageNode } from '../src/social-message-node.js';
import { encryptSocialMessage, generateDualSocialIdentityKeys,
  generateHybridSocialIdentityKeys, generateSocialIdentityKeys }
  from '../src/social-message-protocol.js';

const token = 'test-token-that-is-at-least-thirty-two-bytes-long';
const flip = (env, field) => {
  const b = Buffer.from(env[field], 'base64'); b[0] ^= 1;
  return { ...env, [field]: b.toString('base64') };
};

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'zion-dir-dual-'));
  t.after(async () => { await rm(dir, { recursive: true, force: true }); });
  const alice = generateDualSocialIdentityKeys();       // v2 sender
  const bob = generateHybridSocialIdentityKeys();       // recipient (ML-KEM)
  const bobDual = generateDualSocialIdentityKeys();
  const carol = generateSocialIdentityKeys();           // v1 sender
  const directory = new SocialIdentityDirectory({
    filePath: join(dir, 'directory.json'), allowDualSignature: true });
  const aliceReg = createSocialIdentityRegistrationDual({ username: 'alice',
    signingPrivateKeyPem: alice.signingPrivateKeyPem,
    signingPublicKeyPem: alice.signingPublicKeyPem,
    encryptionPublicKeyPem: alice.encryptionPublicKeyPem,
    mlDsaPrivateKeyPem: alice.mlDsaPrivateKeyPem,
    mlDsaPublicKeyPem: alice.mlDsaPublicKeyPem });
  // Bob: hybrid encryption keys + dual signing record (same Ed key).
  const bobKeys = { ...bob, mlDsaPublicKeyPem: bobDual.mlDsaPublicKeyPem,
    mlDsaPrivateKeyPem: bobDual.mlDsaPrivateKeyPem, mlDsaKeyId: bobDual.mlDsaKeyId };
  const bobReg = createSocialIdentityRegistrationDual({ username: 'bob',
    signingPrivateKeyPem: bob.signingPrivateKeyPem,
    signingPublicKeyPem: bob.signingPublicKeyPem,
    encryptionPublicKeyPem: bob.encryptionPublicKeyPem,
    mlDsaPrivateKeyPem: bobDual.mlDsaPrivateKeyPem,
    mlDsaPublicKeyPem: bobDual.mlDsaPublicKeyPem });
  const carolReg = createSocialIdentityRegistration({ username: 'carol',
    signingPrivateKeyPem: carol.signingPrivateKeyPem,
    signingPublicKeyPem: carol.signingPublicKeyPem,
    encryptionPublicKeyPem: carol.encryptionPublicKeyPem });
  await directory.register(aliceReg);
  await directory.register(bobReg);
  await directory.register(carolReg);
  const env = ({ sender, senderId, dual = false, hybrid = false, mlDsa = null }) =>
    encryptSocialMessage({ senderId, recipientId: bobReg.identityId,
      plaintext: 'policy probe',
      senderSigningPrivateKeyPem: sender.signingPrivateKeyPem,
      senderSigningPublicKeyPem: sender.signingPublicKeyPem,
      recipientEncryptionPublicKeyPem: bob.encryptionPublicKeyPem,
      ...(hybrid ? { recipientMlKemPublicKeyPem: bob.mlKemPublicKeyPem } : {}),
      ...(dual ? { senderMlDsaPrivateKeyPem: (mlDsa ?? sender).mlDsaPrivateKeyPem,
        senderMlDsaPublicKeyPem: (mlDsa ?? sender).mlDsaPublicKeyPem } : {}) });
  const aliceEnv = (opts = {}) => env({ sender: alice, senderId: aliceReg.identityId, ...opts });
  const carolEnv = (opts = {}) => env({ sender: carol, senderId: carolReg.identityId, ...opts });
  async function node(policy, name) {
    const n = new SocialMessageNode({ filePath: join(dir, name), bearerToken: token,
      identityDirectory: directory, dualSignaturePolicy: policy,
      authorizeInboxAccess: async () => true });
    const address = await n.listen();
    t.after(async () => { await n.close(); });
    const post = async envelope => {
      const res = await fetch(`http://127.0.0.1:${address.port}/api/v1/messages`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify(envelope) });
      return res.status;
    };
    return { node: n, post };
  }
  return { dir, alice, bob: bobKeys, carol, directory, aliceReg, bobReg, carolReg,
    aliceEnv, carolEnv, node };
}

test('cycle1: directory policy pins dual per v2 identity, plain per v1', skipWithoutPq, async t => {
  const f = await fixture(t);
  const { node, post } = await f.node('directory', 'inbox-dir.json');
  const other = generateDualSocialIdentityKeys();
  const dual = f.aliceEnv({ dual: true });
  const stripped = { ...dual };
  delete stripped.mlDsaSignature; delete stripped.senderMlDsaPublicKeyPem;
  delete stripped.senderMlDsaKeyId;
  const matrix = [
    ['v2 pinned dual', dual, 202],
    ['v2 downgrade plain', f.aliceEnv(), 400],
    ['v2 dual wrong ML-DSA key', f.aliceEnv({ dual: true, mlDsa: other }), 400],
    ['v2 tampered ML-DSA sig', flip(f.aliceEnv({ dual: true }), 'mlDsaSignature'), 400],
    ['v2 stripped dual fields', stripped, 400],
    ['v1 plain', f.carolEnv(), 202],
    ['v1 dual (not in record)', f.carolEnv({ dual: true, mlDsa: other }), 400],
    ['v2 dual+hybrid', f.aliceEnv({ dual: true, hybrid: true }), 202],
  ];
  for (const [label, envelope, expected] of matrix) {
    assert.equal(await post(envelope), expected, label);
  }
  const listed = await node.inbox.list(f.bobReg.identityId);
  assert.equal(listed.length, 3); // only the accepted three queued
  assert.ok(listed.some(m => m.envelope.version === 2 && m.envelope.mlDsaSignature));
  t.diagnostic(`directory matrix ${matrix.length}/${matrix.length} as specified`);
});

test('cycle1: off mode is the legacy control', skipWithoutPq, async t => {
  const f = await fixture(t);
  const { post } = await f.node('off', 'inbox-off.json');
  assert.equal(await post(f.aliceEnv()), 202);            // v2 downgrade: legacy window
  assert.equal(await post(f.aliceEnv({ dual: true })), 400); // default verifier rejects dual
  assert.equal(await post(f.carolEnv()), 202);
});

test('cycle1: construction guards fail closed', skipWithoutPq, async t => {
  const f = await fixture(t);
  const base = { filePath: join(f.dir, 'x.json'), bearerToken: token };
  assert.throws(() => new SocialMessageNode({ ...base, dualSignaturePolicy: 'strict' }),
    /dualSignaturePolicy/);
  assert.throws(() => new SocialMessageNode({ ...base, dualSignaturePolicy: 'directory' }),
    /identityDirectory/);
  assert.throws(() => new SocialMessageNode({ ...base, identityDirectory: f.directory,
    dualSignaturePolicy: 'directory', verifyEnvelope: () => true }), /forbids custom/);
  assert.throws(() => new SocialMessageNode({ ...base, identityDirectory: f.directory,
    dualSignaturePolicy: 'directory', verifyAcknowledgement: () => true }), /forbids custom/);
  const forbidInbox = new SocialMessageInbox({
    filePath: join(f.dir, 'forbid.json'), dualEnvelopePolicy: 'forbid' });
  assert.throws(() => new SocialMessageNode({ inbox: forbidInbox, bearerToken: token,
    identityDirectory: f.directory, dualSignaturePolicy: 'directory' }), /conflicts/);
});

test('cycle1: inbox dualEnvelopePolicy require/forbid/any + load enforcement', skipWithoutPq, async t => {
  const f = await fixture(t);
  const dual = f.aliceEnv({ dual: true });
  const plain = f.aliceEnv();
  const partial = { ...plain, senderMlDsaKeyId: f.alice.mlDsaKeyId };
  const malformed = { ...dual, mlDsaSignature: Buffer.alloc(10).toString('base64') };
  const badKeyId = { ...dual, senderMlDsaKeyId: 'zz' };
  const mk = (name, dualEnvelopePolicy) => new SocialMessageInbox({
    filePath: join(f.dir, name), dualEnvelopePolicy });
  const req = mk('req.json', 'require');
  assert.equal((await req.enqueue(dual)).accepted, true);
  for (const env of [plain, partial, malformed, badKeyId]) {
    await assert.rejects(() => req.enqueue(env), /dual|mldsa/i);
  }
  const forb = mk('forb.json', 'forbid');
  assert.equal((await forb.enqueue(plain)).accepted, true);
  await assert.rejects(() => forb.enqueue(dual), /forbidden/);
  await assert.rejects(() => forb.enqueue(partial), /forbidden/);
  const any = mk('any.json', 'any');
  assert.equal((await any.enqueue(dual)).accepted, true);
  assert.equal((await any.enqueue(plain)).accepted, true);
  assert.equal((await any.enqueue(f.aliceEnv({ dual: true, hybrid: true }))).accepted, true);
  await assert.rejects(() => any.enqueue({ ...plain, version: 3 }), /version/);
  assert.throws(() => mk('bad.json', 'sometimes'), /dualEnvelopePolicy/);
  // Load enforcement: plain record planted in a require store fails closed.
  const planted = join(f.dir, 'planted.json');
  await writeFile(planted, JSON.stringify({ schema: 1, records: [
    { queueId: 'a'.repeat(32), queuedAt: Date.now(), envelope: plain }] }));
  await assert.rejects(() => mk('planted.json', 'require').init(), /dual/);
  // Default inbox (no policy) unchanged: plain + dual both opaque-accepted.
  const dflt = new SocialMessageInbox({ filePath: join(f.dir, 'dflt.json') });
  assert.equal(dflt.dualEnvelopePolicy, 'any');
  assert.equal((await dflt.enqueue(plain)).accepted, true);
});
