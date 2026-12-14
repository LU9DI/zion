import test from 'node:test';
import { skipWithoutMlDsa } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SocialIdentityDirectory, createSocialIdentityRegistration,
  createSocialIdentityRegistrationDual } from '../src/social-identity-directory.js';
import { SocialMessageNode } from '../src/social-message-node.js';
import { createSocialMessageAcknowledgement, encryptSocialMessage,
  generateDualSocialIdentityKeys, generateSocialIdentityKeys,
  verifySocialMessageAcknowledgement } from '../src/social-message-protocol.js';

const token = 'test-token-that-is-at-least-thirty-two-bytes-long';
const qid = n => n.toString(16).padStart(32, '0');
const flip = (ack, field) => {
  const b = Buffer.from(ack[field], 'base64'); b[0] ^= 1;
  return { ...ack, [field]: b.toString('base64') };
};

test('cycle2: dual ack roundtrip, gating, overhead; default exact fields', skipWithoutMlDsa, t => {
  const bob = generateDualSocialIdentityKeys();
  const base = { recipientId: 'bob', queueIds: [qid(2), qid(1)],
    recipientSigningPrivateKeyPem: bob.signingPrivateKeyPem };
  const dual = createSocialMessageAcknowledgement({ ...base,
    recipientMlDsaPrivateKeyPem: bob.mlDsaPrivateKeyPem,
    recipientMlDsaPublicKeyPem: bob.mlDsaPublicKeyPem });
  const plain = createSocialMessageAcknowledgement(base);
  assert.deepEqual(Object.keys(plain).sort(),
    ['createdAt', 'queueIds', 'recipientId', 'signature', 'version']);
  assert.equal(dual.recipientMlDsaKeyId, bob.mlDsaKeyId);
  assert.deepEqual(dual.queueIds, [qid(1), qid(2)]);
  const trust = { trustedRecipientSigningPublicKeyPem: bob.signingPublicKeyPem };
  assert.equal(verifySocialMessageAcknowledgement(dual,
    { ...trust, requireDualSignature: true,
      trustedRecipientMlDsaKeyId: bob.mlDsaKeyId }), true);
  assert.equal(verifySocialMessageAcknowledgement(dual,
    { ...trust, allowDualSignature: true }), true);
  assert.equal(verifySocialMessageAcknowledgement(plain, trust), true);
  // Gating / downgrade.
  assert.equal(verifySocialMessageAcknowledgement(dual, trust), false);
  assert.equal(verifySocialMessageAcknowledgement(plain,
    { ...trust, requireDualSignature: true }), false);
  assert.equal(verifySocialMessageAcknowledgement(plain,
    { ...trust, trustedRecipientMlDsaKeyId: bob.mlDsaKeyId }), false);
  const other = generateDualSocialIdentityKeys();
  assert.equal(verifySocialMessageAcknowledgement(dual,
    { ...trust, allowDualSignature: true,
      trustedRecipientMlDsaKeyId: other.mlDsaKeyId }), false);
  const times = [];
  for (let i = 0; i < 21; i++) {
    const s = performance.now();
    verifySocialMessageAcknowledgement(dual, { ...trust, allowDualSignature: true });
    times.push(performance.now() - s);
  }
  times.sort((a, b) => a - b);
  t.diagnostic(`dual ack JSON ${Buffer.byteLength(JSON.stringify(plain))}B -> ` +
    `${Buffer.byteLength(JSON.stringify(dual))}B; median dual verify ` +
    `${times[10].toFixed(3)}ms`);
});

test('cycle2: dual ack tamper matrix 100% rejected', skipWithoutMlDsa, () => {
  const bob = generateDualSocialIdentityKeys();
  const other = generateDualSocialIdentityKeys();
  const base = { recipientId: 'bob', queueIds: [qid(1), qid(2)],
    recipientSigningPrivateKeyPem: bob.signingPrivateKeyPem,
    recipientMlDsaPrivateKeyPem: bob.mlDsaPrivateKeyPem,
    recipientMlDsaPublicKeyPem: bob.mlDsaPublicKeyPem };
  const dual = createSocialMessageAcknowledgement(base);
  const trust = { trustedRecipientSigningPublicKeyPem: bob.signingPublicKeyPem,
    allowDualSignature: true };
  const stripped = { ...dual };
  delete stripped.mlDsaSignature; delete stripped.recipientMlDsaPublicKeyPem;
  delete stripped.recipientMlDsaKeyId; delete stripped.protocol;
  const cases = [
    flip(dual, 'mlDsaSignature'), flip(dual, 'signature'),
    { ...dual, recipientMlDsaPublicKeyPem: other.mlDsaPublicKeyPem,
      recipientMlDsaKeyId: other.mlDsaKeyId },
    stripped, { ...dual, recipientId: 'mallory' },
    { ...dual, queueIds: [qid(1), qid(3)] },
    { ...dual, createdAt: dual.createdAt - 1000 },
    { ...dual, protocol: 'zion-social-ack-v1' },
    { ...dual, queueIds: [qid(2), qid(1)] },
    { ...dual, queueIds: [qid(1), qid(1)] },
  ];
  for (const ack of cases) {
    assert.equal(verifySocialMessageAcknowledgement(ack, trust), false);
  }
  const expired = createSocialMessageAcknowledgement(
    { ...base, createdAt: Date.now() - 10 * 60 * 1000 });
  assert.equal(verifySocialMessageAcknowledgement(expired, trust), false);
  assert.throws(() => createSocialMessageAcknowledgement(
    { ...base, recipientMlDsaPublicKeyPem: undefined }), /both/);
  assert.throws(() => createSocialMessageAcknowledgement(
    { ...base, recipientMlDsaPublicKeyPem: other.mlDsaPublicKeyPem }), /matching ML-DSA/);
});

test('cycle2: node directory policy ack matrix; off mode legacy', skipWithoutMlDsa, async t => {
  const dir = await mkdtemp(join(tmpdir(), 'zion-dual-ack-'));
  t.after(async () => { await rm(dir, { recursive: true, force: true }); });
  const alice = generateDualSocialIdentityKeys();
  const bob = generateDualSocialIdentityKeys();    // v2 recipient
  const carol = generateSocialIdentityKeys();      // v1 recipient
  const directory = new SocialIdentityDirectory({
    filePath: join(dir, 'directory.json'), allowDualSignature: true });
  const reg = async (username, keys, dual) => {
    const r = dual
      ? createSocialIdentityRegistrationDual({ username,
          signingPrivateKeyPem: keys.signingPrivateKeyPem,
          signingPublicKeyPem: keys.signingPublicKeyPem,
          encryptionPublicKeyPem: keys.encryptionPublicKeyPem,
          mlDsaPrivateKeyPem: keys.mlDsaPrivateKeyPem,
          mlDsaPublicKeyPem: keys.mlDsaPublicKeyPem })
      : createSocialIdentityRegistration({ username,
          signingPrivateKeyPem: keys.signingPrivateKeyPem,
          signingPublicKeyPem: keys.signingPublicKeyPem,
          encryptionPublicKeyPem: keys.encryptionPublicKeyPem });
    await directory.register(r);
    return r;
  };
  const aliceReg = await reg('alice', alice, true);
  const bobReg = await reg('bob', bob, true);
  const carolReg = await reg('carol', carol, false);
  const send = (recipient, recipientId) => encryptSocialMessage({
    senderId: aliceReg.identityId, recipientId, plaintext: 'ack probe',
    senderSigningPrivateKeyPem: alice.signingPrivateKeyPem,
    senderSigningPublicKeyPem: alice.signingPublicKeyPem,
    recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem,
    senderMlDsaPrivateKeyPem: alice.mlDsaPrivateKeyPem,
    senderMlDsaPublicKeyPem: alice.mlDsaPublicKeyPem });
  async function node(policy, name) {
    const n = new SocialMessageNode({ filePath: join(dir, name), bearerToken: token,
      identityDirectory: directory, dualSignaturePolicy: policy,
      authorizeInboxAccess: async () => true });
    const address = await n.listen();
    t.after(async () => { await n.close(); });
    const post = async (path, body) => {
      const res = await fetch(`http://127.0.0.1:${address.port}${path}`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify(body) });
      return { status: res.status, body: await res.json() };
    };
    return { node: n, post };
  }
  const ackFor = (keys, recipientId, queueIds, dual, mlDsa = null) =>
    createSocialMessageAcknowledgement({ recipientId, queueIds,
      recipientSigningPrivateKeyPem: keys.signingPrivateKeyPem,
      ...(dual ? { recipientMlDsaPrivateKeyPem: (mlDsa ?? keys).mlDsaPrivateKeyPem,
        recipientMlDsaPublicKeyPem: (mlDsa ?? keys).mlDsaPublicKeyPem } : {}) });

  const { node: dirNode, post } = await node('directory', 'inbox-dir.json');
  assert.equal((await post('/api/v1/messages', send(bob, bobReg.identityId))).status, 202);
  assert.equal((await post('/api/v1/messages', send(carol, carolReg.identityId))).status, 202);
  const bobQueue = (await dirNode.inbox.list(bobReg.identityId))[0].queueId;
  const carolQueue = (await dirNode.inbox.list(carolReg.identityId))[0].queueId;
  const other = generateDualSocialIdentityKeys();
  // v2 recipient: plain (downgrade) and wrong-key dual rejected, not removed.
  assert.equal((await post('/api/v1/inbox/ack',
    ackFor(bob, bobReg.identityId, [bobQueue], false))).status, 400);
  assert.equal((await post('/api/v1/inbox/ack',
    ackFor(bob, bobReg.identityId, [bobQueue], true, other))).status, 400);
  assert.equal((await dirNode.inbox.list(bobReg.identityId)).length, 1);
  const bobAck = await post('/api/v1/inbox/ack',
    ackFor(bob, bobReg.identityId, [bobQueue], true));
  assert.equal(bobAck.status, 200);
  assert.equal(bobAck.body.acknowledged, 1);
  // v1 recipient: dual rejected, plain accepted.
  assert.equal((await post('/api/v1/inbox/ack',
    ackFor(carol, carolReg.identityId, [carolQueue], true, other))).status, 400);
  assert.equal((await post('/api/v1/inbox/ack',
    ackFor(carol, carolReg.identityId, [carolQueue], false))).status, 200);

  // Off mode: legacy plain ack for v2 recipient; dual ack rejected by default.
  const off = await node('off', 'inbox-off.json');
  const plainSend = encryptSocialMessage({
    senderId: aliceReg.identityId, recipientId: bobReg.identityId, plaintext: 'legacy',
    senderSigningPrivateKeyPem: alice.signingPrivateKeyPem,
    senderSigningPublicKeyPem: alice.signingPublicKeyPem,
    recipientEncryptionPublicKeyPem: bob.encryptionPublicKeyPem });
  assert.equal((await off.post('/api/v1/messages', plainSend)).status, 202);
  assert.equal((await off.post('/api/v1/messages', plainSend)).status, 200); // duplicate
  const offQueue = (await off.node.inbox.list(bobReg.identityId))[0].queueId;
  assert.equal((await off.post('/api/v1/inbox/ack',
    ackFor(bob, bobReg.identityId, [offQueue], true))).status, 400);
  assert.equal((await off.post('/api/v1/inbox/ack',
    ackFor(bob, bobReg.identityId, [offQueue], false))).status, 200);
});
