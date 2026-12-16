import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SocialMessageNode } from '../src/social-message-node.js';
import { createSocialMessageAcknowledgement, encryptSocialMessage, generateSocialIdentityKeys, verifySocialMessageAcknowledgement } from '../src/social-message-protocol.js';

const token = 'test-token-that-is-at-least-thirty-two-bytes-long';
async function fixture(t, options = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'zion-social-revoke-'));
  const alice = generateSocialIdentityKeys(); const bob = generateSocialIdentityKeys();
  const node = new SocialMessageNode({
    filePath: join(dir, 'inbox.json'), bearerToken: token,
    authorizeSender: async ({ senderId }) => senderId === 'alice',
    authorizeRecipient: async ({ recipientId }) => recipientId === 'bob',
    verifyAcknowledgement: ack => verifySocialMessageAcknowledgement(ack, { trustedRecipientSigningPublicKeyPem: bob.signingPublicKeyPem }),
    ...options,
  });
  const address = await node.listen();
  t.after(async () => { await node.close(); await rm(dir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${address.port}`;
  const message = encryptSocialMessage({ senderId: 'alice', recipientId: 'bob', plaintext: 'hi',
    senderSigningPrivateKeyPem: alice.signingPrivateKeyPem, senderSigningPublicKeyPem: alice.signingPublicKeyPem,
    recipientEncryptionPublicKeyPem: bob.encryptionPublicKeyPem });
  const request = (path, init = {}) => fetch(base + path, { ...init, headers: { authorization: `Bearer ${token}`, ...(init.body ? { 'content-type': 'application/json' } : {}) } });
  const post = () => request('/api/v1/messages', { method: 'POST', body: JSON.stringify(message) });
  const list = () => request('/api/v1/inbox?recipient=bob');
  return { request, message, bob, node, post, list };
}

test('tombstoned sender/recipient refused despite admitting authorizers; nothing enqueued', async t => {
  for (const revokedIdentityIds of [['alice'], ['bob'], new Set(['alice'])]) {
    const { post, list, node } = await fixture(t, { revokedIdentityIds });
    assert.equal((await post()).status, 403);
    assert.equal((await node.inbox.stats()).messages, 0);
    if (revokedIdentityIds.includes?.('bob')) assert.equal((await list()).status, 403);
  }
  assert.throws(() => new SocialMessageNode({ filePath: '/tmp/x.json', bearerToken: token, revokedIdentityIds: 'alice' }), TypeError);
  assert.throws(() => new SocialMessageNode({ filePath: '/tmp/x.json', bearerToken: token, revokedIdentityIds: [42] }), TypeError);
});

test('withdrawal/tombstone during verify discards delivery', async t => {
  let calls = 0;
  const a = await fixture(t, { authorizeSender: async () => ++calls === 1 });
  assert.equal((await a.post()).status, 403);
  assert.equal((await a.node.inbox.stats()).messages, 0);

  const revoked = new Set();
  const b = await fixture(t, { revokedIdentityIds: revoked,
    verifyEnvelope: async () => { revoked.add('alice'); return true; } });
  assert.equal((await b.post()).status, 403);
  assert.equal((await b.node.inbox.stats()).messages, 0);
});

test('async verifyEnvelope false is not a truthy bypass; true delivers', async t => {
  const bad = await fixture(t, { verifyEnvelope: async () => false });
  const res = await bad.post();
  assert.equal(res.status, 400); assert.equal((await res.json()).error, 'invalid_signature');
  assert.equal((await bad.node.inbox.stats()).messages, 0);
  const good = await fixture(t, { verifyEnvelope: async () => true });
  assert.equal((await good.post()).status, 202);
});

test('tombstone landing after delivery blocks list and ack; honest flow unchanged', async t => {
  const revoked = new Set();
  const { request, bob, post, list } = await fixture(t, { revokedIdentityIds: revoked });
  assert.equal((await post()).status, 202);
  const payload = await (await list()).json();
  assert.equal(payload.messages.length, 1);
  revoked.add('bob');
  assert.equal((await list()).status, 403);
  const ackBody = createSocialMessageAcknowledgement({ recipientId: 'bob', queueIds: [payload.messages[0].queueId], recipientSigningPrivateKeyPem: bob.signingPrivateKeyPem });
  assert.equal((await request('/api/v1/inbox/ack', { method: 'POST', body: JSON.stringify(ackBody) })).status, 403);
});
