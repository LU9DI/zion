import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SocialIdentityDirectory, createSocialIdentityRegistration } from '../src/social-identity-directory.js';
import { SocialSessionAuthority, createSocialAuthenticationProof } from '../src/social-session-authority.js';
import { SocialMessageNode } from '../src/social-message-node.js';
import { createSocialMessageAcknowledgement, encryptSocialMessage, generateSocialIdentityKeys } from '../src/social-message-protocol.js';

async function fixture(t, opts = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'zion-social-session-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const directory = new SocialIdentityDirectory({ filePath: join(dir, 'profiles.json') });
  const aliceKeys = generateSocialIdentityKeys(); const bobKeys = generateSocialIdentityKeys();
  const alice = createSocialIdentityRegistration({ username: 'alice_auth', ...aliceKeys });
  const bob = createSocialIdentityRegistration({ username: 'bob_auth', ...bobKeys });
  await directory.register(alice); await directory.register(bob);
  const authority = new SocialSessionAuthority({ identityDirectory: directory, ...opts });
  return { dir, directory, authority, alice, bob, aliceKeys, bobKeys };
}
async function login(authority, profile, keys) {
  const challenge = await authority.issueChallenge(profile.identityId);
  const proof = createSocialAuthenticationProof(challenge, keys.signingPrivateKeyPem);
  return authority.createSession(proof);
}

test('challenge proof creates an identity-bound session without retaining the raw token', async t => {
  const f = await fixture(t);
  const session = await login(f.authority, f.alice, f.aliceKeys);
  assert.equal(session.identityId, f.alice.identityId);
  assert.equal(session.tokenType, 'Bearer');
  assert.equal(f.authority.authenticateToken(session.token).identityId, f.alice.identityId);
  assert.equal(f.authority.authenticateToken('not-a-valid-token'), null);
});

test('authentication challenges are one-time and wrong-key proof fails', async t => {
  const f = await fixture(t);
  const challenge = await f.authority.issueChallenge(f.alice.identityId);
  const wrong = createSocialAuthenticationProof(challenge, f.bobKeys.signingPrivateKeyPem);
  await assert.rejects(f.authority.createSession(wrong), /invalid_or_expired_challenge/);
  const right = createSocialAuthenticationProof(challenge, f.aliceKeys.signingPrivateKeyPem);
  await assert.rejects(f.authority.createSession(right), /invalid_or_expired_challenge/);
});

test('a new challenge does not invalidate an earlier pending challenge (anti-griefing)', async t => {
  const f = await fixture(t);
  const victimChallenge = await f.authority.issueChallenge(f.alice.identityId);
  // Anyone who knows the public identityId can request challenges; that must
  // not kill the victim's in-flight login.
  await f.authority.issueChallenge(f.alice.identityId);
  await f.authority.issueChallenge(f.alice.identityId);
  const session = await f.authority.createSession(createSocialAuthenticationProof(victimChallenge, f.aliceKeys.signingPrivateKeyPem));
  assert.equal(session.identityId, f.alice.identityId);
});

test('pending challenges are capped per identity; at the cap only the oldest is evicted (no lockout)', async t => {
  const f = await fixture(t, { maxPendingChallengesPerIdentity: 2 });
  const first = await f.authority.issueChallenge(f.alice.identityId);
  const second = await f.authority.issueChallenge(f.alice.identityId);
  // Public requests filling the cap must not lock the owner out: a fresh
  // challenge is always issued, evicting only the oldest pending one.
  const third = await f.authority.issueChallenge(f.alice.identityId);
  await assert.rejects(
    f.authority.createSession(createSocialAuthenticationProof(first, f.aliceKeys.signingPrivateKeyPem)),
    /invalid_or_expired_challenge/);
  // The non-oldest pending challenge and the fresh one both still work.
  const session = await f.authority.createSession(createSocialAuthenticationProof(second, f.aliceKeys.signingPrivateKeyPem));
  assert.ok(f.authority.authenticateToken(session.token));
  const session2 = await f.authority.createSession(createSocialAuthenticationProof(third, f.aliceKeys.signingPrivateKeyPem));
  assert.ok(f.authority.authenticateToken(session2.token));
  // Other identities are unaffected.
  await f.authority.issueChallenge(f.bob.identityId);
});

test('revokeIdentity fences an in-flight createSession awaiting the directory', async t => {
  const f = await fixture(t);
  // Directory lookup that only resolves when the test releases it.
  let release;
  const slowDirectory = { getById: id => new Promise(resolve => { release = () => f.directory.getById(id).then(resolve); }) };
  const authority = new SocialSessionAuthority({ identityDirectory: slowDirectory });
  const challengePromise = authority.issueChallenge(f.alice.identityId);
  release();
  const challenge = await challengePromise;
  const proof = createSocialAuthenticationProof(challenge, f.aliceKeys.signingPrivateKeyPem);
  const pending = authority.createSession(proof);
  // Revocation runs while createSession awaits the directory: it sees no
  // session yet, but must still win over the in-flight login.
  assert.equal(authority.revokeIdentity(f.alice.identityId), 0);
  release();
  await assert.rejects(pending, /invalid_or_expired_challenge/);
  assert.equal(authority.stats().activeSessions, 0);
});

test('revokeIdentity ends all sessions and pending challenges for that identity only', async t => {
  const f = await fixture(t);
  const aliceSession = await login(f.authority, f.alice, f.aliceKeys);
  const bobSession = await login(f.authority, f.bob, f.bobKeys);
  const pending = await f.authority.issueChallenge(f.alice.identityId);
  assert.equal(f.authority.revokeIdentity(f.alice.identityId), 1);
  assert.equal(f.authority.authenticateToken(aliceSession.token), null);
  assert.ok(f.authority.authenticateToken(bobSession.token));
  await assert.rejects(f.authority.createSession(createSocialAuthenticationProof(pending, f.aliceKeys.signingPrivateKeyPem)), /invalid_or_expired_challenge/);
});

test('expired sessions cannot authenticate and tokens can be revoked', async t => {
  let now = 1_800_000_000_000;
  const f = await fixture(t, { now: () => now, sessionTtlMs: 60_000 });
  const session = await login(f.authority, f.alice, f.aliceKeys);
  assert.ok(f.authority.authenticateToken(session.token));
  assert.equal(f.authority.revokeToken(session.token), true);
  assert.equal(f.authority.authenticateToken(session.token), null);
  const second = await login(f.authority, f.alice, f.aliceKeys);
  now += 61_000;
  assert.equal(f.authority.authenticateToken(second.token), null);
});

test('challenge requests reject unknown identities and expire under injected clock', async t => {
  let now = 1_800_000_000_000;
  const f = await fixture(t, { now: () => now, challengeTtlMs: 5_000 });
  await assert.rejects(f.authority.issueChallenge('zion:unknown'), /identity_not_found/);
  const challenge = await f.authority.issueChallenge(f.alice.identityId);
  now += 6_000;
  await assert.rejects(f.authority.createSession(createSocialAuthenticationProof(challenge, f.aliceKeys.signingPrivateKeyPem)), /invalid_or_expired_challenge/);
});

test('HTTP node binds message sending, inbox reads, and acknowledgements to individual sessions', async t => {
  const f = await fixture(t);
  const node = new SocialMessageNode({ filePath: join(f.dir, 'inbox.json'), bearerToken: 'legacy-shared-token-that-is-at-least-32-bytes', identityDirectory: f.directory, sessionAuthority: f.authority });
  const address = await node.listen();
  t.after(() => node.close());
  const base = `http://127.0.0.1:${address.port}`;
  async function http(path, init = {}, token = '') {
    const headers = { ...(init.body ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}), ...init.headers };
    return fetch(base + path, { ...init, headers });
  }
  async function httpLogin(profile, keys) {
    const cRes = await http('/api/v1/auth/challenge', { method: 'POST', body: JSON.stringify({ identityId: profile.identityId }) });
    assert.equal(cRes.status, 200);
    const challenge = (await cRes.json()).challenge;
    const sRes = await http('/api/v1/auth/session', { method: 'POST', body: JSON.stringify(createSocialAuthenticationProof(challenge, keys.signingPrivateKeyPem)) });
    assert.equal(sRes.status, 200);
    return (await sRes.json()).token;
  }
  const aliceToken = await httpLogin(f.alice, f.aliceKeys);
  const bobToken = await httpLogin(f.bob, f.bobKeys);
  const envelope = encryptSocialMessage({ senderId: f.alice.identityId, recipientId: f.bob.identityId, plaintext: 'private session-bound message', senderSigningPrivateKeyPem: f.aliceKeys.signingPrivateKeyPem, senderSigningPublicKeyPem: f.aliceKeys.signingPublicKeyPem, recipientEncryptionPublicKeyPem: f.bobKeys.encryptionPublicKeyPem });
  assert.equal((await http('/api/v1/messages', { method: 'POST', body: JSON.stringify(envelope) }, aliceToken)).status, 202);
  assert.equal((await http(`/api/v1/inbox?recipient=${encodeURIComponent(f.bob.identityId)}`, {}, aliceToken)).status, 403);
  const inboxResponse = await http(`/api/v1/inbox?recipient=${encodeURIComponent(f.bob.identityId)}`, {}, bobToken);
  assert.equal(inboxResponse.status, 200);
  const queued = (await inboxResponse.json()).messages;
  assert.equal(queued.length, 1);
  const ack = createSocialMessageAcknowledgement({ recipientId: f.bob.identityId, queueIds: [queued[0].queueId], recipientSigningPrivateKeyPem: f.bobKeys.signingPrivateKeyPem });
  assert.equal((await http('/api/v1/inbox/ack', { method: 'POST', body: JSON.stringify(ack) }, aliceToken)).status, 403);
  assert.equal((await http('/api/v1/inbox/ack', { method: 'POST', body: JSON.stringify(ack) }, bobToken)).status, 200);
  assert.equal((await http('/api/v1/inbox?recipient=' + encodeURIComponent(f.bob.identityId), {}, 'legacy-shared-token-that-is-at-least-32-bytes')).status, 401);
});

test('HTTP session endpoint rejects replayed proof and missing session tokens', async t => {
  const f = await fixture(t);
  const node = new SocialMessageNode({ filePath: join(f.dir, 'inbox.json'), bearerToken: 'legacy-shared-token-that-is-at-least-32-bytes', identityDirectory: f.directory, sessionAuthority: f.authority });
  const address = await node.listen(); t.after(() => node.close());
  const base = `http://127.0.0.1:${address.port}`;
  const challenge = await (await fetch(base + '/api/v1/auth/challenge', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ identityId: f.alice.identityId }) })).json();
  const proof = createSocialAuthenticationProof(challenge.challenge, f.aliceKeys.signingPrivateKeyPem);
  const first = await fetch(base + '/api/v1/auth/session', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(proof) });
  assert.equal(first.status, 200);
  const replay = await fetch(base + '/api/v1/auth/session', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(proof) });
  assert.equal(replay.status, 401);
  const noSession = await fetch(base + '/api/v1/inbox?recipient=' + encodeURIComponent(f.alice.identityId));
  assert.equal(noSession.status, 401);
});

// Strict v1 conformance (docs/SOCIAL_SESSION_AUTH.md; WHITEPAPER §12).
// Reproduced before fixing: a signer-authorized unknown proof field and a
// non-canonical signature both created sessions.
test('strict conformance rejects unknown proof fields and non-canonical signatures', async t => {
  const { sign } = await import('node:crypto');
  const canonical = v => Array.isArray(v) ? `[${v.map(canonical).join(',')}]`
    : (v && typeof v === 'object' ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}` : JSON.stringify(v));
  const f = await fixture(t);
  for (const mutate of [
    proof => {
      const { signature, ...rest } = proof;
      const body = { ...rest, admin: true };
      return { ...body, signature: sign(null, Buffer.from(canonical(body)), f.aliceKeys.signingPrivateKeyPem).toString('base64') };
    },
    proof => ({ ...proof, signature: `${proof.signature.replace(/=+$/, '')} \n` }),
  ]) {
    const challenge = await f.authority.issueChallenge(f.alice.identityId);
    const proof = mutate(createSocialAuthenticationProof(challenge, f.aliceKeys.signingPrivateKeyPem));
    await assert.rejects(f.authority.createSession(proof), /invalid_or_expired_challenge/);
  }
  assert.equal((await login(f.authority, f.alice, f.aliceKeys)).identityId, f.alice.identityId);
});

test('session capacity ceilings and oversized identity ids fail closed', async (t) => {
  const f = await fixture(t);
  assert.throws(() => new SocialSessionAuthority({ identityDirectory: f.directory, maxPendingChallenges: 1_000_001 }), /invalid capacity limits/);
  assert.throws(() => new SocialSessionAuthority({ identityDirectory: f.directory, maxSessions: 1_000_001 }), /invalid capacity limits/);
  assert.ok(new SocialSessionAuthority({ identityDirectory: f.directory, maxPendingChallenges: 1_000_000, maxSessions: 1_000_000 }));
  await assert.rejects(f.authority.issueChallenge('x'.repeat(1_000_000)), { code: 'IDENTITY_NOT_FOUND' });
  await assert.rejects(f.authority.issueChallenge(''), { code: 'IDENTITY_NOT_FOUND' });
  await assert.rejects(f.authority.issueChallenge(null), { code: 'IDENTITY_NOT_FOUND' });
  assert.equal(f.authority.stats().pendingChallenges, 0, 'oversized ids must not create challenge state');
  assert.equal(f.authority.revokeIdentity('x'.repeat(1_000_000)), 0);
  // Oversized challenge fields are never signed over.
  const challenge = await f.authority.issueChallenge(f.alice.identityId);
  assert.throws(() => createSocialAuthenticationProof(
    { ...challenge, nonce: 'n'.repeat(1_000_000) }, f.aliceKeys.signingPrivateKeyPem),
    /invalid authentication challenge/);
  assert.throws(() => createSocialAuthenticationProof(
    { ...challenge, identityId: 'i'.repeat(129) }, f.aliceKeys.signingPrivateKeyPem),
    /invalid authentication challenge/);
  // The genuine challenge still proves and logs in.
  const proof = createSocialAuthenticationProof(challenge, f.aliceKeys.signingPrivateKeyPem);
  assert.equal((await login(f.authority, f.alice, f.aliceKeys)).identityId, f.alice.identityId);
});

test('hidden or symbol extra fields on challenge and proof fail closed', async t => {
  const f = await fixture(t);
  const challenge = await f.authority.issueChallenge(f.alice.identityId);
  const hiddenChallenge = { ...challenge };
  Object.defineProperty(hiddenChallenge, 'evil', { value: 1, enumerable: false });
  assert.throws(() => createSocialAuthenticationProof(hiddenChallenge, f.aliceKeys.signingPrivateKeyPem),
    /invalid authentication challenge/);
  const symbolChallenge = { ...challenge, [Symbol('evil')]: 1 };
  assert.throws(() => createSocialAuthenticationProof(symbolChallenge, f.aliceKeys.signingPrivateKeyPem),
    /invalid authentication challenge/);
  const proof = createSocialAuthenticationProof(challenge, f.aliceKeys.signingPrivateKeyPem);
  const hiddenProof = { ...proof };
  Object.defineProperty(hiddenProof, 'evil', { value: 1, enumerable: false });
  await assert.rejects(f.authority.createSession(hiddenProof), /invalid_or_expired_challenge/);
  const symbolProof = { ...proof, [Symbol('evil')]: 1 };
  await assert.rejects(f.authority.createSession(symbolProof), /invalid_or_expired_challenge/);
  assert.equal((await login(f.authority, f.alice, f.aliceKeys)).identityId, f.alice.identityId);
});

test('social session authority refuses extra presented option fields', () => {
  const base = { identityDirectory: { getById: async () => null } };
  const hidden = { ...base };
  Object.defineProperty(hidden, 'bogus', { value: 1 });
  for (const options of [{ ...base, bogus: 1 }, hidden, { ...base, [Symbol('bogus')]: 1 }]) {
    assert.throws(() => new SocialSessionAuthority(options),
      /Unknown social session authority option/);
  }
});
