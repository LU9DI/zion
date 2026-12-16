import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SocialIdentityDirectory, createSocialIdentityRegistration } from '../src/social-identity-directory.js';
import { SocialSessionAuthority, createSocialAuthenticationProof } from '../src/social-session-authority.js';
import { generateSocialIdentityKeys } from '../src/social-message-protocol.js';

async function fixture(t, opts = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'zion-session-seed-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const directory = new SocialIdentityDirectory({ filePath: join(dir, 'profiles.json') });
  const aliceKeys = generateSocialIdentityKeys(); const bobKeys = generateSocialIdentityKeys();
  const alice = createSocialIdentityRegistration({ username: 'alice_seed', ...aliceKeys });
  const bob = createSocialIdentityRegistration({ username: 'bob_seed', ...bobKeys });
  await directory.register(alice); await directory.register(bob);
  return { directory, alice, bob, aliceKeys, bobKeys,
    authority: new SocialSessionAuthority({ identityDirectory: directory, ...opts }) };
}

test('seeded tombstone: no challenge (no slot), other identity unaffected', async t => {
  const f0 = await fixture(t);
  const authority = new SocialSessionAuthority({ identityDirectory: f0.directory, revokedIdentityIds: [f0.alice.identityId] });
  await assert.rejects(authority.issueChallenge(f0.alice.identityId), e => e.code === 'IDENTITY_NOT_FOUND');
  assert.equal(authority.stats().pendingChallenges, 0);
  const challenge = await authority.issueChallenge(f0.bob.identityId);
  const session = await authority.createSession(createSocialAuthenticationProof(challenge, f0.bobKeys.signingPrivateKeyPem));
  assert.equal(authority.authenticateToken(session.token).identityId, f0.bob.identityId);
});

test('live Set add mid-login wins over valid proof; live add kills session at authenticate', async t => {
  const f = await fixture(t);
  const live = new Set();
  const authority = new SocialSessionAuthority({ identityDirectory: f.directory, revokedIdentityIds: live });
  const challenge = await authority.issueChallenge(f.alice.identityId);
  live.add(f.alice.identityId);
  await assert.rejects(
    authority.createSession(createSocialAuthenticationProof(challenge, f.aliceKeys.signingPrivateKeyPem)),
    e => e.code === 'INVALID_PROOF');
  live.delete(f.alice.identityId);
  const c2 = await authority.issueChallenge(f.alice.identityId);
  const session = await authority.createSession(createSocialAuthenticationProof(c2, f.aliceKeys.signingPrivateKeyPem));
  assert.ok(authority.authenticateToken(session.token));
  live.add(f.alice.identityId);
  assert.equal(authority.authenticateToken(session.token), null);
  assert.equal(authority.stats().activeSessions, 0);
});

test('invalid seeds fail closed at construction; absent seed unchanged', async t => {
  const f = await fixture(t);
  for (const bad of ['x', [42], [''], ['a\nb'], Array(4097).fill('zion:x'), new Set([null])]) {
    assert.throws(() => new SocialSessionAuthority({ identityDirectory: f.directory, revokedIdentityIds: bad }), TypeError);
  }
  const challenge = await f.authority.issueChallenge(f.alice.identityId);
  assert.ok(challenge.challengeId);
});
