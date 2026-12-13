import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createSocialIdentityRegistration, SocialIdentityDirectory, verifySocialIdentityRegistration } from '../src/social-identity-directory.js';
import { generateSocialIdentityKeys } from '../src/social-message-protocol.js';

async function fixture(t, options = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'zion-identity-directory-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const directory = new SocialIdentityDirectory({ filePath: join(dir, 'profiles.json'), ...options });
  await directory.init();
  return { dir, directory };
}
function registration(username, keys, createdAt = Date.now()) {
  return createSocialIdentityRegistration({ username, signingPrivateKeyPem: keys.signingPrivateKeyPem, signingPublicKeyPem: keys.signingPublicKeyPem, encryptionPublicKeyPem: keys.encryptionPublicKeyPem, createdAt });
}

test('registration proves control of signing key and derives stable identity fingerprint', () => {
  const keys = generateSocialIdentityKeys();
  const profile = registration('alice_1', keys);
  assert.match(profile.identityId, /^zion:[a-f0-9]{64}$/);
  assert.equal(verifySocialIdentityRegistration(profile), true);
  assert.equal(verifySocialIdentityRegistration({ ...profile, username: 'mallory' }), false);
  assert.equal(verifySocialIdentityRegistration({ ...profile, identityId: 'zion:00' }), false);
  const hidden = { ...profile }; Object.defineProperty(hidden, 'extra', { value: true, enumerable: false });
  assert.equal(verifySocialIdentityRegistration(hidden), false);
  assert.equal(verifySocialIdentityRegistration({ ...profile, [Symbol('extra')]: true }), false);
});

test('directory registers profile, resolves by id and username, and omits private keys', async t => {
  const { directory } = await fixture(t);
  const keys = generateSocialIdentityKeys();
  const profile = registration('alice_1', keys);
  const result = await directory.register(profile);
  assert.equal(result.created, true);
  assert.equal((await directory.getById(profile.identityId)).username, 'alice_1');
  assert.equal((await directory.getByUsername('alice_1')).identityId, profile.identityId);
  assert.equal(JSON.stringify(result.profile).includes('PrivateKey'), false);
  assert.equal((await directory.stats()).profiles, 1);
});

test('directory persists profiles and validates stored proof on restart', async t => {
  const { dir, directory } = await fixture(t);
  const keys = generateSocialIdentityKeys();
  const profile = registration('bob_22', keys);
  await directory.register(profile);
  const restarted = new SocialIdentityDirectory({ filePath: join(dir, 'profiles.json') });
  assert.equal((await restarted.getByUsername('bob_22')).identityId, profile.identityId);
  const file = JSON.parse(await readFile(join(dir, 'profiles.json'), 'utf8'));
  assert.equal(file.schema, 1);
  assert.equal(file.profiles.length, 1);
});

test('duplicate username is rejected and identical registration is idempotent', async t => {
  const { directory } = await fixture(t);
  const alice = registration('same_name', generateSocialIdentityKeys());
  assert.equal((await directory.register(alice)).created, true);
  assert.equal((await directory.register(alice)).created, false);
  await assert.rejects(directory.register(registration('same_name', generateSocialIdentityKeys())), /username already taken/);
});

test('rejects malformed, stale, future, and oversized registrations', async t => {
  const { directory } = await fixture(t);
  const keys = generateSocialIdentityKeys();
  assert.throws(() => registration('Bad Name', keys), /username/);
  const stale = registration('stale_user', keys, Date.now() - 11 * 60 * 1000);
  await assert.rejects(directory.register(stale), /invalid or expired/);
  const future = registration('future_user', generateSocialIdentityKeys(), Date.now() + 60_000);
  await assert.rejects(directory.register(future), /invalid or expired/);
  await assert.rejects(directory.list({ limit: 101 }), /limit/);
});

test('directory refuses tampered persistent records', async t => {
  const { dir, directory } = await fixture(t);
  const profile = registration('tamper_user', generateSocialIdentityKeys());
  await directory.register(profile);
  const path = join(dir, 'profiles.json');
  const data = JSON.parse(await readFile(path, 'utf8'));
  data.profiles[0].username = 'other_name';
  const { writeFile } = await import('node:fs/promises');
  await writeFile(path, JSON.stringify(data));
  const reopened = new SocialIdentityDirectory({ filePath: path });
  await assert.rejects(reopened.init(), /invalid stored identity profile/);
});

test('M3: list pages through the maintained sorted index in identity order', async t => {
  const { directory } = await fixture(t);
  const profiles = [];
  for (const name of ['carol_1', 'alice_1', 'bob_22', 'dave_1', 'erin_1']) {
    profiles.push((await directory.register(registration(name, generateSocialIdentityKeys()))).profile);
  }
  const expected = [...profiles].sort((a, b) => a.identityId.localeCompare(b.identityId));
  const page1 = await directory.list({ limit: 2 });
  const page2 = await directory.list({ limit: 2, after: page1[1].identityId });
  const page3 = await directory.list({ limit: 2, after: page2[1].identityId });
  assert.deepEqual([...page1, ...page2, ...page3].map(p => p.identityId), expected.map(p => p.identityId));
  assert.deepEqual(await directory.list({ limit: 5, after: expected[4].identityId }), []);
});

test('write ceiling mirrors load: registration past maxFileBytes is rejected without bricking restart', async t => {
  // One stored profile serializes to roughly 550 bytes, so a 1024-byte
  // ceiling admits the first registration and must refuse the second
  // instead of persisting a file init() would reject on restart.
  const { dir, directory } = await fixture(t, { maxFileBytes: 1024, maxProfiles: 100 });
  const alice = registration('alice_1', generateSocialIdentityKeys());
  assert.equal((await directory.register(alice)).created, true);
  const bob = registration('bob_22', generateSocialIdentityKeys());
  await assert.rejects(directory.register(bob), error => error.code === 'DIRECTORY_STORAGE_CAPACITY');
  // The rejected profile is rolled back in memory, not just left off disk.
  assert.equal((await directory.stats()).profiles, 1);
  assert.equal(await directory.getByUsername('bob_22'), null);
  assert.equal(await directory.getById(bob.identityId), null);
  const path = join(dir, 'profiles.json');
  assert.ok((await stat(path)).size <= 1024);
  assert.deepEqual(await readdir(dir), ['profiles.json']);
  // Idempotent re-registration still fits and succeeds at the ceiling.
  assert.equal((await directory.register(alice)).created, false);
  const reopened = new SocialIdentityDirectory({ filePath: path, maxFileBytes: 1024, maxProfiles: 100 });
  assert.equal((await reopened.stats()).profiles, 1);
  assert.equal((await reopened.getByUsername('alice_1')).identityId, alice.identityId);
  // Raising the ceiling together with capacity admits the same profile.
  const raised = new SocialIdentityDirectory({ filePath: path, maxFileBytes: 64 * 1024, maxProfiles: 100 });
  assert.equal((await raised.register(bob)).created, true);
  assert.equal((await raised.stats()).profiles, 2);
});

test('directory ceilings and oversized lookup inputs fail closed', async t => {
  const { dir, directory } = await fixture(t);
  const filePath = join(dir, 'profiles.json');
  assert.throws(() => new SocialIdentityDirectory({ filePath, maxProfiles: 1_000_001 }), /invalid directory configuration/);
  assert.throws(() => new SocialIdentityDirectory({ filePath, maxFileBytes: 1024 * 1024 * 1024 + 1 }), /invalid directory configuration/);
  assert.ok(new SocialIdentityDirectory({ filePath, maxProfiles: 1_000_000, maxFileBytes: 1024 * 1024 * 1024 }));
  assert.equal(await directory.getById('x'.repeat(1_000_000)), null);
  assert.equal(await directory.getById(null), null);
  assert.equal(await directory.getByUsername('x'.repeat(1_000_000)), null);
  assert.equal(await directory.getByUsername('Not A Username!'), null);
  await assert.rejects(directory.list({ after: 'x'.repeat(129) }), /after cursor/);
  await assert.rejects(directory.list({ after: 42 }), /after cursor/);
  // Genuine lookups still work.
  const keys = generateSocialIdentityKeys();
  const registration = createSocialIdentityRegistration({ username: 'ceiling_user', ...keys });
  await directory.register(registration);
  assert.equal((await directory.getById(registration.identityId)).username, 'ceiling_user');
  assert.equal((await directory.getByUsername('ceiling_user')).identityId, registration.identityId);
  assert.equal((await directory.list({ after: '' })).length, 1);
});

test('social identity directory refuses extra presented option fields', async t => {
  const base = { filePath: '/tmp/profiles.json' };
  const hidden = { ...base };
  Object.defineProperty(hidden, 'bogus', { value: 1 });
  for (const options of [{ ...base, bogus: 1 }, hidden, { ...base, [Symbol('bogus')]: 1 }]) {
    assert.throws(() => new SocialIdentityDirectory(options), /Unknown social identity directory option/);
  }
  const { directory } = await fixture(t);
  const hiddenList = { limit: 5 };
  Object.defineProperty(hiddenList, 'bogus', { value: 1 });
  for (const options of [{ limit: 5, bogus: 1 }, hiddenList, { limit: 5, [Symbol('bogus')]: 1 }]) {
    await assert.rejects(directory.list(options), /Unknown social identity directory list option/);
  }
  assert.deepEqual(await directory.list({ limit: 5, after: '' }), []);
  assert.deepEqual(await directory.list(), []);
});
