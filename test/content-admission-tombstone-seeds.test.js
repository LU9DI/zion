import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash } from 'node:crypto';
import { createUploaderAttributionManifest, verifyUploaderAttributionManifest, createGatewayModerationDecision, verifyGatewayModerationDecision, GatewayModerationRegistry, UploadStakeLedger } from '../src/content-admission-policy.js';
const pair = () => generateKeyPairSync('ed25519');
const pem = (key) => key.export({ type: key.type === 'public' ? 'spki' : 'pkcs8', format: 'pem' });
const fp = (key) => createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex');
const NOW = 1_800_000_000_000;
const manifest = (k) => createUploaderAttributionManifest({ cid: 'cid:abc', contentSha256: 'a'.repeat(64), uploaderPublicKeyPem: pem(k.publicKey), createdAt: NOW, nonce: '1234567890abcdef', privateKeyPem: pem(k.privateKey) });
const decision = (k, action = 'block') => createGatewayModerationDecision({ cid: 'cid:xyz', action, caseId: 'case-7', authorityId: 'gov-1', issuedAt: NOW - 100, expiresAt: NOW + 1000, privateKeyPem: pem(k.privateKey) });

test('default-off: no seed keeps previous behavior everywhere', () => {
  const k = pair();
  assert.equal(verifyUploaderAttributionManifest(manifest(k), { now: NOW + 1 }).valid, true);
  assert.equal(verifyGatewayModerationDecision(decision(k), { authorityPublicKeyPem: pem(k.publicKey), expectedAuthorityId: 'gov-1', now: NOW }).valid, true);
  const l = new UploadStakeLedger();
  assert.equal(l.hold({ uploadId: 'u1', uploaderKeyFingerprint: fp(k.publicKey), amount: 10 }).status, 'held');
});

test('revoked uploader fingerprint wins over a valid signature; live Set re-read', () => {
  const k = pair(); const m = manifest(k); const seed = new Set();
  assert.equal(verifyUploaderAttributionManifest(m, { now: NOW + 1, revokedUploaderKeyFingerprints: seed }).valid, true);
  seed.add(fp(k.publicKey));
  assert.equal(verifyUploaderAttributionManifest(m, { now: NOW + 1, revokedUploaderKeyFingerprints: seed }).reason, 'uploader-key-revoked');
  seed.delete(fp(k.publicKey));
  assert.equal(verifyUploaderAttributionManifest(m, { now: NOW + 1, revokedUploaderKeyFingerprints: seed }).valid, true);
  // Array is a snapshot; another key is unaffected.
  const other = pair();
  assert.equal(verifyUploaderAttributionManifest(manifest(other), { now: NOW + 1, revokedUploaderKeyFingerprints: [fp(k.publicKey)] }).valid, true);
});

test('revoked authority id/key wins over expected authority and valid signature', () => {
  const k = pair(); const d = decision(k);
  const base = { authorityPublicKeyPem: pem(k.publicKey), expectedAuthorityId: 'gov-1', now: NOW };
  assert.equal(verifyGatewayModerationDecision(d, { ...base, revokedAuthorityIds: ['gov-1'] }).reason, 'authority-revoked');
  assert.equal(verifyGatewayModerationDecision(d, { ...base, revokedAuthorityKeyFingerprints: [fp(k.publicKey)] }).reason, 'authority-key-revoked');
  assert.equal(verifyGatewayModerationDecision(decision(k, 'unblock'), { ...base, revokedAuthorityIds: new Set(['gov-1']) }).reason, 'authority-revoked');
});

test('registry: revoked authority cannot apply, prior blocks invalidated on live revoke', () => {
  const k = pair(); const seed = new Set();
  const r = new GatewayModerationRegistry({ authorityPublicKeyPem: pem(k.publicKey), authorityId: 'gov-1', now: () => NOW, revokedAuthorityIds: seed });
  assert.equal(r.apply(decision(k)).applied, true);
  assert.equal(r.isBlocked('cid:xyz'), true);
  seed.add('gov-1');
  assert.equal(r.isBlocked('cid:xyz'), false);
  assert.equal(r.apply(decision(k, 'unblock')).reason, 'authority-revoked');
  seed.delete('gov-1');
  assert.equal(r.isBlocked('cid:xyz'), true);
});

test('stake ledger: revoked uploader refused pre-write and reads banned (live Set)', () => {
  const k = pair(); const seed = new Set([fp(k.publicKey)]);
  const l = new UploadStakeLedger({ revokedUploaderKeyFingerprints: seed });
  assert.throws(() => l.hold({ uploadId: 'u1', uploaderKeyFingerprint: fp(k.publicKey), amount: 10 }), /uploader-key-revoked/);
  assert.equal(l.get('u1'), null);
  assert.equal(l.isBanned(fp(k.publicKey)), true);
  seed.delete(fp(k.publicKey));
  assert.equal(l.isBanned(fp(k.publicKey)), false);
  assert.equal(l.hold({ uploadId: 'u1', uploaderKeyFingerprint: fp(k.publicKey), amount: 10 }).status, 'held');
});

test('malformed seeds fail closed in verification and throw in constructors', () => {
  const k = pair();
  for (const bad of ['nope', ['not-a-fingerprint'], [42], Array.from({ length: 4097 }, () => 'a'.repeat(64))]) {
    assert.equal(verifyUploaderAttributionManifest(manifest(k), { now: NOW + 1, revokedUploaderKeyFingerprints: bad }).reason, 'invalid-verification-options');
    assert.throws(() => new UploadStakeLedger({ revokedUploaderKeyFingerprints: bad }), /revokedUploaderKeyFingerprints/);
  }
  const base = { authorityPublicKeyPem: pem(k.publicKey), expectedAuthorityId: 'gov-1', now: NOW };
  assert.equal(verifyGatewayModerationDecision(decision(k), { ...base, revokedAuthorityIds: [''] }).reason, 'invalid-verification-options');
  assert.equal(verifyGatewayModerationDecision(decision(k), { ...base, revokedAuthorityKeyFingerprints: 'x' }).reason, 'invalid-verification-options');
  assert.throws(() => new GatewayModerationRegistry({ authorityPublicKeyPem: pem(k.publicKey), authorityId: 'gov-1', revokedAuthorityIds: [null] }), /revokedAuthorityIds/);
});
