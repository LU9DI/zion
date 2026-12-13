import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash } from 'node:crypto';
import { screenContentHashLocally, createUploaderAttributionManifest, verifyUploaderAttributionManifest, createGatewayModerationDecision, verifyGatewayModerationDecision, GatewayModerationRegistry, UploadStakeLedger } from '../src/content-admission-policy.js';
const pair = () => generateKeyPairSync('ed25519');
const pem = (key) => key.export({ type: key.type === 'public' ? 'spki' : 'pkcs8', format: 'pem' });
const digest = (b) => createHash('sha256').update(b).digest('hex');

test('local hash screening accepts clear content without exposing digest in CLI contract', () => { const b = Buffer.from('clean'); const r = screenContentHashLocally(b); assert.equal(r.accepted, true); assert.equal(r.sha256, digest(b)); assert.equal(r.privacy, 'local-only-no-network-disclosure'); });
test('local hash screening rejects exact blacklist match', () => { const b = Buffer.from('known-bad'); const r = screenContentHashLocally(b, { blacklistSha256: [digest(b)] }); assert.equal(r.accepted, false); assert.equal(r.reason, 'blacklisted-hash'); });
test('local hash screening rejects invalid blacklist entries', () => assert.throws(() => screenContentHashLocally('x', { blacklistSha256: ['not-a-hash'] }), /SHA-256/));
test('local hash screening enforces size limit', () => assert.equal(screenContentHashLocally(Buffer.from('oversize'), { maxBytes: 2 }).reason, 'size-limit'));
test('uploader attribution manifest verifies signature and CID', () => { const k = pair(); const m = createUploaderAttributionManifest({ cid: 'cid:abc', contentSha256: digest(Buffer.from('file')), uploaderPublicKeyPem: pem(k.publicKey), createdAt: 1_800_000_000_000, nonce: '1234567890abcdef', privateKeyPem: pem(k.privateKey) }); assert.equal(verifyUploaderAttributionManifest(m, { expectedCid: 'cid:abc', now: 1_800_000_000_001 }).valid, true); assert.equal(verifyUploaderAttributionManifest(m, { expectedCid: 'cid:other', now: 1_800_000_000_001 }).reason, 'cid-mismatch'); });
test('uploader manifest rejects tampering and stale timestamps', () => { const k = pair(); const m = createUploaderAttributionManifest({ cid: 'cid:abc', contentSha256: digest(Buffer.from('file')), uploaderPublicKeyPem: pem(k.publicKey), createdAt: 1000, nonce: '1234567890abcdef', privateKeyPem: pem(k.privateKey) }); assert.equal(verifyUploaderAttributionManifest({ ...m, cid: 'cid:tampered' }, { now: 1001 }).reason, 'invalid-uploader-signature'); assert.equal(verifyUploaderAttributionManifest(m, { now: 3_000_000_000 }).reason, 'manifest-time-invalid-or-stale'); });
test('gateway applies only correctly signed governance decisions', () => { const k = pair(); let now = 2000; const registry = new GatewayModerationRegistry({ authorityPublicKeyPem: pem(k.publicKey), authorityId: 'gov-1', now: () => now }); const d = createGatewayModerationDecision({ cid: 'cid:xyz', action: 'block', caseId: 'case-7', authorityId: 'gov-1', issuedAt: 1900, expiresAt: 3000, privateKeyPem: pem(k.privateKey) }); assert.equal(registry.apply(d).applied, true); assert.equal(registry.isBlocked('cid:xyz'), true); assert.equal(registry.apply({ ...d, cid: 'cid:other' }).reason, 'invalid-authority-signature'); now = 3001; assert.equal(registry.isBlocked('cid:xyz'), false); });
test('gateway rejects wrong authority and expired decision', () => { const k = pair(); const d = createGatewayModerationDecision({ cid: 'cid:xyz', action: 'block', caseId: 'case-7', authorityId: 'gov-1', issuedAt: 100, expiresAt: 200, privateKeyPem: pem(k.privateKey) }); assert.equal(verifyGatewayModerationDecision(d, { authorityPublicKeyPem: pem(k.publicKey), expectedAuthorityId: 'gov-2', now: 150 }).reason, 'unexpected-authority'); assert.equal(verifyGatewayModerationDecision(d, { authorityPublicKeyPem: pem(k.publicKey), expectedAuthorityId: 'gov-1', now: 201 }).reason, 'decision-expired-or-time-invalid'); });
test('stake ledger holds funds and requires authorized adjudication', () => { const l = new UploadStakeLedger(); l.hold({ uploadId: 'u1', uploaderKeyFingerprint: 'key-a', amount: 100 }); assert.throws(() => l.adjudicate({ uploadId: 'u1', adjudicationId: 'a1', outcome: 'slash-and-ban', authorized: false }), /authorized governance/); assert.equal(l.get('u1').status, 'held'); });
test('stake release and slash are idempotent; slashing bans the uploader key', () => { const l = new UploadStakeLedger(); l.hold({ uploadId: 'u1', uploaderKeyFingerprint: 'key-a', amount: 100 }); const out = l.adjudicate({ uploadId: 'u1', adjudicationId: 'gov-case-1', outcome: 'slash-and-ban', authorized: true }); assert.equal(out.status, 'slashed'); assert.equal(l.isBanned('key-a'), true); assert.throws(() => l.adjudicate({ uploadId: 'u1', adjudicationId: 'gov-case-2', outcome: 'release', authorized: true }), /already-adjudicated/); assert.throws(() => l.hold({ uploadId: 'u2', uploaderKeyFingerprint: 'key-a', amount: 10 }), /banned/); });
test('stake ledger rejects duplicate IDs and invalid amounts', () => { const l = new UploadStakeLedger(); assert.throws(() => l.hold({ uploadId: 'u1', uploaderKeyFingerprint: 'k', amount: 0 }), /positive integer/); l.hold({ uploadId: 'u1', uploaderKeyFingerprint: 'k', amount: 1 }); assert.throws(() => l.hold({ uploadId: 'u1', uploaderKeyFingerprint: 'k', amount: 1 }), /duplicate/); });

// Strict v1 conformance (docs/WHITEPAPER.md section 12; P2-17).
// Reproduced before fixing: signer-authorized unknown fields, EC keys and
// non-canonical signatures verified for both attribution and moderation.
test('strict conformance rejects unknown fields, EC keys, non-canonical signatures', async () => {
  const { sign, generateKeyPairSync } = await import('node:crypto');
  const stable = v => Array.isArray(v) ? `[${v.map(stable).join(',')}]`
    : (v && typeof v === 'object' ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${stable(v[k])}`).join(',')}}` : JSON.stringify(v));
  const k = pair();
  const m = createUploaderAttributionManifest({ cid: 'cid:abc', contentSha256: digest(Buffer.from('file')), uploaderPublicKeyPem: pem(k.publicKey), createdAt: 1000, nonce: '1234567890abcdef', privateKeyPem: pem(k.privateKey) });
  const { signature, ...payload } = m;
  const body = { ...payload, admin: true };
  assert.equal(verifyUploaderAttributionManifest(
    { ...body, signature: sign(null, Buffer.from(stable(body)), k.privateKey).toString('base64') }, { now: 1001 }).valid, false);
  assert.equal(verifyUploaderAttributionManifest(
    { ...m, signature: `${signature.replace(/=+$/, '')} \n` }, { now: 1001 }).valid, false);
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.throws(() => createUploaderAttributionManifest({
    cid: 'cid:abc', contentSha256: digest(Buffer.from('file')),
    uploaderPublicKeyPem: ec.publicKey.export({ type: 'spki', format: 'pem' }),
    createdAt: 1000, nonce: '1234567890abcdef',
    privateKeyPem: ec.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  }), /Ed25519/);
  const d = createGatewayModerationDecision({ cid: 'cid:xyz', action: 'block', caseId: 'case-7', authorityId: 'gov-1', issuedAt: 100, expiresAt: 200, privateKeyPem: pem(k.privateKey) });
  const { signature: ds, ...dp } = d;
  const db = { ...dp, admin: true };
  assert.equal(verifyGatewayModerationDecision(
    { ...db, signature: sign(null, Buffer.from(stable(db)), k.privateKey).toString('base64') },
    { authorityPublicKeyPem: pem(k.publicKey), expectedAuthorityId: 'gov-1', now: 150 }).valid, false);
});

test('local hash screening bounds the blacklist input', () => {
  assert.throws(() => screenContentHashLocally('x', { blacklistSha256: 'not-an-array' }), /at most 100000/);
  assert.throws(() => screenContentHashLocally('x', {
    blacklistSha256: Array.from({ length: 100_001 }, () => 'a'.repeat(64)),
  }), /at most 100000/);
});

// Clock/limit options fail closed: NaN/Infinity/string now or maxAgeMs made
// every time comparison false, accepting stale manifests and expired
// moderation decisions.
test('content verifiers fail closed on invalid clock/limit options', () => {
  const k = pair();
  const m = createUploaderAttributionManifest({ cid: 'cid:abc', contentSha256: digest(Buffer.from('file')), uploaderPublicKeyPem: pem(k.publicKey), createdAt: 1000, nonce: '1234567890abcdef', privateKeyPem: pem(k.privateKey) });
  for (const options of [{ now: NaN }, { now: Infinity }, { now: '1001' }, { now: -1 }, { now: 1001, maxAgeMs: NaN }, { now: 1001, maxAgeMs: Infinity }, { now: 1001, maxAgeMs: -1 }, { now: 1001, maxAgeMs: 1.5 }]) {
    assert.equal(verifyUploaderAttributionManifest(m, options).reason, 'invalid-verification-options');
  }
  assert.equal(verifyUploaderAttributionManifest(m, { now: 1001, maxAgeMs: 1 }).valid, true);
  const d = createGatewayModerationDecision({ cid: 'cid:xyz', action: 'block', caseId: 'case-7', authorityId: 'gov-1', issuedAt: 100, expiresAt: 200, privateKeyPem: pem(k.privateKey) });
  for (const now of [NaN, Infinity, '150', -1, 150.5]) {
    assert.equal(verifyGatewayModerationDecision(d, { authorityPublicKeyPem: pem(k.publicKey), expectedAuthorityId: 'gov-1', now }).reason, 'invalid-verification-options');
  }
  assert.equal(verifyGatewayModerationDecision(d, { authorityPublicKeyPem: pem(k.publicKey), expectedAuthorityId: 'gov-1', now: 150 }).valid, true);
  assert.throws(() => createGatewayModerationDecision({ cid: 'cid:xyz', action: 'block', caseId: 'case-7', authorityId: 'gov-1', issuedAt: -100, expiresAt: 200, privateKeyPem: pem(k.privateKey) }), /timestamps/);
  assert.throws(() => new GatewayModerationRegistry({ authorityPublicKeyPem: pem(k.publicKey), authorityId: 'gov-1', now: 150 }), /clock/);
});

test('hidden extra fields refuse exact shape', () => {
  const k = pair();
  const m = createUploaderAttributionManifest({ cid: 'cid:abc', contentSha256: digest(Buffer.from('file')), uploaderPublicKeyPem: pem(k.publicKey), createdAt: 1000, nonce: '1234567890abcdef', privateKeyPem: pem(k.privateKey) });
  assert.equal(verifyUploaderAttributionManifest(m, { now: 1001 }).valid, true);
  assert.equal(verifyUploaderAttributionManifest(Object.defineProperty({ ...m }, 'extra', { value: 1, enumerable: false }), { now: 1001 }).valid, false);
  assert.equal(verifyUploaderAttributionManifest({ ...m, [Symbol('extra')]: 1 }, { now: 1001 }).valid, false);
  const d = createGatewayModerationDecision({ cid: 'cid:xyz', action: 'block', caseId: 'case-7', authorityId: 'gov-1', issuedAt: 100, expiresAt: 200, privateKeyPem: pem(k.privateKey) });
  const opts = { authorityPublicKeyPem: pem(k.publicKey), expectedAuthorityId: 'gov-1', now: 150 };
  assert.equal(verifyGatewayModerationDecision(d, opts).valid, true);
  assert.equal(verifyGatewayModerationDecision(Object.defineProperty({ ...d }, 'extra', { value: 1, enumerable: false }), opts).valid, false);
  assert.equal(verifyGatewayModerationDecision({ ...d, [Symbol('extra')]: 1 }, opts).valid, false);
});

test('content admission refuses extra presented option fields', () => {
  const hidden = { authorityPublicKeyPem: 'x', authorityId: 'a' };
  Object.defineProperty(hidden, 'bogus', { value: 1, enumerable: false });
  for (const options of [{ authorityPublicKeyPem: 'x', authorityId: 'a', bogus: 1 }, hidden,
      { authorityPublicKeyPem: 'x', authorityId: 'a', [Symbol('bogus')]: 1 }]) {
    assert.throws(() => new GatewayModerationRegistry(options), /Unknown gateway moderation registry option/);
  }
  const ledger = new UploadStakeLedger();
  const hiddenHold = { uploadId: 'u9', uploaderKeyFingerprint: 'k', amount: 1 };
  Object.defineProperty(hiddenHold, 'bogus', { value: 1, enumerable: false });
  for (const args of [{ uploadId: 'u9', uploaderKeyFingerprint: 'k', amount: 1, bogus: 1 }, hiddenHold,
      { uploadId: 'u9', uploaderKeyFingerprint: 'k', amount: 1, [Symbol('bogus')]: 1 }]) {
    assert.throws(() => ledger.hold(args), /Unknown stake hold option/);
  }
  assert.throws(() => ledger.adjudicate({ uploadId: 'u9', adjudicationId: 'a', outcome: 'release', authorized: true, bogus: 1 }),
    /Unknown stake adjudicate option/);
});

test('content admission functions refuse extra presented option fields', () => {
  const hidden = {};
  Object.defineProperty(hidden, 'bogus', { value: 1, enumerable: false });
  for (const options of [{ bogus: 1 }, hidden, { [Symbol('bogus')]: 1 }]) {
    assert.throws(() => screenContentHashLocally('x', options), /Unknown content screening option/);
    assert.throws(() => createUploaderAttributionManifest(options), /Unknown uploader manifest creation option/);
    assert.throws(() => verifyUploaderAttributionManifest({}, options), /Unknown uploader manifest verification option/);
    assert.throws(() => createGatewayModerationDecision(options), /Unknown moderation decision creation option/);
    assert.throws(() => verifyGatewayModerationDecision({}, options), /Unknown moderation decision verification option/);
  }
  assert.equal(screenContentHashLocally('x').accepted, true);
});
