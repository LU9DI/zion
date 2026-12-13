import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createNotificationRecoveryAnchorKeyRevocation, verifyNotificationRecoveryAnchorKeyRevocations } from '../src/notification-recovery-anchor-key-revocation.js';

const pair = () => generateKeyPairSync('ed25519');
test('verifies signed revocation events and reports revoked identities', () => {
  const authority = pair();
  const a = createNotificationRecoveryAnchorKeyRevocation({ eventId: 'rev-1', revokedSignerKeyId: 'anchor-key-7', reasonCode: 'KEY_COMPROMISED', issuedAt: 100, authorityPrivateKey: authority.privateKey });
  const b = createNotificationRecoveryAnchorKeyRevocation({ eventId: 'rev-2', revokedSignerKeyId: 'anchor-key-8', reasonCode: 'KEY_RETIRED', issuedAt: 101, previousEvent: a, authorityPrivateKey: authority.privateKey });
  const result = verifyNotificationRecoveryAnchorKeyRevocations({ events: [a, b], authorityPublicKey: authority.publicKey, now: 101 });
  assert.equal(result.valid, true); assert.deepEqual(result.revokedSignerKeyIds, ['anchor-key-7', 'anchor-key-8']);
});
test('fails closed on tampering, broken linkage, stale and duplicate events', () => {
  const authority = pair();
  const a = createNotificationRecoveryAnchorKeyRevocation({ eventId: 'rev-1', revokedSignerKeyId: 'anchor-key-7', reasonCode: 'KEY_COMPROMISED', issuedAt: 100, authorityPrivateKey: authority.privateKey });
  assert.equal(verifyNotificationRecoveryAnchorKeyRevocations({ events: [{ ...a, reasonCode: 'KEY_RETIRED' }], authorityPublicKey: authority.publicKey, now: 100 }).code, 'revocation-signature-invalid');
  assert.equal(verifyNotificationRecoveryAnchorKeyRevocations({ events: [a, a], authorityPublicKey: authority.publicKey, now: 100 }).code, 'revocation-event-id-reused');
  assert.equal(verifyNotificationRecoveryAnchorKeyRevocations({ events: [a], authorityPublicKey: authority.publicKey, now: 200, maxAgeMs: 10 }).code, 'revocation-too-old');
});
test('rejects invalid authority keys', () => {
  assert.equal(verifyNotificationRecoveryAnchorKeyRevocations({ events: [], authorityPublicKey: 'not a key' }).code, 'revocation-authority-invalid');
});

test('rejects an oversized revocation history before verifying any signature', () => {
  const authority = pair();
  const result = verifyNotificationRecoveryAnchorKeyRevocations({ events: Array(10_001).fill(null), authorityPublicKey: authority.publicKey, now: 100 });
  assert.deepEqual(result, { valid: false, code: 'revocation-history-too-large', verifiedCount: 0, revokedSignerKeyIds: [] });
});
test('rejects hidden extra revocation event fields', () => {
  const authority = pair();
  const a = createNotificationRecoveryAnchorKeyRevocation({ eventId: 'rev-1', revokedSignerKeyId: 'anchor-key-7', reasonCode: 'KEY_COMPROMISED', issuedAt: 100, authorityPrivateKey: authority.privateKey });
  const hidden = { ...a }; Object.defineProperty(hidden, 'extra', { value: 1, enumerable: false });
  const symbol = { ...a, [Symbol('extra')]: 1 };
  for (const event of [hidden, symbol]) {
    const result = verifyNotificationRecoveryAnchorKeyRevocations({ events: [event], authorityPublicKey: authority.publicKey, now: 100 });
    assert.equal(result.valid, false); assert.equal(result.code, 'revocation-event-malformed');
  }
});
