import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import {
  createNotificationRecoveryAnchorFreshnessWitness,
  verifyNotificationRecoveryAnchorFreshnessWitness,
} from '../src/notification-recovery-anchor-freshness-witness.js';
import {
  createNotificationRecoveryAnchorWitnessChallenge,
  createNotificationRecoveryAnchorWitnessChallengeResponse,
  verifyNotificationRecoveryAnchorWitnessChallengeResponse,
} from '../src/notification-recovery-anchor-witness-challenge.js';
import {
  createNotificationRecoveryAnchorKeyRevocation,
  verifyNotificationRecoveryAnchorKeyRevocations,
} from '../src/notification-recovery-anchor-key-revocation.js';
import { validateNotificationRecoveryAnchorTrustPolicy, createNotificationRecoveryAnchorTrustPolicy } from '../src/notification-recovery-anchor-trust-policy.js';

// Strict v1 conformance across the recovery-anchor family
// (docs/WHITEPAPER.md section 12; AUDIT_CURRENT_ZION P2-17). Reproduced
// before fixing: unknown fields and non-canonical signatures verified.
test('anchor family rejects unknown fields and non-canonical signatures', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const head = 'a'.repeat(64);

  const witness = createNotificationRecoveryAnchorFreshnessWitness({
    witnessId: 'w1', sequence: 1, issuedAt: 1000, historyHeadSha256: head, witnessKeyId: 'k1', privateKey,
  });
  const checkWitness = w => verifyNotificationRecoveryAnchorFreshnessWitness({ witness: w, publicKey, now: 2000 }).valid;
  assert.equal(checkWitness(witness), true);
  assert.equal(checkWitness({ ...witness, admin: true }), false);
  assert.equal(checkWitness({ ...witness, signature: `${witness.signature.replace(/=+$/, '')} \n` }), false);

  const challenge = createNotificationRecoveryAnchorWitnessChallenge({ expectedHistoryHeadSha256: head, now: 1000, ttlMs: 30_000 });
  const response = createNotificationRecoveryAnchorWitnessChallengeResponse({
    challenge, witnessId: 'w1', witnessKeyId: 'k1', sequence: 1, issuedAt: 2000, privateKey,
  });
  const checkResponse = r => verifyNotificationRecoveryAnchorWitnessChallengeResponse({
    response: r, publicKey, expectedNonce: challenge.nonce, now: 2000,
  }).valid;
  assert.equal(checkResponse(response), true);
  assert.equal(checkResponse({ ...response, admin: true }), false);
  assert.equal(checkResponse({ ...response, signature: response.signature.replace(/=+$/, '') }), false);

  const event = createNotificationRecoveryAnchorKeyRevocation({
    eventId: 'e1', revokedSignerKeyId: 'k-old', reasonCode: 'KEY_COMPROMISED', issuedAt: 1000,
    authorityPrivateKey: privateKey,
  });
  const checkEvents = events => verifyNotificationRecoveryAnchorKeyRevocations({
    events, authorityPublicKey: publicKey, now: 2000,
  }).valid;
  assert.equal(checkEvents([event]), true);
  assert.equal(checkEvents([{ ...event, admin: true }]), false);
  assert.equal(checkEvents([{ ...event, signature: `${event.signature} ` }]), false);

  const policy = createNotificationRecoveryAnchorTrustPolicy({ signerKeyId: 'k1', publicKey });
  assert.equal(validateNotificationRecoveryAnchorTrustPolicy(policy).valid, true);
  assert.equal(validateNotificationRecoveryAnchorTrustPolicy({ ...policy, admin: true }).valid, false);
  const hidden = Object.defineProperty({ ...policy }, 'extra', { value: 1, enumerable: false });
  assert.equal(validateNotificationRecoveryAnchorTrustPolicy(hidden).valid, false);
  assert.equal(validateNotificationRecoveryAnchorTrustPolicy({ ...policy, [Symbol('extra')]: 1 }).valid, false);
});
