import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash } from 'node:crypto';
import { createStorageCommitment, answerStorageChallenge } from '../src/storage-challenge.js';
import { StorageAuditSessions, signStorageAuditResponse } from '../src/storage-audit-sessions.js';

function identity() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
  return { publicKeyPem, privateKey, nodeId: createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex') };
}
const data = Buffer.alloc(9000, 31);
const commitment = () => createStorageCommitment(data, { leafSize: 512 });
const proof = (envelope, peer) => signStorageAuditResponse({ response: answerStorageChallenge(data, envelope.challenge), peerIdentity: peer });

test('not-admitted peer consumes no audit session slot and persists nothing', () => {
  const auditor = identity(), peer = identity(), sybil = identity();
  let saves = 0;
  const stateStore = { load: () => ({ pending: [], consumed: [] }), save: () => { saves += 1; } };
  const sessions = new StorageAuditSessions({ auditorIdentity: auditor, maxPending: 1, stateStore,
    authorizePeer: id => id === peer.nodeId });
  assert.throws(() => sessions.issue({ commitment: commitment(), peerNodeId: sybil.nodeId }),
    { code: 'ZION_AUDIT_NOT_ADMITTED' });
  assert.equal(sessions.pendingCount, 0);
  assert.equal(saves, 0);
  const envelope = sessions.issue({ commitment: commitment(), peerNodeId: peer.nodeId });
  assert.equal(sessions.pendingCount, 1);
  assert.equal(sessions.verify({ envelope, signedResponse: proof(envelope, peer) }).ok, true);
});

test('revocation after issuance refuses the proof pre-verify and frees the slot, persisted', () => {
  const auditor = identity(), peer = identity();
  let trustCalls = 0, saved = { pending: [], consumed: [] };
  const stateStore = { load: () => saved, save: state => { saved = state; } };
  const sessions = new StorageAuditSessions({ auditorIdentity: auditor, maxPending: 1, stateStore,
    authorizePeer: () => true, isTrustedPeer: () => { trustCalls += 1; return true; } });
  const envelope = sessions.issue({ commitment: commitment(), peerNodeId: peer.nodeId });
  sessions.revokePeer(peer.nodeId); // tombstone wins over authorizer true
  assert.equal(sessions.pendingCount, 0);
  assert.equal(saved.pending.length, 0);
  const result = sessions.verify({ envelope, signedResponse: proof(envelope, peer) });
  assert.equal(result.ok, false);
  assert.equal(trustCalls, 0);
  assert.throws(() => sessions.issue({ commitment: commitment(), peerNodeId: peer.nodeId }),
    { code: 'ZION_AUDIT_NOT_ADMITTED' });
  const restarted = new StorageAuditSessions({ auditorIdentity: auditor, stateStore });
  assert.equal(restarted.pendingCount, 0);
});

test('authorizer flipping to not-admitted refuses verify without consuming the challenge', () => {
  const auditor = identity(), peer = identity();
  let admitted = true, trustCalls = 0;
  const sessions = new StorageAuditSessions({ auditorIdentity: auditor,
    authorizePeer: () => admitted, isTrustedPeer: () => { trustCalls += 1; return true; } });
  const envelope = sessions.issue({ commitment: commitment(), peerNodeId: peer.nodeId });
  admitted = false;
  assert.deepEqual(sessions.verify({ envelope, signedResponse: proof(envelope, peer) }),
    { ok: false, reason: 'peer-not-admitted' });
  assert.equal(trustCalls, 0);
  assert.equal(sessions.pendingCount, 1); // not consumed, not counted
  admitted = true; // re-admission within TTL still verifies exactly once
  assert.equal(sessions.verify({ envelope, signedResponse: proof(envelope, peer) }).ok, true);
  assert.equal(sessions.verify({ envelope, signedResponse: proof(envelope, peer) }).reason, 'replay');
});

test('fail-closed authorizer issues and verifies nothing; bad option type throws', () => {
  const auditor = identity(), peer = identity();
  for (const authorizePeer of [() => { throw new Error('x'); }, () => 1, () => 'true', async () => true]) {
    const sessions = new StorageAuditSessions({ auditorIdentity: auditor, authorizePeer });
    assert.throws(() => sessions.issue({ commitment: commitment(), peerNodeId: peer.nodeId }),
      { code: 'ZION_AUDIT_NOT_ADMITTED' });
    assert.equal(sessions.pendingCount, 0);
  }
  assert.throws(() => new StorageAuditSessions({ auditorIdentity: auditor, authorizePeer: true }), TypeError);
  // No authorizer: previous behavior unchanged.
  const plain = new StorageAuditSessions({ auditorIdentity: auditor });
  const envelope = plain.issue({ commitment: commitment(), peerNodeId: peer.nodeId });
  assert.equal(plain.verify({ envelope, signedResponse: proof(envelope, peer) }).ok, true);
});
