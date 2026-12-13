import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { solveNodeProofOfWork, verifyNodeProofOfWork } from '../src/node-proof-of-work.js';

test('proof of work is bound to the existing public-key-derived node ID', async () => {
  const identity = createNodeIdentity();
  const proof = await solveNodeProofOfWork({ publicKeyPem: identity.publicKeyPem, nodeId: identity.nodeId, difficultyBits: 8, maxAttempts: 100_000 });
  assert.equal(verifyNodeProofOfWork({ publicKeyPem: identity.publicKeyPem, ...proof, expectedNodeId: identity.nodeId }), true);
  assert.equal(verifyNodeProofOfWork({ publicKeyPem: identity.publicKeyPem, ...proof, expectedNodeId: 'f'.repeat(64) }), false);
  assert.equal(verifyNodeProofOfWork({ publicKeyPem: identity.publicKeyPem, ...proof, difficultyBits: 28, expectedNodeId: identity.nodeId }), false);
});

test('proof of work validates bounds and supports cancellation', async () => {
  const identity = createNodeIdentity();
  await assert.rejects(solveNodeProofOfWork({ publicKeyPem: identity.publicKeyPem, nodeId: identity.nodeId, difficultyBits: 29 }), /difficultyBits/);
  const controller = new AbortController();
  controller.abort(new Error('cancelled'));
  await assert.rejects(solveNodeProofOfWork({ publicKeyPem: identity.publicKeyPem, nodeId: identity.nodeId, difficultyBits: 28, signal: controller.signal }), /cancelled/);
  assert.equal(verifyNodeProofOfWork({ publicKeyPem: identity.publicKeyPem, nonce: '01', difficultyBits: 1, expectedNodeId: identity.nodeId }), false);
});

test('proof of work solver refuses extra presented option fields', async () => {
  const identity = createNodeIdentity();
  const base = { publicKeyPem: identity.publicKeyPem, nodeId: identity.nodeId, difficultyBits: 0 };
  const hidden = { ...base }; Object.defineProperty(hidden, 'bogus', { value: 1 });
  for (const options of [{ ...base, bogus: 1 }, hidden, { ...base, [Symbol('bogus')]: 1 }]) {
    await assert.rejects(solveNodeProofOfWork(options), /Unknown proof-of-work option/);
  }
});

test('proof of work verification refuses extra presented option fields', async () => {
  const identity = createNodeIdentity();
  const proof = await solveNodeProofOfWork({ publicKeyPem: identity.publicKeyPem, nodeId: identity.nodeId, difficultyBits: 0 });
  const base = { publicKeyPem: identity.publicKeyPem, ...proof, expectedNodeId: identity.nodeId };
  assert.equal(verifyNodeProofOfWork(base), true);
  const hidden = { ...base }; Object.defineProperty(hidden, 'bogus', { value: 1 });
  for (const options of [{ ...base, bogus: 1 }, hidden, { ...base, [Symbol('bogus')]: 1 }]) {
    assert.throws(() => verifyNodeProofOfWork(options), /Unknown proof-of-work verification option/);
  }
  assert.equal(verifyNodeProofOfWork({ ...base, nodeId: 'f'.repeat(64) }), false);
});

test('proof of work solver refuses coerced startNonce values', async () => {
  const identity = createNodeIdentity();
  const base = { publicKeyPem: identity.publicKeyPem, nodeId: identity.nodeId, difficultyBits: 0 };
  for (const startNonce of [true, '0x10', '', 5]) {
    await assert.rejects(solveNodeProofOfWork({ ...base, startNonce }), /Invalid startNonce/);
  }
  const proof = await solveNodeProofOfWork({ ...base, startNonce: 7n });
  assert.equal(proof.nonce, '7');
});
