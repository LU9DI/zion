import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import {
  answerStorageChallenge, createStorageChallenge, createStorageCommitment, verifyStorageChallengeResponse,
} from '../src/storage-challenge.js';

// Strict v1 conformance + public vector for sampled storage proofs:
// docs/WHITEPAPER.md section 12 / Fase D (storage proofs) and
// pesquisa/auditorias/AUDIT_CURRENT_ZION.md P2-17.
const vector = JSON.parse(readFileSync(new URL('../docs/storage-challenge-v1-test-vectors.json', import.meta.url), 'utf8'));
const data = Buffer.alloc(5000);
for (let i = 0; i < data.length; i += 1) data[i] = i % 251;

test('storage challenge v1 vector reproduces commitment, proofs and verification', () => {
  assert.deepEqual({ ...createStorageCommitment(data, { leafSize: 1024 }) }, vector.commitment);
  const reproduced = answerStorageChallenge(data, vector.challenge);
  assert.deepEqual(JSON.parse(JSON.stringify(reproduced)), vector.response);
  assert.deepEqual(verifyStorageChallengeResponse({ challenge: vector.challenge, response: vector.response }),
    { ok: true, verifiedSamples: 3, challengeId: vector.challenge.challengeId });
  // Independently recompute one leaf-to-root path from the published bytes.
  const sample = vector.response.samples[1];
  let hash = createHash('sha256')
    .update(Buffer.concat([Buffer.from([0]), Buffer.from(String(sample.index)), Buffer.from([0]), Buffer.from(sample.bytes, 'base64')]))
    .digest();
  for (const step of sample.proof) {
    const sibling = Buffer.from(step.hash, 'hex');
    hash = createHash('sha256')
      .update(Buffer.concat([Buffer.from([1]), ...(step.side === 'left' ? [sibling, hash] : [hash, sibling])]))
      .digest();
  }
  assert.equal(hash.toString('hex'), vector.commitment.root);
});

test('strict conformance rejects unknown fields, non-canonical bytes, inconsistent geometry', () => {
  const { challenge, response } = vector;
  const s0 = response.samples[0];
  for (const bad of [
    { challenge: { ...challenge, admin: true }, response },
    { challenge, response: { ...response, extra: 1 } },
    { challenge, response: { ...response, samples: [{ ...s0, extra: 1 }, ...response.samples.slice(1)] } },
    { challenge, response: { ...response, samples: [{ ...s0, bytes: `${s0.bytes.replace(/=+$/, '')} \n` }, ...response.samples.slice(1)] } },
    { challenge: { ...challenge, leafCount: 999 }, response },
    { challenge: { ...challenge, indices: [0, 0, 4] }, response },
    { challenge, response, maxResponseBytes: 'x' },
  ]) {
    assert.equal(verifyStorageChallengeResponse(bad).ok, false);
  }
  assert.throws(() => createStorageChallenge({
    commitment: { ...vector.commitment, leafCount: 999, byteLength: 10 },
  }), /Invalid storage challenge/);
  assert.throws(() => answerStorageChallenge(data, { ...challenge, indices: [0, 99] }), /Invalid storage challenge/);
});

test('seeded adversarial mutations of the response never verify', () => {
  const { challenge, response } = vector;
  let state = 0x1b873593;
  const next = () => { state = (state * 1664525 + 1013904223) >>> 0; return state; };
  for (let i = 0; i < 200; i += 1) {
    const mutated = structuredClone(response);
    const sample = mutated.samples[next() % mutated.samples.length];
    const field = ['index', 'bytes', 'proof'][next() % 3];
    if (field === 'index') sample.index += 1;
    else if (field === 'bytes') {
      const bytes = Buffer.from(sample.bytes, 'base64');
      bytes[next() % bytes.length] ^= 1;
      sample.bytes = bytes.toString('base64');
    } else {
      const step = sample.proof[next() % sample.proof.length];
      step.hash = (step.hash[0] === 'a' ? 'b' : 'a') + step.hash.slice(1);
    }
    assert.equal(verifyStorageChallengeResponse({ challenge, response: mutated }).ok, false, `mutation ${i} on ${field}`);
  }
});
