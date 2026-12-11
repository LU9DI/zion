import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { createFileKeyEnvelope, openFileKeyEnvelope } from '../src/file-key-sharing.js';
import { createNodeIdentity } from '../src/peer-security.js';

// Public test vector + adversarial mutations: docs/WHITEPAPER.md section 12
// (keep public test vectors), docs/BITCOIN_SECURITY_PRINCIPLES.md (vectors
// before interoperability) and pesquisa/auditorias/AUDIT_CURRENT_ZION.md
// P2-17. All seeds/file key in the vector file are public test-only values.
const vector = JSON.parse(readFileSync(new URL('../docs/file-key-envelope-v1-test-vectors.json', import.meta.url), 'utf8'));

function recipientPrivateKeyPem() {
  const der = Buffer.concat([
    Buffer.from('302e020100300506032b656e04220420', 'hex'),
    Buffer.from(vector.recipient.seedHex, 'hex'),
  ]);
  return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })
    .export({ type: 'pkcs8', format: 'pem' }).toString();
}

test('file-key envelope v1 vector opens through the public API', () => {
  const recipientPublicKey = createPublicKey(vector.recipient.publicKeyPem);
  assert.equal(
    createHash('sha256').update(recipientPublicKey.export({ type: 'spki', format: 'der' })).digest('hex'),
    vector.recipient.recipientKeyId,
  );
  const opened = openFileKeyEnvelope(vector.envelope, recipientPrivateKeyPem(), {
    expectedCid: vector.cid,
    expectedSenderNodeId: vector.sender.nodeId,
  });
  assert.equal(opened.fileKey.toString('hex'), vector.fileKeyHex);
  assert.equal(opened.cid, vector.cid);
  assert.equal(opened.senderNodeId, vector.sender.nodeId);
  assert.equal(opened.recipientKeyId, vector.recipient.recipientKeyId);
  opened.fileKey.fill(0);
});

test('small-order X25519 recipient keys are rejected with a clean error', () => {
  const sender = createNodeIdentity();
  for (const u of [Buffer.alloc(32), Buffer.concat([Buffer.from([1]), Buffer.alloc(31)])]) {
    const der = Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), u]);
    const pem = createPublicKey({ key: der, format: 'der', type: 'spki' })
      .export({ type: 'spki', format: 'pem' }).toString();
    assert.throws(
      () => createFileKeyEnvelope(sender, pem, { cid: vector.cid, fileKey: Buffer.alloc(32, 1) }),
      /Invalid X25519 recipient public key/,
    );
  }
});

test('seeded mutations of a signed file-key envelope never open', () => {
  // Deterministic LCG so failures reproduce exactly; a bounded adversarial
  // sweep, not a substitute for a coverage-guided fuzzer (P2-17). Every
  // mutation must throw: openFileKeyEnvelope never returns a key for a
  // tampered envelope.
  let state = 0x5eed9abc;
  const next = () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state;
  };
  const flip = text => {
    const index = next() % text.length;
    const replacement = text[index] === 'A' ? 'B' : 'A';
    return text.slice(0, index) + replacement + text.slice(index + 1);
  };
  const privateKeyPem = recipientPrivateKeyPem();
  for (let round = 0; round < 300; round += 1) {
    const mutated = JSON.parse(JSON.stringify(vector.envelope));
    switch (next() % 10) {
      case 0: mutated.signature = flip(mutated.signature); break;
      case 1: mutated.payload.ciphertext = flip(mutated.payload.ciphertext); break;
      case 2: mutated.payload.tag = flip(mutated.payload.tag); break;
      case 3: mutated.payload.salt = flip(mutated.payload.salt); break;
      case 4: mutated.payload.nonce = flip(mutated.payload.nonce); break;
      case 5: mutated.payload.cid = flip(mutated.payload.cid); break;
      case 6: mutated.payload.recipientKeyId = flip(mutated.payload.recipientKeyId); break;
      case 7: mutated.payload.ephemeralPublicKeyPem = flip(mutated.payload.ephemeralPublicKeyPem); break;
      case 8: mutated.timestamp += 1 + (next() % 1000); break;
      default: mutated.nodeId = flip(mutated.nodeId); break;
    }
    assert.throws(
      () => openFileKeyEnvelope(mutated, privateKeyPem, { expectedCid: vector.cid }),
      Error,
      `round ${round}`,
    );
  }
});
