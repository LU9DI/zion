import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, createPublicKey, verify } from 'node:crypto';
import { signPeerMessage, verifyPeerMessage } from '../src/peer-security.js';

// Public test vectors required before interoperability
// (docs/BITCOIN_SECURITY_PRINCIPLES.md, docs/WHITEPAPER.md section 12) plus
// deterministic adversarial mutations of signed envelopes
// (pesquisa/auditorias/AUDIT_CURRENT_ZION.md P2-17). The seed in the vector
// file is a public test-only value, never a real identity.
const vectors = JSON.parse(readFileSync(new URL('../docs/peer-message-v1-test-vectors.json', import.meta.url), 'utf8'));

function testIdentity() {
  const der = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    Buffer.from(vectors.identity.seedHex, 'hex'),
  ]);
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey);
  return {
    privateKey,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    nodeId: createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex'),
  };
}

test('peer message v1 test vectors pin canonical bytes, identity and signatures', () => {
  const identity = testIdentity();
  assert.equal(identity.publicKeyPem, vectors.identity.publicKeyPem);
  assert.equal(identity.nodeId, vectors.identity.nodeId);
  assert.ok(vectors.vectors.length >= 4);
  for (const vector of vectors.vectors) {
    assert.equal(
      createHash('sha256').update(vector.canonicalBody).digest('hex'),
      vector.canonicalBodySha256,
      vector.name,
    );
    // The signature must verify over the published canonical bytes directly,
    // without going through this implementation's serialiser.
    assert.equal(
      verify(null, Buffer.from(vector.canonicalBody), vectors.identity.publicKeyPem, Buffer.from(vector.signature, 'base64')),
      true,
      vector.name,
    );
    const signed = signPeerMessage(identity, vector.payload, { now: vector.timestamp, nonce: vector.nonce });
    assert.equal(signed.signature, vector.signature, vector.name);
    assert.equal(verifyPeerMessage(signed, { now: vector.timestamp }).ok, true, vector.name);
  }
});

test('canonicalisation rejects values with no stable JSON form', () => {
  const identity = testIdentity();
  for (const payload of [
    { a: undefined },
    { a: Number.NaN },
    { a: Number.POSITIVE_INFINITY },
    { a: 1n },
    { a: new Date(0) },
    { a: () => 1 },
  ]) {
    assert.throws(
      () => signPeerMessage(identity, payload, { now: 1000, nonce: 'a'.repeat(32) }),
      TypeError,
    );
  }
});

test('seeded mutations of a signed envelope never verify and never throw', () => {
  const identity = testIdentity();
  const [vector] = vectors.vectors;
  const signed = signPeerMessage(identity, vector.payload, { now: vector.timestamp, nonce: vector.nonce });
  // Deterministic LCG so failures reproduce exactly; this is a bounded
  // adversarial sweep, not a substitute for a coverage-guided fuzzer.
  let state = 0x5eed1234;
  const next = () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state;
  };
  const flip = text => {
    const index = next() % text.length;
    const replacement = text[index] === 'A' ? 'B' : 'A';
    return text.slice(0, index) + replacement + text.slice(index + 1);
  };
  for (let round = 0; round < 500; round += 1) {
    const mutated = { ...signed, payload: { ...signed.payload } };
    switch (next() % 7) {
      case 0: mutated.signature = flip(mutated.signature); break;
      case 1: mutated.payload.seq = signed.payload.seq + 1 + (next() % 1000); break;
      case 2: mutated.timestamp = signed.timestamp + 1 + (next() % 1000); break;
      case 3: mutated.nonce = flip(mutated.nonce); break;
      case 4: mutated.nodeId = flip(mutated.nodeId); break;
      case 5: mutated.publicKeyPem = flip(mutated.publicKeyPem); break;
      default: mutated.version = 2 + (next() % 100); break;
    }
    let result;
    assert.doesNotThrow(() => { result = verifyPeerMessage(mutated, { now: vector.timestamp }); });
    assert.equal(result.ok, false, `round ${round}`);
  }
});
