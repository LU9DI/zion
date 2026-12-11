import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPrivateKey } from 'node:crypto';
import {
  createSocialMessageAcknowledgement,
  decryptSocialMessage,
  verifySocialEnvelopeSignature,
  verifySocialMessageAcknowledgement,
} from '../src/social-message-protocol.js';

// Deterministic vectors for docs/SOCIAL_MESSAGING_PROTOCOL.md next-step 2
// (versioned canonical wire format + cross-implementation test vectors).
// All seeds in the vector file are public test-only values. The envelope was
// constructed offline with fixed ephemeral key/salt/nonce because
// encryptSocialMessage does not accept injected randomness; this test pins
// what verification and decryption must accept, byte for byte.
const vectors = JSON.parse(readFileSync(new URL('../docs/social-message-v1-test-vectors.json', import.meta.url), 'utf8'));

function pemFromSeed(prefixHex, seedHex) {
  const der = Buffer.concat([Buffer.from(prefixHex, 'hex'), Buffer.from(seedHex, 'hex')]);
  return der;
}

test('social envelope v1 vector verifies and decrypts to the published plaintext', () => {
  const { envelope, plaintext } = vectors.envelopeVector;
  assert.equal(verifySocialEnvelopeSignature(envelope, {
    trustedSenderSigningPublicKeyPem: vectors.sender.signingPublicKeyPem,
  }), true);
  const recipientPrivateKeyPem = createPrivateKey({
    key: pemFromSeed('302e020100300506032b656e04220420', vectors.recipient.encryptionSeedHex),
    format: 'der',
    type: 'pkcs8',
  }).export({ type: 'pkcs8', format: 'pem' });
  assert.equal(decryptSocialMessage({
    envelope,
    recipientId: envelope.recipientId,
    recipientEncryptionPrivateKeyPem: recipientPrivateKeyPem,
    trustedSenderSigningPublicKeyPem: vectors.sender.signingPublicKeyPem,
  }), plaintext);
  // Any tampering with signed routing or ciphertext must fail closed.
  for (const tampered of [
    { ...envelope, recipientId: 'zion:other' },
    { ...envelope, createdAt: envelope.createdAt + 1 },
    { ...envelope, ciphertext: Buffer.from('tampered-ciphertext-bytes!!').toString('base64') },
    { ...envelope, signature: envelope.signature.replace(/^./, envelope.signature[0] === 'A' ? 'B' : 'A') },
  ]) {
    assert.equal(verifySocialEnvelopeSignature(tampered), false);
  }
});

test('social acknowledgement v1 vector reproduces and verifies', () => {
  const { ack, trustedRecipientSigningPublicKeyPem } = vectors.acknowledgementVector;
  const recipientSigningPrivateKeyPem = createPrivateKey({
    key: pemFromSeed('302e020100300506032b657004220420', vectors.sender.signingSeedHex),
    format: 'der',
    type: 'pkcs8',
  }).export({ type: 'pkcs8', format: 'pem' });
  const created = createSocialMessageAcknowledgement({
    recipientId: ack.recipientId,
    queueIds: [...ack.queueIds].reverse(),
    recipientSigningPrivateKeyPem,
    createdAt: ack.createdAt,
  });
  assert.deepEqual(created, ack);
  assert.equal(verifySocialMessageAcknowledgement(ack, {
    trustedRecipientSigningPublicKeyPem,
    now: ack.createdAt,
  }), true);
});
