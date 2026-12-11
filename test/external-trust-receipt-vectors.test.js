import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, verify } from 'node:crypto';
import { createExternalTrustAnchorReceipt, verifyExternalTrustAnchorReceipt } from '../src/external-trust-anchor-receipt.js';

// Strict v1 conformance + public vector for external trust receipts:
// docs/WHITEPAPER.md section 12 (limit extensions, keep public vectors)
// and pesquisa/auditorias/AUDIT_CURRENT_ZION.md P2-17. The seed in the
// vector file is a public test-only value.
const vector = JSON.parse(readFileSync(new URL('../docs/external-trust-receipt-v1-test-vectors.json', import.meta.url), 'utf8'));
const check = receipt => verifyExternalTrustAnchorReceipt({
  receipt, publicKey: vector.authorityPublicKeyPem, now: vector.receipt.issuedAt + 1000,
});

test('external trust receipt v1 vector reproduces and verifies', () => {
  const { receipt } = vector;
  assert.equal(createHash('sha256').update(vector.canonicalPayload).digest('hex'), vector.canonicalPayloadSha256);
  assert.equal(verify(null, Buffer.from(vector.canonicalPayload), vector.authorityPublicKeyPem,
    Buffer.from(receipt.signature, 'base64')), true);
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(vector.authoritySeedHex, 'hex')]);
  const reproduced = createExternalTrustAnchorReceipt({
    authorityId: receipt.authorityId, sequence: receipt.sequence, revision: receipt.revision,
    checkpointSha256: receipt.checkpointSha256, issuedAt: receipt.issuedAt,
    ttlMs: receipt.expiresAt - receipt.issuedAt,
    privateKey: createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }),
  });
  assert.deepEqual({ ...reproduced }, receipt);
  assert.equal(check(receipt).valid, true);
});

test('strict conformance rejects unknown fields and non-canonical signature', () => {
  const { receipt } = vector;
  for (const bad of [
    { ...receipt, admin: true },
    { ...receipt, signature: `${receipt.signature.replace(/=+$/, '')} \n` },
    { ...receipt, signature: 'A'.repeat(500) },
    { ...receipt, issuedAt: -1 },
  ]) {
    assert.equal(check(bad).valid, false);
    assert.equal(check(bad).code, 'receipt-malformed');
  }
});

test('seeded adversarial mutations of the receipt never verify', () => {
  const { receipt } = vector;
  let state = 0x27d4eb2d;
  const next = () => { state = (state * 1664525 + 1013904223) >>> 0; return state; };
  const fields = Object.keys(receipt);
  for (let i = 0; i < 300; i += 1) {
    const mutated = { ...receipt };
    const field = fields[next() % fields.length];
    const value = mutated[field];
    if (typeof value === 'string' && value.length > 0) {
      const at = next() % value.length;
      mutated[field] = value.slice(0, at) + (value[at] === 'A' ? 'B' : 'A') + value.slice(at + 1);
    } else if (typeof value === 'number') {
      mutated[field] = value + 1 + (next() % 1000);
    }
    assert.equal(check(mutated).valid, false, `mutation ${i} on ${field}`);
  }
});
