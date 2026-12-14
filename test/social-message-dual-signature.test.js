import test from 'node:test';
import { skipWithoutPq } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { sign } from 'node:crypto';
import {
  decryptSocialMessage, encryptSocialMessage, generateDualSocialIdentityKeys,
  generateHybridSocialIdentityKeys, generateSocialIdentityKeys,
  verifySocialEnvelopeSignature,
} from '../src/social-message-protocol.js';

const canonical = v => Array.isArray(v) ? `[${v.map(canonical).join(',')}]`
  : v && typeof v === 'object'
    ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
    : JSON.stringify(v);
const flip = (env, field) => {
  const b = Buffer.from(env[field], 'base64'); b[0] ^= 1;
  return { ...env, [field]: b.toString('base64') };
};
const median = xs => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];

function setup() {
  const sender = generateDualSocialIdentityKeys();
  const recipient = generateHybridSocialIdentityKeys();
  const base = { senderId: 'alice', recipientId: 'bob', plaintext: 'dual olá 🔐',
    senderSigningPrivateKeyPem: sender.signingPrivateKeyPem,
    senderSigningPublicKeyPem: sender.signingPublicKeyPem,
    recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem,
    senderMlDsaPrivateKeyPem: sender.mlDsaPrivateKeyPem,
    senderMlDsaPublicKeyPem: sender.mlDsaPublicKeyPem };
  const dec = (envelope, extra = {}) => decryptSocialMessage({ envelope, recipientId: 'bob',
    recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem, ...extra });
  return { sender, recipient, base, dec };
}

test('cycle1: dual envelope roundtrip 30/30 classical/hybrid/padded, overhead', skipWithoutPq, (t) => {
  const { sender, recipient, base, dec } = setup();
  let ok = 0;
  for (let i = 0; i < 30; i++) {
    const mode = i % 3;
    const env = encryptSocialMessage({ ...base, plaintext: `msg-${i}-🔐`,
      ...(mode === 1 ? { recipientMlKemPublicKeyPem: recipient.mlKemPublicKeyPem } : {}),
      ...(mode === 2 ? { padToBucket: true } : {}) });
    assert.equal(Buffer.from(env.mlDsaSignature, 'base64').length, 3309);
    assert.equal(env.senderMlDsaKeyId, sender.mlDsaKeyId);
    assert.equal(verifySocialEnvelopeSignature(env,
      { requireDualSignature: true, trustedSenderMlDsaKeyId: sender.mlDsaKeyId }), true);
    assert.equal(dec(env, { requireDualSignature: true,
      ...(mode === 1 ? { recipientMlKemPrivateKeyPem: recipient.mlKemPrivateKeyPem } : {}) }),
      `msg-${i}-🔐`);
    ok++;
  }
  assert.equal(ok, 30);
  const plain = encryptSocialMessage({ ...base,
    senderMlDsaPrivateKeyPem: undefined, senderMlDsaPublicKeyPem: undefined });
  const dual = encryptSocialMessage(base);
  assert.ok(!('mlDsaSignature' in plain) && !('senderMlDsaKeyId' in plain));
  const times = [];
  for (let i = 0; i < 21; i++) {
    const s = performance.now();
    verifySocialEnvelopeSignature(dual, { allowDualSignature: true });
    times.push(performance.now() - s);
  }
  t.diagnostic(`dual envelope JSON ${Buffer.byteLength(JSON.stringify(plain))}B -> ` +
    `${Buffer.byteLength(JSON.stringify(dual))}B; median dual verify ${median(times).toFixed(3)}ms`);
});

test('cycle1: tamper/downgrade matrix 100% rejected, default control intact', skipWithoutPq, () => {
  const { sender, base, dec } = setup();
  const dual = encryptSocialMessage(base);
  const other = generateDualSocialIdentityKeys();
  const allow = { allowDualSignature: true };
  // Ciphertext flip re-signed with Ed25519 only: ML-DSA half must fail.
  const ctFlip = flip(dual, 'ciphertext');
  const { signature: _s, mlDsaSignature: _m, ...unsigned } = ctFlip;
  const resignedEdOnly = { ...unsigned, mlDsaSignature: dual.mlDsaSignature,
    signature: sign(null, Buffer.from(canonical(unsigned)),
      sender.signingPrivateKeyPem).toString('base64') };
  const stripped = { ...dual };
  delete stripped.mlDsaSignature; delete stripped.senderMlDsaPublicKeyPem;
  delete stripped.senderMlDsaKeyId;
  const cases = [
    flip(dual, 'mlDsaSignature'), flip(dual, 'signature'),
    { ...dual, senderMlDsaPublicKeyPem: other.mlDsaPublicKeyPem,
      senderMlDsaKeyId: other.mlDsaKeyId },
    stripped, resignedEdOnly, { ...dual, recipientId: 'mallory' },
  ];
  for (const env of cases) {
    assert.equal(verifySocialEnvelopeSignature(env, allow), false);
    assert.throws(() => dec(env, allow));
  }
  // Gating: dual into default, non-dual under require, wrong trusted id,
  // ML-DSA trust option on non-dual.
  assert.equal(verifySocialEnvelopeSignature(dual), false);
  assert.throws(() => dec(dual), /not allowed/);
  const plainSender = generateSocialIdentityKeys();
  const plain = encryptSocialMessage({ ...base,
    senderSigningPrivateKeyPem: plainSender.signingPrivateKeyPem,
    senderSigningPublicKeyPem: plainSender.signingPublicKeyPem,
    senderMlDsaPrivateKeyPem: undefined, senderMlDsaPublicKeyPem: undefined });
  assert.equal(verifySocialEnvelopeSignature(plain), true); // default control
  assert.equal(dec(plain), base.plaintext);
  assert.equal(verifySocialEnvelopeSignature(plain, { requireDualSignature: true }), false);
  assert.throws(() => dec(plain, { requireDualSignature: true }), /required/);
  assert.equal(verifySocialEnvelopeSignature(dual,
    { allowDualSignature: true, trustedSenderMlDsaKeyId: other.mlDsaKeyId }), false);
  assert.throws(() => dec(dual,
    { allowDualSignature: true, trustedSenderMlDsaKeyId: other.mlDsaKeyId }), /trusted/);
  assert.equal(verifySocialEnvelopeSignature(plain,
    { trustedSenderMlDsaKeyId: sender.mlDsaKeyId }), false);
  assert.throws(() => dec(plain, { trustedSenderMlDsaKeyId: sender.mlDsaKeyId }), /non-dual/);
  // Mint-time mismatch / half pair fail closed.
  assert.throws(() => encryptSocialMessage({ ...base,
    senderMlDsaPublicKeyPem: other.mlDsaPublicKeyPem }), /matching ML-DSA/);
  assert.throws(() => encryptSocialMessage({ ...base,
    senderMlDsaPublicKeyPem: undefined }), /both/);
});
