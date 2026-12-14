import test from 'node:test';
import { skipWithoutMlKem } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { sign } from 'node:crypto';
import {
  decryptSocialMessage, encryptSocialMessage, generateHybridSocialIdentityKeys,
  generateSocialIdentityKeys, verifySocialEnvelopeSignature,
} from '../src/social-message-protocol.js';

const canonical = v => Array.isArray(v) ? `[${v.map(canonical).join(',')}]`
  : v && typeof v === 'object'
    ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
    : JSON.stringify(v);
const resign = (env, sender) => {
  const { signature: _s, ...unsigned } = env;
  return { ...unsigned, signature: sign(null, Buffer.from(canonical(unsigned)),
    sender.signingPrivateKeyPem).toString('base64') };
};
const median = xs => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const bucketFor = n => [256, 1024, 4096, 16384, 65536, 131072].find(b => n + 4 <= b);

test('cycle3: padded roundtrip 100/100, ciphertext constant per bucket', skipWithoutMlKem, () => {
  const sender = generateSocialIdentityKeys();
  const recipient = generateHybridSocialIdentityKeys();
  const lengths = [0, 1, 251, 252, 253, 1000, 4092, 4093, 20000, 65536];
  let ok = 0;
  for (let i = 0; i < 100; i++) {
    const n = lengths[i % lengths.length];
    const plaintext = 'x'.repeat(n);
    const hybrid = i % 2 === 1;
    const env = encryptSocialMessage({ senderId: 'alice', recipientId: 'bob', plaintext,
      senderSigningPrivateKeyPem: sender.signingPrivateKeyPem,
      senderSigningPublicKeyPem: sender.signingPublicKeyPem,
      recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem,
      ...(hybrid ? { recipientMlKemPublicKeyPem: recipient.mlKemPublicKeyPem } : {}),
      padToBucket: true });
    assert.equal(env.padding, 'bucket-v1');
    assert.equal(Buffer.from(env.ciphertext, 'base64').length, bucketFor(n),
      `ct must equal bucket for plaintext ${n}B`);
    assert.equal(verifySocialEnvelopeSignature(env), true);
    assert.equal(decryptSocialMessage({ envelope: env, recipientId: 'bob',
      recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem,
      ...(hybrid ? { recipientMlKemPrivateKeyPem: recipient.mlKemPrivateKeyPem } : {}),
      requirePadded: true }), plaintext);
    ok++;
  }
  assert.equal(ok, 100);
  // Same bucket, different exact lengths -> identical ciphertext length.
  const mk = n => encryptSocialMessage({ senderId: 'alice', recipientId: 'bob',
    plaintext: 'y'.repeat(n), senderSigningPrivateKeyPem: sender.signingPrivateKeyPem,
    senderSigningPublicKeyPem: sender.signingPublicKeyPem,
    recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem, padToBucket: true });
  assert.equal(Buffer.from(mk(10).ciphertext, 'base64').length,
    Buffer.from(mk(200).ciphertext, 'base64').length);
  const base = { senderId: 'alice', recipientId: 'bob', plaintext: 'hello',
    senderSigningPrivateKeyPem: sender.signingPrivateKeyPem,
    senderSigningPublicKeyPem: sender.signingPublicKeyPem,
    recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem };
  const plain = encryptSocialMessage(base);
  const padded = encryptSocialMessage({ ...base, padToBucket: true });
  const t = fn => { const xs = []; for (let i = 0; i < 21; i++) {
    const t0 = performance.now(); fn(); xs.push(performance.now() - t0); } return median(xs); };
  const encP = t(() => encryptSocialMessage({ ...base, padToBucket: true }));
  const decP = t(() => decryptSocialMessage({ envelope: padded, recipientId: 'bob',
    recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem }));
  console.log(`padding: plaintext=5B ct plain=${Buffer.from(plain.ciphertext, 'base64').length}B ` +
    `padded=${Buffer.from(padded.ciphertext, 'base64').length}B JSON plain=${JSON.stringify(plain).length}B ` +
    `padded=${JSON.stringify(padded).length}B median ms encPadded=${encP.toFixed(3)} decPadded=${decP.toFixed(3)}`);
  assert.ok(encP < 50 && decP < 50);
});

test('cycle3: tamper/downgrade rejected, unpadded default intact', () => {
  const sender = generateSocialIdentityKeys();
  const recipient = generateSocialIdentityKeys();
  const base = { senderId: 'alice', recipientId: 'bob', plaintext: 'hello',
    senderSigningPrivateKeyPem: sender.signingPrivateKeyPem,
    senderSigningPublicKeyPem: sender.signingPublicKeyPem,
    recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem };
  const dec = (envelope, extra = {}) => decryptSocialMessage({ envelope, recipientId: 'bob',
    recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem, ...extra });
  const plain = encryptSocialMessage(base);
  assert.equal('padding' in plain, false);
  assert.equal(dec(plain), 'hello');
  assert.throws(() => dec(plain, { requirePadded: true }));
  const padded = encryptSocialMessage({ ...base, padToBucket: true });
  // Pad-region bit-flip (last ct byte), re-signed: GCM must reject.
  const ct = Buffer.from(padded.ciphertext, 'base64'); ct[ct.length - 1] ^= 1;
  assert.throws(() => dec(resign({ ...padded, ciphertext: ct.toString('base64') }, sender)));
  const { padding: _p, ...stripped } = padded;
  assert.throws(() => dec(stripped));
  assert.throws(() => dec(resign(stripped, sender), { requirePadded: true }));
  assert.throws(() => dec(resign({ ...padded, padding: 'bucket-v2' }, sender)));
  assert.equal(verifySocialEnvelopeSignature({ ...padded, padding: 'bucket-v2' }), false);
});
