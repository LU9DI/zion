import test from 'node:test';
import { mlKemSupported, skipWithoutMlKem } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import {
  decryptSocialMessage, encryptSocialMessage, generateHybridSocialIdentityKeys,
  generateSocialIdentityKeys, verifySocialEnvelopeSignature,
} from '../src/social-message-protocol.js';
import { isHybridKemSupported, requireHybridKemSupport } from '../src/file-key-sharing.js';

const canonical = v => Array.isArray(v) ? `[${v.map(canonical).join(',')}]`
  : v && typeof v === 'object'
    ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
    : JSON.stringify(v);
const resign = (env, sender) => {
  const { signature: _s, ...unsigned } = env;
  return { ...unsigned, signature: sign(null, Buffer.from(canonical(unsigned)),
    sender.signingPrivateKeyPem).toString('base64') };
};
const flipB64 = (env, field) => {
  const b = Buffer.from(env[field], 'base64'); b[0] ^= 1;
  return { ...env, [field]: b.toString('base64') };
};
const median = xs => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];

function setup() {
  const sender = generateSocialIdentityKeys();
  const recipient = generateHybridSocialIdentityKeys();
  const base = { senderId: 'alice', recipientId: 'bob', plaintext: 'olá PQ 🔐',
    senderSigningPrivateKeyPem: sender.signingPrivateKeyPem,
    senderSigningPublicKeyPem: sender.signingPublicKeyPem,
    recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem };
  const hybridEnv = encryptSocialMessage({ ...base, recipientMlKemPublicKeyPem: recipient.mlKemPublicKeyPem });
  const dec = (envelope, extra = {}) => decryptSocialMessage({ envelope, recipientId: 'bob',
    recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem,
    recipientMlKemPrivateKeyPem: recipient.mlKemPrivateKeyPem, ...extra });
  return { sender, recipient, base, hybridEnv, dec };
}

test('cycle1: hybrid social roundtrip 100/100, overhead measured', skipWithoutMlKem, () => {
  assert.equal(isHybridKemSupported(), mlKemSupported);
  const sender = generateSocialIdentityKeys();
  const texts = ['', 'a', 'olá PQ 🔐'.repeat(50), 'x'.repeat(4096)];
  let ok = 0;
  for (let i = 0; i < 100; i++) {
    const recipient = generateHybridSocialIdentityKeys();
    const plaintext = texts[i % texts.length];
    const env = encryptSocialMessage({ senderId: 'alice', recipientId: 'bob', plaintext,
      senderSigningPrivateKeyPem: sender.signingPrivateKeyPem,
      senderSigningPublicKeyPem: sender.signingPublicKeyPem,
      recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem,
      recipientMlKemPublicKeyPem: recipient.mlKemPublicKeyPem });
    assert.equal(env.version, 2);
    assert.equal(Buffer.from(env.kemCiphertext, 'base64').length, 1088);
    assert.equal(verifySocialEnvelopeSignature(env), true);
    assert.equal(decryptSocialMessage({ envelope: env, recipientId: 'bob',
      recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem,
      recipientMlKemPrivateKeyPem: recipient.mlKemPrivateKeyPem, requireHybrid: true }), plaintext);
    ok++;
  }
  assert.equal(ok, 100);
  const { recipient, base, hybridEnv, dec } = setup();
  const classical = encryptSocialMessage(base);
  const t = fn => { const xs = []; for (let i = 0; i < 21; i++) {
    const t0 = performance.now(); fn(); xs.push(performance.now() - t0); } return median(xs); };
  const encH = t(() => encryptSocialMessage({ ...base, recipientMlKemPublicKeyPem: recipient.mlKemPublicKeyPem }));
  const decH = t(() => dec(hybridEnv));
  const encC = t(() => encryptSocialMessage(base));
  const decC = t(() => decryptSocialMessage({ envelope: classical, recipientId: 'bob',
    recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem }));
  console.log(`social envelope JSON v1=${JSON.stringify(classical).length}B v2=${JSON.stringify(hybridEnv).length}B ` +
    `median ms enc v1=${encC.toFixed(3)} v2=${encH.toFixed(3)} dec v1=${decC.toFixed(3)} v2=${decH.toFixed(3)}`);
  assert.ok(encH < 50 && decH < 50);
});

test('cycle1: tamper (incl. re-signed) and wrong keys rejected 100%', skipWithoutMlKem, () => {
  const { sender, recipient, hybridEnv, dec } = setup();
  const other = generateHybridSocialIdentityKeys();
  const eph = generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const variants = [
    flipB64(hybridEnv, 'kemCiphertext'), flipB64(hybridEnv, 'nonce'),
    flipB64(hybridEnv, 'ciphertext'), flipB64(hybridEnv, 'tag'),
    { ...hybridEnv, ephemeralPublicKeyPem: eph },
    { ...hybridEnv, salt: '00'.repeat(32) },
    { ...hybridEnv, recipientMlKemKeyId: '00'.repeat(32) },
  ];
  for (const v of variants) {
    assert.throws(() => dec(v));
    assert.throws(() => dec(resign(v, sender)), 're-signed tamper must fail at combiner/GCM');
  }
  assert.throws(() => dec(hybridEnv, { recipientEncryptionPrivateKeyPem: other.encryptionPrivateKeyPem }));
  assert.throws(() => dec(hybridEnv, { recipientMlKemPrivateKeyPem: other.mlKemPrivateKeyPem }));
  // mismatched pair: X25519 of recipient + ML-KEM of other already covered;
  // and X25519 of other + ML-KEM of recipient:
  assert.throws(() => decryptSocialMessage({ envelope: hybridEnv, recipientId: 'bob',
    recipientEncryptionPrivateKeyPem: other.encryptionPrivateKeyPem,
    recipientMlKemPrivateKeyPem: recipient.mlKemPrivateKeyPem }));
});

test('cycle1: downgrade rejected 100%, classical default intact', skipWithoutMlKem, () => {
  const { sender, recipient, base, hybridEnv, dec } = setup();
  const classical = encryptSocialMessage(base);
  assert.equal(classical.version, 1);
  assert.deepEqual(Object.keys(classical).sort(), ['ciphertext', 'createdAt', 'ephemeralPublicKeyPem',
    'id', 'nonce', 'recipientId', 'salt', 'senderId', 'senderSigningPublicKeyPem', 'signature', 'tag', 'version']);
  assert.equal(decryptSocialMessage({ envelope: classical, recipientId: 'bob',
    recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem }), base.plaintext);
  const { kemCiphertext: _k, recipientMlKemKeyId: _r, ...stripped } = hybridEnv;
  assert.throws(() => dec(stripped));
  assert.throws(() => dec(resign({ ...stripped, version: 1 }, sender)));
  assert.throws(() => decryptSocialMessage({ envelope: classical, recipientId: 'bob',
    recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem, requireHybrid: true }));
  assert.throws(() => decryptSocialMessage({ envelope: hybridEnv, recipientId: 'bob',
    recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem }));
  assert.throws(() => decryptSocialMessage({ envelope: classical, recipientId: 'bob',
    recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem,
    recipientMlKemPrivateKeyPem: recipient.mlKemPrivateKeyPem }));
  assert.throws(() => encryptSocialMessage({ ...base,
    recipientMlKemPublicKeyPem: recipient.encryptionPublicKeyPem }), /ML-KEM-768/);
  assert.equal(verifySocialEnvelopeSignature(stripped), false);
  assert.throws(() => requireHybridKemSupport(() => false),
    err => err.code === 'ZION_HYBRID_KEM_UNSUPPORTED');
});

test('hybrid social feature-detect: opt-in fails closed without ML-KEM runtime', () => {
  assert.throws(() => requireHybridKemSupport(() => false),
    (e) => e?.code === 'ZION_HYBRID_KEM_UNSUPPORTED');
  if (!mlKemSupported) {
    assert.throws(() => requireHybridKemSupport(),
      (e) => e?.code === 'ZION_HYBRID_KEM_UNSUPPORTED');
    assert.throws(() => generateHybridSocialIdentityKeys(),
      (e) => e?.code === 'ZION_HYBRID_KEM_UNSUPPORTED');
  }
});
