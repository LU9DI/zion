// Hybrid ML-KEM-768 + X25519 file-key envelope (opt-in v2).
// Thresholds pre-fixed in docs/HYBRID_PQ_FILE_KEY_ENVELOPE.md before
// running. No official KAT vector is available in-repo and none was
// fetched unverified: evidence is roundtrip + tamper + downgrade
// against the Node/OpenSSL implementation.
import test from 'node:test';
import { mlKemSupported, skipWithoutMlDsa, skipWithoutMlKem } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, randomBytes, sign, verify }
  from 'node:crypto';
import { createNodeIdentity, signPeerMessage } from '../src/peer-security.js';
import {
  createFileKeyEnvelope, generateFileKeyRecipientIdentity,
  generateHybridFileKeyRecipientIdentity, isHybridKemSupported,
  openFileKeyEnvelope, requireHybridKemSupport,
} from '../src/file-key-sharing.js';

const cid = 'a'.repeat(64);
const HYBRID_PROTOCOL = 'zion-file-key-envelope-v2-hybrid-mlkem768-x25519';
const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const spkiBytes = (pem) =>
  createPublicKey(pem).export({ type: 'spki', format: 'der' }).length;

test('hybrid feature-detect: runtime-detected, probe failure fail-closed', () => {
  assert.equal(isHybridKemSupported(), mlKemSupported);
  assert.equal(isHybridKemSupported(() => true), true);
  assert.equal(isHybridKemSupported(() => false), false);
  assert.equal(isHybridKemSupported(() => { throw new Error('no ml-kem'); }), false);
  assert.throws(() => requireHybridKemSupport(() => false),
    (e) => e?.code === 'ZION_HYBRID_KEM_UNSUPPORTED');
  if (mlKemSupported) requireHybridKemSupport(); // capable runtime: no throw
  else assert.throws(() => requireHybridKemSupport(),
    (e) => e?.code === 'ZION_HYBRID_KEM_UNSUPPORTED');
  if (!mlKemSupported) assert.throws(
    () => generateHybridFileKeyRecipientIdentity(),
    (e) => e?.code === 'ZION_HYBRID_KEM_UNSUPPORTED');
});

test('experiment: hybrid roundtrip 100/100 + overhead measured', skipWithoutMlKem, () => {
  const sender = createNodeIdentity();
  let ok = 0; const T = 100;
  const createMs = [], openMs = [], keygenMs = [];
  let hybridJson = 0;
  for (let t = 0; t < T; t++) {
    const k0 = performance.now();
    const recipient = generateHybridFileKeyRecipientIdentity();
    keygenMs.push(performance.now() - k0);
    const fileKey = randomBytes(32);
    const c0 = performance.now();
    const envelope = createFileKeyEnvelope(sender, recipient.publicKeyPem,
      { cid, fileKey, recipientMlKemPublicKeyPem: recipient.mlKemPublicKeyPem });
    createMs.push(performance.now() - c0);
    hybridJson = JSON.stringify(envelope).length;
    const o0 = performance.now();
    const opened = openFileKeyEnvelope(envelope, recipient.privateKeyPem,
      { expectedCid: cid, expectedSenderNodeId: sender.nodeId,
        recipientMlKemPrivateKeyPem: recipient.mlKemPrivateKeyPem,
        requireHybrid: true });
    openMs.push(performance.now() - o0);
    if (opened.fileKey.equals(fileKey) && opened.hybrid === true &&
        envelope.payload.protocol === HYBRID_PROTOCOL &&
        Object.keys(envelope.payload).length === 11 &&
        Buffer.from(envelope.payload.kemCiphertext, 'base64').length === 1088 &&
        /^[a-f0-9]{64}$/.test(envelope.payload.mlKemRecipientKeyId)) ok++;
    opened.fileKey.fill(0); fileKey.fill(0);
  }
  // Classical baseline, same sender/recipient shape, for overhead.
  const classical = generateFileKeyRecipientIdentity();
  const hybridId = generateHybridFileKeyRecipientIdentity();
  const cCreate = [], cOpen = []; let classicalJson = 0;
  for (let t = 0; t < T; t++) {
    const fileKey = randomBytes(32);
    const c0 = performance.now();
    const envelope = createFileKeyEnvelope(sender, classical.publicKeyPem,
      { cid, fileKey });
    cCreate.push(performance.now() - c0);
    classicalJson = JSON.stringify(envelope).length;
    const o0 = performance.now();
    const opened = openFileKeyEnvelope(envelope, classical.privateKeyPem);
    cOpen.push(performance.now() - o0);
    assert.ok(opened.fileKey.equals(fileKey));
    assert.equal(opened.hybrid, false);
    opened.fileKey.fill(0); fileKey.fill(0);
  }
  const report = {
    invariantOk: ok, trials: T,
    x25519SpkiBytes: spkiBytes(classical.publicKeyPem),
    mlKem768SpkiBytes: spkiBytes(hybridId.mlKemPublicKeyPem),
    kemCiphertextBytes: 1088,
    envelopeJsonBytes: { classical: classicalJson, hybrid: hybridJson,
      delta: hybridJson - classicalJson },
    medianMs: {
      hybridKeygen: +median(keygenMs).toFixed(3),
      hybridCreate: +median(createMs).toFixed(3),
      hybridOpen: +median(openMs).toFixed(3),
      classicalCreate: +median(cCreate).toFixed(3),
      classicalOpen: +median(cOpen).toFixed(3),
    },
  };
  console.log('zion-hybrid-pq-envelope', JSON.stringify(report));
  assert.equal(ok, T);
  assert.equal(report.x25519SpkiBytes, 44);
  assert.equal(report.mlKem768SpkiBytes, 1206);
  assert.ok(report.medianMs.hybridCreate < 50);
  assert.ok(report.medianMs.hybridOpen < 50);
});

test('controls: classical default is exactly v1, no KEM fields', () => {
  const sender = createNodeIdentity();
  const recipient = generateFileKeyRecipientIdentity();
  const fileKey = randomBytes(32);
  const envelope = createFileKeyEnvelope(sender, recipient.publicKeyPem,
    { cid, fileKey, now: 1000 });
  assert.equal(envelope.payload.protocol, 'zion-file-key-envelope-v1');
  assert.deepEqual(Object.keys(envelope.payload).sort(),
    ['cid', 'ciphertext', 'ephemeralPublicKeyPem', 'nonce', 'protocol',
      'recipientKeyId', 'salt', 'tag', 'type']);
  assert.ok(openFileKeyEnvelope(envelope, recipient.privateKeyPem)
    .fileKey.equals(fileKey));
});

test('controls: tamper re-signed by sender still rejected (combiner/GCM)', skipWithoutMlKem, () => {
  const sender = createNodeIdentity();
  const recipient = generateHybridFileKeyRecipientIdentity();
  const other = generateHybridFileKeyRecipientIdentity();
  const envelope = createFileKeyEnvelope(sender, recipient.publicKeyPem,
    { cid, fileKey: randomBytes(32),
      recipientMlKemPublicKeyPem: recipient.mlKemPublicKeyPem, now: 2000 });
  const open = (msg) => openFileKeyEnvelope(msg, recipient.privateKeyPem,
    { recipientMlKemPrivateKeyPem: recipient.mlKemPrivateKeyPem });
  const flipB64 = (value) => {
    const bytes = Buffer.from(value, 'base64'); bytes[0] ^= 1;
    return bytes.toString('base64');
  };
  // Unsigned tamper: signature layer rejects.
  assert.throws(() => open({ ...envelope, payload: { ...envelope.payload,
    kemCiphertext: flipB64(envelope.payload.kemCiphertext) } }),
    /Invalid key envelope signature/);
  // Re-signed tamper: only combiner/transcript/GCM can reject.
  const mutations = [
    { kemCiphertext: flipB64(envelope.payload.kemCiphertext) },
    { ephemeralPublicKeyPem: other.publicKeyPem },
    { salt: flipB64(envelope.payload.salt) },
    { nonce: flipB64(envelope.payload.nonce) },
    { ciphertext: flipB64(envelope.payload.ciphertext) },
    { tag: flipB64(envelope.payload.tag) },
    { cid: 'b'.repeat(64) },
  ];
  for (const mutation of mutations) {
    const resigned = signPeerMessage(sender,
      { ...envelope.payload, ...mutation }, { now: 2000 });
    assert.throws(() => open(resigned), Error, JSON.stringify(mutation));
  }
});

test('controls: downgrade and wrong keys rejected fail-closed', skipWithoutMlKem, () => {
  const sender = createNodeIdentity();
  const recipient = generateHybridFileKeyRecipientIdentity();
  const other = generateHybridFileKeyRecipientIdentity();
  const fileKey = randomBytes(32);
  const hybrid = createFileKeyEnvelope(sender, recipient.publicKeyPem,
    { cid, fileKey, recipientMlKemPublicKeyPem: recipient.mlKemPublicKeyPem,
      now: 3000 });
  const classical = createFileKeyEnvelope(sender, recipient.publicKeyPem,
    { cid, fileKey, now: 3000 });
  const openHybrid = (msg, x = recipient.privateKeyPem,
    mlkem = recipient.mlKemPrivateKeyPem, extra = {}) =>
    openFileKeyEnvelope(msg, x,
      { recipientMlKemPrivateKeyPem: mlkem, ...extra });
  // Stripped KEM fields (re-signed) / relabelled protocol / alg swap.
  const { mlKemRecipientKeyId: _a, kemCiphertext: _b, ...stripped } =
    hybrid.payload;
  assert.throws(() => openHybrid(signPeerMessage(sender, stripped,
    { now: 3000 })), /Invalid key envelope payload/);
  assert.throws(() => openHybrid(signPeerMessage(sender,
    { ...hybrid.payload, protocol: 'zion-file-key-envelope-v1' },
    { now: 3000 })), /Invalid key envelope payload/);
  assert.throws(() => openHybrid(signPeerMessage(sender,
    { ...hybrid.payload,
      protocol: 'zion-file-key-envelope-v2-hybrid-mlkem512-x25519' },
    { now: 3000 })), /Invalid key envelope payload/);
  // requireHybrid rejects classical; ML-KEM key for classical rejected;
  // hybrid without ML-KEM private key rejected.
  assert.throws(() => openFileKeyEnvelope(classical,
    recipient.privateKeyPem, { requireHybrid: true }),
    /Hybrid key envelope required/);
  assert.throws(() => openHybrid(classical),
    /classical key envelope/);
  assert.throws(() => openFileKeyEnvelope(hybrid, recipient.privateKeyPem),
    /requires the recipient ML-KEM-768 private key/);
  // Wrong X25519 / wrong ML-KEM / mismatched pair.
  assert.throws(() => openHybrid(hybrid, other.privateKeyPem),
    /targets another recipient/);
  assert.throws(() => openHybrid(hybrid, recipient.privateKeyPem,
    other.mlKemPrivateKeyPem), /targets another ML-KEM recipient/);
  // Wrong key types on create.
  assert.throws(() => createFileKeyEnvelope(sender, recipient.publicKeyPem,
    { cid, fileKey, recipientMlKemPublicKeyPem: recipient.publicKeyPem }),
    /ML-KEM-768/);
  assert.throws(() => createFileKeyEnvelope(sender, recipient.publicKeyPem,
    { cid, fileKey, recipientMlKemPublicKeyPem: 'not-a-key' }), /ML-KEM-768/);
});

test('evaluation: ML-DSA-65 sign/verify 20/20, tamper rejected, sizes', skipWithoutMlDsa, () => {
  let ok = 0; const T = 20;
  let sigBytes = 0, pkBytes = 0;
  for (let t = 0; t < T; t++) {
    const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
    const message = randomBytes(64);
    const signature = sign(null, message, privateKey);
    sigBytes = signature.length;
    pkBytes = publicKey.export({ type: 'spki', format: 'der' }).length;
    const tampered = Buffer.from(message); tampered[0] ^= 1;
    const badSig = Buffer.from(signature); badSig[0] ^= 1;
    if (verify(null, message, publicKey, signature) &&
        !verify(null, tampered, publicKey, signature) &&
        !verify(null, message, publicKey, badSig)) ok++;
  }
  const ed = generateKeyPairSync('ed25519');
  console.log('zion-ml-dsa-65-eval', JSON.stringify({
    invariantOk: ok, trials: T, mlDsa65SpkiBytes: pkBytes,
    mlDsa65SignatureBytes: sigBytes,
    ed25519SpkiBytes: ed.publicKey.export({ type: 'spki', format: 'der' }).length,
    ed25519SignatureBytes: sign(null, Buffer.from('x'), ed.privateKey).length,
  }));
  assert.equal(ok, T);
  assert.equal(sigBytes, 3309);
  assert.equal(pkBytes, 1974);
});
