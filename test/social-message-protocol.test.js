import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createSocialMessageAcknowledgement, decryptSocialMessage, encryptSocialMessage,
  generateSocialIdentityKeys, SocialMessageReplayGuard, verifySocialEnvelopeSignature,
  verifySocialMessageAcknowledgement,
} from '../src/social-message-protocol.js';

function pair() {
  return { sender: generateSocialIdentityKeys(), recipient: generateSocialIdentityKeys() };
}
function message(sender, recipient, extra = {}) {
  return encryptSocialMessage({
    senderId: 'alice', recipientId: 'bob', plaintext: 'Olá, mensagem privada 👋',
    senderSigningPrivateKeyPem: sender.signingPrivateKeyPem,
    senderSigningPublicKeyPem: sender.signingPublicKeyPem,
    recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem,
    id: 'msg-001', createdAt: 1000, ...extra,
  });
}

test('encrypted message round-trips and exposes no plaintext', () => {
  const { sender, recipient } = pair();
  const envelope = message(sender, recipient);
  assert.equal(decryptSocialMessage({ envelope, recipientId: 'bob', recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem, trustedSenderSigningPublicKeyPem: sender.signingPublicKeyPem }), 'Olá, mensagem privada 👋');
  assert.equal(JSON.stringify(envelope).includes('Olá, mensagem privada'), false);
  assert.equal(envelope.version, 1);
});

test('message is bound to intended recipient', () => {
  const { sender, recipient } = pair();
  assert.throws(() => decryptSocialMessage({ envelope: message(sender, recipient), recipientId: 'mallory', recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem }), /different recipient/);
});

test('altered routing metadata or ciphertext is rejected', () => {
  const { sender, recipient } = pair();
  const original = message(sender, recipient);
  assert.throws(() => decryptSocialMessage({ envelope: { ...original, recipientId: 'mallory' }, recipientId: 'mallory', recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem }), /Invalid sender signature/);
  assert.throws(() => decryptSocialMessage({ envelope: { ...original, ciphertext: Buffer.from('alterado').toString('base64') }, recipientId: 'bob', recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem }), /Invalid sender signature/);
});

test('sender key must match a trusted profile key when supplied', () => {
  const { sender, recipient } = pair();
  const other = generateSocialIdentityKeys();
  assert.throws(() => decryptSocialMessage({ envelope: message(sender, recipient), recipientId: 'bob', recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem, trustedSenderSigningPublicKeyPem: other.signingPublicKeyPem }), /trusted profile key/);
});

test('rejects oversized plaintext and invalid identifiers', () => {
  const { sender, recipient } = pair();
  assert.throws(() => message(sender, recipient, { plaintext: 'x'.repeat(65 * 1024) }), /at most/);
  assert.throws(() => encryptSocialMessage({ senderId: '', recipientId: 'bob', plaintext: 'x', senderSigningPrivateKeyPem: sender.signingPrivateKeyPem, senderSigningPublicKeyPem: sender.signingPublicKeyPem, recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem }), /senderId/);
});

test('replay guard rejects duplicate sender/message IDs and bounds memory', () => {
  let now = 10;
  const guard = new SocialMessageReplayGuard({ maxEntries: 2, ttlMs: 20, now: () => now });
  assert.equal(guard.accept({ senderId: 'alice', id: '1' }), true);
  assert.equal(guard.accept({ senderId: 'alice', id: '1' }), false);
  assert.equal(guard.accept({ senderId: 'bob', id: '1' }), true);
  assert.equal(guard.accept({ senderId: 'carol', id: '1' }), true);
  assert.equal(guard.size, 2);
  now = 40;
  assert.equal(guard.accept({ senderId: 'alice', id: '1' }), true);
});

// Strict v1 wire conformance (docs/SOCIAL_MESSAGING_PROTOCOL.md step 2
// residual): closed schema, pinned key types, canonical base64. Reproduced
// before fixing: owner-signed unknown fields verified and decrypted, EC
// signing keys verified, and non-canonical base64 signatures/nonce/tag/
// ciphertext plus non-hex salts were accepted.
test('strict conformance rejects signed unknown fields and non-canonical encodings', async () => {
  const { generateKeyPairSync, sign } = await import('node:crypto');
  const sender = generateSocialIdentityKeys();
  const recipient = generateSocialIdentityKeys();
  const envelope = encryptSocialMessage({
    senderId: 'alice', recipientId: 'bob', plaintext: 'oi',
    senderSigningPrivateKeyPem: sender.signingPrivateKeyPem,
    senderSigningPublicKeyPem: sender.signingPublicKeyPem,
    recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem,
    id: 'strict-1', createdAt: 1000,
  });
  const canonical = value => {
    if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
    if (value && typeof value === 'object') {
      return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
    }
    return JSON.stringify(value);
  };
  const resign = mutated => {
    const { signature, ...unsigned } = mutated;
    return { ...unsigned, signature: sign(null, Buffer.from(canonical(unsigned)), sender.signingPrivateKeyPem).toString('base64') };
  };
  const decrypt = env => decryptSocialMessage({
    envelope: env, recipientId: 'bob', recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem,
  });
  // Unknown field, even owner-signed.
  const extra = resign({ ...envelope, admin: true });
  assert.equal(verifySocialEnvelopeSignature(extra), false);
  assert.throws(() => decrypt(extra), /Invalid Zion social message envelope/);
  const hidden = { ...envelope };
  Object.defineProperty(hidden, 'admin', { value: true, enumerable: false });
  assert.equal(verifySocialEnvelopeSignature(hidden), false);
  assert.throws(() => decrypt(hidden), /Invalid Zion social message envelope/);
  const symbol = { ...envelope, [Symbol('admin')]: true };
  assert.equal(verifySocialEnvelopeSignature(symbol), false);
  assert.throws(() => decrypt(symbol), /Invalid Zion social message envelope/);
  // Non-canonical base64 signature encodings of the same bytes.
  for (const signature of [
    `${envelope.signature.slice(0, 8)} \n${envelope.signature.slice(8)}`,
    envelope.signature.replace(/=+$/, ''),
    `${envelope.signature}!!!`,
  ]) {
    assert.equal(verifySocialEnvelopeSignature({ ...envelope, signature }), false);
  }
  // Signed but non-canonical nonce/tag/ciphertext and non-hex salt.
  for (const field of ['nonce', 'tag', 'ciphertext']) {
    const mutated = resign({ ...envelope, [field]: `${envelope[field].replace(/=+$/, '')} ` });
    assert.equal(verifySocialEnvelopeSignature(mutated), false, field);
  }
  assert.equal(verifySocialEnvelopeSignature(resign({ ...envelope, salt: 'not-hex!!' })), false);
  // EC signing keys are not the protocol identity type, on create or verify.
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.throws(() => encryptSocialMessage({
    senderId: 'alice', recipientId: 'bob', plaintext: 'oi',
    senderSigningPrivateKeyPem: ec.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    senderSigningPublicKeyPem: ec.publicKey.export({ type: 'spki', format: 'pem' }),
    recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem,
  }), /matching Ed25519 pair/);
  // Small-order recipient encryption key fails cleanly.
  const { createPublicKey } = await import('node:crypto');
  const smallOrderPem = createPublicKey({
    key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), Buffer.alloc(32)]),
    format: 'der', type: 'spki',
  }).export({ type: 'spki', format: 'pem' }).toString();
  assert.throws(() => encryptSocialMessage({
    senderId: 'alice', recipientId: 'bob', plaintext: 'oi',
    senderSigningPrivateKeyPem: sender.signingPrivateKeyPem,
    senderSigningPublicKeyPem: sender.signingPublicKeyPem,
    recipientEncryptionPublicKeyPem: smallOrderPem,
  }), /Invalid X25519 public key/);
  // Acknowledgement: closed schema and canonical signature too.
  const ack = createSocialMessageAcknowledgement({
    recipientId: 'bob', queueIds: ['a'.repeat(32)],
    recipientSigningPrivateKeyPem: recipient.signingPrivateKeyPem, createdAt: 1000,
  });
  const ackOptions = { trustedRecipientSigningPublicKeyPem: recipient.signingPublicKeyPem, now: 1000 };
  assert.equal(verifySocialMessageAcknowledgement(ack, ackOptions), true);
  const { signature: _ackSig, ...ackPayload } = ack;
  const ackExtra = { ...ackPayload, admin: true };
  ackExtra.signature = sign(null, Buffer.from(canonical(ackExtra)), recipient.signingPrivateKeyPem).toString('base64');
  assert.equal(verifySocialMessageAcknowledgement(ackExtra, ackOptions), false);
  const ackHidden = { ...ack };
  Object.defineProperty(ackHidden, 'admin', { value: true, enumerable: false });
  assert.equal(verifySocialMessageAcknowledgement(ackHidden, ackOptions), false);
  assert.equal(verifySocialMessageAcknowledgement(
    { ...ack, [Symbol('admin')]: true }, ackOptions,
  ), false);
  assert.equal(verifySocialMessageAcknowledgement(
    { ...ack, signature: `${ack.signature.slice(0, 8)} ${ack.signature.slice(8)}` }, ackOptions,
  ), false);
});

test('seeded mutations of a social envelope never verify or decrypt', () => {
  const sender = generateSocialIdentityKeys();
  const recipient = generateSocialIdentityKeys();
  const envelope = encryptSocialMessage({
    senderId: 'alice', recipientId: 'bob', plaintext: 'oi, Zion',
    senderSigningPrivateKeyPem: sender.signingPrivateKeyPem,
    senderSigningPublicKeyPem: sender.signingPublicKeyPem,
    recipientEncryptionPublicKeyPem: recipient.encryptionPublicKeyPem,
    id: 'strict-sweep', createdAt: 1000,
  });
  let state = 0x5eed1357;
  const next = () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state;
  };
  const flip = text => {
    const index = next() % text.length;
    const replacement = text[index] === 'A' ? 'B' : 'A';
    return text.slice(0, index) + replacement + text.slice(index + 1);
  };
  const fields = ['signature', 'ciphertext', 'tag', 'nonce', 'salt', 'id', 'senderId',
    'ephemeralPublicKeyPem', 'senderSigningPublicKeyPem'];
  for (let round = 0; round < 300; round += 1) {
    const mutated = { ...envelope };
    const field = fields[next() % fields.length];
    mutated[field] = flip(mutated[field]);
    assert.equal(verifySocialEnvelopeSignature(mutated), false, `round ${round} ${field}`);
    assert.throws(() => decryptSocialMessage({
      envelope: mutated, recipientId: 'bob',
      recipientEncryptionPrivateKeyPem: recipient.encryptionPrivateKeyPem,
    }), Error, `round ${round} ${field}`);
  }
});

// Next step 4 (partial): replay state must survive a restart inside the TTL
// window when the caller persists the snapshot. Reproduced before fixing:
// no snapshot/restore existed (a restarted guard re-accepted the same
// envelope), and the joined `senderId:id` key collided for distinct pairs
// such as ('a:b','c') and ('a','b:c').
test('replay guard snapshot/restore keeps duplicates rejected across restart', () => {
  let now = 1_000;
  const guard = new SocialMessageReplayGuard({ maxEntries: 10, ttlMs: 60_000, now: () => now });
  assert.equal(guard.accept({ senderId: 'a:b', id: 'c' }), true);
  assert.equal(guard.accept({ senderId: 'a', id: 'b:c' }), true);
  const state = JSON.parse(JSON.stringify(guard.snapshot()));
  const restarted = new SocialMessageReplayGuard({ maxEntries: 10, ttlMs: 60_000, now: () => now });
  assert.equal(restarted.restore(state), 2);
  assert.equal(restarted.accept({ senderId: 'a:b', id: 'c' }), false);
  assert.equal(restarted.accept({ senderId: 'a', id: 'b:c' }), false);
  assert.equal(restarted.accept({ senderId: 'a:b', id: 'd' }), true);
  // Expired entries are dropped on snapshot and on restore.
  now += 60_000;
  assert.deepEqual(guard.snapshot().entries, []);
  const late = new SocialMessageReplayGuard({ maxEntries: 10, ttlMs: 60_000, now: () => now });
  assert.equal(late.restore(state), 0);
  assert.equal(late.accept({ senderId: 'a:b', id: 'c' }), true);
});

test('replay guard restore fails closed on malformed snapshots', () => {
  const now = 5_000;
  const make = () => new SocialMessageReplayGuard({ maxEntries: 2, ttlMs: 60_000, now: () => now });
  for (const bad of [
    null, [], { version: 2, entries: [] }, { version: 1, entries: [], extra: true },
    { version: 1, entries: [['alice', '1', now], ['alice', '1', now]] },
    { version: 1, entries: [['alice', '1', now + 1]] },
    { version: 1, entries: [['alice', '1', -1]] },
    { version: 1, entries: [['', '1', now]] },
    { version: 1, entries: [['alice', 'x'.repeat(129), now]] },
    { version: 1, entries: [['alice', '1']] },
    { version: 1, entries: [['a', '1', now], ['b', '2', now], ['c', '3', now]] },
  ]) {
    assert.throws(() => make().restore(bad), /Invalid replay guard snapshot/);
  }
  const used = make();
  used.accept({ senderId: 'alice', id: '1' });
  assert.throws(() => used.restore({ version: 1, entries: [] }), /empty guard/);
});

test('acknowledgement queueIds array with extra props is refused', () => {
  const { recipient } = pair();
  const ack = createSocialMessageAcknowledgement({
    recipientId: 'bob', queueIds: ['a'.repeat(32)],
    recipientSigningPrivateKeyPem: recipient.signingPrivateKeyPem,
  });
  const opts = { trustedRecipientSigningPublicKeyPem: recipient.signingPublicKeyPem };
  assert.equal(verifySocialMessageAcknowledgement(ack, opts), true);
  for (const mutate of [
    q => { q.extra = 'x'; },
    q => Object.defineProperty(q, 'hidden', { value: 1 }),
    q => { q[Symbol('s')] = 1; },
  ]) {
    const queueIds = [...ack.queueIds]; mutate(queueIds);
    assert.equal(verifySocialMessageAcknowledgement({ ...ack, queueIds }, opts), false);
    assert.throws(() => createSocialMessageAcknowledgement({
      recipientId: 'bob', queueIds,
      recipientSigningPrivateKeyPem: recipient.signingPrivateKeyPem,
    }), /queueIds/);
  }
});

test('social replay guard refuses extra presented option fields', () => {
  for (const extra of [{ extra: 1 }, { [Symbol('x')]: 1 }]) {
    assert.throws(() => new SocialMessageReplayGuard(extra), /Unknown social replay guard option/);
  }
  const hidden = {}; Object.defineProperty(hidden, 'hidden', { value: 1 });
  assert.throws(() => new SocialMessageReplayGuard(hidden), /Unknown social replay guard option/);
  assert.ok(new SocialMessageReplayGuard({ maxEntries: 5 }));
});
