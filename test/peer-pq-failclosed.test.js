import test from 'node:test';
import assert from 'node:assert/strict';
import { createConnection } from 'node:net';
import {
  createDualNodeIdentity, createNodeIdentity, isHybridNodeIdentity,
  signPeerMessage, signPeerMessageDual, verifyPeerMessage, verifyPeerMessageDual,
} from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { skipWithoutPq } from './helpers/pq-support.js';

// Gate D (adversarial suite): a requirePostQuantum endpoint accepts ONLY the
// complete hybrid Ed25519+ML-DSA-65+ML-KEM-768 envelope. Classical-only
// frames are downgrade attempts: rejected, never a silent fallback.

test('pq gate: complete hybrid verifies under requirePostQuantum', skipWithoutPq, () => {
  const identity = createDualNodeIdentity();
  assert.equal(isHybridNodeIdentity(identity), true);
  assert.equal(isHybridNodeIdentity(createNodeIdentity()), false);
  const now = Date.now();
  const msg = signPeerMessageDual(identity, { type: 'PING' }, { now });
  const checked = verifyPeerMessage(msg, { now, requirePostQuantum: true });
  assert.equal(checked.ok, true, checked.reason);
  assert.equal(checked.mlKemKeyId, identity.mlKemKeyId);
});

test('pq gate: classical-only frame is pq-downgrade-rejected', () => {
  const classical = createNodeIdentity();
  const now = Date.now();
  const v1 = signPeerMessage(classical, { type: 'PING' }, { now });
  assert.equal(verifyPeerMessage(v1, { now }).ok, true); // legacy default intact
  assert.deepEqual(
    verifyPeerMessage(v1, { now, requirePostQuantum: true }),
    { ok: false, reason: 'pq-downgrade-rejected' });
  assert.equal(verifyPeerMessageDual(v1, { now }).ok, false);
});

test('pq gate: stripping any hybrid component is rejected', skipWithoutPq, () => {
  const identity = createDualNodeIdentity();
  const other = createDualNodeIdentity();
  const now = Date.now();
  const msg = signPeerMessageDual(identity, { type: 'PING' }, { now });
  for (const field of ['mlDsaPublicKeyPem', 'mlDsaKeyId', 'mlDsaSignature',
    'mlKemPublicKeyPem', 'mlKemKeyId', 'signature', 'publicKeyPem']) {
    const stripped = { ...msg }; delete stripped[field];
    assert.equal(verifyPeerMessage(stripped, { now, requirePostQuantum: true }).ok,
      false, field);
  }
  assert.equal(verifyPeerMessage({ ...msg, version: 1 },
    { now, requirePostQuantum: true }).reason, 'pq-downgrade-rejected');
  // Swapped ML-KEM key breaks the bound key id.
  assert.equal(verifyPeerMessageDual(
    { ...msg, mlKemPublicKeyPem: other.mlKemPublicKeyPem }, { now }).ok, false);
  assert.equal(verifyPeerMessageDual(
    { ...msg, mlKemKeyId: other.mlKemKeyId }, { now }).ok, false);
  // Tampered PQ signature.
  const bad = Buffer.from(msg.mlDsaSignature, 'base64'); bad[0] ^= 1;
  assert.equal(verifyPeerMessageDual(
    { ...msg, mlDsaSignature: bad.toString('base64') }, { now }).ok, false);
});

test('pq gate: classical identity cannot sign dual or build PQ transport', skipWithoutPq, () => {
  const classical = createNodeIdentity();
  assert.throws(() => signPeerMessageDual(classical, { type: 'PING' }), /hybrid/);
  assert.throws(
    () => new PeerTransport({ identity: classical, requirePostQuantum: true }),
    /classical-only identity refused/);
  assert.throws(
    () => new PeerTransport({ identity: createDualNodeIdentity(), requirePostQuantum: 'yes' }),
    /requirePostQuantum must be boolean/);
});

test('pq gate: PQ transport accepts hybrid peer, drops classical peer', skipWithoutPq, async () => {
  const serverIdentity = createDualNodeIdentity();
  const received = [];
  const server = new PeerTransport({
    identity: serverIdentity, requirePostQuantum: true,
    onMessage: async ({ payload }) => { received.push(payload); },
  });
  const address = await server.listen();
  try {
    // Hybrid client connects and its PING is delivered.
    const client = new PeerTransport({
      identity: createDualNodeIdentity(), requirePostQuantum: true,
    });
    const socket = await client.connect('127.0.0.1', address.port);
    client.send(socket, { type: 'PING', via: 'hybrid' });
    await new Promise(r => setTimeout(r, 300));
    assert.deepEqual(received, [{ type: 'PING', via: 'hybrid' }]);
    socket.destroy(); await client.close();

    // Classical-only raw frame: connection dropped, nothing delivered.
    const classical = createNodeIdentity();
    const v1 = signPeerMessage(classical, { type: 'PING', via: 'classical' });
    await new Promise(resolve => {
      const raw = createConnection(address.port, '127.0.0.1', () => {
        raw.write(`${JSON.stringify(v1)}\n`);
      });
      raw.on('close', resolve);
      raw.on('error', resolve);
      setTimeout(() => { raw.destroy(); resolve(); }, 2000);
    });
    await new Promise(r => setTimeout(r, 200));
    assert.deepEqual(received, [{ type: 'PING', via: 'hybrid' }]);
  } finally {
    await server.close();
  }
});

// Issue #262: ML-KEM-768 encapsulation bound to the genesis handshake,
// and the official/public profile forcing requirePostQuantum.

const pqGenesis = () => ({
  schemaVersion: 1, networkName: 'Zion PQ test', protocolMajor: 1,
  genesisTime: 1800000000, serialization: 'canonical-json-v1',
  crypto: { identity: 'Ed25519', signature: 'Ed25519', hash: 'SHA-256', aead: 'AES-256-GCM' },
  contentAddress: { algorithm: 'SHA-256', encoding: 'lowercase-hex' },
  erasureCoding: { algorithm: 'Reed-Solomon', dataShards: 10, parityShards: 20 },
  limits: { maxFrameBytes: 262144, maxMessageBytes: 262144, maxTtlMs: 600000, maxHops: 16 },
  replay: { maxClockSkewMs: 120000, nonceBytes: 32, retentionMs: 120000 },
  rules: { gossipIsDiscoveryOnly: true, localResourceLimitsAreAuthoritative: true, breakingChangesRequireNewNetwork: true },
});
const pqGuard = () => ({ async checkHealthy() {}, assertHealthy() {} });

test('pq kem: encap/decap derive the same session key; tamper fails closed', skipWithoutPq, async () => {
  const { encapsulateMlKemHandshake, decapsulateMlKemHandshake } =
    await import('../src/peer-security.js');
  const sender = createDualNodeIdentity();
  const recipient = createDualNodeIdentity();
  const transcript = { networkId: 'zion:test', senderNodeId: sender.nodeId,
    recipientNodeId: recipient.nodeId, senderNonce: 'a'.repeat(64),
    recipientNonce: 'b'.repeat(64), channelBinding: null,
    senderMlKemKeyId: sender.mlKemKeyId,
    recipientMlKemKeyId: recipient.mlKemKeyId };
  const enc = encapsulateMlKemHandshake({
    recipientMlKemPublicKeyPem: recipient.mlKemPublicKeyPem, transcript });
  const dec = decapsulateMlKemHandshake({ identity: recipient,
    ciphertext: enc.ciphertext, confirmation: enc.confirmation, transcript });
  assert.equal(dec.ok, true, dec.reason);
  assert.equal(Buffer.compare(dec.sessionKey, enc.sessionKey), 0);
  // Tampered ciphertext: implicit rejection -> confirmation mismatch.
  const bad = Buffer.from(enc.ciphertext, 'base64'); bad[0] ^= 1;
  assert.equal(decapsulateMlKemHandshake({ identity: recipient,
    ciphertext: bad.toString('base64'), confirmation: enc.confirmation,
    transcript }).ok, false);
  // Missing encapsulation and wrong recipient never yield a key.
  assert.equal(decapsulateMlKemHandshake({ identity: recipient,
    transcript }).reason, 'pq-kem-missing');
  assert.equal(decapsulateMlKemHandshake({ identity: sender,
    ciphertext: enc.ciphertext, confirmation: enc.confirmation,
    transcript }).ok, false);
  // Transcript substitution (different nonce) breaks confirmation.
  assert.equal(decapsulateMlKemHandshake({ identity: recipient,
    ciphertext: enc.ciphertext, confirmation: enc.confirmation,
    transcript: { ...transcript, recipientNonce: 'c'.repeat(64) } }).ok, false);
});

test('pq kem: genesis handshake establishes matching ML-KEM session both sides', skipWithoutPq, async () => {
  const genesis = pqGenesis();
  const serverIdentity = createDualNodeIdentity();
  const clientIdentity = createDualNodeIdentity();
  const received = [];
  const server = new PeerTransport({ identity: serverIdentity,
    networkMode: 'official', protocolGenesis: genesis,
    integrityGuard: pqGuard(), requirePostQuantum: true,
    trustedPeerIds: [clientIdentity.nodeId],
    onMessage: async ({ payload }) => { received.push(payload); } });
  const client = new PeerTransport({ identity: clientIdentity,
    networkMode: 'official', protocolGenesis: genesis,
    integrityGuard: pqGuard(), requirePostQuantum: true,
    trustedPeerIds: [serverIdentity.nodeId] });
  const address = await server.listen();
  try {
    const socket = await client.connect('127.0.0.1', address.port);
    assert.equal(await client.waitAuthenticated(socket, { timeoutMs: 3000 }), true);
    // Both encapsulation directions must land; fingerprints must match.
    let serverFingerprint = null;
    for (let i = 0; i < 100 && !serverFingerprint; i++) {
      serverFingerprint = [...server.connections]
        .map(s => server.pqSessionFingerprint(s)).find(Boolean) ?? null;
      if (!serverFingerprint) await new Promise(r => setTimeout(r, 20));
    }
    assert.match(serverFingerprint ?? '', /^[a-f0-9]{64}$/);
    assert.equal(client.pqSessionFingerprint(socket), serverFingerprint);
    client.send(socket, { type: 'PING', nonce: 'e'.repeat(64) });
    await new Promise(r => setTimeout(r, 300));
    assert.deepEqual(received, [{ type: 'PING', nonce: 'e'.repeat(64) }]);
    socket.destroy();
  } finally { await client.close(); await server.close(); }
});

test('pq kem: tampered or missing ML-KEM ACK never authenticates', skipWithoutPq, async () => {
  const { encapsulateMlKemHandshake } = await import('../src/peer-security.js');
  const { calculateNetworkId } = await import('../src/protocol-genesis.js');
  const genesis = pqGenesis();
  const networkId = calculateNetworkId(genesis);
  for (const mode of ['tampered', 'missing']) {
    const serverIdentity = createDualNodeIdentity();
    const peer = createDualNodeIdentity();
    const server = new PeerTransport({ identity: serverIdentity,
      networkMode: 'official', protocolGenesis: genesis,
      integrityGuard: pqGuard(), requirePostQuantum: true,
      trustedPeerIds: [peer.nodeId] });
    const address = await server.listen();
    try {
      const peerNonce = 'd'.repeat(64);
      await new Promise(resolve => {
        const raw = createConnection(address.port, '127.0.0.1', () => {
          const hello = signPeerMessageDual(peer, { type: 'ZION_HANDSHAKE',
            networkId, protocolMajor: 1, nonce: peerNonce, channelBinding: null });
          raw.write(`${JSON.stringify(hello)}\n`);
        });
        let buffer = '';
        raw.on('data', chunk => {
          buffer += chunk;
          const line = buffer.split('\n')[0];
          if (!line) return;
          buffer = '';
          const serverHello = JSON.parse(line);
          const serverNonce = serverHello.payload.nonce;
          const ackPayload = { type: 'ZION_HANDSHAKE_ACK', networkId,
            protocolMajor: 1, nonce: peerNonce, echo: serverNonce,
            channelBinding: null };
          if (mode === 'tampered') {
            const enc = encapsulateMlKemHandshake({
              recipientMlKemPublicKeyPem: serverIdentity.mlKemPublicKeyPem,
              transcript: { networkId, senderNodeId: peer.nodeId,
                recipientNodeId: serverIdentity.nodeId,
                senderNonce: peerNonce, recipientNonce: serverNonce,
                channelBinding: null, senderMlKemKeyId: peer.mlKemKeyId,
                recipientMlKemKeyId: serverIdentity.mlKemKeyId } });
            const bad = Buffer.from(enc.ciphertext, 'base64'); bad[0] ^= 1;
            ackPayload.mlKemCiphertext = bad.toString('base64');
            ackPayload.mlKemConfirmation = enc.confirmation;
          }
          raw.write(`${JSON.stringify(signPeerMessageDual(peer, ackPayload))}\n`);
          setTimeout(() => { raw.destroy(); resolve(); }, 400);
        });
        raw.on('close', resolve);
        raw.on('error', resolve);
        setTimeout(() => { raw.destroy(); resolve(); }, 3000);
      });
      const authenticated = [...server.connections]
        .some(s => s.__zionSession?.authenticated);
      assert.equal(authenticated, false, mode);
    } finally { await server.close(); }
  }
});

// Issue #262 follow-up: direct PeerTransport construction in official
// mode is post-quantum by construction, not only via the public
// profile. Omitting requirePostQuantum turns it on, explicit false is
// a refused downgrade, classical identity is refused, legacy default
// is unchanged.
test('pq gate: direct official transport forces requirePostQuantum', skipWithoutPq, async () => {
  const genesis = pqGenesis();
  const transport = new PeerTransport({
    identity: createDualNodeIdentity(),
    networkMode: 'official', protocolGenesis: genesis,
    integrityGuard: pqGuard(),
  });
  assert.equal(transport.requirePostQuantum, true);
  await transport.close();
  // Explicit false in official mode is a downgrade attempt.
  assert.throws(() => new PeerTransport({
    identity: createDualNodeIdentity(),
    networkMode: 'official', protocolGenesis: genesis,
    integrityGuard: pqGuard(), requirePostQuantum: false,
  }), /requirePostQuantum downgrade refused/);
  // Classical-only identity cannot build an official transport, even
  // without mentioning requirePostQuantum.
  assert.throws(() => new PeerTransport({
    identity: createNodeIdentity(),
    networkMode: 'official', protocolGenesis: genesis,
    integrityGuard: pqGuard(),
  }), /classical-only identity refused/);
  // Legacy mode default is unchanged: PQ off unless requested, and a
  // classical identity still builds.
  const legacy = new PeerTransport({ identity: createNodeIdentity() });
  assert.equal(legacy.requirePostQuantum, false);
  await legacy.close();
  const legacyExplicitFalse = new PeerTransport({
    identity: createNodeIdentity(), requirePostQuantum: false,
  });
  assert.equal(legacyExplicitFalse.requirePostQuantum, false);
  await legacyExplicitFalse.close();
});
