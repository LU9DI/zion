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
