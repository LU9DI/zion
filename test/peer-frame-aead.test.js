import test from 'node:test';
import assert from 'node:assert/strict';
import { createConnection } from 'node:net';
import { randomBytes } from 'node:crypto';
import {
  createDualNodeIdentity, createNodeIdentity, signPeerMessageDual,
  encapsulateMlKemHandshake, PeerFrameAeadChannel,
  PEER_FRAME_AEAD_CAPABILITY,
} from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { calculateNetworkId } from '../src/protocol-genesis.js';
import {
  createStoreVoucher, VoucherStoreAdmission,
} from '../src/voucher-store-admission.js';
import { skipWithoutPq } from './helpers/pq-support.js';

// Issue #262 frame AEAD: on a genesis + requirePostQuantum session the
// ML-KEM-768 session secret keys AES-256-GCM per direction (genesis
// pins the algorithm). Post-auth frames travel sealed, clear frames
// after auth destroy the socket, the signed capability is mandatory,
// and legacy / classical-genesis wire is unchanged.

const genesis = () => ({
  schemaVersion: 1, networkName: 'Zion AEAD test', protocolMajor: 1,
  genesisTime: 1800000000, serialization: 'canonical-json-v1',
  crypto: { identity: 'Ed25519', signature: 'Ed25519', hash: 'SHA-256', aead: 'AES-256-GCM' },
  contentAddress: { algorithm: 'SHA-256', encoding: 'lowercase-hex' },
  erasureCoding: { algorithm: 'Reed-Solomon', dataShards: 10, parityShards: 20 },
  limits: { maxFrameBytes: 262144, maxMessageBytes: 262144, maxTtlMs: 600000, maxHops: 16 },
  replay: { maxClockSkewMs: 120000, nonceBytes: 32, retentionMs: 120000 },
  rules: { gossipIsDiscoveryOnly: true, localResourceLimitsAreAuthoritative: true, breakingChangesRequireNewNetwork: true },
});
const guard = () => ({ async checkHealthy() {}, assertHealthy() {} });
const waitFor = async (fn, ms = 5000) => {
  const start = Date.now();
  while (!fn()) {
    if (Date.now() - start > ms) throw new Error('waitFor timed out');
    await new Promise(r => setTimeout(r, 10));
  }
};

async function pqPair(t, extra = {}) {
  const g = genesis();
  const serverIdentity = createDualNodeIdentity();
  const clientIdentity = createDualNodeIdentity();
  const received = [];
  const clientReceived = [];
  const server = new PeerTransport({ identity: serverIdentity,
    networkMode: 'official', protocolGenesis: g, integrityGuard: guard(),
    trustedPeerIds: [clientIdentity.nodeId],
    onMessage: async ({ payload }) => { received.push(payload); },
    ...extra.server });
  const client = new PeerTransport({ identity: clientIdentity,
    networkMode: 'official', protocolGenesis: g, integrityGuard: guard(),
    trustedPeerIds: [serverIdentity.nodeId],
    onMessage: async ({ payload }) => { clientReceived.push(payload); },
    ...extra.client });
  const address = await server.listen();
  t.after(async () => { await client.close(); await server.close(); });
  const socket = await client.connect('127.0.0.1', address.port);
  assert.equal(await client.waitAuthenticated(socket, { timeoutMs: 3000 }), true);
  await waitFor(() => [...server.connections]
    .some(s => s.__zionSession?.authenticated));
  return { g, server, client, serverIdentity, clientIdentity,
    received, clientReceived, socket, address };
}

const captureWrites = socket => {
  const chunks = [];
  const original = socket.write.bind(socket);
  socket.write = (chunk, ...rest) => {
    chunks.push(Buffer.from(chunk));
    return original(chunk, ...rest);
  };
  return chunks;
};

// --- Unit: channel ---------------------------------------------------

const channelPair = () => {
  const sessionKey = randomBytes(32);
  const ctx = { sessionKey, networkId: 'zion:test',
    senderNodeId: 'aa'.repeat(32), recipientNodeId: 'bb'.repeat(32) };
  return { ctx, out: new PeerFrameAeadChannel(ctx),
    into: new PeerFrameAeadChannel(ctx) };
};
const stripNewline = frame => frame.subarray(0, frame.length - 1);

test('aead unit: seal/open roundtrip, seq increments, length exact', () => {
  const { out, into } = channelPair();
  for (let i = 0; i < 3; i++) {
    const plaintext = Buffer.from(`signed-frame-${i}`);
    const predicted = out.sealedLength(plaintext.length);
    const frame = out.seal(plaintext);
    assert.equal(frame.length, predicted);
    assert.equal(JSON.parse(frame).seq, i);
    assert.deepEqual(into.open(stripNewline(frame)), plaintext);
  }
  assert.equal(out.nextSeq, 3);
  assert.equal(into.highestReceivedSeq, 2);
});

test('aead unit: tamper, reflection and wrong context fail closed', () => {
  const { ctx, out, into } = channelPair();
  const frame = JSON.parse(out.seal(Buffer.from('secret-frame')));
  const asBuffer = env => Buffer.from(JSON.stringify(env));
  // Ciphertext/tag tamper.
  const badCt = Buffer.from(frame.ct, 'base64'); badCt[0] ^= 1;
  assert.equal(into.open(asBuffer({ ...frame, ct: badCt.toString('base64') })), null);
  const badTag = Buffer.from(frame.ct, 'base64'); badTag[badTag.length - 1] ^= 1;
  assert.equal(into.open(asBuffer({ ...frame, ct: badTag.toString('base64') })), null);
  // Seq tamper breaks AAD and nonce.
  assert.equal(into.open(asBuffer({ ...frame, seq: frame.seq + 1 })), null);
  // Reflected to the opposite direction (same secret, swapped ids).
  const reflected = new PeerFrameAeadChannel({ ...ctx,
    senderNodeId: ctx.recipientNodeId, recipientNodeId: ctx.senderNodeId });
  assert.equal(reflected.open(asBuffer(frame)), null);
  // Different network or different session secret.
  assert.equal(new PeerFrameAeadChannel({ ...ctx, networkId: 'zion:other' })
    .open(asBuffer(frame)), null);
  assert.equal(new PeerFrameAeadChannel({ ...ctx, sessionKey: randomBytes(32) })
    .open(asBuffer(frame)), null);
  // None of the failures burned the seq: the genuine frame still opens.
  assert.deepEqual(into.open(asBuffer(frame)), Buffer.from('secret-frame'));
});

test('aead unit: replay window accepts reorder, rejects replay/too-old', () => {
  const { out, into } = channelPair();
  const frames = [];
  for (let i = 0; i < 1030; i++) {
    frames.push(stripNewline(out.seal(Buffer.from(`f${i}`))));
  }
  // Out of order inside the window is fine, exactly once each.
  assert.ok(into.open(frames[100]));
  assert.ok(into.open(frames[5]));
  assert.equal(into.open(frames[5]), null);
  assert.equal(into.open(frames[100]), null);
  // Jump ahead: seqs older than the 1024 window are refused even if
  // never seen, in-window unseen seqs still open.
  assert.ok(into.open(frames[1029]));
  assert.equal(into.open(frames[0]), null);
  assert.ok(into.open(frames[1028]));
  assert.equal(into.open(frames[1029]), null);
});

test('aead unit: malformed envelopes and zeroize fail closed', () => {
  const { out, into } = channelPair();
  const frame = JSON.parse(out.seal(Buffer.from('x')));
  const asBuffer = env => Buffer.from(JSON.stringify(env));
  for (const env of [
    { ...frame, extra: 1 }, { ...frame, zionAead: 2 },
    { ...frame, seq: -1 }, { ...frame, seq: 1.5 },
    { ...frame, seq: 0x100000000 }, { ...frame, ct: '!!!' },
    { ...frame, ct: Buffer.from('short').toString('base64') },
    { zionAead: 1, seq: 0 }, null, [frame],
  ]) {
    assert.equal(into.open(asBuffer(env)), null, JSON.stringify(env));
  }
  assert.equal(into.open(Buffer.from('not json')), null);
  out.zeroize(); into.zeroize();
  assert.throws(() => out.seal(Buffer.from('x')), /closed/);
  assert.equal(into.open(asBuffer(frame)), null);
});

// --- Integration -----------------------------------------------------

test('aead wire: post-auth frames sealed both directions, delivered',
  skipWithoutPq, async t => {
    const { server, client, socket, received, clientReceived } =
      await pqPair(t);
    const wire = captureWrites(socket);
    client.send(socket, { type: 'PING', nonce: 'PLAINTEXT_MARKER_1' });
    client.send(socket, { type: 'PING', nonce: 'PLAINTEXT_MARKER_2' });
    await waitFor(() => received.length === 2);
    assert.deepEqual(received.map(p => p.nonce),
      ['PLAINTEXT_MARKER_1', 'PLAINTEXT_MARKER_2']);
    const text = Buffer.concat(wire).toString();
    assert.equal(text.includes('PLAINTEXT_MARKER'), false);
    const envelopes = text.trim().split('\n').map(l => JSON.parse(l));
    assert.deepEqual(envelopes.map(e => [e.zionAead, e.seq]),
      [[1, 0], [1, 1]]);
    assert.deepEqual(Object.keys(envelopes[0]).sort(),
      ['ct', 'seq', 'zionAead']);
    // Server -> client direction is sealed under the other KEM secret.
    const [serverSocket] = [...server.connections];
    const serverWire = captureWrites(serverSocket);
    server.send(serverSocket, { type: 'PONG', nonce: 'SERVER_MARKER' });
    await waitFor(() => clientReceived.length === 1);
    assert.equal(clientReceived[0].nonce, 'SERVER_MARKER');
    assert.equal(Buffer.concat(serverWire).toString()
      .includes('SERVER_MARKER'), false);
    socket.destroy();
  });

test('aead wire: clear post-auth frame destroys, nothing delivered',
  skipWithoutPq, async t => {
    const { client, clientIdentity, socket, received } = await pqPair(t);
    client.send(socket, { type: 'PING', nonce: 'sealed-first' });
    await waitFor(() => received.length === 1);
    // Bypass send(): a validly dual-signed but clear frame after auth.
    const clear = signPeerMessageDual(clientIdentity,
      { type: 'PING', nonce: 'clear-downgrade' });
    socket.write(`${JSON.stringify(clear)}\n`);
    await waitFor(() => socket.destroyed);
    await new Promise(r => setTimeout(r, 100));
    assert.deepEqual(received.map(p => p.nonce), ['sealed-first']);
  });

test('aead wire: replayed and tampered sealed frames destroy',
  skipWithoutPq, async t => {
    for (const mode of ['replay', 'tamper']) {
      const { client, socket, received } = await pqPair(t);
      const wire = captureWrites(socket);
      client.send(socket, { type: 'PING', nonce: `once-${mode}` });
      await waitFor(() => received.length === 1);
      if (mode === 'replay') {
        socket.write(wire[0]);
      } else {
        const env = JSON.parse(wire[0]);
        const ct = Buffer.from(env.ct, 'base64'); ct[0] ^= 1;
        socket.write(`${JSON.stringify(
          { ...env, seq: env.seq + 1, ct: ct.toString('base64') })}\n`);
      }
      await waitFor(() => socket.destroyed);
      await new Promise(r => setTimeout(r, 100));
      assert.equal(received.length, 1, mode);
    }
  });

test('aead wire: missing signed capability never authenticates',
  skipWithoutPq, async t => {
    const g = genesis();
    const networkId = calculateNetworkId(g);
    for (const mode of ['handshake', 'ack']) {
      const serverIdentity = createDualNodeIdentity();
      const peer = createDualNodeIdentity();
      const server = new PeerTransport({ identity: serverIdentity,
        networkMode: 'official', protocolGenesis: g,
        integrityGuard: guard(), trustedPeerIds: [peer.nodeId] });
      const address = await server.listen();
      t.after(() => server.close());
      const peerNonce = 'd'.repeat(64);
      await new Promise(resolve => {
        const raw = createConnection(address.port, '127.0.0.1', () => {
          const hello = { type: 'ZION_HANDSHAKE', networkId,
            protocolMajor: 1, nonce: peerNonce, channelBinding: null,
            ...(mode === 'ack'
              ? { capabilities: [PEER_FRAME_AEAD_CAPABILITY] } : {}) };
          raw.write(`${JSON.stringify(signPeerMessageDual(peer, hello))}\n`);
        });
        let buffer = '';
        raw.on('data', chunk => {
          buffer += chunk;
          const lines = buffer.split('\n').filter(Boolean);
          buffer = '';
          for (const line of lines) {
            const msg = JSON.parse(line);
            if (msg.payload?.type === 'ZION_HANDSHAKE') {
              // Server handshake must advertise the capability.
              assert.deepEqual(msg.payload.capabilities,
                [PEER_FRAME_AEAD_CAPABILITY]);
            }
            if (msg.payload?.type === 'ZION_HANDSHAKE_ACK' && mode === 'ack') {
              // Valid ML-KEM encapsulation, but no capability: refused.
              const enc = encapsulateMlKemHandshake({
                recipientMlKemPublicKeyPem: serverIdentity.mlKemPublicKeyPem,
                transcript: { networkId, senderNodeId: peer.nodeId,
                  recipientNodeId: serverIdentity.nodeId,
                  senderNonce: peerNonce,
                  recipientNonce: msg.payload.nonce,
                  channelBinding: null, senderMlKemKeyId: peer.mlKemKeyId,
                  recipientMlKemKeyId: serverIdentity.mlKemKeyId } });
              const ack = { type: 'ZION_HANDSHAKE_ACK', networkId,
                protocolMajor: 1, nonce: peerNonce,
                echo: msg.payload.nonce, channelBinding: null,
                mlKemCiphertext: enc.ciphertext,
                mlKemConfirmation: enc.confirmation };
              raw.write(`${JSON.stringify(signPeerMessageDual(peer, ack))}\n`);
              setTimeout(() => { raw.destroy(); resolve(); }, 400);
            }
          }
        });
        raw.on('close', resolve);
        raw.on('error', resolve);
        setTimeout(() => { raw.destroy(); resolve(); }, 3000);
      });
      assert.equal([...server.connections]
        .some(s => s.__zionSession?.authenticated), false, mode);
    }
  });

test('aead wire: sealed oversize refused before seq consumed',
  skipWithoutPq, async t => {
    // Genesis + PQ in legacy network mode: no official operation
    // validator, so a large PING payload sizes the frame precisely.
    const g = genesis();
    const serverIdentity = createDualNodeIdentity();
    const clientIdentity = createDualNodeIdentity();
    const received = [];
    const opts = { protocolGenesis: g, requirePostQuantum: true,
      maxFrameBytes: 70_000 };
    const server = new PeerTransport({ identity: serverIdentity, ...opts,
      trustedPeerIds: [clientIdentity.nodeId],
      onMessage: async ({ payload }) => { received.push(payload); } });
    const client = new PeerTransport({ identity: clientIdentity, ...opts,
      trustedPeerIds: [serverIdentity.nodeId] });
    const address = await server.listen();
    t.after(async () => { await client.close(); await server.close(); });
    const socket = await client.connect('127.0.0.1', address.port);
    assert.equal(await client.waitAuthenticated(socket, { timeoutMs: 3000 }),
      true);
    // Signed frame fits 70_000, sealed (base64 expansion) does not.
    assert.throws(() => client.send(socket,
      { type: 'PING', data: 'x'.repeat(60_000) }),
      /Protocol frame too large/);
    const wire = captureWrites(socket);
    client.send(socket, { type: 'PING', nonce: 'small-after-oversize' });
    await waitFor(() => received.length === 1);
    assert.equal(JSON.parse(Buffer.concat(wire)).seq, 0);
    socket.destroy();
  });

test('aead wire: lease receipt delivered sealed under PQ genesis',
  skipWithoutPq, async t => {
    const g = genesis();
    const issuer = createNodeIdentity();
    const admission = new VoucherStoreAdmission({ enabled: true,
      trustedIssuers: [{ nodeId: issuer.nodeId,
        publicKeyPem: issuer.publicKeyPem }] });
    const serverIdentity = createDualNodeIdentity();
    const server = new PeerTransport({ identity: serverIdentity,
      protocolGenesis: g, requirePostQuantum: true,
      storeVoucherAdmission: admission });
    const address = await server.listen();
    t.after(() => server.close());
    const clientIdentity = createDualNodeIdentity();
    const voucher = createStoreVoucher({ issuerIdentity: issuer,
      subjectNodeId: clientIdentity.nodeId, quotaBytes: 500_000 });
    const receipts = [];
    const client = new PeerTransport({ identity: clientIdentity,
      protocolGenesis: g, requirePostQuantum: true,
      storeVoucherRedemption: { voucher, failureDomain: 'loopback-a',
        requestLeaseReceipt: true },
      onStoreLeaseReceipt: r => receipts.push(r) });
    t.after(() => client.close());
    const socket = await client.connect('127.0.0.1', address.port);
    await waitFor(() => receipts.length === 1);
    assert.equal(receipts[0].leaseId,
      admission.leaseOf(clientIdentity.nodeId).leaseId);
    assert.equal(socket.__zionSession.authenticated, true);
    socket.destroy();
  });

test('aead wire: keys zeroized on socket close', skipWithoutPq, async t => {
  const { socket } = await pqPair(t);
  const channel = socket.__zionSession.aeadOut;
  assert.ok(channel);
  socket.destroy();
  await waitFor(() => socket.__zionSession.pqSessionKeys.size === 0);
  assert.throws(() => channel.seal(Buffer.from('x')), /closed/);
});

test('aead wire: legacy and classical-genesis wire unchanged', async t => {
  // Legacy (no genesis): clear signed frame, payload visible, delivered.
  const received = [];
  const server = new PeerTransport({ identity: createNodeIdentity(),
    onMessage: async ({ payload }) => { received.push(payload); } });
  const client = new PeerTransport({ identity: createNodeIdentity() });
  const address = await server.listen();
  t.after(async () => { await client.close(); await server.close(); });
  const socket = await client.connect('127.0.0.1', address.port);
  const wire = captureWrites(socket);
  client.send(socket, { type: 'PING', nonce: 'legacy-clear' });
  await waitFor(() => received.length === 1);
  const frame = JSON.parse(Buffer.concat(wire));
  assert.equal(frame.version, 1);
  assert.equal(frame.payload.nonce, 'legacy-clear');
  assert.equal('zionAead' in frame, false);
  socket.destroy();

  // Classical genesis (PQ not required): handshake carries no
  // capability and application frames stay clear.
  const g = genesis();
  const sId = createNodeIdentity();
  const cId = createNodeIdentity();
  const genesisReceived = [];
  const gServer = new PeerTransport({ identity: sId, protocolGenesis: g,
    trustedPeerIds: [cId.nodeId],
    onMessage: async ({ payload }) => { genesisReceived.push(payload); } });
  const gClient = new PeerTransport({ identity: cId, protocolGenesis: g,
    trustedPeerIds: [sId.nodeId] });
  const gAddress = await gServer.listen();
  t.after(async () => { await gClient.close(); await gServer.close(); });
  const gSocket = await gClient.connect('127.0.0.1', gAddress.port);
  assert.equal(await gClient.waitAuthenticated(gSocket, { timeoutMs: 3000 }),
    true);
  const gWire = captureWrites(gSocket);
  gClient.send(gSocket, { type: 'PING', nonce: 'classical-genesis' });
  await waitFor(() => genesisReceived.length === 1);
  assert.equal(Buffer.concat(gWire).toString()
    .includes('classical-genesis'), true);
  gSocket.destroy();
});
