import test from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { once } from 'node:events';
import { createNodeIdentity, signPeerFrame } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { EpochEndWire } from '../src/epoch-end-wire.js';
import { validateProtocolOperation } from '../src/protocol-operation-validator.js';
import { createCellCodec, createReorderReceiver,
  createRetransmitSender } from '../src/traffic-shaping-experiment.js';

// Loopback only: proves the authenticated endSeq contract over real
// genesis sessions, not WAN/NAT or the external canary (Lucas gate).
function testGenesis(name = 'Zion epoch-end test') {
  return {
    schemaVersion: 1, networkName: name, protocolMajor: 1,
    genesisTime: 1800000000, serialization: 'canonical-json-v1',
    crypto: { identity: 'Ed25519', signature: 'Ed25519', hash: 'SHA-256',
      aead: 'AES-256-GCM' },
    contentAddress: { algorithm: 'SHA-256', encoding: 'lowercase-hex' },
    erasureCoding: { algorithm: 'Reed-Solomon', dataShards: 10,
      parityShards: 20 },
    limits: { maxFrameBytes: 262144, maxMessageBytes: 262144,
      maxTtlMs: 600000, maxHops: 16 },
    replay: { maxClockSkewMs: 120000, nonceBytes: 32,
      retentionMs: 120000 },
    rules: { gossipIsDiscoveryOnly: true,
      localResourceLimitsAreAuthoritative: true,
      breakingChangesRequireNewNetwork: true },
  };
}
const waitFor = async (fn, ms = 10000) => {
  const start = Date.now();
  while (!fn()) {
    if (Date.now() - start > ms) throw new Error('waitFor timed out');
    await new Promise(r => setTimeout(r, 5));
  }
};
const seqOf = c =>
  new DataView(c.buffer, c.byteOffset, c.byteLength).getUint32(4);

test('epoch-end is opt-in, genesis-only, shape-valid in official mode', () => {
  const identity = createNodeIdentity();
  const off = new PeerTransport({ identity });
  assert.equal(off.allowEpochEnd, false);
  assert.equal(off.allowedTypes.has('EPOCH_END'), false);
  assert.throws(() => new PeerTransport({ identity, allowEpochEnd: 'yes',
    protocolGenesis: testGenesis() }), /allowEpochEnd/);
  // Legacy mode has no session binding: refuse at construction.
  assert.throws(() => new PeerTransport({ identity, allowEpochEnd: true }),
    /requires a protocol genesis/);
  const on = new PeerTransport({ identity, allowEpochEnd: true,
    protocolGenesis: testGenesis() });
  assert.equal(on.allowedTypes.has('EPOCH_END'), true);
  // Default/legacy types unchanged by the flag.
  assert.deepEqual([...off.allowedTypes].sort(),
    [...on.allowedTypes].filter(t => t !== 'EPOCH_END' &&
      t !== 'EPOCH_NACK').sort());
  const genesis = { limits: { maxMessageBytes: 65536, maxTtlMs: 3600000 },
    replay: { maxClockSkewMs: 30000 } };
  assert.deepEqual(validateProtocolOperation(
    { type: 'EPOCH_END', endSeq: 0xffffffff }, { genesis }), { ok: true });
  for (const bad of [{ type: 'EPOCH_END', endSeq: -1 },
    { type: 'EPOCH_END', endSeq: 0x100000000 },
    { type: 'EPOCH_END', endSeq: 1.5 },
    { type: 'EPOCH_END', endSeq: 3, extra: 1 },
    { type: 'EPOCH_END' }]) {
    assert.equal(validateProtocolOperation(bad, { genesis }).ok, false,
      JSON.stringify(bad));
  }
});

test('bridge: disabled/wrong-peer/malformed never reach nackThrough', () => {
  const sender = createNodeIdentity();
  const rx = createReorderReceiver({ enabled: true, seed: 7 });
  let nacks = 0;
  const fake = { allowEpochEnd: true, send: () => true };
  const wire = new EpochEndWire({ transport: fake, receiver: rx,
    expectedPeerNodeId: sender.nodeId, onNack: () => nacks++,
    enabled: true });
  const before = rx.stats();
  assert.equal(wire.handleFrame({ type: 'EPOCH_END', endSeq: 5 },
    { fromNodeId: createNodeIdentity().nodeId }).reason,
    'unauthenticated-peer');
  assert.equal(wire.handleFrame({ type: 'EPOCH_END', endSeq: -1 },
    { fromNodeId: sender.nodeId }).reason, 'invalid-frame');
  assert.equal(wire.handleFrame({ type: 'EPOCH_END', endSeq: 5, x: 1 },
    { fromNodeId: sender.nodeId }).reason, 'invalid-frame');
  assert.equal(wire.handleFrame(null,
    { fromNodeId: sender.nodeId }).reason, 'invalid-frame');
  assert.deepEqual(rx.stats(), before);
  assert.equal(nacks, 0);
  const ok = wire.handleFrame({ type: 'EPOCH_END', endSeq: 5 },
    { fromNodeId: sender.nodeId });
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.nack.missing, [0, 1, 2, 3, 4, 5]);
  assert.equal(nacks, 1);
  // Disabled wire: no dispatch, no announce; enabled wire on a
  // non-opted-in transport refuses construction (fail-closed).
  const offWire = new EpochEndWire({ transport: fake, receiver: rx,
    expectedPeerNodeId: sender.nodeId });
  assert.equal(offWire.handleFrame({ type: 'EPOCH_END', endSeq: 5 },
    { fromNodeId: sender.nodeId }).reason, 'disabled');
  assert.throws(() => offWire.announce({}, 5), /disabled/);
  assert.throws(() => wire.announce({}, -1), /malformed/);
  assert.throws(() => new EpochEndWire({
    transport: { allowEpochEnd: false, send: () => true }, receiver: rx,
    expectedPeerNodeId: sender.nodeId, enabled: true }), /allowEpochEnd/);
});

test('E2E: authenticated endSeq recovers tail loss byte-exact, once', async t => {
  const genesis = testGenesis();
  const frame = new Uint8Array(120000).map((_, i) => i % 251);
  const enc = createCellCodec({ enabled: true, seed: 7 });
  const cells = [...enc.encode([frame]), ...enc.flush()];
  const endSeq = seqOf(cells[cells.length - 1]);
  const tx = createRetransmitSender({ enabled: true, maxRetainedCells: 256 });
  cells.forEach(c => tx.record(c));
  const rx = createReorderReceiver({ enabled: true, seed: 7 });
  const out = [];
  const withheld = 9; // tail cells never arrive; nack() is blind
  cells.slice(0, -withheld).forEach(c => out.push(...rx.receive(c)));
  assert.deepEqual(rx.nack().missing, []);
  assert.equal(out.length, 0, 'no partial emission before recovery');

  const senderId = createNodeIdentity();
  const receiverId = createNodeIdentity();
  const nacks = [];
  let wire;
  const receiverTransport = new PeerTransport({ identity: receiverId,
    protocolGenesis: genesis, allowEpochEnd: true,
    onMessage: async message => {
      const r = wire.handleFrame(message.payload,
        { fromNodeId: message.nodeId });
      if (r.ok) nacks.push(r.nack);
    } });
  wire = new EpochEndWire({ transport: receiverTransport, receiver: rx,
    expectedPeerNodeId: senderId.nodeId, enabled: true,
    onNack: nack => {
      // Retransmit round: retained cells re-enter the receiver, which
      // emits the frame exactly once, byte-exact, in order.
      tx.handleNack(nack).forEach(c => out.push(...rx.receive(c)));
    } });
  const senderTransport = new PeerTransport({ identity: senderId,
    protocolGenesis: genesis, allowEpochEnd: true });
  const senderWire = new EpochEndWire({ transport: senderTransport,
    receiver: createReorderReceiver({ enabled: true, seed: 7 }),
    expectedPeerNodeId: receiverId.nodeId, enabled: true });
  t.after(() => receiverTransport.close());
  t.after(() => senderTransport.close());
  const addr = await receiverTransport.listen();
  const socket = await senderTransport.connect('127.0.0.1', addr.port);
  await waitFor(() => socket.__zionSession?.authenticated &&
    [...receiverTransport.connections][0]?.__zionSession?.authenticated);
  senderWire.announce(socket, endSeq);
  await waitFor(() => out.length === 1);
  assert.equal(nacks.length, 1);
  assert.equal(nacks[0].missing.length, withheld);
  assert.equal(nacks[0].complete, true);
  assert.deepEqual(out[0], frame);
  // Duplicate announcement after completion: idempotent, no
  // re-emission, no duplicate delivery.
  senderWire.announce(socket, endSeq);
  await waitFor(() => nacks.length === 2);
  assert.deepEqual(nacks[1].missing, []);
  assert.equal(nacks[1].complete, true);
  assert.equal(out.length, 1);
  assert.equal(wire.snapshot().accepted, 2);
  assert.equal(wire.snapshot().rejected, 0);
});

test('forged / pre-handshake / wrong-peer / default-off are rejected', async t => {
  const genesis = testGenesis();
  const senderId = createNodeIdentity();
  const receiverId = createNodeIdentity();
  const rx = createReorderReceiver({ enabled: true, seed: 7 });
  const seen = [];
  let wire;
  const receiverTransport = new PeerTransport({ identity: receiverId,
    protocolGenesis: genesis, allowEpochEnd: true,
    onMessage: async message => {
      seen.push(wire.handleFrame(message.payload,
        { fromNodeId: message.nodeId }));
    } });
  wire = new EpochEndWire({ transport: receiverTransport, receiver: rx,
    expectedPeerNodeId: senderId.nodeId, enabled: true });
  t.after(() => receiverTransport.close());
  const addr = await receiverTransport.listen();
  const before = rx.stats();

  // 1. Forged: valid envelope shape, tampered endSeq after signing.
  {
    const raw = connect(addr.port, '127.0.0.1'); raw.resume();
    t.after(() => raw.destroy());
    await once(raw, 'connect');
    const { frame } = signPeerFrame(senderId,
      { type: 'EPOCH_END', endSeq: 5 });
    const forged = frame.toString('utf8').replace('"endSeq":5',
      '"endSeq":999');
    assert.notEqual(forged, frame.toString('utf8'));
    raw.write(forged);
    await waitFor(() => raw.destroyed);
  }
  // 2. Unauthenticated: correctly signed by the expected peer but sent
  //    pre-handshake (no genesis session) -- destroyed, not dispatched.
  {
    const raw = connect(addr.port, '127.0.0.1'); raw.resume();
    t.after(() => raw.destroy());
    await once(raw, 'connect');
    raw.write(signPeerFrame(senderId,
      { type: 'EPOCH_END', endSeq: 5 }).frame);
    await waitFor(() => raw.destroyed);
  }
  assert.equal(seen.length, 0, 'forged/pre-handshake never dispatched');
  assert.deepEqual(rx.stats(), before);

  // 3. Wrong peer: fully authenticated genesis session, but not the
  //    expected sender for this receiver -- bridge rejects, state same.
  const stranger = new PeerTransport({ identity: createNodeIdentity(),
    protocolGenesis: genesis, allowEpochEnd: true });
  t.after(() => stranger.close());
  const sock = await stranger.connect('127.0.0.1', addr.port);
  await waitFor(() => sock.__zionSession?.authenticated);
  stranger.send(sock, { type: 'EPOCH_END', endSeq: 5 });
  await waitFor(() => seen.length === 1);
  assert.equal(seen[0].ok, false);
  assert.equal(seen[0].reason, 'unauthenticated-peer');
  assert.deepEqual(rx.stats(), before);

  // 4. Default off: neither side can send EPOCH_END, even smuggling
  //    the type into a custom allowedTypes; legacy PING still works.
  const legacySeen = [];
  const legacyServer = new PeerTransport({ identity: createNodeIdentity(),
    allowedTypes: new Set(['PING', 'EPOCH_END']),
    onMessage: async m => legacySeen.push(m.payload.type) });
  t.after(() => legacyServer.close());
  const legacyAddr = await legacyServer.listen();
  const legacyClient = new PeerTransport({ identity: senderId,
    allowedTypes: new Set(['PING', 'EPOCH_END']) });
  t.after(() => legacyClient.close());
  const legacySock = await legacyClient.connect('127.0.0.1',
    legacyAddr.port);
  assert.throws(() => legacyClient.send(legacySock,
    { type: 'EPOCH_END', endSeq: 5 }), /allowEpochEnd/);
  // Raw signed legacy frame is destroyed inbound, never dispatched.
  const raw = connect(legacyAddr.port, '127.0.0.1'); raw.resume();
  t.after(() => raw.destroy());
  await once(raw, 'connect');
  raw.write(signPeerFrame(senderId, { type: 'EPOCH_END', endSeq: 5 }).frame);
  await waitFor(() => raw.destroyed);
  legacyClient.send(legacySock, { type: 'PING', nonce: 'legacy-ok' });
  await waitFor(() => legacySeen.length === 1);
  assert.deepEqual(legacySeen, ['PING']);
});
