import test from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { once } from 'node:events';
import { createNodeIdentity, signPeerFrame } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { EpochEndWire } from '../src/epoch-end-wire.js';
import { EpochNackWire, isValidNackSeqs } from '../src/epoch-nack-wire.js';
import { validateProtocolOperation } from '../src/protocol-operation-validator.js';
import { createCellCodec, createReorderReceiver,
  createRetransmitSender } from '../src/traffic-shaping-experiment.js';

// Loopback only: proves the authenticated EPOCH_END -> EPOCH_NACK ->
// retransmission loop over real genesis sessions, not WAN/NAT or the
// external canary (Lucas gate).
function testGenesis(name = 'Zion epoch-nack test') {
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
const waitFor = async (fn, ms = 30000) => {
  const start = Date.now();
  while (!fn()) {
    if (Date.now() - start > ms) throw new Error('waitFor timed out');
    await new Promise(r => setTimeout(r, 5));
  }
};
const seqOf = c =>
  new DataView(c.buffer, c.byteOffset, c.byteLength).getUint32(4);

test('epoch-nack rides allowEpochEnd: opt-in, genesis-only, exact shape', () => {
  const identity = createNodeIdentity();
  const off = new PeerTransport({ identity });
  assert.equal(off.allowedTypes.has('EPOCH_NACK'), false);
  assert.throws(() => new PeerTransport({ identity, allowEpochEnd: true }),
    /requires a protocol genesis/);
  const on = new PeerTransport({ identity, allowEpochEnd: true,
    protocolGenesis: testGenesis() });
  assert.equal(on.allowedTypes.has('EPOCH_NACK'), true);
  assert.equal(on.allowedTypes.has('EPOCH_END'), true);
  // Default/legacy types unchanged by the flag.
  assert.deepEqual([...off.allowedTypes].sort(),
    [...on.allowedTypes]
      .filter(t => t !== 'EPOCH_END' && t !== 'EPOCH_NACK').sort());
  const genesis = { limits: { maxMessageBytes: 65536, maxTtlMs: 3600000 },
    replay: { maxClockSkewMs: 30000 } };
  for (const good of [[], [0], [0, 1, 0xffffffff],
    Array.from({ length: 64 }, (_, i) => i)]) {
    assert.equal(isValidNackSeqs(good), true);
    assert.deepEqual(validateProtocolOperation(
      { type: 'EPOCH_NACK', seqs: good }, { genesis }), { ok: true });
  }
  for (const bad of [[-1], [0x100000000], [1.5], [2, 2], [3, 1],
    Array.from({ length: 65 }, (_, i) => i), 'x', null]) {
    assert.equal(isValidNackSeqs(bad), false, JSON.stringify(bad));
    assert.equal(validateProtocolOperation(
      { type: 'EPOCH_NACK', seqs: bad }, { genesis }).ok, false);
  }
  for (const bad of [{ type: 'EPOCH_NACK', seqs: [1], extra: 1 },
    { type: 'EPOCH_NACK' }]) {
    assert.equal(validateProtocolOperation(bad, { genesis }).ok, false);
  }
});

test('bridge: wrong-peer/malformed/evicted/budget fail closed, state same', () => {
  const receiver = createNodeIdentity();
  const enc = createCellCodec({ enabled: true, seed: 7 });
  const cells = [...enc.encode([new Uint8Array(40000).map((_, i) => i % 251)]),
    ...enc.flush()];
  const tx = createRetransmitSender({ enabled: true, maxRetainedCells: 4 });
  cells.forEach(c => tx.record(c)); // early seqs evicted
  const retained = cells.slice(-4).map(seqOf);
  let resent = 0;
  const fake = { allowEpochEnd: true, sent: [],
    send(socket, payload) { this.sent.push(payload); return true; } };
  let clock = 1000000;
  const wire = new EpochNackWire({ transport: fake, sender: tx,
    expectedPeerNodeId: receiver.nodeId, enabled: true,
    maxNackFramesPerWindow: 2, maxRetransmitCellsPerWindow: 3,
    windowMs: 60000, now: () => clock,
    onRetransmit: cellsIn => { resent += cellsIn.length; } });
  const before = tx.stats();
  assert.equal(wire.handleFrame({ type: 'EPOCH_NACK', seqs: retained },
    { fromNodeId: createNodeIdentity().nodeId }).reason,
    'unauthenticated-peer');
  for (const bad of [{ type: 'EPOCH_NACK', seqs: [1, 1] },
    { type: 'EPOCH_NACK', seqs: [2, 1] },
    { type: 'EPOCH_NACK', seqs: [0], x: 1 }, null]) {
    assert.equal(wire.handleFrame(bad,
      { fromNodeId: receiver.nodeId }).reason, 'invalid-frame');
  }
  // Evicted/never-retained seq: whole nack fails closed atomically,
  // no partial retransmit, no budget consumed.
  assert.equal(wire.handleFrame(
    { type: 'EPOCH_NACK', seqs: [0, retained[3]] },
    { fromNodeId: receiver.nodeId }).reason, 'not-retained');
  assert.deepEqual(tx.stats(), before);
  assert.equal(resent, 0);
  assert.equal(wire.snapshot().budgetCells, 0);
  // Empty nack: accepted no-op.
  const empty = wire.handleFrame({ type: 'EPOCH_NACK', seqs: [] },
    { fromNodeId: receiver.nodeId });
  assert.equal(empty.ok, true);
  assert.deepEqual(empty.cells, []);
  // Budget: 3 cells/window. First nack (2 cells) ok, second (2 more)
  // would exceed the cell budget -> rate-limited, sender unchanged.
  const ok = wire.handleFrame(
    { type: 'EPOCH_NACK', seqs: retained.slice(0, 2) },
    { fromNodeId: receiver.nodeId });
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.cells.map(seqOf), retained.slice(0, 2));
  assert.equal(resent, 2);
  const mid = tx.stats();
  assert.equal(wire.handleFrame(
    { type: 'EPOCH_NACK', seqs: retained.slice(2, 4) },
    { fromNodeId: receiver.nodeId }).reason, 'rate-limited');
  assert.deepEqual(tx.stats(), mid);
  assert.equal(wire.snapshot().rateLimited, 1);
  // Window expiry restores the budget.
  clock += 60000;
  assert.equal(wire.handleFrame(
    { type: 'EPOCH_NACK', seqs: retained.slice(2, 4) },
    { fromNodeId: receiver.nodeId }).ok, true);
  assert.equal(resent, 4);
  // sendNack: report or array, exact payload; malformed/disabled throw.
  wire.sendNack({}, { missing: [5, 9] });
  wire.sendNack({}, [7]);
  assert.deepEqual(fake.sent, [{ type: 'EPOCH_NACK', seqs: [5, 9] },
    { type: 'EPOCH_NACK', seqs: [7] }]);
  assert.throws(() => wire.sendNack({}, [9, 9]), /malformed/);
  const offWire = new EpochNackWire({ transport: fake, sender: tx,
    expectedPeerNodeId: receiver.nodeId });
  assert.equal(offWire.handleFrame({ type: 'EPOCH_NACK', seqs: retained },
    { fromNodeId: receiver.nodeId }).reason, 'disabled');
  assert.throws(() => offWire.sendNack({}, [1]), /disabled/);
  assert.throws(() => new EpochNackWire({
    transport: { allowEpochEnd: false, send: () => true }, sender: tx,
    expectedPeerNodeId: receiver.nodeId, enabled: true }), /allowEpochEnd/);
});

test('E2E: genesis tail loss recovered only via EPOCH_END->EPOCH_NACK', async t => {
  const genesis = testGenesis();
  const frame = new Uint8Array(300000).map((_, i) => i % 251);
  const enc = createCellCodec({ enabled: true, seed: 7 });
  const cells = [...enc.encode([frame]), ...enc.flush()];
  const endSeq = seqOf(cells[cells.length - 1]);
  const tx = createRetransmitSender({ enabled: true, maxRetainedCells: 256 });
  cells.forEach(c => tx.record(c));
  const rx = createReorderReceiver({ enabled: true, seed: 7 });
  const out = [];
  const withheld = 70; // >64: recovery needs two bounded rounds
  cells.slice(0, -withheld).forEach(c => out.push(...rx.receive(c)));
  assert.deepEqual(rx.nack().missing, [], 'plain nack() is blind');
  assert.equal(out.length, 0, 'no partial emission before recovery');

  const senderId = createNodeIdentity();
  const receiverId = createNodeIdentity();
  const nacks = []; // nackThrough reports on the receiver
  const resentSeqs = []; // seqs retransmitted by the sender bridge
  let endWire; let receiverNackWire; let receiverSocket = null;
  const receiverTransport = new PeerTransport({ identity: receiverId,
    protocolGenesis: genesis, allowEpochEnd: true,
    onMessage: async (message, socket) => {
      receiverSocket = socket;
      const r = endWire.handleFrame(message.payload,
        { fromNodeId: message.nodeId });
      if (r.ok) nacks.push(r.nack);
    } });
  receiverNackWire = new EpochNackWire({ transport: receiverTransport,
    expectedPeerNodeId: senderId.nodeId, enabled: true });
  endWire = new EpochEndWire({ transport: receiverTransport, receiver: rx,
    expectedPeerNodeId: senderId.nodeId, enabled: true,
    onNack: nack => {
      // The only path back: EPOCH_NACK over the authenticated session.
      if (nack.missing.length > 0) {
        receiverNackWire.sendNack(receiverSocket, nack);
      }
    } });
  let senderNackWire;
  const senderTransport = new PeerTransport({ identity: senderId,
    protocolGenesis: genesis, allowEpochEnd: true,
    onMessage: async message => {
      senderNackWire.handleFrame(message.payload,
        { fromNodeId: message.nodeId });
    } });
  senderNackWire = new EpochNackWire({ transport: senderTransport,
    sender: tx, expectedPeerNodeId: receiverId.nodeId, enabled: true,
    onRetransmit: (resent, { seqs }) => {
      resentSeqs.push(...seqs);
      resent.forEach(c => out.push(...rx.receive(c)));
    } });
  const senderEndWire = new EpochEndWire({ transport: senderTransport,
    receiver: createReorderReceiver({ enabled: true, seed: 7 }),
    expectedPeerNodeId: receiverId.nodeId, enabled: true });
  t.after(() => receiverTransport.close());
  t.after(() => senderTransport.close());
  const addr = await receiverTransport.listen();
  const socket = await senderTransport.connect('127.0.0.1', addr.port);
  await waitFor(() => socket.__zionSession?.authenticated &&
    [...receiverTransport.connections][0]?.__zionSession?.authenticated);

  // Round 1: capped at 64, incomplete, still no emission.
  senderEndWire.announce(socket, endSeq);
  await waitFor(() => resentSeqs.length === 64);
  assert.equal(nacks.length, 1);
  assert.equal(nacks[0].missing.length, 64);
  assert.equal(nacks[0].complete, false);
  assert.equal(out.length, 0);
  // Round 2: re-announce, remaining 6, byte-exact exactly once.
  senderEndWire.announce(socket, endSeq);
  await waitFor(() => out.length === 1);
  assert.equal(nacks.length, 2);
  assert.equal(nacks[1].missing.length, withheld - 64);
  assert.equal(nacks[1].complete, true);
  assert.deepEqual(out[0], frame);
  assert.deepEqual(resentSeqs, cells.slice(-withheld).map(seqOf));
  assert.equal(receiverNackWire.snapshot().nacksSent, 2);
  assert.equal(senderNackWire.snapshot().accepted, 2);
  assert.equal(senderNackWire.snapshot().retransmittedCells, withheld);
  assert.equal(senderNackWire.snapshot().rejected, 0);

  // Duplicate announcement after completion: missing [], no new
  // EPOCH_NACK, no re-emission (idempotent).
  senderEndWire.announce(socket, endSeq);
  await waitFor(() => nacks.length === 3);
  assert.deepEqual(nacks[2].missing, []);
  assert.equal(receiverNackWire.snapshot().nacksSent, 2);
  assert.equal(out.length, 1);
  // Duplicate EPOCH_NACK: same retained cells again, receiver drops
  // every duplicate, still exactly one delivery.
  const dupsBefore = rx.stats().duplicatesDropped;
  receiverNackWire.sendNack(receiverSocket, resentSeqs.slice(0, 6));
  await waitFor(() => senderNackWire.snapshot().accepted === 3);
  assert.equal(rx.stats().duplicatesDropped - dupsBefore, 6);
  assert.equal(out.length, 1);
  assert.deepEqual(out[0], frame);
});

test('forged / pre-handshake / wrong-peer / default-off are rejected', async t => {
  const genesis = testGenesis();
  const senderId = createNodeIdentity();
  const receiverId = createNodeIdentity();
  const enc = createCellCodec({ enabled: true, seed: 7 });
  const cells = [...enc.encode([new Uint8Array(20000).map((_, i) => i % 251)]),
    ...enc.flush()];
  const tx = createRetransmitSender({ enabled: true, maxRetainedCells: 256 });
  cells.forEach(c => tx.record(c));
  const seen = [];
  let nackWire;
  const senderTransport = new PeerTransport({ identity: senderId,
    protocolGenesis: genesis, allowEpochEnd: true,
    onMessage: async message => {
      seen.push(nackWire.handleFrame(message.payload,
        { fromNodeId: message.nodeId }));
    } });
  nackWire = new EpochNackWire({ transport: senderTransport, sender: tx,
    expectedPeerNodeId: receiverId.nodeId, enabled: true });
  t.after(() => senderTransport.close());
  const addr = await senderTransport.listen();
  const before = tx.stats();

  // 1. Forged: valid envelope shape, tampered seqs after signing.
  {
    const raw = connect(addr.port, '127.0.0.1'); raw.resume();
    t.after(() => raw.destroy());
    await once(raw, 'connect');
    const { frame } = signPeerFrame(receiverId,
      { type: 'EPOCH_NACK', seqs: [1] });
    const forged = frame.toString('utf8').replace('"seqs":[1]',
      '"seqs":[2]');
    assert.notEqual(forged, frame.toString('utf8'));
    raw.write(forged);
    await waitFor(() => raw.destroyed);
  }
  // 2. Pre-handshake: correctly signed by the expected peer, no
  //    genesis session -- destroyed, not dispatched.
  {
    const raw = connect(addr.port, '127.0.0.1'); raw.resume();
    t.after(() => raw.destroy());
    await once(raw, 'connect');
    raw.write(signPeerFrame(receiverId,
      { type: 'EPOCH_NACK', seqs: [1] }).frame);
    await waitFor(() => raw.destroyed);
  }
  assert.equal(seen.length, 0, 'forged/pre-handshake never dispatched');
  assert.deepEqual(tx.stats(), before);

  // 3. Wrong peer: authenticated genesis session, not the expected
  //    receiver -- bridge rejects, sender state unchanged.
  const stranger = new PeerTransport({ identity: createNodeIdentity(),
    protocolGenesis: genesis, allowEpochEnd: true });
  t.after(() => stranger.close());
  const sock = await stranger.connect('127.0.0.1', addr.port);
  await waitFor(() => sock.__zionSession?.authenticated);
  stranger.send(sock, { type: 'EPOCH_NACK', seqs: [seqOf(cells[0])] });
  await waitFor(() => seen.length === 1);
  assert.equal(seen[0].ok, false);
  assert.equal(seen[0].reason, 'unauthenticated-peer');
  assert.deepEqual(tx.stats(), before);

  // 4. Default off: neither side can send EPOCH_NACK, even smuggling
  //    the type into a custom allowedTypes; legacy PING still works.
  const legacySeen = [];
  const legacyServer = new PeerTransport({ identity: createNodeIdentity(),
    allowedTypes: new Set(['PING', 'EPOCH_NACK']),
    onMessage: async m => legacySeen.push(m.payload.type) });
  t.after(() => legacyServer.close());
  const legacyAddr = await legacyServer.listen();
  const legacyClient = new PeerTransport({ identity: receiverId,
    allowedTypes: new Set(['PING', 'EPOCH_NACK']) });
  t.after(() => legacyClient.close());
  const legacySock = await legacyClient.connect('127.0.0.1',
    legacyAddr.port);
  assert.throws(() => legacyClient.send(legacySock,
    { type: 'EPOCH_NACK', seqs: [1] }), /allowEpochEnd/);
  const raw = connect(legacyAddr.port, '127.0.0.1'); raw.resume();
  t.after(() => raw.destroy());
  await once(raw, 'connect');
  raw.write(signPeerFrame(receiverId,
    { type: 'EPOCH_NACK', seqs: [1] }).frame);
  await waitFor(() => raw.destroyed);
  legacyClient.send(legacySock, { type: 'PING', nonce: 'legacy-ok' });
  await waitFor(() => legacySeen.length === 1);
  assert.deepEqual(legacySeen, ['PING']);
});

test('sendNack splits a uint32-wrap nackThrough report into wire runs', () => {
  // Regression: nackThrough crossing the wrap yields non-increasing
  // missing seqs; sendNack used to throw malformed, stalling tail-loss
  // recovery exactly at the boundary. Wire frames stay strictly
  // increasing, one per run.
  const rx = createReorderReceiver({ enabled: true, seed: 7,
    startSeq: 0xfffffffe });
  const report = rx.nackThrough(2);
  assert.deepEqual(report.missing, [0xfffffffe, 0xffffffff, 0, 1, 2]);
  assert.equal(isValidNackSeqs(report.missing), false);
  const fake = { allowEpochEnd: true, sent: [],
    send(socket, payload) { this.sent.push(payload); return true; } };
  const wire = new EpochNackWire({ transport: fake,
    expectedPeerNodeId: createNodeIdentity().nodeId, enabled: true });
  const results = wire.sendNack({}, report);
  assert.deepEqual(fake.sent, [
    { type: 'EPOCH_NACK', seqs: [0xfffffffe, 0xffffffff] },
    { type: 'EPOCH_NACK', seqs: [0, 1, 2] }]);
  assert.equal(results.length, 2);
  assert.equal(wire.snapshot().nacksSent, 2);
  // Buffered cells around the wrap: sparse missing still splits once.
  wire.sendNack({}, [0xfffffff0, 5]);
  assert.deepEqual(fake.sent[2], { type: 'EPOCH_NACK', seqs: [0xfffffff0] });
  assert.deepEqual(fake.sent[3], { type: 'EPOCH_NACK', seqs: [5] });
  // Non-wrap reorders/duplicates/oversize stay malformed, nothing sent.
  const before = fake.sent.length;
  for (const bad of [[5, 3], [9, 9], [0, 0x80000000],
      Array.from({ length: 65 }, (_, i) => i), [1.5], [-1], 'x', null]) {
    assert.throws(() => wire.sendNack({}, bad), /malformed/);
  }
  assert.equal(fake.sent.length, before);
  // Sender side accepts each run and retransmits exactly those cells.
  const tx = createRetransmitSender({ enabled: true,
    maxRetainedCells: 256 });
  const enc = createCellCodec({ enabled: true, seed: 7,
    startSeq: 0xfffffffe });
  const cells = [...enc.encode([new Uint8Array(20000).fill(3)]),
    ...enc.flush()];
  assert.deepEqual(cells.map(seqOf), report.missing);
  cells.forEach(c => tx.record(c));
  assert.throws(() => createCellCodec({ enabled: true, startSeq: -1 }),
    /startSeq/);
  const senderWire = new EpochNackWire({ transport: fake, sender: tx,
    expectedPeerNodeId: wire.expectedPeerNodeId, enabled: true });
  const got = fake.sent.slice(0, 2).flatMap(frame =>
    senderWire.handleFrame(frame,
      { fromNodeId: wire.expectedPeerNodeId }).cells.map(seqOf));
  assert.deepEqual(got, report.missing);
});
