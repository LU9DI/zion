import test from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { once } from 'node:events';
import { createNodeIdentity, signPeerFrame } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { EpochEndWire } from '../src/epoch-end-wire.js';
import { EpochNackWire } from '../src/epoch-nack-wire.js';
import { EpochCellWire, encodeEpochCell, decodeEpochCell,
  isValidCellBytes } from '../src/epoch-cell-wire.js';
import { validateProtocolOperation } from '../src/protocol-operation-validator.js';
import { createCellCodec, createReorderReceiver,
  createRetransmitSender } from '../src/traffic-shaping-experiment.js';

// Loopback only: proves the shaped-cell data plane itself crosses
// PeerTransport (cells + EPOCH_END + EPOCH_NACK + retransmitted
// cells, nothing handed over in-process), not WAN/NAT or the
// external canary (Lucas gate).
function testGenesis(name = 'Zion epoch-cell test') {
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
const makeCells = (bytes, seed = 7) => {
  const enc = createCellCodec({ enabled: true, seed });
  return { enc, cells: [...enc.encode([bytes]), ...enc.flush()] };
};

test('epoch-cell rides allowEpochCells: opt-in, genesis-only, exact shape', () => {
  const identity = createNodeIdentity();
  const off = new PeerTransport({ identity });
  assert.equal(off.allowedTypes.has('EPOCH_CELL'), false);
  assert.equal(off.allowEpochCells, false);
  assert.throws(() => new PeerTransport({ identity, allowEpochCells: true }),
    /requires a protocol genesis/);
  assert.throws(() => new PeerTransport({ identity,
    protocolGenesis: testGenesis(), allowEpochCells: 'yes' }), /boolean/);
  const on = new PeerTransport({ identity, allowEpochCells: true,
    protocolGenesis: testGenesis() });
  assert.equal(on.allowedTypes.has('EPOCH_CELL'), true);
  // Default/legacy types unchanged by the flag; EPOCH_END stays a
  // separate opt-in.
  assert.deepEqual([...off.allowedTypes].sort(),
    [...on.allowedTypes].filter(t => t !== 'EPOCH_CELL').sort());
  assert.equal(on.allowedTypes.has('EPOCH_END'), false);

  const { cells } = makeCells(new Uint8Array(20000).fill(3));
  const payload = encodeEpochCell(cells[0]);
  assert.deepEqual(Object.keys(payload).sort(), ['cell', 'type']);
  assert.equal(payload.cell.length, 5464);
  assert.deepEqual(decodeEpochCell(payload), cells[0]);
  assert.equal(isValidCellBytes(cells[0]), true);
  assert.equal(isValidCellBytes(cells[0].subarray(0, 100)), false);
  const genesis = { limits: { maxMessageBytes: 65536, maxTtlMs: 3600000 },
    replay: { maxClockSkewMs: 30000 } };
  assert.deepEqual(validateProtocolOperation(payload, { genesis }),
    { ok: true });
  const short = Buffer.alloc(100).toString('base64');
  for (const bad of [{ type: 'EPOCH_CELL', cell: payload.cell, x: 1 },
    { type: 'EPOCH_CELL' }, { type: 'EPOCH_CELL', cell: short },
    { type: 'EPOCH_CELL', cell: payload.cell.slice(0, -2) + 'AB' },
    { type: 'EPOCH_CELL', cell: 42 }]) {
    assert.equal(decodeEpochCell(bad), null);
    assert.equal(validateProtocolOperation(bad, { genesis }).ok, false);
  }
  assert.throws(() => encodeEpochCell(new Uint8Array(4096)), /4096/);
  assert.throws(() => encodeEpochCell('cell'), /4096/);

  // Bridge construction/send fail closed.
  const peer = createNodeIdentity().nodeId;
  assert.throws(() => new EpochCellWire({ transport: off,
    expectedPeerNodeId: peer, enabled: true }), /allowEpochCells/);
  const fake = { allowEpochCells: true, sent: [],
    send(socket, p) { this.sent.push(p); return true; } };
  const disabled = new EpochCellWire({ transport: fake,
    expectedPeerNodeId: peer });
  assert.throws(() => disabled.sendCells({}, cells), /disabled/);
  assert.equal(disabled.handleFrame(payload,
    { fromNodeId: peer }).reason, 'disabled');
  const tx = createRetransmitSender({ enabled: true });
  const wire = new EpochCellWire({ transport: fake, sender: tx,
    expectedPeerNodeId: peer, enabled: true });
  // Malformed batch: nothing sent, nothing retained.
  assert.throws(() => wire.sendCells({}, [cells[0], new Uint8Array(9)]),
    /4096/);
  assert.equal(fake.sent.length, 0);
  assert.equal(tx.stats().retainedCells, 0);
  wire.sendCells({}, cells);
  assert.equal(fake.sent.length, cells.length);
  assert.equal(tx.stats().retainedCells, cells.length);
  assert.equal(wire.snapshot().sentCells, cells.length);
});

test('bridge rejects wrong peer / corrupt cell / flood, state unchanged', () => {
  const peer = createNodeIdentity().nodeId;
  const stranger = createNodeIdentity().nodeId;
  const fake = { allowEpochCells: true, send: () => true };
  const { enc, cells } = makeCells(new Uint8Array(20000).map((_, i) => i % 251));
  const rx = createReorderReceiver({ enabled: true, seed: 7 });
  const delivered = [];
  const wire = new EpochCellWire({ transport: fake, receiver: rx,
    expectedPeerNodeId: peer, enabled: true, maxCellsPerWindow: 3,
    onFrames: frames => delivered.push(...frames) });
  const before = rx.stats();
  assert.equal(wire.handleFrame(encodeEpochCell(cells[0]),
    { fromNodeId: stranger }).reason, 'unauthenticated-peer');
  assert.equal(wire.handleFrame({ type: 'EPOCH_CELL', cell: 'AAAA' },
    { fromNodeId: peer }).reason, 'invalid-frame');
  const corrupt = Uint8Array.from(cells[0]); corrupt[100] ^= 1;
  assert.equal(wire.handleFrame(encodeEpochCell(corrupt),
    { fromNodeId: peer }).reason, 'invalid-cell'); // CRC
  assert.deepEqual(rx.stats(), before);
  assert.equal(delivered.length, 0);
  // Cover cell: accepted, emits nothing, consumes budget.
  const cover = wire.handleFrame(encodeEpochCell(enc.encodeCover()),
    { fromNodeId: peer });
  assert.equal(cover.ok, true);
  assert.deepEqual(cover.frames, []);
  // Budget is 3 attempts/window: corrupt + cover + one data cell
  // exhaust it; the next cell is rate-limited before the receiver.
  assert.equal(wire.handleFrame(encodeEpochCell(cells[0]),
    { fromNodeId: peer }).ok, true);
  assert.equal(wire.handleFrame(encodeEpochCell(cells[1]),
    { fromNodeId: peer }).reason, 'rate-limited');
  assert.equal(wire.snapshot().rateLimited, 1);
  assert.equal(rx.stats().deliveredCells, 1);
});

test('E2E: full loop over transport, tail loss recovered via wire only', async t => {
  const genesis = testGenesis();
  const frame = new Uint8Array(300000).map((_, i) => i % 251);
  const { cells } = makeCells(frame);
  const endSeq = seqOf(cells[cells.length - 1]);
  const tx = createRetransmitSender({ enabled: true, maxRetainedCells: 256 });
  const rx = createReorderReceiver({ enabled: true, seed: 7 });
  const out = [];
  const withheld = 70; // >64: recovery needs two bounded rounds
  const senderId = createNodeIdentity();
  const receiverId = createNodeIdentity();
  const nacks = [];
  let endWire; let receiverNackWire; let receiverCellWire;
  let receiverSocket = null;
  const receiverTransport = new PeerTransport({ identity: receiverId,
    protocolGenesis: genesis, allowEpochEnd: true, allowEpochCells: true,
    onMessage: async (message, socket) => {
      receiverSocket = socket;
      if (message.payload.type === 'EPOCH_CELL') {
        receiverCellWire.handleFrame(message.payload,
          { fromNodeId: message.nodeId });
      } else {
        const r = endWire.handleFrame(message.payload,
          { fromNodeId: message.nodeId });
        if (r.ok) nacks.push(r.nack);
      }
    } });
  receiverCellWire = new EpochCellWire({ transport: receiverTransport,
    receiver: rx, expectedPeerNodeId: senderId.nodeId, enabled: true,
    onFrames: frames => out.push(...frames) });
  receiverNackWire = new EpochNackWire({ transport: receiverTransport,
    expectedPeerNodeId: senderId.nodeId, enabled: true });
  endWire = new EpochEndWire({ transport: receiverTransport, receiver: rx,
    expectedPeerNodeId: senderId.nodeId, enabled: true,
    onNack: nack => {
      if (nack.missing.length > 0) {
        receiverNackWire.sendNack(receiverSocket, nack);
      }
    } });
  let senderNackWire; let senderSocket = null;
  const senderTransport = new PeerTransport({ identity: senderId,
    protocolGenesis: genesis, allowEpochEnd: true, allowEpochCells: true,
    onMessage: async message => {
      senderNackWire.handleFrame(message.payload,
        { fromNodeId: message.nodeId });
    } });
  const senderCellWire = new EpochCellWire({ transport: senderTransport,
    sender: tx, expectedPeerNodeId: receiverId.nodeId, enabled: true });
  senderNackWire = new EpochNackWire({ transport: senderTransport,
    sender: tx, expectedPeerNodeId: receiverId.nodeId, enabled: true,
    onRetransmit: resent => senderCellWire.sendCells(senderSocket, resent) });
  const senderEndWire = new EpochEndWire({ transport: senderTransport,
    receiver: createReorderReceiver({ enabled: true, seed: 7 }),
    expectedPeerNodeId: receiverId.nodeId, enabled: true });
  t.after(() => receiverTransport.close());
  t.after(() => senderTransport.close());
  const addr = await receiverTransport.listen();
  senderSocket = await senderTransport.connect('127.0.0.1', addr.port);
  await waitFor(() => senderSocket.__zionSession?.authenticated &&
    [...receiverTransport.connections][0]?.__zionSession?.authenticated);

  // Initial cells cross the transport; the tail is retained by the
  // sender but never sent (simulated loss), so plain nack() is blind
  // and nothing emits partially.
  senderCellWire.sendCells(senderSocket, cells.slice(0, -withheld));
  cells.slice(-withheld).forEach(c => tx.record(c));
  await waitFor(() => receiverCellWire.snapshot().accepted ===
    cells.length - withheld);
  assert.deepEqual(rx.nack().missing, [], 'plain nack() is blind');
  assert.equal(out.length, 0, 'no partial emission before recovery');

  // Round 1: EPOCH_END -> EPOCH_NACK(64) -> 64 EPOCH_CELL frames.
  senderEndWire.announce(senderSocket, endSeq);
  await waitFor(() => receiverCellWire.snapshot().accepted ===
    cells.length - withheld + 64);
  assert.equal(nacks.length, 1);
  assert.equal(nacks[0].missing.length, 64);
  assert.equal(nacks[0].complete, false);
  assert.equal(out.length, 0);
  // Round 2: remaining 6 cells, byte-exact exactly once.
  senderEndWire.announce(senderSocket, endSeq);
  await waitFor(() => out.length === 1);
  assert.equal(nacks.length, 2);
  assert.equal(nacks[1].complete, true);
  assert.deepEqual(out[0], frame);
  // Every cell (initial + retransmitted) crossed the wire exactly
  // once; nothing was handed to the receiver in-process.
  assert.equal(receiverCellWire.snapshot().accepted, cells.length);
  assert.equal(receiverCellWire.snapshot().rejected, 0);
  assert.equal(receiverCellWire.snapshot().deliveredFrames, 1);
  assert.equal(senderCellWire.snapshot().sentCells, cells.length);
  assert.equal(senderNackWire.snapshot().retransmittedCells, withheld);

  // Duplicate announcement after completion: no new nack, no cells,
  // no re-emission.
  senderEndWire.announce(senderSocket, endSeq);
  await waitFor(() => nacks.length === 3);
  assert.deepEqual(nacks[2].missing, []);
  assert.equal(receiverCellWire.snapshot().accepted, cells.length);
  assert.equal(out.length, 1);
});

test('forged / pre-handshake / wrong-peer / default-off are rejected', async t => {
  const genesis = testGenesis();
  const senderId = createNodeIdentity();
  const receiverId = createNodeIdentity();
  const { cells } = makeCells(new Uint8Array(20000).fill(5));
  const rx = createReorderReceiver({ enabled: true, seed: 7 });
  const seen = [];
  let cellWire;
  const receiverTransport = new PeerTransport({ identity: receiverId,
    protocolGenesis: genesis, allowEpochCells: true,
    onMessage: async message => {
      seen.push(cellWire.handleFrame(message.payload,
        { fromNodeId: message.nodeId }));
    } });
  cellWire = new EpochCellWire({ transport: receiverTransport,
    receiver: rx, expectedPeerNodeId: senderId.nodeId, enabled: true });
  t.after(() => receiverTransport.close());
  const addr = await receiverTransport.listen();
  const before = rx.stats();
  const payload = encodeEpochCell(cells[0]);

  // 1. Forged: valid envelope shape, cell tampered after signing.
  {
    const raw = connect(addr.port, '127.0.0.1'); raw.resume();
    t.after(() => raw.destroy());
    await once(raw, 'connect');
    const { frame } = signPeerFrame(senderId, payload);
    const forged = frame.toString('utf8').replace(payload.cell.slice(0, 32),
      'A'.repeat(32));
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
    raw.write(signPeerFrame(senderId, payload).frame);
    await waitFor(() => raw.destroyed);
  }
  assert.equal(seen.length, 0, 'forged/pre-handshake never dispatched');
  assert.deepEqual(rx.stats(), before);

  // 3. Wrong peer: authenticated genesis session, not the expected
  //    sender -- bridge rejects, receiver state unchanged.
  const stranger = new PeerTransport({ identity: createNodeIdentity(),
    protocolGenesis: genesis, allowEpochCells: true });
  t.after(() => stranger.close());
  const sock = await stranger.connect('127.0.0.1', addr.port);
  await waitFor(() => sock.__zionSession?.authenticated);
  stranger.send(sock, payload);
  await waitFor(() => seen.length === 1);
  assert.equal(seen[0].ok, false);
  assert.equal(seen[0].reason, 'unauthenticated-peer');
  assert.deepEqual(rx.stats(), before);

  // 4. Default off: neither side can send EPOCH_CELL, even smuggling
  //    the type into a custom allowedTypes; legacy PING still works.
  const legacySeen = [];
  const legacyServer = new PeerTransport({ identity: createNodeIdentity(),
    allowedTypes: new Set(['PING', 'EPOCH_CELL']),
    onMessage: async m => legacySeen.push(m.payload.type) });
  t.after(() => legacyServer.close());
  const legacyAddr = await legacyServer.listen();
  const legacyClient = new PeerTransport({ identity: senderId,
    allowedTypes: new Set(['PING', 'EPOCH_CELL']) });
  t.after(() => legacyClient.close());
  const legacySock = await legacyClient.connect('127.0.0.1',
    legacyAddr.port);
  assert.throws(() => legacyClient.send(legacySock, payload),
    /allowEpochCells/);
  const raw = connect(legacyAddr.port, '127.0.0.1'); raw.resume();
  t.after(() => raw.destroy());
  await once(raw, 'connect');
  raw.write(signPeerFrame(senderId, payload).frame);
  await waitFor(() => raw.destroyed);
  legacyClient.send(legacySock, { type: 'PING', nonce: 'legacy-ok' });
  await waitFor(() => legacySeen.length === 1);
  assert.deepEqual(legacySeen, ['PING']);
});
