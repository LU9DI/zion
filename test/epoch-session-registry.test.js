import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { EpochSessionRegistry } from '../src/epoch-session-registry.js';
import { encodeEpochCell } from '../src/epoch-cell-wire.js';
import { createCellCodec, createReorderReceiver,
  createRetransmitSender } from '../src/traffic-shaping-experiment.js';

// Local only: proves multi-peer routing/isolation above the
// single-peer EpochCellWire, not WAN/NAT or the external canary
// (Lucas gate: hosts/cost/CA/genesis/TTL).
const fakeTransport = () => ({ allowEpochCells: true, sent: [],
  send(socket, p) { this.sent.push(p); return true; } });
const makeCells = (bytes, seed) => {
  const enc = createCellCodec({ enabled: true, seed });
  return [...enc.encode([bytes]), ...enc.flush()];
};
const session = (transport, delivered, extra = {}) => ({
  transport,
  receiver: createReorderReceiver({ enabled: true, seed: 1 }),
  onFrames: frames => delivered.push(...frames),
  ...extra,
});

test('registry is opt-in and fail-closed at construction', () => {
  const peer = createNodeIdentity().nodeId;
  const off = new EpochSessionRegistry();
  assert.equal(off.enabled, false);
  assert.throws(() => off.register(peer, session(fakeTransport(), [])),
    /disabled/);
  assert.throws(() => off.sendCells(peer, {}, []), /disabled/);
  assert.equal(off.handleFrame({}, { fromNodeId: peer }).reason,
    'disabled');
  assert.equal(off.snapshot().peers, 0);

  assert.throws(() => new EpochSessionRegistry({ enabled: 'yes' }),
    /boolean/);
  assert.throws(() => new EpochSessionRegistry({ bogus: 1 }),
    /Unknown/);
  assert.throws(() => new EpochSessionRegistry({ maxPeers: 0 }),
    /maxPeers/);
  assert.throws(() => new EpochSessionRegistry(
    { maxTotalCellsPerWindow: 0 }), /maxTotalCellsPerWindow/);

  const reg = new EpochSessionRegistry({ enabled: true, maxPeers: 1 });
  assert.throws(() => reg.register('not-a-hash',
    session(fakeTransport(), [])), /SHA-256/);
  assert.throws(() => reg.register(peer,
    { ...session(fakeTransport(), []), bogus: 1 }), /Unknown/);
  // Enabled session on a transport without allowEpochCells fails
  // closed and leaves no session behind.
  assert.throws(() => reg.register(peer,
    session({ allowEpochCells: false, send: () => true }, [])),
    /allowEpochCells/);
  assert.equal(reg.has(peer), false);
  reg.register(peer, session(fakeTransport(), []));
  assert.throws(() => reg.register(peer,
    session(fakeTransport(), [])), /already registered/);
  const other = createNodeIdentity().nodeId;
  assert.throws(() => reg.register(other,
    session(fakeTransport(), [])), /maxPeers/);
  assert.equal(reg.snapshot().peers, 1);
});

test('two peers deliver independently; unknown peer creates nothing', () => {
  const a = createNodeIdentity().nodeId;
  const b = createNodeIdentity().nodeId;
  const stranger = createNodeIdentity().nodeId;
  const gotA = [], gotB = [];
  const reg = new EpochSessionRegistry({ enabled: true });
  reg.register(a, session(fakeTransport(), gotA));
  reg.register(b, session(fakeTransport(), gotB));

  // Same seq space, different payloads, interleaved arrival.
  const payloadA = new Uint8Array(20000).fill(0x61);
  const payloadB = new Uint8Array(20000).fill(0x62);
  const cellsA = makeCells(payloadA, 7);
  const cellsB = makeCells(payloadB, 7);
  assert.equal(cellsA.length, cellsB.length);
  for (let i = 0; i < cellsA.length; i++) {
    assert.equal(reg.handleFrame(encodeEpochCell(cellsA[i]),
      { fromNodeId: a }).ok, true);
    assert.equal(reg.handleFrame(encodeEpochCell(cellsB[i]),
      { fromNodeId: b }).ok, true);
  }
  assert.deepEqual(gotA, [payloadA]);
  assert.deepEqual(gotB, [payloadB]);

  // Unregistered peer: rejected, no session created, state intact.
  const before = reg.snapshot();
  assert.equal(reg.handleFrame(encodeEpochCell(cellsA[0]),
    { fromNodeId: stranger }).reason, 'unknown-peer');
  assert.equal(reg.handleFrame(encodeEpochCell(cellsA[0]),
    {}).reason, 'unknown-peer');
  const after = reg.snapshot();
  assert.equal(after.peers, 2);
  assert.equal(after.unknownPeer, before.unknownPeer + 2);
  assert.equal(after.perPeer[a].accepted,
    before.perPeer[a].accepted);
  assert.deepEqual(gotA, [payloadA]);
});

test('per-peer budget isolation and registry-wide budget', () => {
  const a = createNodeIdentity().nodeId;
  const b = createNodeIdentity().nodeId;
  const gotA = [], gotB = [];
  let at = 1000;
  const reg = new EpochSessionRegistry({ enabled: true,
    maxTotalCellsPerWindow: 4, windowMs: 60000, now: () => at });
  reg.register(a, session(fakeTransport(), gotA,
    { maxCellsPerWindow: 1, now: () => at }));
  reg.register(b, session(fakeTransport(), gotB, { now: () => at }));

  const cellsA = makeCells(new Uint8Array(20000).fill(1), 7);
  const cellsB = makeCells(new Uint8Array(20000).fill(2), 7);
  assert.equal(reg.handleFrame(encodeEpochCell(cellsA[0]),
    { fromNodeId: a }).ok, true);
  // A exhausts only its own budget; B still routes.
  assert.equal(reg.handleFrame(encodeEpochCell(cellsA[1]),
    { fromNodeId: a }).reason, 'rate-limited');
  assert.equal(reg.handleFrame(encodeEpochCell(cellsB[0]),
    { fromNodeId: b }).ok, true);
  assert.equal(reg.handleFrame(encodeEpochCell(cellsB[1]),
    { fromNodeId: b }).ok, true);
  // Registry budget (4 routed attempts) now binds before B's wire:
  // B's own accepted count must not move.
  const bAccepted = reg.snapshot().perPeer[b].accepted;
  assert.equal(reg.handleFrame(encodeEpochCell(cellsB[2]),
    { fromNodeId: b }).reason, 'registry-rate-limited');
  assert.equal(reg.snapshot().perPeer[b].accepted, bAccepted);
  assert.equal(reg.snapshot().registryRateLimited, 1);
  // Next window routes again.
  at += 60000;
  assert.equal(reg.handleFrame(encodeEpochCell(cellsB[2]),
    { fromNodeId: b }).ok, true);
});

test('sendCells routes per peer; unregister revokes routing', () => {
  const a = createNodeIdentity().nodeId;
  const b = createNodeIdentity().nodeId;
  const txA = createRetransmitSender({ enabled: true });
  const transportA = fakeTransport(), transportB = fakeTransport();
  const reg = new EpochSessionRegistry({ enabled: true });
  reg.register(a, session(transportA, [], { sender: txA }));
  reg.register(b, session(transportB, []));

  const cells = makeCells(new Uint8Array(9000).fill(5), 7);
  reg.sendCells(a, {}, cells);
  assert.equal(transportA.sent.length, cells.length);
  assert.equal(transportB.sent.length, 0);
  assert.equal(txA.stats().retainedCells, cells.length);
  assert.throws(() => reg.sendCells(
    createNodeIdentity().nodeId, {}, cells), /unknown peer/);

  assert.equal(reg.unregister(a), true);
  assert.equal(reg.unregister(a), false);
  assert.equal(reg.handleFrame(encodeEpochCell(cells[0]),
    { fromNodeId: a }).reason, 'unknown-peer');
  assert.throws(() => reg.sendCells(a, {}, cells), /unknown peer/);
  // Explicit re-register is allowed and starts fresh.
  const got = [];
  reg.register(a, session(fakeTransport(), got));
  for (const cell of cells) {
    assert.equal(reg.handleFrame(encodeEpochCell(cell),
      { fromNodeId: a }).ok, true);
  }
  assert.deepEqual(got, [new Uint8Array(9000).fill(5)]);
});
