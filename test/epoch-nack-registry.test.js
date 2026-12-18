import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { EpochNackRegistry } from '../src/epoch-nack-registry.js';
import { createCellCodec,
  createRetransmitSender } from '../src/traffic-shaping-experiment.js';

// Local only (fake transports / in-process senders): proves
// multi-peer EPOCH_NACK routing, isolation and the aggregate
// retransmit budget above the single-peer EpochNackWire. Not
// WAN/NAT and not the external canary (Lucas gate:
// hosts/cost/CA/genesis/TTL).
const fakeTransport = () => ({ allowEpochEnd: true, sent: [],
  send(socket, p) { this.sent.push(p); return true; } });
// Sender retaining seqs 0..retained-1; atomic throw otherwise,
// mirroring createRetransmitSender.handleNack.
const fakeSender = retained => ({ calls: 0,
  handleNack({ missing }) {
    this.calls++;
    if (missing.some(s => s >= retained)) {
      throw new Error('not retained');
    }
    return missing.map(seq => ({ seq }));
  } });
const nack = seqs => ({ type: 'EPOCH_NACK', seqs });
const seqs = (from, n) => Array.from({ length: n }, (_, i) => from + i);

test('registry is opt-in and fail-closed at construction', () => {
  const peer = createNodeIdentity().nodeId;
  const off = new EpochNackRegistry();
  assert.equal(off.enabled, false);
  assert.throws(() => off.register(peer,
    { transport: fakeTransport() }), /disabled/);
  assert.throws(() => off.sendNack(peer, {}, [0]), /disabled/);
  assert.equal(off.handleFrame(nack([0]),
    { fromNodeId: peer }).reason, 'disabled');
  assert.equal(off.snapshot().peers, 0);

  assert.throws(() => new EpochNackRegistry({ enabled: 'yes' }),
    /boolean/);
  assert.throws(() => new EpochNackRegistry({ bogus: 1 }), /Unknown/);
  assert.throws(() => new EpochNackRegistry({ maxPeers: 0 }),
    /maxPeers/);
  // No off value for the aggregate caps: that bound is the point.
  for (const bad of [null, 0, -1, 1.5]) {
    assert.throws(() => new EpochNackRegistry(
      { maxTotalRetransmitCellsPerWindow: bad }), /aggregate/);
    assert.throws(() => new EpochNackRegistry(
      { maxTotalNackFramesPerWindow: bad }), /aggregate/);
  }

  const reg = new EpochNackRegistry({ enabled: true, maxPeers: 1 });
  assert.throws(() => reg.register('not-a-hash',
    { transport: fakeTransport() }), /SHA-256/);
  assert.throws(() => reg.register(peer,
    { transport: fakeTransport(), bogus: 1 }), /Unknown/);
  // Enabled session on a transport without allowEpochEnd fails
  // closed and leaves no session behind.
  assert.throws(() => reg.register(peer,
    { transport: { allowEpochEnd: false, send: () => true } }),
    /allowEpochEnd/);
  assert.equal(reg.has(peer), false);
  reg.register(peer, { transport: fakeTransport(),
    sender: fakeSender(10) });
  assert.throws(() => reg.register(peer,
    { transport: fakeTransport() }), /already registered/);
  assert.throws(() => reg.register(createNodeIdentity().nodeId,
    { transport: fakeTransport() }), /maxPeers/);
});

test('routing is by authenticated peer; unknown peer creates nothing', () => {
  const a = createNodeIdentity().nodeId;
  const b = createNodeIdentity().nodeId;
  const stranger = createNodeIdentity().nodeId;
  const reg = new EpochNackRegistry({ enabled: true });
  const senderA = fakeSender(100);
  const senderB = fakeSender(100);
  reg.register(a, { transport: fakeTransport(), sender: senderA });
  reg.register(b, { transport: fakeTransport(), sender: senderB });

  // A nack from A only ever drives A's sender, even for seqs B
  // also retains; payload cannot select the session.
  const ok = reg.handleFrame(nack([1, 2]), { fromNodeId: a });
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.cells.map(c => c.seq), [1, 2]);
  assert.equal(senderA.calls, 1);
  assert.equal(senderB.calls, 0);

  const unknown = reg.handleFrame(nack([1]),
    { fromNodeId: stranger });
  assert.equal(unknown.reason, 'unknown-peer');
  assert.equal(reg.snapshot().peers, 2); // no session created
  assert.equal(senderA.calls + senderB.calls, 1);
  assert.equal(reg.handleFrame(nack([1]), {}).reason, 'unknown-peer');

  // Malformed / empty frames delegate to the peer wire, consume no
  // aggregate budget, and never retransmit.
  assert.equal(reg.handleFrame({ type: 'EPOCH_NACK', seqs: [2, 2] },
    { fromNodeId: a }).reason, 'invalid-frame');
  assert.equal(reg.handleFrame(nack([]), { fromNodeId: a }).ok, true);
  assert.equal(reg.snapshot().budgetCells, 2);
  assert.equal(reg.snapshot().budgetFrames, 1);

  // Unregister: later frames are unknown-peer; re-register is an
  // explicit local decision with fresh per-peer state.
  assert.equal(reg.unregister(a), true);
  assert.equal(reg.handleFrame(nack([1]),
    { fromNodeId: a }).reason, 'unknown-peer');
  reg.register(a, { transport: fakeTransport(),
    sender: fakeSender(100) });
  assert.equal(reg.handleFrame(nack([3]), { fromNodeId: a }).ok, true);
});

test('aggregate budget bounds the sum across peers, not per peer', () => {
  let at = 1000;
  const reg = new EpochNackRegistry({ enabled: true,
    maxTotalNackFramesPerWindow: 10,
    maxTotalRetransmitCellsPerWindow: 100,
    windowMs: 60000, now: () => at });
  const peers = seqs(0, 4).map(() => createNodeIdentity().nodeId);
  const senders = peers.map(() => fakeSender(10000));
  peers.forEach((p, i) => reg.register(p,
    { transport: fakeTransport(), sender: senders[i],
      now: () => at }));

  // Each peer alone is far under its per-peer cap (1024 cells),
  // but 4 x 30 = 120 > 100 aggregate: the 4th nack is refused
  // before delegation (sender untouched, per-peer budget intact).
  for (let i = 0; i < 3; i++) {
    assert.equal(reg.handleFrame(nack(seqs(i * 30, 30)),
      { fromNodeId: peers[i] }).ok, true);
  }
  const limited = reg.handleFrame(nack(seqs(90, 30)),
    { fromNodeId: peers[3] });
  assert.equal(limited.reason, 'registry-rate-limited');
  assert.equal(senders[3].calls, 0);
  assert.equal(reg.snapshot().perPeer[peers[3]].budgetCells, 0);
  assert.equal(reg.snapshot().budgetCells, 90);
  assert.equal(reg.snapshot().acceptedCells, 90);
  // A smaller nack that fits the remaining aggregate still passes.
  assert.equal(reg.handleFrame(nack(seqs(90, 10)),
    { fromNodeId: peers[3] }).ok, true);
  assert.equal(reg.snapshot().budgetCells, 100);

  // Window rollover resets the aggregate.
  at += 60000;
  assert.equal(reg.handleFrame(nack(seqs(0, 30)),
    { fromNodeId: peers[3] }).ok, true);
  assert.equal(reg.snapshot().budgetCells, 30);
});

test('rejected nacks consume no aggregate; churn cannot reset it', () => {
  const reg = new EpochNackRegistry({ enabled: true,
    maxTotalRetransmitCellsPerWindow: 10 });
  const a = createNodeIdentity().nodeId;
  reg.register(a, { transport: fakeTransport(), sender: fakeSender(5) });
  // Not-retained nack: atomic reject, no aggregate spent.
  assert.equal(reg.handleFrame(nack([99]),
    { fromNodeId: a }).reason, 'not-retained');
  assert.equal(reg.snapshot().budgetCells, 0);
  assert.equal(reg.handleFrame(nack(seqs(0, 5)),
    { fromNodeId: a }).ok, true);
  // Unregister/re-register does not refund the aggregate window.
  reg.unregister(a);
  reg.register(a, { transport: fakeTransport(),
    sender: fakeSender(100) });
  assert.equal(reg.handleFrame(nack(seqs(0, 6)),
    { fromNodeId: a }).reason, 'registry-rate-limited');
  assert.equal(reg.handleFrame(nack(seqs(0, 5)),
    { fromNodeId: a }).ok, true);
});

test('sendNack routes outbound per peer and refuses unknown peers', () => {
  const a = createNodeIdentity().nodeId;
  const reg = new EpochNackRegistry({ enabled: true });
  const transport = fakeTransport();
  reg.register(a, { transport, sender: fakeSender(10) });
  reg.sendNack(a, {}, { missing: [1, 2] });
  assert.deepEqual(transport.sent,
    [{ type: 'EPOCH_NACK', seqs: [1, 2] }]);
  assert.throws(() => reg.sendNack(createNodeIdentity().nodeId,
    {}, [1]), /unknown peer/);
  assert.equal(transport.sent.length, 1);
});

test('real retransmit sender: aggregate caps 4096 B cell amplification', () => {
  const enc = createCellCodec({ enabled: true, seed: 7 });
  const cells = [...enc.encode([new Uint8Array(9000).fill(3)]),
    ...enc.flush()];
  const sender = createRetransmitSender({ enabled: true });
  cells.forEach(c => sender.record(c));
  const cellSeqs = cells.map(c =>
    new DataView(c.buffer, c.byteOffset, c.byteLength)
      .getUint32(4)).sort((x, y) => x - y);
  const peer = createNodeIdentity().nodeId;
  const reg = new EpochNackRegistry({ enabled: true,
    maxTotalRetransmitCellsPerWindow: cellSeqs.length - 1 });
  reg.register(peer, { transport: fakeTransport(), sender });
  // Full retained set in one nack exceeds the aggregate by one
  // cell: refused whole, nothing retransmitted.
  assert.equal(reg.handleFrame(nack(cellSeqs),
    { fromNodeId: peer }).reason, 'registry-rate-limited');
  const ok = reg.handleFrame(nack(cellSeqs.slice(1)),
    { fromNodeId: peer });
  assert.equal(ok.ok, true);
  assert.equal(ok.cells.length, cellSeqs.length - 1);
  assert.ok(ok.cells.every(c => c.length === 4096));
});
