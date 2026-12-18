import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochEgressGate } from '../src/epoch-egress-gate.js';
import { EpochCellWire } from '../src/epoch-cell-wire.js';

// Local only: in-process admission accounting with synthetic peer
// ids and a fake clock, plus composition in front of a real
// EpochCellWire on a fake transport. No WAN/NAT claim; the
// external 72h canary remains a Lucas gate.
const PEER_A = 'a'.repeat(64);
const PEER_B = 'b'.repeat(64);
const PEER_C = 'c'.repeat(64);

function gate(overrides = {}) {
  let at = 1_000_000;
  const g = new EpochEgressGate({ enabled: true,
    now: () => at, ...overrides });
  return { g, advance: ms => { at += ms; },
    setAt: v => { at = v; } };
}

test('disabled rejects acquire and throws on register/unregister', () => {
  const g = new EpochEgressGate();
  assert.equal(g.enabled, false);
  assert.deepEqual(g.tryAcquire(PEER_A, 1),
    { accepted: false, reason: 'disabled', retryAfterMs: null });
  assert.throws(() => g.register(PEER_A), /disabled/);
  assert.throws(() => g.unregister(PEER_A), /disabled/);
  assert.equal(g.snapshot().rejectedDisabled, 1);
});

test('invalid options and malformed input throw', () => {
  assert.throws(() => new EpochEgressGate({ nope: 1 }),
    /Unknown epoch egress-gate option/);
  assert.throws(() => new EpochEgressGate({ enabled: 'yes' }),
    /enabled must be boolean/);
  // Reserve must leave room for data; a maximal batch must be
  // admittable in an empty window.
  assert.throws(() => new EpochEgressGate({ enabled: true,
    aggregateCellsPerWindow: 100, retransmitReserveCells: 100 }),
    /invalid cap/);
  assert.throws(() => new EpochEgressGate({ enabled: true,
    perPeerCellsPerWindow: 10, maxBatchCells: 64 }), /invalid cap/);
  assert.throws(() => new EpochEgressGate({ enabled: true,
    maxPeers: 4, maxTracked: 2 }), /invalid cap/);
  const { g } = gate();
  g.register(PEER_A);
  assert.throws(() => g.tryAcquire('not-a-hash', 1), /SHA-256/);
  assert.throws(() => g.tryAcquire(PEER_A, 0), /positive integer/);
  assert.throws(() => g.tryAcquire(PEER_A, 1.5), /positive integer/);
  assert.throws(() => g.tryAcquire(PEER_A, 1, 'bulk'), /kind must be/);
  assert.throws(() => g.register(PEER_A), /already registered/);
  assert.throws(() => g.unregister(PEER_B), /not registered/);
});

test('per-peer cap is atomic: crossing batch consumes nothing', () => {
  const { g } = gate({ perPeerCellsPerWindow: 10,
    aggregateCellsPerWindow: 100, retransmitReserveCells: 10,
    coverCellsPerWindow: 50, maxBatchCells: 10 });
  g.register(PEER_A);
  assert.equal(g.tryAcquire(PEER_A, 8).accepted, true);
  const over = g.tryAcquire(PEER_A, 3);
  assert.equal(over.accepted, false);
  assert.equal(over.reason, 'per-peer-budget');
  assert.equal(over.retryAfterMs, 60000);
  // Nothing was charged for the rejected batch: exactly 2 fit.
  assert.equal(g.tryAcquire(PEER_A, 2).accepted, true);
  assert.equal(g.tryAcquire(PEER_A, 1).reason, 'per-peer-budget');
  const snap = g.snapshot();
  assert.equal(snap.acceptedCells, 10);
  assert.equal(snap.dataCells, 10);
  assert.equal(snap.rejectedPerPeer, 2);
  // Snapshot carries counts only, never peer ids.
  assert.ok(!JSON.stringify(snap).includes(PEER_A));
});

test('data/cover cannot spend the retransmit reserve', () => {
  const { g } = gate({ perPeerCellsPerWindow: 100,
    aggregateCellsPerWindow: 30, retransmitReserveCells: 10,
    coverCellsPerWindow: 30, maxBatchCells: 10 });
  g.register(PEER_A);
  g.register(PEER_B);
  assert.equal(g.tryAcquire(PEER_A, 10).accepted, true);
  assert.equal(g.tryAcquire(PEER_B, 10).accepted, true);
  // Aggregate is at 20 = 30 - reserve: data and cover stop here,
  // even though the aggregate cap itself is not reached.
  assert.equal(g.tryAcquire(PEER_A, 1).reason,
    'retransmit-reserve');
  assert.equal(g.tryAcquire(PEER_A, 1, 'cover').reason,
    'retransmit-reserve');
  // Retransmission may spend the reserve, up to the aggregate.
  assert.equal(g.tryAcquire(PEER_A, 10, 'retransmit').accepted,
    true);
  assert.equal(g.tryAcquire(PEER_A, 1, 'retransmit').reason,
    'aggregate-budget');
  const snap = g.snapshot();
  assert.equal(snap.aggregateSpentCells, 30);
  assert.equal(snap.retransmitCells, 10);
  assert.equal(snap.rejectedReserve, 2);
  assert.equal(snap.rejectedAggregate, 1);
});

test('cover sub-cap stops cover without stopping data', () => {
  const { g } = gate({ perPeerCellsPerWindow: 100,
    aggregateCellsPerWindow: 100, retransmitReserveCells: 10,
    coverCellsPerWindow: 5, maxBatchCells: 10 });
  g.register(PEER_A);
  assert.equal(g.tryAcquire(PEER_A, 5, 'cover').accepted, true);
  assert.equal(g.tryAcquire(PEER_A, 1, 'cover').reason,
    'cover-budget');
  assert.equal(g.tryAcquire(PEER_A, 10, 'data').accepted, true);
  assert.equal(g.snapshot().coverSpentCells, 5);
});

test('batch cap, unknown peer creates no state, churn no refund', () => {
  const { g } = gate({ perPeerCellsPerWindow: 10,
    aggregateCellsPerWindow: 100, retransmitReserveCells: 10,
    coverCellsPerWindow: 50, maxBatchCells: 4 });
  // Unknown peer: rejected, and the table does not grow.
  assert.equal(g.tryAcquire(PEER_C, 1).reason, 'unknown-peer');
  assert.equal(g.snapshot().tracked, 0);
  g.register(PEER_A);
  assert.equal(g.tryAcquire(PEER_A, 5).reason, 'batch-too-large');
  assert.equal(g.snapshot().acceptedCells, 0);
  assert.equal(g.tryAcquire(PEER_A, 4).accepted, true);
  assert.equal(g.tryAcquire(PEER_A, 4).accepted, true);
  // Unregister + re-register in the same window inherits spent:
  // only 2 of the per-peer 10 remain.
  g.unregister(PEER_A);
  assert.equal(g.tryAcquire(PEER_A, 1).reason, 'unknown-peer');
  g.register(PEER_A);
  assert.equal(g.tryAcquire(PEER_A, 3).reason, 'per-peer-budget');
  assert.equal(g.tryAcquire(PEER_A, 2).accepted, true);
});

test('active peer cap and bounded table fail closed', () => {
  const { g } = gate({ maxPeers: 2, maxTracked: 2,
    perPeerCellsPerWindow: 10, aggregateCellsPerWindow: 100,
    retransmitReserveCells: 10, coverCellsPerWindow: 50,
    maxBatchCells: 4 });
  g.register(PEER_A);
  g.register(PEER_B);
  assert.throws(() => g.register(PEER_C), /active peer cap/);
  g.unregister(PEER_B);
  // Table still holds A's entry + B's tombstone: a new peer fails
  // closed instead of evicting the tombstone.
  assert.throws(() => g.register(PEER_C), /tracked table full/);
  // Re-registering the tombstoned peer itself still works.
  g.register(PEER_B);
  assert.equal(g.snapshot().activePeers, 2);
});

test('window rollover resets; backwards clock never reopens', () => {
  const { g, advance, setAt } = gate({
    perPeerCellsPerWindow: 4, aggregateCellsPerWindow: 100,
    retransmitReserveCells: 10, coverCellsPerWindow: 50,
    maxBatchCells: 4, windowMs: 60000 });
  g.register(PEER_A);
  assert.equal(g.tryAcquire(PEER_A, 4).accepted, true);
  advance(30000);
  const blocked = g.tryAcquire(PEER_A, 1);
  assert.equal(blocked.reason, 'per-peer-budget');
  assert.equal(blocked.retryAfterMs, 30000);
  // Clock jumps backwards past the window start: still blocked,
  // retryAfter does not grow back to a full window.
  setAt(0);
  const still = g.tryAcquire(PEER_A, 1);
  assert.equal(still.reason, 'per-peer-budget');
  assert.equal(still.retryAfterMs, 30000);
  // Real rollover (past window end) resets spent counts and
  // prunes tombstones.
  g.unregister(PEER_A);
  setAt(1_000_000 + 60000);
  assert.equal(g.snapshot().tracked, 0);
  g.register(PEER_A);
  assert.equal(g.tryAcquire(PEER_A, 4).accepted, true);
});

test('invalid clock rejects without charging', () => {
  const g = new EpochEgressGate({ enabled: true,
    now: () => Number.NaN });
  assert.throws(() => g.register(PEER_A), /invalid clock/);
  assert.equal(g.tryAcquire(PEER_A, 1).reason, 'invalid-clock');
  assert.equal(g.snapshot().acceptedCells, 0);
});

test('composes in front of a real EpochCellWire sendCells', () => {
  const sent = [];
  const transport = { allowEpochCells: true,
    send: (socket, payload) => { sent.push(payload); return true; } };
  const wire = new EpochCellWire({ transport, enabled: true,
    expectedPeerNodeId: PEER_A });
  const { g } = gate({ perPeerCellsPerWindow: 2,
    aggregateCellsPerWindow: 100, retransmitReserveCells: 10,
    coverCellsPerWindow: 50, maxBatchCells: 2 });
  g.register(PEER_A);
  const cell = () => {
    const c = new Uint8Array(4096);
    c[0] = 0x5a; c[1] = 0x43; c[2] = 1;
    return c;
  };
  const sendGated = cells => {
    const verdict = g.tryAcquire(PEER_A, cells.length, 'data');
    if (!verdict.accepted) return verdict;
    wire.sendCells({}, cells);
    return verdict;
  };
  assert.equal(sendGated([cell(), cell()]).accepted, true);
  assert.equal(sent.length, 2);
  assert.equal(sent[0].type, 'EPOCH_CELL');
  // Over budget: gate rejects and nothing reaches the transport.
  const blocked = sendGated([cell()]);
  assert.equal(blocked.accepted, false);
  assert.equal(blocked.reason, 'per-peer-budget');
  assert.equal(sent.length, 2);
  assert.equal(wire.snapshot().sentCells, 2);
});
