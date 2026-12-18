
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochKeyUsageGuard } from '../src/epoch-key-usage-guard.js';

function enabled(opts) {
  return new EpochKeyUsageGuard({ enabled: true, ...(opts || {}) });
}
const SMALL = { maxCellsPerEpoch: 10, maxBytesPerEpoch: 1000,
  maxEpochAgeMs: 10000, maxCellBytes: 400 };

test('disabled never withholds and holds no state', () => {
  const g = new EpochKeyUsageGuard();
  assert.equal(g.enabled, false);
  assert.deepEqual(g.tryUse('p1', 7, 65536, 0),
    { allowed: true, reason: 'disabled', rekeyRequired: false, epoch: null });
  assert.deepEqual(g.status('p1', 0), { state: 'disabled', epoch: null });
  for (const fn of [
    () => g.register('p1', 0, 0),
    () => g.noteRekey('p1', 1, 0),
    () => g.unregister('p1', 0),
    () => g.abandon('p1'),
  ]) assert.throws(fn, /disabled/);
  const s = g.snapshot();
  assert.equal(s.peers, 0);
  assert.equal(s.admitted, 0);
});

test('register pins epoch with full budget; use commits atomically', () => {
  const g = enabled(SMALL);
  assert.deepEqual(g.register('p1', 3, 100),
    { registered: true, epoch: 3, cellsRemaining: 10,
      bytesRemaining: 1000, ageRemainingMs: 10000 });
  const r = g.tryUse('p1', 3, 250, 200);
  assert.equal(r.allowed, true);
  assert.equal(r.reason, 'within-budget');
  assert.equal(r.cellsRemaining, 9);
  assert.equal(r.bytesRemaining, 750);
  assert.equal(r.ageRemainingMs, 9900);
  const st = g.status('p1', 200);
  assert.equal(st.state, 'fresh');
  assert.equal(st.cells, 1);
  assert.equal(st.bytes, 250);
});

test('epoch mismatch denies unmutated, no rekeyRequired', () => {
  const g = enabled(SMALL);
  g.register('p1', 3, 0);
  for (const e of [2, 4]) {
    const r = g.tryUse('p1', e, 100, 10);
    assert.equal(r.allowed, false);
    assert.equal(r.reason, 'epoch-mismatch');
    assert.equal(r.rekeyRequired, false);
    assert.equal(r.epoch, 3);
  }
  assert.equal(g.status('p1', 10).cells, 0);
  assert.equal(g.snapshot().deniedEpochMismatch, 2);
});

test('cell budget exhausts exactly and denies whole', () => {
  const g = enabled(SMALL);
  g.register('p1', 0, 0);
  for (let i = 0; i < 10; i++) {
    assert.equal(g.tryUse('p1', 0, 1, i).allowed, true);
  }
  const r = g.tryUse('p1', 0, 1, 10);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'cell-budget-exhausted');
  assert.equal(r.rekeyRequired, true);
  assert.equal(g.status('p1', 10).state, 'exhausted');
  assert.equal(g.status('p1', 10).cells, 10);
});

test('byte budget denies whole, never partially booked', () => {
  const g = enabled(SMALL);
  g.register('p1', 0, 0);
  assert.equal(g.tryUse('p1', 0, 400, 0).allowed, true);
  assert.equal(g.tryUse('p1', 0, 400, 1).allowed, true);
  const r = g.tryUse('p1', 0, 201, 2);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'byte-budget-exhausted');
  assert.equal(r.bytesRemaining, 200);
  assert.equal(g.status('p1', 2).bytes, 800);
  // Exactly fitting the remainder is admitted, then exhausted.
  assert.equal(g.tryUse('p1', 0, 200, 3).allowed, true);
  assert.equal(g.tryUse('p1', 0, 1, 4).reason, 'byte-budget-exhausted');
});

test('age expiry is exclusive-deadline and beats remaining budget', () => {
  const g = enabled(SMALL);
  g.register('p1', 0, 1000);
  assert.equal(g.tryUse('p1', 0, 1, 10999).allowed, true);
  const r = g.tryUse('p1', 0, 1, 11000);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'epoch-expired');
  assert.equal(r.rekeyRequired, true);
  assert.equal(r.ageRemainingMs, 0);
  assert.equal(g.status('p1', 11000).state, 'expired');
});

test('warning band at warnAtPercent on cells, bytes and age', () => {
  const g = enabled(SMALL); // warn 80%: 8 cells / 800 bytes / 8000 ms
  g.register('cells', 0, 0);
  for (let i = 0; i < 7; i++) {
    assert.equal(g.tryUse('cells', 0, 1, i).reason, 'within-budget');
  }
  assert.equal(g.tryUse('cells', 0, 1, 7).reason, 'rekey-advised');
  g.register('bytes', 0, 0);
  assert.equal(g.tryUse('bytes', 0, 400, 0).reason, 'within-budget');
  assert.equal(g.tryUse('bytes', 0, 400, 1).reason, 'rekey-advised');
  g.register('age', 0, 0);
  assert.equal(g.tryUse('age', 0, 1, 7999).reason, 'within-budget');
  assert.equal(g.tryUse('age', 0, 1, 8000).reason, 'rekey-advised');
  assert.equal(g.snapshot().admittedWarned, 3);
  assert.equal(g.status('cells', 7).state, 'rekey-advised');
});

test('noteRekey resets usage, returns retired, early rekey allowed', () => {
  const g = enabled(SMALL);
  g.register('p1', 5, 0);
  g.tryUse('p1', 5, 300, 100);
  const r = g.noteRekey('p1', 6, 200);
  assert.equal(r.rekeyed, true);
  assert.deepEqual(r.retired, { epoch: 5, cells: 1, bytes: 300, ageMs: 200 });
  assert.equal(r.cellsRemaining, 10);
  assert.equal(g.tryUse('p1', 5, 1, 201).reason, 'epoch-mismatch');
  assert.equal(g.tryUse('p1', 6, 400, 201).allowed, true);
  const s = g.snapshot();
  assert.equal(s.rekeys, 1);
  assert.equal(s.rekeysWhileExhausted, 0);
  assert.equal(s.retiredCells, 1);
  assert.equal(s.retiredBytes, 300);
});

test('rekey after exhaustion counted; non-increasing/jump throws unmutated', () => {
  const g = enabled(SMALL);
  g.register('p1', 0, 0);
  for (let i = 0; i < 10; i++) g.tryUse('p1', 0, 1, i);
  assert.throws(() => g.noteRekey('p1', 0, 10), /strictly greater/);
  assert.throws(() => g.noteRekey('p1', 2, 10), /jump too large/);
  assert.equal(g.status('p1', 10).epoch, 0);
  assert.equal(g.status('p1', 10).cells, 10);
  g.noteRekey('p1', 1, 10);
  assert.equal(g.snapshot().rekeysWhileExhausted, 1);
  assert.equal(g.tryUse('p1', 1, 1, 11).allowed, true);
  // Wider jump only when configured.
  const g2 = enabled({ ...SMALL, maxEpochJump: 5 });
  g2.register('p', 0, 0);
  assert.equal(g2.noteRekey('p', 5, 0).epoch, 5);
  assert.throws(() => g2.noteRekey('p', 11, 0), /jump too large/);
});

test('unregister refuses exhausted/expired; abandon is counted discard', () => {
  const g = enabled(SMALL);
  g.register('fresh', 0, 0);
  assert.deepEqual(g.unregister('fresh', 1), { unregistered: true });
  g.register('spent', 0, 0);
  for (let i = 0; i < 10; i++) g.tryUse('spent', 0, 1, i);
  assert.throws(() => g.unregister('spent', 10), /rekey required/);
  assert.deepEqual(g.abandon('spent'), { abandoned: true });
  g.register('old', 0, 0);
  assert.throws(() => g.unregister('old', 10000), /rekey required/);
  g.noteRekey('old', 1, 10000);
  assert.deepEqual(g.unregister('old', 10001), { unregistered: true });
  assert.throws(() => g.abandon('ghost'), /unknown peer/);
});

test('bounds fail closed: table full no eviction, dup, unknown, isolation', () => {
  const g = enabled({ ...SMALL, maxPeers: 2 });
  g.register('a', 0, 0);
  g.register('b', 0, 0);
  assert.throws(() => g.register('c', 0, 0), /peer table full/);
  assert.throws(() => g.register('a', 1, 0), /already registered/);
  assert.throws(() => g.tryUse('c', 0, 1, 0), /unknown peer/);
  assert.equal(g.snapshot().peers, 2);
  for (let i = 0; i < 10; i++) g.tryUse('a', 0, 1, i);
  assert.equal(g.tryUse('a', 0, 1, 10).allowed, false);
  assert.equal(g.tryUse('b', 0, 1, 10).allowed, true);
});

test('clock regression throws unmutated; deadline overflow throws', () => {
  const g = enabled(SMALL);
  g.register('p1', 0, 5000);
  g.tryUse('p1', 0, 100, 6000);
  assert.throws(() => g.tryUse('p1', 0, 100, 5999), /clock regression/);
  assert.throws(() => g.noteRekey('p1', 1, 5999), /clock regression/);
  assert.equal(g.status('p1', 6000).cells, 1);
  const big = Number.MAX_SAFE_INTEGER;
  assert.throws(() => g.register('p2', 0, big), /overflow/);
  const g2 = enabled(SMALL);
  g2.register('p', 0, 0);
  assert.throws(() => g2.noteRekey('p', 1, big), /overflow/);
  assert.equal(g2.status('p', 0).epoch, 0);
});

test('invalid options and inputs throw', () => {
  assert.throws(() => new EpochKeyUsageGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => enabled({ maxCellsPerEpoch: 0 }), TypeError);
  assert.throws(() => enabled({ warnAtPercent: 0 }), TypeError);
  assert.throws(() => enabled({ warnAtPercent: 101 }), TypeError);
  assert.throws(() => enabled({ maxCellBytes: 2000, maxBytesPerEpoch: 1000 }),
    /maxCellBytes <= maxBytesPerEpoch/);
  const g = enabled(SMALL);
  assert.throws(() => g.register('', 0, 0), TypeError);
  assert.throws(() => g.register('p', -1, 0), TypeError);
  assert.throws(() => g.register('p', 4294967296, 0), TypeError);
  g.register('p', 0, 0);
  assert.throws(() => g.tryUse('p', 0, 0, 0), TypeError);
  assert.throws(() => g.tryUse('p', 0, 401, 0), TypeError);
  assert.throws(() => g.tryUse('p', 0, 1.5, 0), TypeError);
  assert.equal(g.status('p', 0).cells, 0);
});

test('snapshot counts only, no peer IDs', () => {
  const g = enabled(SMALL);
  g.register('secret-peer', 0, 0);
  for (let i = 0; i < 10; i++) g.tryUse('secret-peer', 0, 1, i);
  const s = g.snapshot();
  assert.equal(s.peersExhausted, 1);
  assert.equal(JSON.stringify(s).includes('secret-peer'), false);
});

test('seeded randomized run keeps budgets and accounting invariants', () => {
  let seed = 123456789;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed / 2147483648;
  };
  const g = enabled(SMALL);
  const peers = ['a', 'b', 'c'];
  const epoch = { a: 0, b: 0, c: 0 };
  for (const p of peers) g.register(p, 0, 0);
  let now = 0;
  let admitted = 0;
  let admittedBytes = 0;
  for (let step = 0; step < 10000; step++) {
    now += Math.floor(rnd() * 50);
    const p = peers[Math.floor(rnd() * peers.length)];
    const roll = rnd();
    if (roll < 0.05) {
      epoch[p] += 1;
      g.noteRekey(p, epoch[p], now);
    } else {
      const useEpoch = rnd() < 0.1 ? epoch[p] + 1 : epoch[p];
      const bytes = 1 + Math.floor(rnd() * 400);
      const r = g.tryUse(p, useEpoch, bytes, now);
      if (r.allowed) {
        admitted += 1;
        admittedBytes += bytes;
        assert.equal(useEpoch, epoch[p]);
        assert.ok(r.cellsRemaining >= 0 && r.bytesRemaining >= 0);
      } else if (r.reason !== 'epoch-mismatch') {
        assert.equal(r.rekeyRequired, true);
      }
    }
    const st = g.status(p, now);
    assert.ok(st.cells <= 10 && st.bytes <= 1000);
    assert.equal(st.epoch, epoch[p]);
  }
  const s = g.snapshot();
  assert.equal(s.admitted, admitted);
  assert.equal(s.admittedBytes, admittedBytes);
  // Every admitted cell is either live or retired by a rekey.
  let live = 0;
  let liveBytes = 0;
  for (const p of peers) {
    const st = g.status(p, now);
    live += st.cells;
    liveBytes += st.bytes;
  }
  assert.equal(s.retiredCells + live, admitted);
  assert.equal(s.retiredBytes + liveBytes, admittedBytes);
});
