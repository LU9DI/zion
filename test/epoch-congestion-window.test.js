
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochCongestionWindow } from '../src/epoch-congestion-window.js';

const on = (opts = {}) => new EpochCongestionWindow({ enabled: true, ...opts });

test('disabled admits everything, records nothing, feedback is a no-op', () => {
  const w = new EpochCongestionWindow();
  assert.equal(w.tryAcquire('peer-a', 1024).allowed, true);
  assert.equal(w.ack('peer-a').reason, 'disabled');
  assert.equal(w.loss('peer-a').reason, 'disabled');
  assert.equal(w.ecn('peer-a').reason, 'disabled');
  assert.equal(w.timeout('peer-a').reason, 'disabled');
  assert.deepEqual(w.snapshot(), { enabled: false, peers: 0, slowStartPeers: 0,
    totalInflight: 0, admitted: 0, windowFull: 0, tableFull: 0,
    acks: 0, losses: 0, ecnMarks: 0, timeouts: 0 });
});

test('window-full denies without mutating inflight', () => {
  const w = on({ initialWindowCells: 3 });
  assert.equal(w.tryAcquire('p', 3).allowed, true);
  const denied = w.tryAcquire('p', 1);
  assert.deepEqual([denied.allowed, denied.reason, denied.inflight],
    [false, 'window-full', 3]);
  assert.equal(w.window('p').inflight, 3);
  assert.equal(w.snapshot().windowFull, 1);
});

test('slow start grows ~one cell per ack below ssthresh', () => {
  const w = on({ initialWindowCells: 10, initialSsthreshCells: 64 });
  w.tryAcquire('p', 10);
  for (let i = 0; i < 10; i++) w.ack('p');
  assert.equal(w.window('p').windowCells, 20);
  assert.equal(w.window('p').slowStart, true);
});

test('congestion avoidance grows ~one cell per window of acks', () => {
  const w = on({ initialWindowCells: 10, initialSsthreshCells: 10 });
  w.tryAcquire('p', 10);
  w.ack('p', 10); // batch ack: growth = cells/cwnd = 1
  assert.equal(w.window('p').windowCells, 11);
  assert.equal(w.window('p').slowStart, false);
});

test('loss halves window into ssthresh and releases inflight', () => {
  const w = on({ initialWindowCells: 20 });
  w.tryAcquire('p', 5);
  const r = w.loss('p', 2);
  assert.deepEqual([r.windowCells, r.inflight], [10, 3]);
  // now at ssthresh: next ack is congestion-avoidance growth
  w.ack('p');
  assert.equal(w.window('p').windowCells, 10);
});

test('ecn decreases gently (x0.8) without touching inflight', () => {
  const w = on({ initialWindowCells: 20 });
  w.tryAcquire('p', 4);
  const r = w.ecn('p');
  assert.deepEqual([r.windowCells, r.inflight], [16, 4]);
});

test('timeout collapses to min, clears inflight, late ack throws', () => {
  const w = on({ initialWindowCells: 20, minWindowCells: 2 });
  w.tryAcquire('p', 20);
  const r = w.timeout('p');
  assert.deepEqual([r.windowCells, r.inflight], [2, 0]);
  assert.throws(() => w.ack('p'), RangeError);
  assert.equal(w.tryAcquire('p', 2).allowed, true); // restart from min
});

test('loss/timeout never go below minWindowCells', () => {
  const w = on({ initialWindowCells: 3, minWindowCells: 2 });
  w.tryAcquire('p', 3);
  assert.equal(w.loss('p').windowCells, 2); // max(2, 1.5)
  w.tryAcquire('p', 1);
  assert.equal(w.loss('p').windowCells, 2);
});

test('window capped at maxWindowCells under sustained acks', () => {
  const w = on({ initialWindowCells: 8, maxWindowCells: 16,
    initialSsthreshCells: 16 });
  for (let round = 0; round < 50; round++) {
    const win = w.window('p').windowCells;
    assert.equal(w.tryAcquire('p', win).allowed, true);
    w.ack('p', win);
    assert.ok(w.window('p').windowCells <= 16);
  }
  assert.equal(w.window('p').windowCells, 16);
});

test('feedback on unknown peer throws and creates nothing', () => {
  const w = on();
  for (const fn of [() => w.ack('ghost'), () => w.loss('ghost'),
    () => w.ecn('ghost'), () => w.timeout('ghost')]) {
    assert.throws(fn, RangeError);
  }
  assert.equal(w.snapshot().peers, 0);
});

test('feedback exceeding inflight throws and mutates nothing', () => {
  const w = on({ initialWindowCells: 10 });
  w.tryAcquire('p', 2);
  assert.throws(() => w.ack('p', 3), RangeError);
  assert.throws(() => w.loss('p', 3), RangeError);
  assert.deepEqual([w.window('p').windowCells, w.window('p').inflight], [10, 2]);
  assert.equal(w.snapshot().acks + w.snapshot().losses, 0);
});

test('full table fails closed for unknown peers, never evicts', () => {
  const w = on({ maxPeers: 2, initialWindowCells: 4 });
  w.tryAcquire('a', 4); w.loss('a', 4); // a collapsed to 2
  w.tryAcquire('b', 1);
  const denied = w.tryAcquire('c', 1);
  assert.deepEqual([denied.allowed, denied.reason], [false, 'table-full']);
  assert.equal(w.window('a').windowCells, 2); // not evicted/reset
  assert.equal(w.forget('b'), true);
  assert.equal(w.tryAcquire('c', 1).allowed, true);
});

test('peers are independent', () => {
  const w = on({ initialWindowCells: 20 });
  w.tryAcquire('a', 20); w.tryAcquire('b', 1);
  w.timeout('a');
  assert.equal(w.window('a').windowCells, 1);
  assert.equal(w.window('b').windowCells, 20);
});

test('window() never creates a peer', () => {
  const w = on();
  assert.deepEqual(w.window('nobody'),
    { windowCells: 10, inflight: 0, slowStart: true });
  assert.equal(w.snapshot().peers, 0);
});

test('invalid input/options throw', () => {
  const w = on();
  for (const bad of ['', 'x'.repeat(129), 42, null]) {
    assert.throws(() => w.tryAcquire(bad), TypeError);
  }
  for (const bad of [0, -1, 1.5, NaN, 1025]) {
    assert.throws(() => w.tryAcquire('p', bad), RangeError);
  }
  assert.throws(() => new EpochCongestionWindow({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochCongestionWindow(
    { minWindowCells: 5, maxWindowCells: 4 }), RangeError);
  assert.throws(() => new EpochCongestionWindow(
    { initialWindowCells: 9999 }), RangeError);
  assert.throws(() => new EpochCongestionWindow(null), TypeError);
  assert.equal(w.snapshot().peers, 0);
});

test('snapshot counts only, no peer IDs', () => {
  const w = on();
  w.tryAcquire('secret-peer-id', 3);
  w.ack('secret-peer-id'); w.ecn('secret-peer-id');
  const snap = w.snapshot();
  assert.equal(JSON.stringify(snap).includes('secret-peer-id'), false);
  assert.deepEqual([snap.peers, snap.totalInflight, snap.admitted,
    snap.acks, snap.ecnMarks], [1, 2, 3, 1, 1]);
});

test('long AIMD run stays within [min, max] and inflight >= 0', () => {
  const w = on({ initialWindowCells: 10, maxWindowCells: 128,
    initialSsthreshCells: 64 });
  let seed = 42;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
  for (let i = 0; i < 10000; i++) {
    const { windowCells, inflight } = w.window('p');
    assert.ok(windowCells >= 1 && windowCells <= 128 && inflight >= 0);
    if (inflight < windowCells) w.tryAcquire('p', 1);
    if (w.window('p').inflight === 0) continue;
    const r = rnd();
    if (r < 0.85) w.ack('p'); else if (r < 0.95) w.loss('p');
    else if (r < 0.99) w.ecn('p'); else w.timeout('p');
  }
});
