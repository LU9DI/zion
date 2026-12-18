
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochDeliveryRateEstimator } from '../src/epoch-delivery-rate-estimator.js';

function enabled(opts) {
  return new EpochDeliveryRateEstimator({ enabled: true, ...opts });
}

test('disabled never fabricates a rate and holds no state', () => {
  const e = new EpochDeliveryRateEstimator();
  assert.deepEqual(e.estimate('p1', 1000), {
    available: false, reason: 'disabled', milliCellsPerSec: 0,
    cellsPerSec: 0, freshSamples: 0,
  });
  for (const fn of [
    () => e.register('p1', 0),
    () => e.noteAck('p1', 1, 0),
    () => e.unregister('p1'),
    () => e.abandon('p1'),
  ]) assert.throws(fn, /disabled/);
  const s = e.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.peers, 0);
  assert.equal(s.samples, 0);
});

test('basic sample: acked cells over elapsed interval', () => {
  const e = enabled();
  e.register('p1', 1000);
  // 50 cells acked over 500 ms = 100 cells/s.
  const r = e.noteAck('p1', 50, 1500);
  assert.equal(r.sampled, true);
  assert.equal(r.milliCellsPerSec, 100000);
  assert.equal(r.capped, false);
  const est = e.estimate('p1', 1500);
  assert.equal(est.available, true);
  assert.equal(est.cellsPerSec, 100);
  assert.equal(est.freshSamples, 1);
  assert.equal(est.newestSampleAgeMs, 0);
});

test('sub-interval ACK bursts accumulate, never divide by ~0', () => {
  const e = enabled({ minIntervalMs: 10 });
  e.register('p1', 0);
  assert.equal(e.noteAck('p1', 100, 0).sampled, false);
  assert.equal(e.noteAck('p1', 100, 5).reason, 'accumulating');
  // 201 cells over 10 ms = 20100 cells/s, not an instantaneous spike.
  const r = e.noteAck('p1', 1, 10);
  assert.equal(r.sampled, true);
  assert.equal(r.milliCellsPerSec, 20100000);
  assert.equal(e.estimate('p1', 10).freshSamples, 1);
});

test('windowed max: low app-limited sample does not lower estimate', () => {
  const e = enabled();
  e.register('p1', 0);
  e.noteAck('p1', 100, 1000); // 100/s
  e.noteAck('p1', 10, 2000); // 10/s (app-limited)
  assert.equal(e.estimate('p1', 2000).cellsPerSec, 100);
  e.noteAck('p1', 300, 3000); // 300/s
  const est = e.estimate('p1', 3000);
  assert.equal(est.cellsPerSec, 300);
  assert.equal(est.freshSamples, 3);
});

test('samples expire at exactly windowMs; stale high never survives', () => {
  const e = enabled({ windowMs: 10000 });
  e.register('p1', 0);
  e.noteAck('p1', 100, 1000); // sample at t=1000, 100/s
  assert.equal(e.estimate('p1', 10999).available, true);
  const est = e.estimate('p1', 11000);
  assert.equal(est.available, false);
  assert.equal(est.reason, 'no-fresh-sample');
  assert.equal(e.snapshot().expiredSamples, 1);
  // Expiry counted once, estimate stays unavailable.
  assert.equal(e.estimate('p1', 12000).available, false);
  assert.equal(e.snapshot().expiredSamples, 1);
});

test('no sample yet is unavailable, not zero-rate permission', () => {
  const e = enabled();
  e.register('p1', 500);
  const est = e.estimate('p1', 500);
  assert.equal(est.available, false);
  assert.equal(est.reason, 'no-fresh-sample');
});

test('forged huge ACK report is capped and counted', () => {
  const e = enabled({ maxCellsPerSec: 1000, maxAckCells: 8192 });
  e.register('p1', 0);
  const r = e.noteAck('p1', 8192, 10); // raw 819200/s
  assert.equal(r.capped, true);
  assert.equal(r.milliCellsPerSec, 1000000);
  assert.equal(e.estimate('p1', 10).cellsPerSec, 1000);
  assert.equal(e.snapshot().cappedSamples, 1);
});

test('per-call and pending bounds throw unmutated', () => {
  const e = enabled({ maxAckCells: 10, maxPendingCells: 25,
    minIntervalMs: 1000 });
  e.register('p1', 0);
  assert.throws(() => e.noteAck('p1', 11, 0), /ackedCells/);
  assert.throws(() => e.noteAck('p1', 0, 0), /ackedCells/);
  e.noteAck('p1', 10, 0);
  e.noteAck('p1', 10, 0);
  assert.throws(() => e.noteAck('p1', 10, 0), /maxPendingCells/);
  const s = e.snapshot();
  assert.equal(s.pendingCells, 20);
  assert.equal(s.ackedCells, 20);
  assert.equal(s.ackReports, 2);
});

test('unknown peer creates nothing; duplicate register throws', () => {
  const e = enabled();
  assert.throws(() => e.noteAck('ghost', 1, 0), /unknown peer/);
  assert.throws(() => e.estimate('ghost', 0), /unknown peer/);
  assert.throws(() => e.unregister('ghost'), /unknown peer/);
  assert.equal(e.snapshot().peers, 0);
  e.register('p1', 0);
  assert.throws(() => e.register('p1', 0), /already registered/);
});

test('bounded peer table, no eviction, per-peer isolation', () => {
  const e = enabled({ maxPeers: 2 });
  e.register('a', 0);
  e.register('b', 0);
  assert.throws(() => e.register('c', 0), /peer table full/);
  e.noteAck('a', 100, 1000);
  assert.equal(e.estimate('a', 1000).cellsPerSec, 100);
  assert.equal(e.estimate('b', 1000).available, false);
});

test('clock regression throws unmutated', () => {
  const e = enabled();
  e.register('p1', 1000);
  e.noteAck('p1', 10, 2000);
  assert.throws(() => e.noteAck('p1', 10, 1999), /clock regression/);
  assert.throws(() => e.estimate('p1', 1500), /clock regression/);
  const s = e.snapshot();
  assert.equal(s.ackedCells, 10);
  assert.equal(s.samples, 1);
  assert.equal(e.estimate('p1', 2000).cellsPerSec, 10);
});

test('unregister refuses pending; abandon is counted discard', () => {
  const e = enabled({ minIntervalMs: 1000 });
  e.register('p1', 0);
  e.noteAck('p1', 5, 10); // pending, un-sampled
  assert.throws(() => e.unregister('p1'), /pending/);
  assert.deepEqual(e.abandon('p1'), { abandoned: true });
  assert.equal(e.snapshot().abandoned, 1);
  e.register('p2', 0);
  e.noteAck('p2', 5, 1000); // sampled, nothing pending
  assert.deepEqual(e.unregister('p2'), { unregistered: true });
  assert.equal(e.snapshot().peers, 0);
});

test('sample ring bounded, oldest overwritten', () => {
  const e = enabled({ maxSamplesPerPeer: 3, windowMs: 1000000 });
  e.register('p1', 0);
  e.noteAck('p1', 1000, 1000); // 1000/s, will be overwritten
  e.noteAck('p1', 10, 2000);
  e.noteAck('p1', 10, 3000);
  e.noteAck('p1', 10, 4000);
  const est = e.estimate('p1', 4000);
  assert.equal(est.freshSamples, 3);
  assert.equal(est.cellsPerSec, 10);
});

test('invalid options and inputs rejected', () => {
  assert.throws(() => new EpochDeliveryRateEstimator({ enabled: 'x' }));
  assert.throws(() => enabled({ maxPeers: 0 }));
  assert.throws(() => enabled({ windowMs: 5, minIntervalMs: 10 }),
    /windowMs/);
  assert.throws(() => enabled({ maxPendingCells: 1, maxAckCells: 10 }),
    /maxPendingCells/);
  assert.throws(() => enabled({ maxCellsPerSec: 0 }));
  const e = enabled();
  assert.throws(() => e.register('', 0), /peerId/);
  assert.throws(() => e.register('x'.repeat(129), 0), /peerId/);
  assert.throws(() => e.register('p1', -1), /nowMs/);
  assert.throws(() => e.register('p1', 1.5), /nowMs/);
});

test('snapshot counts only, no IDs or per-peer rates', () => {
  const e = enabled();
  e.register('secret-peer-id', 0);
  e.noteAck('secret-peer-id', 42, 1000);
  e.estimate('secret-peer-id', 1000);
  const s = e.snapshot();
  assert.equal(JSON.stringify(s).includes('secret-peer-id'), false);
  assert.equal(s.peers, 1);
  assert.equal(s.peersWithSamples, 1);
  assert.equal(s.ackedCells, 42);
  assert.equal(s.samples, 1);
  assert.equal(s.estimatesAvailable, 1);
});

test('randomized run vs model (10000 steps)', () => {
  // Deterministic LCG, no Math.random.
  let seed = 0x12345678;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 4294967296;
  };
  const minIntervalMs = 10;
  const windowMs = 5000;
  const maxCellsPerSec = 5000;
  const e = enabled({ minIntervalMs, windowMs, maxCellsPerSec,
    maxAckCells: 500, maxPendingCells: 100000,
    maxSamplesPerPeer: 1024 });
  const peers = ['a', 'b', 'c'];
  // Model per peer: anchor, pending, samples [{atMs, milli}].
  const model = new Map();
  let now = 0;
  for (const p of peers) {
    e.register(p, 0);
    model.set(p, { anchor: 0, pending: 0, samples: [] });
  }
  let totalAcked = 0;
  let totalSamples = 0;
  for (let i = 0; i < 10000; i++) {
    now += Math.floor(rnd() * 50); // 0..49 ms steps, monotonic
    const p = peers[Math.floor(rnd() * peers.length)];
    const m = model.get(p);
    if (rnd() < 0.7) {
      const cells = 1 + Math.floor(rnd() * 200);
      const r = e.noteAck(p, cells, now);
      totalAcked += cells;
      m.pending += cells;
      const elapsed = now - m.anchor;
      if (elapsed < minIntervalMs) {
        assert.equal(r.sampled, false);
        assert.equal(r.pendingCells, m.pending);
      } else {
        let milli = Math.floor((m.pending * 1000000) / elapsed);
        const cap = maxCellsPerSec * 1000;
        if (milli > cap) milli = cap;
        assert.equal(r.sampled, true);
        assert.equal(r.milliCellsPerSec, milli);
        m.samples = m.samples.filter((s) => now - s.atMs < windowMs);
        m.samples.push({ atMs: now, milli });
        m.pending = 0;
        m.anchor = now;
        totalSamples += 1;
      }
    } else {
      const est = e.estimate(p, now);
      m.samples = m.samples.filter((s) => now - s.atMs < windowMs);
      if (m.samples.length === 0) {
        assert.equal(est.available, false);
      } else {
        const best = Math.max(...m.samples.map((s) => s.milli));
        assert.equal(est.available, true);
        assert.equal(est.milliCellsPerSec, best);
        assert.ok(est.milliCellsPerSec <= maxCellsPerSec * 1000);
        assert.equal(est.freshSamples, m.samples.length);
      }
    }
  }
  const s = e.snapshot();
  assert.equal(s.ackedCells, totalAcked);
  assert.equal(s.samples, totalSamples);
  assert.equal(s.peers, 3);
});
