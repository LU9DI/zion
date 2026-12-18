import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochPacingGate } from '../src/epoch-pacing-gate.js';

const on = (o = {}) => new EpochPacingGate({ enabled: true, ...o });

test('disabled by default: not a passthrough', () => {
  const g = new EpochPacingGate();
  assert.deepEqual(g.trySend('p1', 1, 0),
    { allowed: false, reason: 'disabled', retryAfterMs: null });
  assert.throws(() => g.register('p1', 0), /disabled/);
  assert.throws(() => g.unregister('p1'), /disabled/);
  assert.equal(g.availableCells('p1', 0), 0);
  assert.equal(g.snapshot().peers, 0);
});

test('bucket starts empty, refills at rate, caps at burst', () => {
  const g = on({ rateCellsPerSec: 100, burstCells: 20 });
  g.register('p1', 0);
  // 100 cells/s = 1 cell per 10 ms; nothing sendable at t=0.
  assert.equal(g.trySend('p1', 1, 0).reason, 'pacing');
  assert.equal(g.trySend('p1', 1, 9).retryAfterMs, 1);
  assert.equal(g.trySend('p1', 1, 10).allowed, true);
  // Long idle accrues only up to burst, never beyond.
  assert.equal(g.availableCells('p1', 100_000), 20);
  assert.equal(g.trySend('p1', 20, 100_000).allowed, true);
  assert.equal(g.availableCells('p1', 100_000), 0);
});

test('atomic batches: insufficient tokens debit nothing', () => {
  const g = on({ rateCellsPerSec: 1000, burstCells: 10 });
  g.register('p1', 0);
  const r = g.trySend('p1', 10, 5); // only 5 cells accrued
  assert.deepEqual(r, { allowed: false, reason: 'pacing', retryAfterMs: 5 });
  assert.equal(g.availableCells('p1', 5), 5); // untouched
  assert.equal(g.trySend('p1', 10, 10).allowed, true);
});

test('cells above burst can never pass; caller must split', () => {
  const g = on({ burstCells: 4 });
  g.register('p1', 0);
  assert.deepEqual(g.trySend('p1', 5, 1_000_000),
    { allowed: false, reason: 'exceeds-burst', retryAfterMs: null });
  assert.equal(g.availableCells('p1', 1_000_000), 4);
});

test('unknown peer rejects and creates no state', () => {
  const g = on();
  assert.equal(g.trySend('ghost', 1, 0).reason, 'unknown-peer');
  assert.equal(g.availableCells('ghost', 0), 0);
  assert.equal(g.snapshot().peers, 0);
});

test('churn cannot refund a burst', () => {
  const g = on({ rateCellsPerSec: 100, burstCells: 20 });
  g.register('p1', 0);
  assert.equal(g.trySend('p1', 20, 1000).allowed, true); // drained
  g.unregister('p1');
  g.register('p1', 1000);
  assert.equal(g.availableCells('p1', 1000), 0);
  assert.equal(g.trySend('p1', 1, 1000).reason, 'pacing');
});

test('per-peer isolation', () => {
  const g = on({ rateCellsPerSec: 1000, burstCells: 5 });
  g.register('a', 0);
  g.register('b', 0);
  assert.equal(g.trySend('a', 5, 5).allowed, true);
  assert.equal(g.trySend('a', 1, 5).reason, 'pacing');
  assert.equal(g.trySend('b', 5, 5).allowed, true);
});

test('peer table bounded, fail-closed, no eviction', () => {
  const g = on({ maxPeers: 2 });
  g.register('a', 0);
  g.register('b', 0);
  assert.throws(() => g.register('c', 0), /full/);
  assert.throws(() => g.register('a', 0), /already/);
  assert.equal(g.snapshot().peers, 2);
  g.unregister('a');
  g.register('c', 0);
  assert.throws(() => g.unregister('a'), /not registered/);
});

test('clock regression throws and mutates nothing', () => {
  const g = on({ rateCellsPerSec: 1000, burstCells: 10 });
  g.register('p1', 100);
  assert.equal(g.trySend('p1', 5, 105).allowed, true);
  assert.throws(() => g.trySend('p1', 1, 104), /regressed/);
  assert.throws(() => g.register('p2', 50), /regressed/);
  assert.equal(g.snapshot().peers, 1);
  assert.equal(g.availableCells('p1', 105), 0);
});

test('invalid options and inputs throw', () => {
  assert.throws(() => new EpochPacingGate(null), TypeError);
  assert.throws(() => new EpochPacingGate({ enabled: 'yes' }), TypeError);
  assert.throws(() => on({ rateCellsPerSec: 0 }), RangeError);
  assert.throws(() => on({ burstCells: 1.5 }), RangeError);
  assert.throws(() => on({ maxPeers: -1 }), RangeError);
  const g = on();
  assert.throws(() => g.register('', 0), TypeError);
  assert.throws(() => g.register('x'.repeat(129), 0), TypeError);
  g.register('p1', 0);
  assert.throws(() => g.trySend('p1', 0, 0), RangeError);
  assert.throws(() => g.trySend('p1', 1.5, 0), RangeError);
  assert.throws(() => g.trySend('p1', 1, -1), RangeError);
});

test('snapshot counts only, no peer IDs', () => {
  const g = on({ rateCellsPerSec: 1000, burstCells: 5 });
  g.register('secret-peer-id', 0);
  g.trySend('secret-peer-id', 5, 5);
  g.trySend('secret-peer-id', 1, 5);
  const s = g.snapshot();
  assert.equal(s.peers, 1);
  assert.equal(s.allowedCells, 5);
  assert.equal(s.rejectedPacing, 1);
  assert.ok(!JSON.stringify(s).includes('secret-peer-id'));
});

test('randomized run: sent never exceeds rate x time (+0 initial)', () => {
  let seed = 42;
  const rand = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  const rate = 250; const burst = 30;
  const g = on({ rateCellsPerSec: rate, burstCells: burst, maxPeers: 8 });
  const peers = ['a', 'b', 'c'];
  for (const p of peers) g.register(p, 0);
  const sent = { a: 0, b: 0, c: 0 };
  let now = 0;
  for (let i = 0; i < 10_000; i++) {
    now += Math.floor(rand() * 20);
    const p = peers[Math.floor(rand() * peers.length)];
    const cells = 1 + Math.floor(rand() * burst);
    const r = g.trySend(p, cells, now);
    if (r.allowed) {
      sent[p] += cells;
      // Bucket started empty: cumulative sent <= tokens ever accrued.
      assert.ok(sent[p] * 1000 <= now * rate,
        `${p} sent ${sent[p]} by ${now}ms exceeds pacing bound`);
    } else {
      assert.equal(r.reason, 'pacing');
      assert.ok(r.retryAfterMs >= 1);
      // Retrying exactly at retryAfterMs must succeed (same batch).
      const retry = g.trySend(p, cells, now + r.retryAfterMs);
      assert.equal(retry.allowed, true);
      sent[p] += cells;
      now += r.retryAfterMs;
    }
    assert.ok(g.availableCells(p, now) <= burst);
  }
  const s = g.snapshot();
  assert.equal(s.allowedCells, sent.a + sent.b + sent.c);
});
