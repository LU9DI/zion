import assert from 'node:assert/strict';
import test from 'node:test';
import { EpochFairShareGate } from '../src/epoch-fair-share-gate.js';

const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const C = 'c'.repeat(64);

function gate(now, extra = {}) {
  return new EpochFairShareGate({
    enabled: true, windowMs: 60000, totalBudget: 100,
    now: () => now.t, ...extra,
  });
}

test('disabled is not a passthrough', () => {
  const g = new EpochFairShareGate();
  assert.deepEqual(g.tryAcquire(A),
    { accepted: false, reason: 'disabled' });
  assert.throws(() => g.register(A), /disabled/);
  assert.throws(() => g.unregister(A), /disabled/);
  assert.equal(g.snapshot().enabled, false);
});

test('unknown peer rejected without creating state; malformed throws', () => {
  const now = { t: 0 };
  const g = gate(now);
  assert.deepEqual(g.tryAcquire(A),
    { accepted: false, reason: 'unknown-peer' });
  assert.equal(g.snapshot().peers, 0);
  assert.throws(() => g.tryAcquire('nope'), TypeError);
  assert.throws(() => g.register(A, 0), TypeError);
  assert.throws(() => g.register(A, 17), TypeError);
  assert.throws(() => g.tryAcquire(A, 0), TypeError);
  assert.throws(() => g.tryAcquire(A, 101), TypeError);
  assert.throws(() => new EpochFairShareGate({ bogus: 1 }),
    TypeError);
});

test('flooder cannot starve a later honest peer early in window', () => {
  const now = { t: 0 };
  const g = gate(now);
  g.register(A); g.register(B);
  assert.equal(g.tryAcquire(A, 50).accepted, true);
  // Beyond A's 50 guarantee, B's unmet 50 is fully reserved at t=0.
  assert.deepEqual(g.tryAcquire(A, 1),
    { accepted: false, reason: 'reserved-for-peers' });
  // B still gets its whole guarantee afterwards.
  assert.equal(g.tryAcquire(B, 50).accepted, true);
  assert.deepEqual(g.tryAcquire(B, 1),
    { accepted: false, reason: 'aggregate-budget' });
  const s = g.snapshot();
  assert.equal(s.windowUsed, 100);
  assert.equal(s.rejectedReserved, 1);
});

test('idle shares are released as the window elapses', () => {
  const now = { t: 0 };
  const g = gate(now);
  g.register(A); g.register(B);
  g.tryAcquire(A, 50);
  now.t = 54000; // 90% elapsed: reserve = ceil(50 * 0.1) = 5
  assert.deepEqual(g.tryAcquire(A, 45),
    { accepted: true, borrowed: true });
  assert.deepEqual(g.tryAcquire(A, 1),
    { accepted: false, reason: 'reserved-for-peers' });
  // B can still spend the reserved remainder within guarantee.
  assert.equal(g.tryAcquire(B, 5).accepted, true);
  assert.equal(g.snapshot().acceptedBorrowed, 1);
});

test('weights split the guarantee; single peer may use all', () => {
  const now = { t: 0 };
  const g = gate(now);
  g.register(A, 3); g.register(B, 1);
  assert.equal(g.tryAcquire(A, 75).borrowed, false);
  assert.equal(g.tryAcquire(A, 1).accepted, false);
  assert.equal(g.tryAcquire(B, 25).borrowed, false);

  const solo = gate(now);
  solo.register(A);
  assert.equal(solo.tryAcquire(A, 100).accepted, true);
  assert.equal(solo.tryAcquire(A, 1).reason, 'aggregate-budget');
});

test('churn does not refund spent share', () => {
  const now = { t: 0 };
  const g = gate(now);
  g.register(A); g.register(B);
  g.tryAcquire(A, 50);
  g.unregister(A);
  // Tombstone usage still counts against the aggregate.
  assert.equal(g.snapshot().windowUsed, 50);
  assert.equal(g.tryAcquire(B, 50).accepted, true);
  g.register(A); // rejoin: used=50 retained, no fresh guarantee
  assert.equal(g.tryAcquire(A, 1).accepted, false);
  assert.throws(() => g.register(A), /already registered/);
  assert.throws(() => g.unregister(C), /not registered/);
});

test('rollover resets usage; long idle gap re-anchors window', () => {
  const now = { t: 0 };
  const g = gate(now);
  g.register(A); g.register(B);
  g.tryAcquire(A, 50);
  now.t = 600000; // 10 windows idle
  // Fresh window anchored at t: reserve is full again, not ~0.
  assert.equal(g.tryAcquire(A, 50).accepted, true);
  assert.equal(g.tryAcquire(A, 1).reason, 'reserved-for-peers');
  assert.equal(g.tryAcquire(B, 50).accepted, true);
});

test('backwards clock never reopens a window or releases reserve', () => {
  const now = { t: 0 };
  const g = gate(now);
  g.register(A); g.register(B);
  g.tryAcquire(A, 50);
  now.t = 60000; // rollover
  g.tryAcquire(A, 50);
  now.t = 0; // clock jumps back: frozen at rollover instant
  assert.equal(g.tryAcquire(A, 1).reason, 'reserved-for-peers');
  assert.equal(g.snapshot().windowUsed, 50);
});

test('maxPeers fails closed; snapshot carries no peer IDs', () => {
  const now = { t: 0 };
  const g = gate(now, { maxPeers: 2 });
  g.register(A); g.register(B);
  assert.throws(() => g.register(C), /maxPeers/);
  g.tryAcquire(A, 10);
  const s = g.snapshot();
  assert.equal(s.peers, 2);
  assert.ok(!JSON.stringify(s).includes(A));
  assert.ok(!JSON.stringify(s).includes(B));
});
