
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochHopLimitGuard } from '../src/epoch-hop-limit-guard.js';

function enabled(opts) {
  return new EpochHopLimitGuard({ enabled: true, ...(opts || {}) });
}

test('disabled never withholds and holds no state', () => {
  const g = new EpochHopLimitGuard();
  assert.equal(g.enabled, false);
  assert.deepEqual(g.admitOrigin('p1', 1, 1, 8, 0),
    { allowed: true, reason: 'disabled', hopsRemaining: 8, nextHopsRemaining: 8 });
  assert.deepEqual(g.admitForward('p1', 1, 1, 0, 0),
    { allowed: true, reason: 'disabled', hopsRemaining: 0, nextHopsRemaining: 0 });
  for (const fn of [
    () => g.noteDelivered('p1', 1, 1, 0, 0),
    () => g.forget('p1', 1, 1),
    () => g.prune(0),
  ]) assert.throws(fn, /disabled/);
  const s = g.snapshot();
  assert.equal(s.tracked, 0);
  assert.equal(s.originated + s.forwarded, 0);
});

test('origin defaults to maxHops; above max denies unmutated', () => {
  const g = enabled({ maxHops: 4 });
  assert.deepEqual(g.admitOrigin('p1', 1, 1, undefined, 100),
    { allowed: true, reason: 'originated', hopsRemaining: 4, nextHopsRemaining: 4 });
  const before = g.snapshot();
  const r = g.admitOrigin('p1', 1, 2, 5, 200);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'hop-limit-exceeds-max');
  assert.equal(r.nextHopsRemaining, null);
  const after = g.snapshot();
  assert.equal(after.tracked, before.tracked);
  assert.equal(after.originated, before.originated);
  assert.equal(after.deniedExceedsMax, before.deniedExceedsMax + 1);
  // The denied cell was not tracked: a valid origin still works.
  assert.equal(g.admitOrigin('p1', 1, 2, 2, 300).allowed, true);
});

test('originating a tracked identity denies; new epoch/seq is distinct', () => {
  const g = enabled();
  g.admitOrigin('p1', 1, 1, 8, 0);
  const r = g.admitOrigin('p1', 1, 1, 8, 10);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'cell-already-tracked');
  assert.equal(g.admitOrigin('p1', 2, 1, 8, 20).allowed, true);
  assert.equal(g.admitOrigin('p2', 1, 1, 8, 30).allowed, true);
  assert.equal(g.snapshot().tracked, 3);
});

test('forward decrements; last forward admitted, zero denied', () => {
  const g = enabled({ maxHops: 3 });
  let r = g.admitForward('p1', 1, 1, 3, 0);
  assert.deepEqual([r.allowed, r.nextHopsRemaining], [true, 2]);
  r = g.admitForward('p1', 1, 1, 2, 10);
  assert.deepEqual([r.allowed, r.nextHopsRemaining], [true, 1]);
  r = g.admitForward('p1', 1, 1, 1, 20);
  assert.deepEqual([r.allowed, r.nextHopsRemaining], [true, 0]);
  r = g.admitForward('p1', 1, 1, 0, 30);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'hop-budget-exhausted');
  assert.equal(g.snapshot().forwarded, 3);
  assert.equal(g.snapshot().deniedExhausted, 1);
});

test('budget reset (increase) denies unmutated, lower lap still works', () => {
  const g = enabled({ maxHops: 8 });
  g.admitForward('p1', 1, 1, 5, 0);
  g.admitForward('p1', 1, 1, 4, 10);
  const r = g.admitForward('p1', 1, 1, 8, 20); // refreshed budget: loop
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'hop-budget-reset');
  assert.equal(g.snapshot().deniedReset, 1);
  // Unmutated: the honest next lap at 3 is still admitted.
  const ok = g.admitForward('p1', 1, 1, 3, 30);
  assert.deepEqual([ok.allowed, ok.nextHopsRemaining], [true, 2]);
});

test('inflated first sighting above maxHops denies, tracks nothing', () => {
  const g = enabled({ maxHops: 4 });
  const r = g.admitForward('p1', 1, 1, 200, 0);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'hop-limit-exceeds-max');
  assert.equal(g.snapshot().tracked, 0);
  assert.equal(g.admitForward('p1', 1, 1, 4, 10).allowed, true);
});

test('same-level re-forwards bounded by maxForwardsPerLevel', () => {
  const g = enabled({ maxForwardsPerLevel: 2 });
  assert.equal(g.admitForward('p1', 1, 1, 5, 0).allowed, true);
  assert.equal(g.admitForward('p1', 1, 1, 5, 10).allowed, true);
  const r = g.admitForward('p1', 1, 1, 5, 20);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'forward-attempts-exceeded');
  // A strictly smaller budget is a new level with fresh attempts.
  assert.equal(g.admitForward('p1', 1, 1, 4, 30).allowed, true);
  assert.equal(g.admitForward('p1', 1, 1, 4, 40).allowed, true);
  assert.equal(g.admitForward('p1', 1, 1, 4, 50).allowed, false);
  assert.equal(g.snapshot().deniedAttempts, 2);
});

test('exhausted first sighting tombstones against refreshed budget', () => {
  const g = enabled();
  const r = g.admitForward('p1', 1, 1, 0, 0);
  assert.equal(r.reason, 'hop-budget-exhausted');
  const reset = g.admitForward('p1', 1, 1, 8, 10);
  assert.equal(reset.allowed, false);
  assert.equal(reset.reason, 'hop-budget-reset');
});

test('delivery tombstones: later forward and re-delivery denied', () => {
  const g = enabled();
  g.admitForward('p1', 1, 1, 2, 0);
  const d = g.noteDelivered('p1', 1, 1, 1, 10);
  assert.deepEqual([d.allowed, d.reason], [true, 'delivered']);
  assert.equal(g.admitForward('p1', 1, 1, 1, 20).reason, 'already-delivered');
  assert.equal(g.noteDelivered('p1', 1, 1, 0, 30).reason, 'already-delivered');
  const s = g.snapshot();
  assert.equal(s.delivered, 1);
  assert.equal(s.deliveredCells, 1);
  assert.equal(s.deniedDelivered, 2);
});

test('delivery with inflated budget denies reset; untracked delivery tracked', () => {
  const g = enabled();
  g.admitForward('p1', 1, 1, 2, 0);
  assert.equal(g.noteDelivered('p1', 1, 1, 8, 10).reason, 'hop-budget-reset');
  assert.equal(g.noteDelivered('p1', 1, 1, 2, 20).allowed, true);
  // Untracked terminal delivery at 0 is fine and still tombstones.
  assert.equal(g.noteDelivered('p1', 1, 9, 0, 30).allowed, true);
  assert.equal(g.admitForward('p1', 1, 9, 3, 40).reason, 'already-delivered');
});

test('full table fails closed without eviction; expiry frees slots', () => {
  const g = enabled({ maxTracked: 2, entryTtlMs: 1000 });
  g.admitOrigin('p1', 1, 1, 8, 0);
  g.admitOrigin('p1', 1, 2, 8, 0);
  const r = g.admitForward('p1', 1, 3, 8, 10);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'tracking-full');
  // Tracked cells are untouched (no eviction): reset still caught.
  assert.equal(g.admitForward('p1', 1, 1, 8, 20).allowed, true); // same level
  // After TTL from last admission the slot frees lazily.
  assert.equal(g.admitForward('p1', 1, 3, 8, 2000).allowed, true);
  assert.ok(g.snapshot().expired >= 1);
});

test('prune expires stale only; forget is explicit and counted', () => {
  const g = enabled({ entryTtlMs: 1000 });
  g.admitOrigin('p1', 1, 1, 8, 0);
  g.admitOrigin('p1', 1, 2, 8, 500);
  assert.deepEqual(g.prune(1000), { expired: 1, tracked: 1 });
  assert.deepEqual(g.forget('p1', 1, 2), { forgotten: true });
  assert.deepEqual(g.forget('p1', 1, 2), { forgotten: false });
  assert.equal(g.snapshot().forgotten, 1);
  // Forgotten identity may be originated again (explicit discard).
  assert.equal(g.admitOrigin('p1', 1, 2, 8, 1100).allowed, true);
});

test('clock regression throws mutating nothing', () => {
  const g = enabled();
  g.admitForward('p1', 1, 1, 5, 100);
  const before = g.snapshot();
  assert.throws(() => g.admitForward('p1', 1, 1, 4, 99), /clock regression/);
  assert.throws(() => g.prune(50), /clock regression/);
  assert.deepEqual(g.snapshot(), before);
  assert.equal(g.admitForward('p1', 1, 1, 4, 100).allowed, true);
});

test('invalid options and inputs throw, creating nothing', () => {
  for (const opts of [
    { enabled: 'yes' }, { maxHops: 0 }, { maxHops: 256 },
    { maxHops: 1.5 }, { maxForwardsPerLevel: 0 }, { maxTracked: 0 },
    { entryTtlMs: 0 }, { entryTtlMs: NaN }, { entryTtlMs: Infinity },
  ]) assert.throws(() => new EpochHopLimitGuard(opts));
  const g = enabled();
  for (const fn of [
    () => g.admitForward('', 1, 1, 1, 0),
    () => g.admitForward('x'.repeat(129), 1, 1, 1, 0),
    () => g.admitForward('p1', -1, 1, 1, 0),
    () => g.admitForward('p1', 1, 4294967296, 1, 0),
    () => g.admitForward('p1', 1, 1, -1, 0),
    () => g.admitForward('p1', 1, 1, 256, 0),
    () => g.admitForward('p1', 1, 1, 1.5, 0),
    () => g.admitForward('p1', 1, 1, 1, NaN),
    () => g.admitOrigin('p1', 1, 1, 0, 0),
  ]) assert.throws(fn);
  assert.equal(g.snapshot().tracked, 0);
});

test('snapshot counts only, no peer ids', () => {
  const g = enabled();
  g.admitOrigin('secret-peer', 7, 42, 8, 0);
  const s = g.snapshot();
  assert.equal(JSON.stringify(s).includes('secret-peer'), false);
  assert.equal(s.tracked, 1);
  assert.equal(s.originated, 1);
});

test('seeded randomized run: budget only decreases, table bounded', () => {
  // mulberry32, fixed seed: deterministic.
  let state = 0x9e3779b9;
  const rand = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const g = enabled({ maxHops: 6, maxForwardsPerLevel: 2,
    maxTracked: 64, entryTtlMs: 5000 });
  const lowestAdmitted = new Map(); // key -> lowest admitted hops
  let now = 0;
  let admitted = 0;
  let denied = 0;
  for (let i = 0; i < 10000; i += 1) {
    now += Math.floor(rand() * 50);
    const peer = `p${Math.floor(rand() * 4)}`;
    const epoch = Math.floor(rand() * 2);
    const seq = Math.floor(rand() * 40);
    const hops = Math.floor(rand() * 9); // 0..8, sometimes > maxHops
    const key = `${peer}/${epoch}/${seq}`;
    const roll = rand();
    let r;
    if (roll < 0.15) {
      r = g.noteDelivered(peer, epoch, seq, hops, now);
    } else if (roll < 0.25 && hops >= 1) {
      r = g.admitOrigin(peer, epoch, seq, hops, now);
    } else {
      r = g.admitForward(peer, epoch, seq, hops, now);
      if (r.allowed) {
        assert.equal(r.nextHopsRemaining, hops - 1);
        assert.ok(hops >= 1 && hops <= 6);
      }
    }
    if (r.allowed) {
      admitted += 1;
      const prev = lowestAdmitted.get(key);
      if (prev !== undefined && now - prev.at < 5000) {
        assert.ok(hops <= prev.hops,
          `budget increased for ${key}: ${prev.hops} -> ${hops}`);
      }
      if (prev === undefined || hops < prev.hops || now - prev.at >= 5000) {
        lowestAdmitted.set(key, { hops, at: now });
      } else {
        prev.at = now;
      }
    } else {
      denied += 1;
      assert.equal(r.nextHopsRemaining, null);
    }
    assert.ok(g.snapshot().tracked <= 64);
  }
  const s = g.snapshot();
  assert.equal(admitted, s.originated + s.forwarded + s.delivered);
  assert.equal(denied, s.deniedExhausted + s.deniedExceedsMax +
    s.deniedReset + s.deniedAttempts + s.deniedDelivered +
    s.deniedTracked + s.deniedFull);
  assert.ok(s.deniedReset > 0, 'random run should exercise resets');
  assert.ok(s.forwarded > 0 && s.delivered > 0);
});
