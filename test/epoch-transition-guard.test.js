
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochTransitionGuard } from '../src/epoch-transition-guard.js';

function enabled(opts) {
  return new EpochTransitionGuard({ enabled: true, ...(opts || {}) });
}

test('disabled never withholds and holds no state', () => {
  const g = new EpochTransitionGuard();
  assert.deepEqual(g.classify('p', 999, 0),
    { accepted: true, reason: 'disabled' });
  for (const fn of [
    () => g.register('p', 1, 0), () => g.advance('p', 2, 0),
    () => g.expireGrace('p', 0), () => g.unregister('p'),
    () => g.abandon('p'),
  ]) assert.throws(fn, /disabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.peers, 0);
  assert.equal(s.acceptedCurrent, 0);
});

test('current accepted, stale and future rejected, data plane never advances', () => {
  const g = enabled();
  g.register('p', 5, 100);
  assert.equal(g.classify('p', 5, 100).reason, 'current');
  assert.deepEqual(g.classify('p', 4, 100),
    { accepted: false, reason: 'stale-epoch' });
  assert.deepEqual(g.classify('p', 6, 100),
    { accepted: false, reason: 'future-epoch' });
  // Future cell did not roll state: 6 still future, 5 still current.
  assert.equal(g.classify('p', 6, 101).reason, 'future-epoch');
  assert.equal(g.classify('p', 5, 101).reason, 'current');
});

test('advance opens bounded grace for previous epoch only', () => {
  const g = enabled({ graceMs: 5000 });
  g.register('p', 5, 1000);
  const r = g.advance('p', 6, 2000);
  assert.equal(r.graceDeadlineMs, 7000);
  assert.equal(g.classify('p', 6, 2000).reason, 'current');
  const grace = g.classify('p', 5, 6999);
  assert.equal(grace.accepted, true);
  assert.equal(grace.reason, 'previous-grace');
  assert.equal(g.classify('p', 4, 6999).reason, 'stale-epoch');
  // Deadline exclusive.
  assert.deepEqual(g.classify('p', 5, 7000),
    { accepted: false, reason: 'grace-expired' });
});

test('graceMs 0 means no grace', () => {
  const g = enabled({ graceMs: 0 });
  g.register('p', 1, 0);
  g.advance('p', 2, 100);
  assert.equal(g.classify('p', 1, 100).reason, 'grace-expired');
  assert.equal(g.classify('p', 2, 100).reason, 'current');
});

test('grace cell budget exhausts and resets on next advance', () => {
  const g = enabled({ graceMs: 10000, maxGraceCells: 2 });
  g.register('p', 1, 0);
  g.advance('p', 2, 0);
  assert.equal(g.classify('p', 1, 1).graceCellsRemaining, 1);
  assert.equal(g.classify('p', 1, 2).graceCellsRemaining, 0);
  assert.deepEqual(g.classify('p', 1, 3),
    { accepted: false, reason: 'grace-exhausted' });
  // Current epoch unaffected by grace exhaustion.
  assert.equal(g.classify('p', 2, 3).reason, 'current');
  g.advance('p', 3, 4);
  assert.equal(g.classify('p', 2, 5).reason, 'previous-grace');
  assert.equal(g.classify('p', 1, 5).reason, 'stale-epoch');
});

test('second advance discards older previous immediately', () => {
  const g = enabled({ graceMs: 100000 });
  g.register('p', 1, 0);
  g.advance('p', 2, 0);
  g.advance('p', 3, 10);
  assert.equal(g.classify('p', 1, 11).reason, 'stale-epoch');
  assert.equal(g.classify('p', 2, 11).reason, 'previous-grace');
  assert.equal(g.snapshot().peersInGrace, 1);
});

test('advance rejects regression, equal, and over-jump unmutated', () => {
  const g = enabled();
  g.register('p', 5, 0);
  assert.throws(() => g.advance('p', 5, 1), /strictly increase/);
  assert.throws(() => g.advance('p', 4, 1), /strictly increase/);
  assert.throws(() => g.advance('p', 7, 1), /maxEpochJump/);
  assert.equal(g.classify('p', 5, 2).reason, 'current');
  assert.equal(g.snapshot().advances, 0);
  const g2 = enabled({ maxEpochJump: 4 });
  g2.register('p', 5, 0);
  g2.advance('p', 9, 0);
  assert.equal(g2.classify('p', 9, 0).reason, 'current');
  assert.equal(g2.classify('p', 7, 0).reason, 'stale-epoch');
});

test('expireGrace poll drops previous only past deadline', () => {
  const g = enabled({ graceMs: 100 });
  g.register('p', 1, 0);
  g.advance('p', 2, 0);
  assert.deepEqual(g.expireGrace('p', 99), { expired: false });
  assert.deepEqual(g.expireGrace('p', 100), { expired: true });
  assert.deepEqual(g.expireGrace('p', 101), { expired: false });
  assert.equal(g.classify('p', 1, 101).reason, 'stale-epoch');
  assert.equal(g.snapshot().graceExpired, 1);
});

test('unregister refuses retained previous; expire or abandon clears', () => {
  const g = enabled({ graceMs: 100 });
  g.register('p', 1, 0);
  g.unregister('p');
  g.register('p', 1, 0);
  g.advance('p', 2, 0);
  assert.throws(() => g.unregister('p'), /still retained/);
  g.expireGrace('p', 100);
  g.unregister('p');
  g.register('q', 1, 0);
  g.advance('q', 2, 0);
  g.abandon('q');
  assert.equal(g.snapshot().abandoned, 1);
  assert.throws(() => g.abandon('q'), /unknown peer/);
});

test('unknown peer throws creating nothing; duplicate register throws', () => {
  const g = enabled();
  assert.throws(() => g.classify('ghost', 1, 0), /unknown peer/);
  assert.throws(() => g.advance('ghost', 1, 0), /unknown peer/);
  assert.throws(() => g.expireGrace('ghost', 0), /unknown peer/);
  assert.throws(() => g.unregister('ghost'), /unknown peer/);
  assert.equal(g.snapshot().peers, 0);
  g.register('p', 1, 0);
  assert.throws(() => g.register('p', 1, 0), /already registered/);
});

test('peer table bounded fail-closed with isolation', () => {
  const g = enabled({ maxPeers: 2 });
  g.register('a', 1, 0);
  g.register('b', 7, 0);
  assert.throws(() => g.register('c', 1, 0), /table full/);
  g.advance('a', 2, 0);
  assert.equal(g.classify('b', 7, 0).reason, 'current');
  assert.equal(g.classify('b', 2, 0).reason, 'stale-epoch');
  assert.equal(g.classify('a', 1, 0).reason, 'previous-grace');
});

test('clock regression throws unmutated and never reopens grace', () => {
  const g = enabled({ graceMs: 100 });
  g.register('p', 1, 1000);
  g.advance('p', 2, 1000);
  assert.equal(g.classify('p', 1, 1050).reason, 'previous-grace');
  assert.throws(() => g.classify('p', 1, 1049), /clock regression/);
  assert.throws(() => g.advance('p', 3, 999), /clock regression/);
  assert.throws(() => g.expireGrace('p', 0), /clock regression/);
  // State intact at last valid time.
  assert.equal(g.classify('p', 2, 1050).reason, 'current');
  assert.equal(g.snapshot().acceptedGrace, 1);
});

test('invalid options and inputs rejected', () => {
  assert.throws(() => new EpochTransitionGuard({ enabled: 'yes' }));
  assert.throws(() => enabled({ maxPeers: 0 }));
  assert.throws(() => enabled({ graceMs: -1 }));
  assert.throws(() => enabled({ graceMs: 3600001 }));
  assert.throws(() => enabled({ maxGraceCells: 0 }));
  assert.throws(() => enabled({ maxEpochJump: 0 }));
  const g = enabled();
  assert.throws(() => g.register('', 1, 0));
  assert.throws(() => g.register('x'.repeat(129), 1, 0));
  assert.throws(() => g.register('p', -1, 0));
  assert.throws(() => g.register('p', 4294967296, 0));
  assert.throws(() => g.register('p', 1.5, 0));
  assert.throws(() => g.register('p', 1, -1));
  g.register('p', 4294967295, 0);
  assert.equal(g.classify('p', 4294967295, 0).reason, 'current');
  assert.throws(() => g.classify('p', '1', 0));
});

test('grace deadline overflow throws unmutated', () => {
  const g = enabled({ graceMs: 3600000 });
  g.register('p', 1, Number.MAX_SAFE_INTEGER - 10);
  assert.throws(
    () => g.advance('p', 2, Number.MAX_SAFE_INTEGER - 10), /overflow/);
  assert.equal(
    g.classify('p', 1, Number.MAX_SAFE_INTEGER - 10).reason, 'current');
});

test('snapshot counts only, no IDs or epochs', () => {
  const g = enabled();
  g.register('secret-peer', 42, 0);
  g.advance('secret-peer', 43, 0);
  g.classify('secret-peer', 42, 1);
  g.classify('secret-peer', 1, 1);
  g.classify('secret-peer', 99, 1);
  const s = g.snapshot();
  assert.equal(s.peers, 1);
  assert.equal(s.peersInGrace, 1);
  assert.equal(s.acceptedGrace, 1);
  assert.equal(s.rejectedStale, 1);
  assert.equal(s.rejectedFuture, 1);
  const text = JSON.stringify(s);
  assert.ok(!text.includes('secret-peer'));
  assert.ok(!text.includes('42'));
  assert.ok(!text.includes('43'));
});

test('randomized run vs model: at most two epochs ever accepted', () => {
  let seed = 123456789;
  const rand = () => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed / 2147483648;
  };
  const graceMs = 100;
  const maxGraceCells = 5;
  const g = enabled({ graceMs, maxGraceCells });
  // Model per peer: current, previous, deadline, graceUsed.
  const model = new Map();
  const peers = ['a', 'b', 'c'];
  let now = 0;
  for (const p of peers) {
    g.register(p, 10, 0);
    model.set(p, { current: 10, previous: null, deadline: null, used: 0 });
  }
  let accepted = 0;
  for (let step = 0; step < 10000; step++) {
    now += Math.floor(rand() * 30);
    const p = peers[Math.floor(rand() * peers.length)];
    const m = model.get(p);
    const roll = rand();
    if (roll < 0.15) {
      g.advance(p, m.current + 1, now);
      m.previous = m.current;
      m.current += 1;
      m.deadline = now + graceMs;
      m.used = 0;
    } else if (roll < 0.25) {
      const r = g.expireGrace(p, now);
      const should = m.previous !== null && now >= m.deadline;
      assert.equal(r.expired, should);
      if (should) { m.previous = null; m.deadline = null; m.used = 0; }
    } else {
      const epoch = m.current - 2 + Math.floor(rand() * 5);
      const r = g.classify(p, epoch, now);
      let want;
      if (epoch === m.current) want = 'current';
      else if (m.previous !== null && epoch === m.previous) {
        if (now >= m.deadline) want = 'grace-expired';
        else if (m.used >= maxGraceCells) want = 'grace-exhausted';
        else { want = 'previous-grace'; m.used += 1; }
      } else if (epoch < m.current) want = 'stale-epoch';
      else want = 'future-epoch';
      assert.equal(r.reason, want, `step ${step}`);
      assert.equal(r.accepted,
        want === 'current' || want === 'previous-grace');
      if (r.accepted) {
        accepted += 1;
        assert.ok(epoch === m.current || epoch === m.previous);
      }
    }
  }
  const s = g.snapshot();
  assert.equal(s.acceptedCurrent + s.acceptedGrace, accepted);
  assert.equal(s.peers, 3);
});
