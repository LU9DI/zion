
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochMaxDataGuard } from '../src/epoch-max-data-guard.js';

function enabled(options = {}) {
  return new EpochMaxDataGuard({ enabled: true, ...options });
}

test('disabled by default: no state, reset throws, snapshot bare', () => {
  const g = new EpochMaxDataGuard();
  assert.deepEqual(g.observeLimit(100), { status: 'disabled' });
  assert.deepEqual(g.trySend(1), { status: 'disabled' });
  assert.deepEqual(g.admitBlockedSignal(), { status: 'disabled' });
  assert.deepEqual(g.snapshot(), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
});

test('invalid options and input throw unmutated', () => {
  assert.throws(() => new EpochMaxDataGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochMaxDataGuard({ initialLimit: -1 }), TypeError);
  assert.throws(() => new EpochMaxDataGuard({ hardCeiling: 1.5 }), TypeError);
  assert.throws(
    () => new EpochMaxDataGuard({ initialLimit: 10, hardCeiling: 9 }),
    RangeError,
  );
  assert.throws(() => new EpochMaxDataGuard({ bogus: 1 }), TypeError);
  assert.throws(() => new EpochMaxDataGuard(null), TypeError);
  const g = enabled({ initialLimit: 100 });
  g.trySend(10);
  const before = g.snapshot();
  for (const bad of [-1, 0, 1.5, NaN, Infinity, '3', 2 ** 53, null]) {
    assert.throws(() => g.trySend(bad), TypeError);
  }
  for (const bad of [-1, 1.5, NaN, Infinity, '3', 2 ** 53, null]) {
    assert.throws(() => g.observeLimit(bad), TypeError);
  }
  assert.deepEqual(g.snapshot(), before);
});

test('sends admitted up to exactly the limit, then blocked unmutated', () => {
  const g = enabled({ initialLimit: 100 });
  assert.deepEqual(g.trySend(60), { status: 'accepted' });
  assert.deepEqual(g.trySend(41), {
    status: 'denied',
    reason: 'flow-control-blocked',
  });
  assert.equal(g.snapshot().sentBytes, 60);
  assert.deepEqual(g.trySend(40), { status: 'accepted' });
  assert.equal(g.snapshot().remainingBytes, 0);
  assert.deepEqual(g.trySend(1), {
    status: 'denied',
    reason: 'flow-control-blocked',
  });
  const snap = g.snapshot();
  assert.equal(snap.sentBytes, 100);
  assert.equal(snap.counters.sendsAccepted, 2);
  assert.equal(snap.counters.blockedAttempts, 2);
});

test('limit increases re-arm credit; equal limit is a duplicate', () => {
  const g = enabled();
  assert.deepEqual(g.trySend(1), {
    status: 'denied',
    reason: 'flow-control-blocked',
  });
  assert.deepEqual(g.observeLimit(50), { status: 'accepted' });
  assert.deepEqual(g.observeLimit(50), { status: 'accepted', duplicate: true });
  assert.deepEqual(g.trySend(50), { status: 'accepted' });
  assert.deepEqual(g.observeLimit(80), { status: 'accepted' });
  assert.deepEqual(g.trySend(30), { status: 'accepted' });
  const snap = g.snapshot();
  assert.equal(snap.limit, 80);
  assert.equal(snap.counters.limitIncreases, 2);
  assert.equal(snap.counters.limitDuplicates, 1);
});

test('regressed limit latches failed; only reset clears, to initialLimit', () => {
  const g = enabled({ initialLimit: 100 });
  g.trySend(90);
  assert.deepEqual(g.observeLimit(99), {
    status: 'failed',
    reason: 'limit-regressed',
  });
  // Later good advertisements/sends never clear the latch.
  assert.deepEqual(g.observeLimit(1000), {
    status: 'failed',
    reason: 'limit-regressed',
  });
  assert.deepEqual(g.trySend(1), { status: 'failed', reason: 'limit-regressed' });
  assert.deepEqual(g.admitBlockedSignal(), {
    status: 'failed',
    reason: 'limit-regressed',
  });
  // Invalid input still throws while failed, mutating nothing.
  const before = g.snapshot();
  assert.throws(() => g.observeLimit(-1), TypeError);
  assert.deepEqual(g.snapshot(), before);
  assert.equal(before.counters.rejectedAfterFailure, 3);
  assert.equal(before.counters.violations.limitRegressed, 1);
  assert.equal(before.limit, 100);
  assert.deepEqual(g.reset(), { status: 'accepted' });
  const snap = g.snapshot();
  assert.equal(snap.status, 'active');
  assert.equal(snap.limit, 100);
  assert.equal(snap.sentBytes, 0);
  assert.deepEqual(g.trySend(100), { status: 'accepted' });
});

test('limit above hard ceiling denied unmutated, connection survives', () => {
  const g = enabled({ initialLimit: 10, hardCeiling: 1000 });
  assert.deepEqual(g.observeLimit(1001), {
    status: 'denied',
    reason: 'limit-above-ceiling',
  });
  assert.equal(g.snapshot().status, 'active');
  assert.equal(g.snapshot().limit, 10);
  assert.deepEqual(g.observeLimit(1000), { status: 'accepted' });
  assert.equal(g.snapshot().counters.limitAboveCeilingDenied, 1);
});

test('blocked signal: once per limit value, only after a denial', () => {
  const g = enabled({ initialLimit: 10 });
  assert.deepEqual(g.admitBlockedSignal(), {
    status: 'denied',
    reason: 'not-blocked',
  });
  g.trySend(10);
  g.trySend(1); // denied, sets pending
  assert.deepEqual(g.admitBlockedSignal(), { status: 'accepted' });
  g.trySend(1); // denied again at same limit
  assert.deepEqual(g.admitBlockedSignal(), {
    status: 'denied',
    reason: 'blocked-already-signaled',
  });
  // Limit increase clears pending and re-arms for the new value.
  g.observeLimit(20);
  assert.deepEqual(g.admitBlockedSignal(), {
    status: 'denied',
    reason: 'not-blocked',
  });
  g.trySend(11); // remaining is 10, denied
  assert.deepEqual(g.admitBlockedSignal(), { status: 'accepted' });
  const snap = g.snapshot();
  assert.equal(snap.counters.blockedSignals, 2);
  assert.equal(snap.counters.blockedSignalDenied, 3);
  assert.equal(snap.blockedPending, false);
});

test('snapshot is counts/flags only', () => {
  const g = enabled({ initialLimit: 5 });
  g.trySend(5);
  const snap = g.snapshot();
  assert.deepEqual(Object.keys(snap).sort(), [
    'blockedPending',
    'counters',
    'failureReason',
    'hardCeiling',
    'limit',
    'remainingBytes',
    'sentBytes',
    'status',
  ]);
});

// Deterministic randomized model vs an independent reimplementation.
test('randomized model matches independent model exactly', () => {
  let state = 0x5eed54;
  const rand = () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 2 ** 32;
  };
  const INITIAL = 20;
  const CEILING = 200;
  for (let trial = 0; trial < 200; trial += 1) {
    const g = enabled({ initialLimit: INITIAL, hardCeiling: CEILING });
    // Independent model.
    const m = {
      limit: INITIAL, sent: 0, pending: false, signaled: null, failed: null,
      c: {
        limitIncreases: 0, limitDuplicates: 0, limitAboveCeilingDenied: 0,
        sendsAccepted: 0, blockedAttempts: 0, blockedSignals: 0,
        blockedSignalDenied: 0, rejectedAfterFailure: 0,
        violations: { limitRegressed: 0 },
      },
    };
    const modelSnapshot = () => ({
      status: m.failed === null ? 'active' : 'failed',
      failureReason: m.failed,
      limit: m.limit,
      sentBytes: m.sent,
      remainingBytes: m.limit - m.sent,
      hardCeiling: CEILING,
      blockedPending: m.pending,
      counters: { ...m.c, violations: { ...m.c.violations } },
    });
    for (let step = 0; step < 200; step += 1) {
      const pick = rand();
      let got;
      let want;
      if (pick < 0.4) {
        const limit = Math.floor(rand() * 260);
        got = g.observeLimit(limit);
        if (m.failed) {
          m.c.rejectedAfterFailure += 1;
          want = { status: 'failed', reason: m.failed };
        } else if (limit < m.limit) {
          m.failed = 'limit-regressed';
          m.c.violations.limitRegressed += 1;
          want = { status: 'failed', reason: m.failed };
        } else if (limit === m.limit) {
          m.c.limitDuplicates += 1;
          want = { status: 'accepted', duplicate: true };
        } else if (limit > CEILING) {
          m.c.limitAboveCeilingDenied += 1;
          want = { status: 'denied', reason: 'limit-above-ceiling' };
        } else {
          m.limit = limit;
          m.pending = false;
          m.c.limitIncreases += 1;
          want = { status: 'accepted' };
        }
      } else if (pick < 0.8) {
        const bytes = 1 + Math.floor(rand() * 60);
        got = g.trySend(bytes);
        if (m.failed) {
          m.c.rejectedAfterFailure += 1;
          want = { status: 'failed', reason: m.failed };
        } else if (bytes > m.limit - m.sent) {
          m.pending = true;
          m.c.blockedAttempts += 1;
          want = { status: 'denied', reason: 'flow-control-blocked' };
        } else {
          m.sent += bytes;
          m.c.sendsAccepted += 1;
          want = { status: 'accepted' };
        }
      } else if (pick < 0.95) {
        got = g.admitBlockedSignal();
        if (m.failed) {
          m.c.rejectedAfterFailure += 1;
          want = { status: 'failed', reason: m.failed };
        } else if (!m.pending) {
          m.c.blockedSignalDenied += 1;
          want = { status: 'denied', reason: 'not-blocked' };
        } else if (m.signaled === m.limit) {
          m.c.blockedSignalDenied += 1;
          want = { status: 'denied', reason: 'blocked-already-signaled' };
        } else {
          m.signaled = m.limit;
          m.pending = false;
          m.c.blockedSignals += 1;
          want = { status: 'accepted' };
        }
      } else {
        got = g.reset();
        m.limit = INITIAL; m.sent = 0; m.pending = false;
        m.signaled = null; m.failed = null;
        m.c = {
          limitIncreases: 0, limitDuplicates: 0, limitAboveCeilingDenied: 0,
          sendsAccepted: 0, blockedAttempts: 0, blockedSignals: 0,
          blockedSignalDenied: 0, rejectedAfterFailure: 0,
          violations: { limitRegressed: 0 },
        };
        want = { status: 'accepted' };
      }
      assert.deepEqual(got, want, `trial ${trial} step ${step}`);
      assert.deepEqual(g.snapshot(), modelSnapshot(), `snap ${trial}/${step}`);
      assert.ok(g.snapshot().sentBytes <= g.snapshot().limit);
    }
  }
});
