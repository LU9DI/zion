
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochConnectionCloseGuard } from '../src/epoch-connection-close-guard.js';

function enabled(extra = {}) {
  return new EpochConnectionCloseGuard({ enabled: true, ...extra });
}

test('disabled by default: holds no state, reset throws', () => {
  const g = new EpochConnectionCloseGuard();
  assert.deepEqual(g.initiateClose(0, 'transport'), { status: 'disabled' });
  assert.deepEqual(g.observePeerClose(0, 'application'), { status: 'disabled' });
  assert.deepEqual(g.trySend(0, 'data'), { status: 'disabled' });
  assert.deepEqual(g.admitCloseResponse(0), { status: 'disabled' });
  assert.deepEqual(g.poll(0), { status: 'disabled' });
  assert.deepEqual(g.snapshot(), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
});

test('local close: closing admits only bounded close responses, then closed', () => {
  const g = enabled({ closePeriodMs: 1000, maxCloseResponses: 2 });
  assert.deepEqual(g.trySend(0, 'data'), { status: 'accepted', state: 'open' });
  assert.deepEqual(g.admitCloseResponse(0), {
    status: 'denied', reason: 'not-closing', state: 'open',
  });
  assert.deepEqual(g.initiateClose(100, 'transport'), {
    status: 'accepted', state: 'closing',
  });
  for (const kind of ['data', 'ack', 'probe']) {
    assert.deepEqual(g.trySend(200, kind), {
      status: 'denied', reason: 'connection-closing', state: 'closing',
    });
  }
  assert.deepEqual(g.admitCloseResponse(300), { status: 'accepted', state: 'closing' });
  assert.deepEqual(g.admitCloseResponse(400), { status: 'accepted', state: 'closing' });
  assert.deepEqual(g.admitCloseResponse(500), {
    status: 'denied', reason: 'close-response-limit', state: 'closing',
  });
  // Duplicate local close (even another kind) never extends deadline 1100.
  assert.deepEqual(g.initiateClose(1000, 'application'), {
    status: 'accepted', duplicate: true, state: 'closing',
  });
  assert.deepEqual(g.poll(1099), { status: 'accepted', state: 'closing' });
  assert.deepEqual(g.poll(1100), { status: 'accepted', state: 'closed' });
  assert.deepEqual(g.poll(5000), { status: 'accepted', state: 'closed' });
  const snap = g.snapshot();
  assert.equal(snap.state, 'closed');
  assert.equal(snap.hasLocalClose, true);
  assert.equal(snap.hasPeerClose, false);
  assert.equal(snap.closeResponsesUsed, 2);
  assert.equal(snap.counters.expirations, 1);
  assert.equal(snap.counters.sendsDenied, 3);
  // Nothing resurrects a closed connection.
  assert.deepEqual(g.initiateClose(5000, 'transport'), {
    status: 'denied', reason: 'already-closed', state: 'closed',
  });
  assert.deepEqual(g.observePeerClose(5000, 'transport'), {
    status: 'denied', reason: 'already-closed', state: 'closed',
  });
  assert.deepEqual(g.trySend(5000, 'data'), {
    status: 'denied', reason: 'already-closed', state: 'closed',
  });
});

test('peer close: draining sends nothing, duplicates do not extend', () => {
  const g = enabled({ closePeriodMs: 1000 });
  assert.deepEqual(g.observePeerClose(0, 'application'), {
    status: 'accepted', state: 'draining',
  });
  assert.deepEqual(g.trySend(1, 'ack'), {
    status: 'denied', reason: 'connection-draining', state: 'draining',
  });
  assert.deepEqual(g.admitCloseResponse(1), {
    status: 'denied', reason: 'connection-draining', state: 'draining',
  });
  assert.deepEqual(g.initiateClose(1, 'transport'), {
    status: 'denied', reason: 'already-draining', state: 'draining',
  });
  assert.deepEqual(g.observePeerClose(900, 'transport'), {
    status: 'accepted', duplicate: true, state: 'draining',
  });
  assert.deepEqual(g.poll(999), { status: 'accepted', state: 'draining' });
  // Expiry judged on the operation itself, at the exact deadline.
  assert.deepEqual(g.trySend(1000, 'data'), {
    status: 'denied', reason: 'already-closed', state: 'closed',
  });
  assert.equal(g.snapshot().counters.expirations, 1);
  assert.equal(g.snapshot().counters.peerCloseDuplicates, 1);
});

test('peer close while closing: draining keeps the original deadline', () => {
  const g = enabled({ closePeriodMs: 1000 });
  g.initiateClose(0, 'transport'); // deadline 1000
  assert.deepEqual(g.admitCloseResponse(100), { status: 'accepted', state: 'closing' });
  assert.deepEqual(g.observePeerClose(800, 'transport'), {
    status: 'accepted', state: 'draining',
  });
  // No more close responses once draining, despite budget left.
  assert.deepEqual(g.admitCloseResponse(900), {
    status: 'denied', reason: 'connection-draining', state: 'draining',
  });
  // Original deadline 1000 stands, not 800 + 1000.
  assert.deepEqual(g.poll(1000), { status: 'accepted', state: 'closed' });
  const snap = g.snapshot();
  assert.equal(snap.hasLocalClose, true);
  assert.equal(snap.hasPeerClose, true);
});

test('maxCloseResponses 0: initial close only, no responses', () => {
  const g = enabled({ closePeriodMs: 10, maxCloseResponses: 0 });
  g.initiateClose(0, 'application');
  assert.deepEqual(g.admitCloseResponse(1), {
    status: 'denied', reason: 'close-response-limit', state: 'closing',
  });
});

test('clock regression latches failed until reset; invalid input throws unmutated', () => {
  const g = enabled({ closePeriodMs: 1000 });
  g.trySend(500, 'data');
  assert.throws(() => g.trySend(-1, 'data'), TypeError);
  assert.throws(() => g.trySend(500, 'close'), TypeError);
  assert.throws(() => g.initiateClose(500, 'reason-phrase'), TypeError);
  assert.throws(() => g.poll(1.5), TypeError);
  // Equal timestamps are fine (monotonic, not strictly increasing).
  assert.deepEqual(g.poll(500), { status: 'accepted', state: 'open' });
  assert.deepEqual(g.poll(499), { status: 'failed', reason: 'clock-regressed' });
  assert.deepEqual(g.initiateClose(600, 'transport'), {
    status: 'failed', reason: 'clock-regressed',
  });
  // Invalid input still throws while failed, counting nothing.
  assert.throws(() => g.trySend(600, 'bogus'), TypeError);
  const snap = g.snapshot();
  assert.equal(snap.status, 'failed');
  assert.equal(snap.failureReason, 'clock-regressed');
  assert.equal(snap.state, 'open');
  assert.equal(snap.counters.violations.clockRegressed, 1);
  assert.equal(snap.counters.rejectedAfterFailure, 1);
  assert.deepEqual(g.reset(), { status: 'accepted' });
  assert.deepEqual(g.poll(0), { status: 'accepted', state: 'open' });
  assert.equal(g.snapshot().counters.sendsAccepted, 0);
});

test('option validation', () => {
  assert.throws(() => new EpochConnectionCloseGuard(null), TypeError);
  assert.throws(() => new EpochConnectionCloseGuard([]), TypeError);
  assert.throws(() => new EpochConnectionCloseGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochConnectionCloseGuard({ bogus: 1 }), TypeError);
  assert.throws(() => enabled({ closePeriodMs: 0 }), RangeError);
  assert.throws(() => enabled({ closePeriodMs: 3600001 }), RangeError);
  assert.throws(() => enabled({ maxCloseResponses: -1 }), RangeError);
  assert.throws(() => enabled({ maxCloseResponses: 1025 }), RangeError);
});

test('snapshot exposes counts/flags only: no timestamps or kinds', () => {
  const g = enabled({ closePeriodMs: 1000 });
  g.initiateClose(12345, 'application');
  const snap = g.snapshot();
  assert.deepEqual(Object.keys(snap).sort(), [
    'closePeriodMs', 'closeResponsesUsed', 'counters', 'failureReason',
    'hasLocalClose', 'hasPeerClose', 'maxCloseResponses', 'state', 'status',
  ]);
  assert.equal(JSON.stringify(snap).includes('12345'), false);
  assert.equal(JSON.stringify(snap).includes('application'), false);
});

// Deterministic randomized differential model: an independent
// plain-object reimplementation of the documented semantics.
function makeModel(closePeriodMs, maxCloseResponses) {
  const m = {
    state: 'open', deadline: null, lastNow: null, local: false, peer: false,
    used: 0, failed: null,
    c: {
      localCloses: 0, localCloseDuplicates: 0, localCloseDenied: 0,
      peerCloses: 0, peerCloseDuplicates: 0, peerCloseDenied: 0,
      sendsAccepted: 0, sendsDenied: 0, closeResponses: 0,
      closeResponsesDenied: 0, expirations: 0, rejectedAfterFailure: 0,
      violations: { clockRegressed: 0 },
    },
  };
  function advance(now) {
    if (m.failed) {
      m.c.rejectedAfterFailure += 1;
      return { status: 'failed', reason: m.failed };
    }
    if (m.lastNow !== null && now < m.lastNow) {
      m.failed = 'clock-regressed';
      m.c.violations.clockRegressed += 1;
      return { status: 'failed', reason: m.failed };
    }
    m.lastNow = now;
    if ((m.state === 'closing' || m.state === 'draining') && now >= m.deadline) {
      m.state = 'closed';
      m.c.expirations += 1;
    }
    return null;
  }
  return {
    initiateClose(now) {
      const stop = advance(now);
      if (stop) return stop;
      if (m.state === 'open') {
        m.state = 'closing'; m.local = true;
        m.deadline = now + closePeriodMs; m.c.localCloses += 1;
        return { status: 'accepted', state: m.state };
      }
      if (m.state === 'closing') {
        m.c.localCloseDuplicates += 1;
        return { status: 'accepted', duplicate: true, state: m.state };
      }
      m.c.localCloseDenied += 1;
      return {
        status: 'denied',
        reason: m.state === 'draining' ? 'already-draining' : 'already-closed',
        state: m.state,
      };
    },
    observePeerClose(now) {
      const stop = advance(now);
      if (stop) return stop;
      if (m.state === 'open' || m.state === 'closing') {
        if (m.state === 'open') m.deadline = now + closePeriodMs;
        m.state = 'draining'; m.peer = true; m.c.peerCloses += 1;
        return { status: 'accepted', state: m.state };
      }
      if (m.state === 'draining') {
        m.c.peerCloseDuplicates += 1;
        return { status: 'accepted', duplicate: true, state: m.state };
      }
      m.c.peerCloseDenied += 1;
      return { status: 'denied', reason: 'already-closed', state: m.state };
    },
    trySend(now) {
      const stop = advance(now);
      if (stop) return stop;
      if (m.state === 'open') {
        m.c.sendsAccepted += 1;
        return { status: 'accepted', state: m.state };
      }
      m.c.sendsDenied += 1;
      const reason = m.state === 'closing'
        ? 'connection-closing'
        : m.state === 'draining' ? 'connection-draining' : 'already-closed';
      return { status: 'denied', reason, state: m.state };
    },
    admitCloseResponse(now) {
      const stop = advance(now);
      if (stop) return stop;
      if (m.state === 'closing') {
        if (m.used >= maxCloseResponses) {
          m.c.closeResponsesDenied += 1;
          return { status: 'denied', reason: 'close-response-limit', state: m.state };
        }
        m.used += 1; m.c.closeResponses += 1;
        return { status: 'accepted', state: m.state };
      }
      m.c.closeResponsesDenied += 1;
      const reason = m.state === 'open'
        ? 'not-closing'
        : m.state === 'draining' ? 'connection-draining' : 'already-closed';
      return { status: 'denied', reason, state: m.state };
    },
    poll(now) {
      const stop = advance(now);
      if (stop) return stop;
      return { status: 'accepted', state: m.state };
    },
    reset() {
      Object.assign(m, makeModel(closePeriodMs, maxCloseResponses)._raw);
      return { status: 'accepted' };
    },
    snapshot() {
      return {
        status: m.failed === null ? 'active' : 'failed',
        failureReason: m.failed,
        state: m.state,
        hasLocalClose: m.local,
        hasPeerClose: m.peer,
        closeResponsesUsed: m.used,
        closePeriodMs,
        maxCloseResponses,
        counters: { ...m.c, violations: { ...m.c.violations } },
      };
    },
    _raw: m,
  };
}

test('randomized differential model (seeded)', () => {
  let seed = 0x5eed56;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
  const kinds = ['transport', 'application'];
  const packets = ['data', 'ack', 'probe'];
  for (let trial = 0; trial < 200; trial += 1) {
    const period = [1, 10, 100, 1000][Math.floor(rand() * 4)];
    const maxResp = Math.floor(rand() * 4);
    const g = enabled({ closePeriodMs: period, maxCloseResponses: maxResp });
    const m = makeModel(period, maxResp);
    let now = 0;
    for (let step = 0; step < 200; step += 1) {
      // Mostly monotonic time, occasional regression to hit the latch.
      now = rand() < 0.05
        ? Math.max(0, now - Math.floor(rand() * 50))
        : now + Math.floor(rand() * period * 1.5);
      const op = Math.floor(rand() * 6);
      let got;
      let want;
      if (op === 0) {
        const kind = kinds[Math.floor(rand() * 2)];
        got = g.initiateClose(now, kind);
        want = m.initiateClose(now);
      } else if (op === 1) {
        const kind = kinds[Math.floor(rand() * 2)];
        got = g.observePeerClose(now, kind);
        want = m.observePeerClose(now);
      } else if (op === 2) {
        const kind = packets[Math.floor(rand() * 3)];
        got = g.trySend(now, kind);
        want = m.trySend(now);
      } else if (op === 3) {
        got = g.admitCloseResponse(now);
        want = m.admitCloseResponse(now);
      } else if (op === 4) {
        got = g.poll(now);
        want = m.poll(now);
      } else {
        got = g.reset();
        want = m.reset();
        now = 0;
      }
      assert.deepEqual(got, want, `trial ${trial} step ${step} op ${op} now ${now}`);
      assert.deepEqual(g.snapshot(), m.snapshot(), `snapshot trial ${trial} step ${step}`);
      assert.ok(g.snapshot().closeResponsesUsed <= maxResp);
    }
  }
});
