
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochMaxStreamDataGuard } from '../src/epoch-max-stream-data-guard.js';

function enabled(extra = {}) {
  return new EpochMaxStreamDataGuard({ enabled: true, ...extra });
}

test('disabled by default: holds no state, reset throws', () => {
  const g = new EpochMaxStreamDataGuard();
  assert.deepEqual(g.observeLimit('s1', 100), { status: 'disabled' });
  assert.deepEqual(g.trySend('s1', 1), { status: 'disabled' });
  assert.deepEqual(g.admitBlockedSignal('s1'), { status: 'disabled' });
  assert.deepEqual(g.closeStream('s1'), { status: 'disabled' });
  assert.deepEqual(g.forget('s1'), { status: 'disabled' });
  assert.deepEqual(g.snapshot(), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
});

test('per-stream credit: streams are independent, no partial admission', () => {
  const g = enabled({ initialLimitPerStream: 10 });
  assert.deepEqual(g.trySend('a', 10), { status: 'accepted' });
  assert.deepEqual(g.trySend('a', 1), {
    status: 'denied', reason: 'stream-flow-control-blocked',
  });
  // Stream b still has its own full initial credit.
  assert.deepEqual(g.trySend('b', 10), { status: 'accepted' });
  const snap = g.snapshot();
  assert.equal(snap.streams, 2);
  assert.equal(snap.blockedPendingStreams, 1);
  assert.equal(snap.counters.sendsAccepted, 2);
  assert.equal(snap.counters.blockedAttempts, 1);
});

test('blocked signal: one per limit value per stream, re-armed by increase', () => {
  const g = enabled({ initialLimitPerStream: 5 });
  assert.deepEqual(g.admitBlockedSignal('ghost'), {
    status: 'denied', reason: 'unknown-stream',
  });
  g.trySend('a', 5);
  assert.deepEqual(g.admitBlockedSignal('a'), {
    status: 'denied', reason: 'not-blocked',
  });
  g.trySend('a', 1); // blocked at limit 5
  assert.deepEqual(g.admitBlockedSignal('a'), { status: 'accepted' });
  g.trySend('a', 1); // blocked again at same limit
  assert.deepEqual(g.admitBlockedSignal('a'), {
    status: 'denied', reason: 'blocked-already-signaled',
  });
  assert.deepEqual(g.observeLimit('a', 8), { status: 'accepted' });
  assert.deepEqual(g.trySend('a', 3), { status: 'accepted' });
  g.trySend('a', 1); // blocked at limit 8
  assert.deepEqual(g.admitBlockedSignal('a'), { status: 'accepted' });
  assert.equal(g.snapshot().counters.blockedSignals, 2);
});

test('limit increase/duplicate; regression latches failed until reset', () => {
  const g = enabled({ initialLimitPerStream: 10 });
  assert.deepEqual(g.observeLimit('a', 10), { status: 'accepted', duplicate: true });
  assert.deepEqual(g.observeLimit('a', 20), { status: 'accepted' });
  assert.deepEqual(g.observeLimit('a', 15), {
    status: 'failed', reason: 'stream-limit-regressed',
  });
  // Later good advertisements never clear the latch.
  assert.deepEqual(g.observeLimit('a', 30), {
    status: 'failed', reason: 'stream-limit-regressed',
  });
  assert.deepEqual(g.trySend('b', 1), {
    status: 'failed', reason: 'stream-limit-regressed',
  });
  const snap = g.snapshot();
  assert.equal(snap.status, 'failed');
  assert.equal(snap.counters.violations.streamLimitRegressed, 1);
  assert.equal(snap.counters.rejectedAfterFailure, 2);
  assert.deepEqual(g.reset(), { status: 'accepted' });
  assert.equal(g.snapshot().status, 'active');
  assert.equal(g.snapshot().streams, 0);
  assert.deepEqual(g.trySend('a', 10), { status: 'accepted' });
});

test('regression below initial limit on a never-seen stream latches', () => {
  const g = enabled({ initialLimitPerStream: 10 });
  assert.deepEqual(g.observeLimit('new', 9), {
    status: 'failed', reason: 'stream-limit-regressed',
  });
  assert.equal(g.snapshot().streams, 0); // no slot consumed by the violation
});

test('above-ceiling limit denied unmutated, consumes no slot', () => {
  const g = enabled({ initialLimitPerStream: 10, hardCeilingPerStream: 100, maxStreams: 1 });
  assert.deepEqual(g.observeLimit('a', 101), {
    status: 'denied', reason: 'limit-above-ceiling',
  });
  assert.equal(g.snapshot().streams, 0);
  assert.deepEqual(g.observeLimit('a', 100), { status: 'accepted' });
  assert.deepEqual(g.trySend('a', 100), { status: 'accepted' });
  assert.equal(g.snapshot().counters.limitAboveCeilingDenied, 1);
});

test('table bound fail-closed; forget only closed streams frees a slot', () => {
  const g = enabled({ initialLimitPerStream: 10, maxStreams: 2 });
  g.trySend('a', 1);
  g.trySend('b', 1);
  assert.deepEqual(g.trySend('c', 1), {
    status: 'denied', reason: 'stream-table-limit',
  });
  assert.deepEqual(g.observeLimit('c', 20), {
    status: 'denied', reason: 'stream-table-limit',
  });
  assert.deepEqual(g.forget('a'), { status: 'denied', reason: 'stream-not-closed' });
  assert.deepEqual(g.forget('ghost'), { status: 'denied', reason: 'unknown-stream' });
  assert.deepEqual(g.closeStream('ghost'), {
    status: 'denied', reason: 'unknown-stream',
  });
  assert.deepEqual(g.closeStream('a'), { status: 'accepted' });
  assert.deepEqual(g.closeStream('a'), { status: 'accepted', duplicate: true });
  // Closed stream: late frames denied, neither spend nor latch.
  assert.deepEqual(g.trySend('a', 1), { status: 'denied', reason: 'stream-closed' });
  assert.deepEqual(g.observeLimit('a', 1), {
    status: 'denied', reason: 'stream-closed',
  });
  assert.deepEqual(g.admitBlockedSignal('a'), {
    status: 'denied', reason: 'stream-closed',
  });
  assert.equal(g.snapshot().status, 'active');
  assert.deepEqual(g.forget('a'), { status: 'accepted' });
  assert.deepEqual(g.trySend('c', 1), { status: 'accepted' });
  const snap = g.snapshot();
  assert.equal(snap.streams, 2);
  assert.equal(snap.closedStreams, 0);
  assert.equal(snap.counters.tableLimitDenied, 2);
  assert.equal(snap.counters.streamClosedDenied, 3);
});

test('invalid input/options throw unmutated, including while failed', () => {
  assert.throws(() => new EpochMaxStreamDataGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochMaxStreamDataGuard({ bogus: 1 }), TypeError);
  assert.throws(
    () => new EpochMaxStreamDataGuard({ initialLimitPerStream: 5, hardCeilingPerStream: 4 }),
    RangeError,
  );
  assert.throws(() => new EpochMaxStreamDataGuard({ maxStreams: 0 }), RangeError);
  const g = enabled({ initialLimitPerStream: 10 });
  g.trySend('a', 5);
  const before = g.snapshot();
  for (const fn of [
    () => g.observeLimit('', 20),
    () => g.observeLimit('a', -1),
    () => g.observeLimit('a', 1.5),
    () => g.trySend('a', 0),
    () => g.trySend(42, 1),
    () => g.admitBlockedSignal('x'.repeat(129)),
    () => g.closeStream(null),
    () => g.forget(undefined),
  ]) {
    assert.throws(fn, TypeError);
  }
  assert.deepEqual(g.snapshot(), before);
  g.observeLimit('a', 1); // latch failed
  const failedSnap = g.snapshot();
  assert.throws(() => g.trySend('a', -3), TypeError);
  assert.deepEqual(g.snapshot(), failedSnap); // throw precedes failure accounting
});

test('snapshot is counts only: no stream keys leak', () => {
  const g = enabled({ initialLimitPerStream: 10 });
  g.trySend('secret-stream-key', 5);
  const snap = g.snapshot();
  assert.ok(!JSON.stringify(snap).includes('secret-stream-key'));
  assert.deepEqual(Object.keys(snap).sort(), [
    'blockedPendingStreams', 'closedStreams', 'counters', 'failureReason',
    'hardCeilingPerStream', 'initialLimitPerStream', 'maxStreams', 'status',
    'streams',
  ]);
});

// --- Independent model for the randomized differential test ---
// Plain-object reimplementation of the documented semantics.
function makeModel({ initial, ceiling, maxStreams }) {
  let streams = {};
  let failed = null;
  let c;
  const clear = () => {
    streams = {};
    failed = null;
    c = {
      limitIncreases: 0, limitDuplicates: 0, limitAboveCeilingDenied: 0,
      sendsAccepted: 0, blockedAttempts: 0, blockedSignals: 0,
      blockedSignalDenied: 0, streamsClosed: 0, closeDuplicates: 0,
      closeDenied: 0, forgetAccepted: 0, forgetDenied: 0,
      streamClosedDenied: 0, tableLimitDenied: 0, rejectedAfterFailure: 0,
      violations: { streamLimitRegressed: 0 },
    };
  };
  clear();
  const failGate = () => {
    if (failed) { c.rejectedAfterFailure += 1; return { status: 'failed', reason: failed }; }
    return null;
  };
  const alloc = (key) => {
    if (Object.keys(streams).length >= maxStreams) {
      c.tableLimitDenied += 1;
      return null;
    }
    streams[key] = { limit: initial, sent: 0, pending: false, signaled: null, closed: false };
    return streams[key];
  };
  return {
    observeLimit(key, limit) {
      const f = failGate(); if (f) return f;
      const e = streams[key];
      if (e && e.closed) { c.streamClosedDenied += 1; return { status: 'denied', reason: 'stream-closed' }; }
      const current = e ? e.limit : initial;
      if (limit < current) {
        failed = 'stream-limit-regressed';
        c.violations.streamLimitRegressed += 1;
        return { status: 'failed', reason: failed };
      }
      if (limit > ceiling) {
        c.limitAboveCeilingDenied += 1;
        return { status: 'denied', reason: 'limit-above-ceiling' };
      }
      const entry = e || alloc(key);
      if (!entry) return { status: 'denied', reason: 'stream-table-limit' };
      if (limit === entry.limit) {
        c.limitDuplicates += 1;
        return { status: 'accepted', duplicate: true };
      }
      entry.limit = limit;
      entry.pending = false;
      c.limitIncreases += 1;
      return { status: 'accepted' };
    },
    trySend(key, bytes) {
      const f = failGate(); if (f) return f;
      const e = streams[key];
      if (e && e.closed) { c.streamClosedDenied += 1; return { status: 'denied', reason: 'stream-closed' }; }
      const entry = e || alloc(key);
      if (!entry) return { status: 'denied', reason: 'stream-table-limit' };
      if (entry.sent + bytes > entry.limit) {
        entry.pending = true;
        c.blockedAttempts += 1;
        return { status: 'denied', reason: 'stream-flow-control-blocked' };
      }
      entry.sent += bytes;
      c.sendsAccepted += 1;
      return { status: 'accepted' };
    },
    admitBlockedSignal(key) {
      const f = failGate(); if (f) return f;
      const e = streams[key];
      if (!e) { c.blockedSignalDenied += 1; return { status: 'denied', reason: 'unknown-stream' }; }
      if (e.closed) { c.streamClosedDenied += 1; return { status: 'denied', reason: 'stream-closed' }; }
      if (!e.pending) { c.blockedSignalDenied += 1; return { status: 'denied', reason: 'not-blocked' }; }
      if (e.signaled === e.limit) {
        c.blockedSignalDenied += 1;
        return { status: 'denied', reason: 'blocked-already-signaled' };
      }
      e.signaled = e.limit;
      e.pending = false;
      c.blockedSignals += 1;
      return { status: 'accepted' };
    },
    closeStream(key) {
      const f = failGate(); if (f) return f;
      const e = streams[key];
      if (!e) { c.closeDenied += 1; return { status: 'denied', reason: 'unknown-stream' }; }
      if (e.closed) { c.closeDuplicates += 1; return { status: 'accepted', duplicate: true }; }
      e.closed = true;
      e.pending = false;
      c.streamsClosed += 1;
      return { status: 'accepted' };
    },
    forget(key) {
      const f = failGate(); if (f) return f;
      const e = streams[key];
      if (!e) { c.forgetDenied += 1; return { status: 'denied', reason: 'unknown-stream' }; }
      if (!e.closed) { c.forgetDenied += 1; return { status: 'denied', reason: 'stream-not-closed' }; }
      delete streams[key];
      c.forgetAccepted += 1;
      return { status: 'accepted' };
    },
    reset() { clear(); return { status: 'accepted' }; },
    snapshot() {
      const entries = Object.values(streams);
      return {
        status: failed ? 'failed' : 'active',
        failureReason: failed,
        streams: entries.length,
        closedStreams: entries.filter((e) => e.closed).length,
        blockedPendingStreams: entries.filter((e) => e.pending).length,
        maxStreams,
        initialLimitPerStream: initial,
        hardCeilingPerStream: ceiling,
        counters: { ...c, violations: { ...c.violations } },
      };
    },
    assertInvariant() {
      for (const e of Object.values(streams)) {
        assert.ok(e.sent <= e.limit, 'sent must never exceed limit');
        assert.ok(e.limit <= ceiling, 'limit must never exceed ceiling');
      }
    },
  };
}

test('randomized differential model (seeded)', () => {
  let state = 0x5eed55;
  const rand = () => {
    state = (state * 1103515245 + 12345) & 0x7fffffff;
    return state / 0x80000000;
  };
  const keys = ['a', 'b', 'c', 'd', 'e'];
  const opts = { initial: 10, ceiling: 60, maxStreams: 3 };
  for (let trial = 0; trial < 200; trial += 1) {
    const g = enabled({
      initialLimitPerStream: opts.initial,
      hardCeilingPerStream: opts.ceiling,
      maxStreams: opts.maxStreams,
    });
    const m = makeModel(opts);
    for (let step = 0; step < 200; step += 1) {
      const key = keys[Math.floor(rand() * keys.length)];
      const op = Math.floor(rand() * 20);
      let got;
      let want;
      if (op < 6) {
        const limit = Math.floor(rand() * 80); // regressions + over-ceiling included
        got = g.observeLimit(key, limit);
        want = m.observeLimit(key, limit);
      } else if (op < 13) {
        const bytes = 1 + Math.floor(rand() * 25);
        got = g.trySend(key, bytes);
        want = m.trySend(key, bytes);
      } else if (op < 16) {
        got = g.admitBlockedSignal(key);
        want = m.admitBlockedSignal(key);
      } else if (op < 18) {
        got = g.closeStream(key);
        want = m.closeStream(key);
      } else if (op < 19) {
        got = g.forget(key);
        want = m.forget(key);
      } else {
        got = g.reset();
        want = m.reset();
      }
      assert.deepEqual(got, want, `trial ${trial} step ${step} op ${op} key ${key}`);
      assert.deepEqual(g.snapshot(), m.snapshot(), `snapshot trial ${trial} step ${step}`);
      m.assertInvariant();
    }
  }
});
