
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochStreamFinalSizeGuard } from '../src/epoch-stream-final-size-guard.js';

function enabled(options = {}) {
  return new EpochStreamFinalSizeGuard({ enabled: true, ...options });
}

test('disabled by default: no state, reset throws, snapshot bare', () => {
  const g = new EpochStreamFinalSizeGuard();
  assert.deepEqual(g.observeData('a', 10), { status: 'disabled' });
  assert.deepEqual(g.observeFin('a', 10), { status: 'disabled' });
  assert.deepEqual(g.observeReset('a', 10), { status: 'disabled' });
  assert.deepEqual(g.forget('a'), { status: 'disabled' });
  assert.deepEqual(g.snapshot(), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
});

test('invalid options and input throw unmutated', () => {
  assert.throws(() => new EpochStreamFinalSizeGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochStreamFinalSizeGuard({ maxStreams: 0 }), RangeError);
  assert.throws(() => new EpochStreamFinalSizeGuard({ maxStreams: 2 ** 21 }), RangeError);
  assert.throws(() => new EpochStreamFinalSizeGuard({ bogus: 1 }), TypeError);
  assert.throws(() => new EpochStreamFinalSizeGuard(null), TypeError);
  const g = enabled();
  g.observeData('a', 5);
  const before = g.snapshot();
  for (const bad of ['', 'x'.repeat(129), 7, null]) {
    assert.throws(() => g.observeData(bad, 1), TypeError);
  }
  for (const bad of [-1, 1.5, NaN, Infinity, '3', 2 ** 53]) {
    assert.throws(() => g.observeData('a', bad), TypeError);
    assert.throws(() => g.observeFin('a', bad), TypeError);
    assert.throws(() => g.observeReset('a', bad), TypeError);
  }
  assert.deepEqual(g.snapshot(), before);
});

test('fin fixes final size; gap fill to exactly final size completes', () => {
  const g = enabled();
  assert.deepEqual(g.observeData('a', 40), { status: 'accepted' });
  assert.deepEqual(g.observeFin('a', 100), { status: 'accepted' });
  let snap = g.snapshot();
  assert.equal(snap.finStreams, 1);
  assert.equal(snap.completeStreams, 0);
  // Reordered/repeated chunks at or below max are fine.
  assert.deepEqual(g.observeData('a', 40), { status: 'accepted' });
  assert.deepEqual(g.observeData('a', 100), { status: 'accepted' });
  snap = g.snapshot();
  assert.equal(snap.completeStreams, 1);
  assert.equal(snap.counters.dataAccepted, 3);
  assert.equal(snap.counters.finAccepted, 1);
});

test('zero-length stream completes on fin(0); data past it latches', () => {
  const g = enabled();
  g.observeFin('z', 0);
  assert.equal(g.snapshot().completeStreams, 1);
  assert.deepEqual(g.observeData('z', 1),
    { status: 'failed', reason: 'data-beyond-final-size' });
  assert.equal(g.snapshot().counters.violations.dataBeyondFinalSize, 1);
});

test('data beyond final size latches failed; only reset clears', () => {
  const g = enabled();
  g.observeFin('a', 10);
  assert.deepEqual(g.observeData('a', 11),
    { status: 'failed', reason: 'data-beyond-final-size' });
  // Later good frames never clear the latch.
  assert.deepEqual(g.observeData('b', 1),
    { status: 'failed', reason: 'data-beyond-final-size' });
  assert.deepEqual(g.forget('a'),
    { status: 'failed', reason: 'data-beyond-final-size' });
  const snap = g.snapshot();
  assert.equal(snap.status, 'failed');
  assert.equal(snap.counters.rejectedAfterFailure, 2);
  assert.equal(snap.counters.dataAccepted, 0);
  // Invalid input still throws while failed, mutating nothing.
  assert.throws(() => g.observeData('a', -1), TypeError);
  assert.equal(g.snapshot().counters.rejectedAfterFailure, 2);
  g.reset();
  assert.equal(g.snapshot().status, 'active');
  assert.equal(g.snapshot().streams, 0);
  assert.deepEqual(g.observeData('a', 11), { status: 'accepted' });
});

test('final size can never change, via fin or reset', () => {
  const g = enabled();
  g.observeFin('a', 10);
  assert.deepEqual(g.observeFin('a', 10), { status: 'accepted', duplicate: true });
  assert.deepEqual(g.observeReset('a', 11),
    { status: 'failed', reason: 'final-size-changed' });
  assert.equal(g.snapshot().counters.finDuplicates, 1);
  assert.equal(g.snapshot().counters.violations.finalSizeChanged, 1);

  const h = enabled();
  h.observeReset('a', 10);
  assert.deepEqual(h.observeReset('a', 10), { status: 'accepted', duplicate: true });
  assert.deepEqual(h.observeFin('a', 9),
    { status: 'failed', reason: 'final-size-changed' });
  assert.equal(h.snapshot().counters.resetDuplicates, 1);
});

test('final size below data already received latches', () => {
  const g = enabled();
  g.observeData('a', 50);
  assert.deepEqual(g.observeFin('a', 49),
    { status: 'failed', reason: 'final-size-below-data' });
  const h = enabled();
  h.observeData('a', 50);
  assert.deepEqual(h.observeReset('a', 50), { status: 'accepted' });
});

test('opposite terminal, same size: denied unmutated, no latch', () => {
  const g = enabled();
  g.observeReset('a', 10);
  assert.deepEqual(g.observeFin('a', 10),
    { status: 'denied', reason: 'terminal-conflict' });
  assert.equal(g.snapshot().status, 'active');
  assert.equal(g.snapshot().counters.terminalConflictDenied, 1);
  assert.equal(g.snapshot().resetStreams, 1);
});

test('data after reset is dropped, not latched (in-flight reorder)', () => {
  const g = enabled();
  g.observeData('a', 5);
  g.observeReset('a', 20);
  assert.deepEqual(g.observeData('a', 20),
    { status: 'denied', reason: 'stream-reset' });
  const snap = g.snapshot();
  assert.equal(snap.status, 'active');
  assert.equal(snap.counters.dataAfterResetDenied, 1);
  assert.equal(snap.counters.dataAccepted, 1);
});

test('bounded table: new stream past maxStreams denied, no eviction', () => {
  const g = enabled({ maxStreams: 2 });
  g.observeFin('a', 0);
  g.observeData('b', 1);
  assert.deepEqual(g.observeData('c', 1),
    { status: 'denied', reason: 'stream-table-limit' });
  assert.deepEqual(g.observeReset('c', 0),
    { status: 'denied', reason: 'stream-table-limit' });
  // Existing streams still work while the table is full.
  assert.deepEqual(g.observeData('b', 2), { status: 'accepted' });
  assert.equal(g.snapshot().counters.tableLimitDenied, 2);
  // Forgetting a terminal stream frees a slot.
  assert.deepEqual(g.forget('a'), { status: 'accepted' });
  assert.deepEqual(g.observeData('c', 1), { status: 'accepted' });
});

test('forget only for terminal streams', () => {
  const g = enabled();
  assert.deepEqual(g.forget('nope'), { status: 'denied', reason: 'unknown-stream' });
  g.observeData('open', 5);
  assert.deepEqual(g.forget('open'),
    { status: 'denied', reason: 'stream-not-terminal' });
  g.observeFin('open', 10); // fin but incomplete (maxEnd 5 < 10)
  assert.deepEqual(g.forget('open'),
    { status: 'denied', reason: 'stream-not-terminal' });
  g.observeData('open', 10);
  assert.deepEqual(g.forget('open'), { status: 'accepted' });
  g.observeReset('r', 3);
  assert.deepEqual(g.forget('r'), { status: 'accepted' });
  const snap = g.snapshot();
  assert.equal(snap.streams, 0);
  assert.equal(snap.counters.forgetAccepted, 2);
  assert.equal(snap.counters.forgetDenied, 3);
});

test('snapshot carries counts only, never stream keys', () => {
  const g = enabled();
  g.observeData('secret-stream-key', 5);
  g.observeFin('other-key', 0);
  const snap = g.snapshot();
  assert.equal(JSON.stringify(snap).includes('secret'), false);
  assert.equal(JSON.stringify(snap).includes('other-key'), false);
  assert.equal(snap.openStreams, 1);
  assert.equal(snap.completeStreams, 1);
});

// Deterministic randomized model: an independent Map-based
// re-derivation of the documented semantics, compared exactly
// (result + full snapshot) at every step.
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test('randomized model, seed 0x5eed53: 200 trials x 200 steps', () => {
  const rand = mulberry32(0x5eed53);
  const pick = (n) => Math.floor(rand() * n);
  for (let trial = 0; trial < 200; trial++) {
    const maxStreams = 1 + pick(4);
    const g = enabled({ maxStreams });
    // Model state.
    let streams = new Map();
    let failed = null;
    let c;
    const freshCounters = () => ({
      dataAccepted: 0, finAccepted: 0, finDuplicates: 0,
      resetAccepted: 0, resetDuplicates: 0, dataAfterResetDenied: 0,
      terminalConflictDenied: 0, tableLimitDenied: 0,
      forgetAccepted: 0, forgetDenied: 0, rejectedAfterFailure: 0,
      violations: { dataBeyondFinalSize: 0, finalSizeChanged: 0, finalSizeBelowData: 0 },
    });
    c = freshCounters();
    const modelSnapshot = () => {
      let open = 0; let fin = 0; let reset = 0; let complete = 0;
      for (const e of streams.values()) {
        if (e.terminal === null) open += 1;
        else if (e.terminal === 'reset') reset += 1;
        else { fin += 1; if (e.maxEnd === e.finalSize) complete += 1; }
      }
      return {
        status: failed === null ? 'active' : 'failed',
        failureReason: failed,
        streams: streams.size, openStreams: open, finStreams: fin,
        resetStreams: reset, completeStreams: complete,
        maxStreams,
        counters: { ...c, violations: { ...c.violations } },
      };
    };
    const entry = (key) => {
      let e = streams.get(key);
      if (!e) {
        if (streams.size >= maxStreams) { c.tableLimitDenied += 1; return null; }
        e = { maxEnd: 0, finalSize: null, terminal: null };
        streams.set(key, e);
      }
      return e;
    };
    const latch = (reason, field) => {
      failed = reason; c.violations[field] += 1;
      return { status: 'failed', reason };
    };
    for (let step = 0; step < 200; step++) {
      const key = `s${pick(6)}`;
      const value = pick(31); // offsets/final sizes 0..30, collisions frequent
      const op = pick(10);
      let got; let want;
      if (op <= 3) {
        got = g.observeData(key, value);
        if (failed) { c.rejectedAfterFailure += 1; want = { status: 'failed', reason: failed }; }
        else {
          const e = entry(key);
          if (!e) want = { status: 'denied', reason: 'stream-table-limit' };
          else if (e.terminal === 'reset') {
            c.dataAfterResetDenied += 1; want = { status: 'denied', reason: 'stream-reset' };
          } else if (e.finalSize !== null && value > e.finalSize) {
            want = latch('data-beyond-final-size', 'dataBeyondFinalSize');
          } else {
            e.maxEnd = Math.max(e.maxEnd, value);
            c.dataAccepted += 1; want = { status: 'accepted' };
          }
        }
      } else if (op <= 6) {
        const kind = op <= 5 ? 'fin' : 'reset';
        got = kind === 'fin' ? g.observeFin(key, value) : g.observeReset(key, value);
        if (failed) { c.rejectedAfterFailure += 1; want = { status: 'failed', reason: failed }; }
        else {
          const e = entry(key);
          if (!e) want = { status: 'denied', reason: 'stream-table-limit' };
          else if (e.finalSize !== null) {
            if (value !== e.finalSize) want = latch('final-size-changed', 'finalSizeChanged');
            else if (e.terminal === kind) {
              c[kind === 'fin' ? 'finDuplicates' : 'resetDuplicates'] += 1;
              want = { status: 'accepted', duplicate: true };
            } else {
              c.terminalConflictDenied += 1;
              want = { status: 'denied', reason: 'terminal-conflict' };
            }
          } else if (value < e.maxEnd) {
            want = latch('final-size-below-data', 'finalSizeBelowData');
          } else {
            e.finalSize = value; e.terminal = kind;
            c[kind === 'fin' ? 'finAccepted' : 'resetAccepted'] += 1;
            want = { status: 'accepted' };
          }
        }
      } else if (op <= 8) {
        got = g.forget(key);
        if (failed) { c.rejectedAfterFailure += 1; want = { status: 'failed', reason: failed }; }
        else {
          const e = streams.get(key);
          if (!e) { c.forgetDenied += 1; want = { status: 'denied', reason: 'unknown-stream' }; }
          else if (!(e.terminal === 'reset'
            || (e.terminal === 'fin' && e.maxEnd === e.finalSize))) {
            c.forgetDenied += 1; want = { status: 'denied', reason: 'stream-not-terminal' };
          } else {
            streams.delete(key); c.forgetAccepted += 1; want = { status: 'accepted' };
          }
        }
      } else {
        got = g.reset();
        streams = new Map(); failed = null; c = freshCounters();
        want = { status: 'accepted' };
      }
      assert.deepEqual(got, want, `trial ${trial} step ${step} op ${op}`);
      assert.deepEqual(g.snapshot(), modelSnapshot(),
        `snapshot trial ${trial} step ${step} op ${op}`);
      assert.ok(g.snapshot().streams <= maxStreams);
    }
  }
});
