
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochEarlyDataGuard } from '../src/epoch-early-data-guard.js';

function enabled(opts = {}) {
  return new EpochEarlyDataGuard({ enabled: true, ...opts });
}

test('disabled by default: no state, reset throws, snapshot bare', () => {
  const g = new EpochEarlyDataGuard();
  assert.deepEqual(g.beginEarly(0), { status: 'disabled' });
  assert.deepEqual(g.trySendEarly(0, 10, true), { status: 'disabled' });
  assert.deepEqual(g.acceptEarly(0), { status: 'disabled' });
  assert.deepEqual(g.rejectEarly(0), { status: 'disabled' });
  assert.deepEqual(g.confirmHandshake(0), { status: 'disabled' });
  assert.deepEqual(g.poll(0), { status: 'disabled' });
  assert.deepEqual(g.snapshot(), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
});

test('option and input validation throws unmutated', () => {
  assert.throws(() => new EpochEarlyDataGuard(null), TypeError);
  assert.throws(() => new EpochEarlyDataGuard([]), TypeError);
  assert.throws(() => new EpochEarlyDataGuard({ nope: 1 }), /unknown option/);
  assert.throws(() => new EpochEarlyDataGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochEarlyDataGuard({ earlyWindowMs: 0 }), RangeError);
  assert.throws(() => new EpochEarlyDataGuard({ earlyWindowMs: 3600001 }), RangeError);
  assert.throws(() => new EpochEarlyDataGuard({ maxEarlyBytes: -1 }), RangeError);
  assert.throws(() => new EpochEarlyDataGuard({ maxEarlyMessages: 1.5 }), RangeError);
  const g = enabled();
  g.beginEarly(100);
  const before = g.snapshot();
  for (const bad of [
    () => g.beginEarly(-1),
    () => g.beginEarly(1.5),
    () => g.trySendEarly(100, 0, true),
    () => g.trySendEarly(100, -5, true),
    () => g.trySendEarly(100, 10, 'yes'),
    () => g.trySendEarly(100, 16777217, true),
    () => g.acceptEarly('now'),
    () => g.poll(Number.MAX_SAFE_INTEGER),
  ]) {
    assert.throws(bad);
    assert.deepEqual(g.snapshot(), before);
  }
});

test('happy path: begin, replay-safe sends, accept, confirm', () => {
  const g = enabled({ maxEarlyBytes: 100, maxEarlyMessages: 3 });
  assert.equal(g.trySendEarly(0, 10, true).reason, 'not-begun');
  assert.equal(g.acceptEarly(0).reason, 'not-begun');
  assert.deepEqual(g.beginEarly(10), { status: 'accepted', state: 'early' });
  assert.equal(g.beginEarly(11).reason, 'already-begun');
  assert.equal(g.trySendEarly(12, 40, true).status, 'accepted');
  assert.equal(g.trySendEarly(13, 40, false).reason, 'not-replay-safe');
  assert.deepEqual(g.acceptEarly(14), { status: 'accepted', state: 'accepted' });
  assert.equal(g.acceptEarly(15).duplicate, true);
  assert.equal(g.rejectEarly(16).reason, 'already-accepted');
  // Accepted stands past the window deadline; sends still admitted.
  assert.equal(g.poll(100000).state, 'accepted');
  assert.equal(g.trySendEarly(100001, 60, true).status, 'accepted');
  assert.deepEqual(g.confirmHandshake(100002),
    { status: 'accepted', state: 'established' });
  assert.equal(g.confirmHandshake(100003).duplicate, true);
  assert.equal(g.trySendEarly(100004, 1, true).reason, 'handshake-confirmed');
  assert.equal(g.beginEarly(100005).reason, 'handshake-confirmed');
  const s = g.snapshot();
  assert.equal(s.bytesAdmitted, 100);
  assert.equal(s.messagesAdmitted, 2);
  assert.equal(s.counters.expirations, 0);
});

test('byte and message limits deny unmutated, never partial', () => {
  const g = enabled({ maxEarlyBytes: 100, maxEarlyMessages: 2 });
  g.beginEarly(0);
  assert.equal(g.trySendEarly(1, 101, true).reason, 'early-byte-limit');
  assert.equal(g.snapshot().bytesAdmitted, 0);
  g.trySendEarly(2, 60, true);
  assert.equal(g.trySendEarly(3, 41, true).reason, 'early-byte-limit');
  g.trySendEarly(4, 40, true);
  assert.equal(g.trySendEarly(5, 1, true).reason, 'early-message-limit');
  const s = g.snapshot();
  assert.equal(s.bytesAdmitted, 100);
  assert.equal(s.messagesAdmitted, 2);
  assert.equal(s.counters.sendsDenied, 3);
  // Zero budgets admit nothing but still begin/decide/confirm.
  const z = enabled({ maxEarlyBytes: 0, maxEarlyMessages: 0 });
  z.beginEarly(0);
  assert.equal(z.trySendEarly(1, 1, true).reason, 'early-message-limit');
  assert.equal(z.rejectEarly(2).status, 'accepted');
});

test('rejection: first decision wins, counts kept for retransmit', () => {
  const g = enabled();
  g.beginEarly(0);
  g.trySendEarly(1, 500, true);
  g.trySendEarly(2, 250, true);
  assert.deepEqual(g.rejectEarly(3), { status: 'accepted', state: 'rejected' });
  assert.equal(g.rejectEarly(4).duplicate, true);
  assert.equal(g.acceptEarly(5).reason, 'already-rejected');
  assert.equal(g.trySendEarly(6, 1, true).reason, 'early-rejected');
  assert.equal(g.beginEarly(7).reason, 'early-rejected');
  const s = g.snapshot();
  assert.equal(s.bytesAdmitted, 750);
  assert.equal(s.messagesAdmitted, 2);
  assert.equal(g.confirmHandshake(8).state, 'established');
});

test('window expiry is lazy, exact, counted once; confirm still works', () => {
  const g = enabled({ earlyWindowMs: 1000 });
  g.beginEarly(500);
  assert.equal(g.poll(1499).state, 'early');
  assert.equal(g.trySendEarly(1500, 1, true).reason, 'early-window-expired');
  assert.equal(g.poll(1501).state, 'expired');
  assert.equal(g.acceptEarly(1502).reason, 'early-window-expired');
  assert.equal(g.rejectEarly(1503).reason, 'early-window-expired');
  assert.equal(g.beginEarly(1504).reason, 'early-window-expired');
  assert.equal(g.snapshot().counters.expirations, 1);
  assert.equal(g.confirmHandshake(1505).state, 'established');
  assert.equal(g.snapshot().counters.expirations, 1);
});

test('clock regression latches failed until reset; invalid still throws', () => {
  const g = enabled();
  g.beginEarly(100);
  g.trySendEarly(100, 10, true);
  assert.deepEqual(g.poll(99), { status: 'failed', reason: 'clock-regressed' });
  assert.deepEqual(g.trySendEarly(1000, 1, true),
    { status: 'failed', reason: 'clock-regressed' });
  assert.throws(() => g.trySendEarly(1000, 0, true), RangeError);
  const s = g.snapshot();
  assert.equal(s.status, 'failed');
  assert.equal(s.failureReason, 'clock-regressed');
  assert.equal(s.counters.violations.clockRegressed, 1);
  assert.equal(s.counters.rejectedAfterFailure, 1);
  assert.deepEqual(g.reset(), { status: 'accepted' });
  assert.equal(g.snapshot().state, 'idle');
  assert.equal(g.beginEarly(0).status, 'accepted');
});

test('snapshot is counts/flags only', () => {
  const g = enabled();
  g.beginEarly(12345);
  g.trySendEarly(12346, 10, true);
  const s = g.snapshot();
  assert.deepEqual(Object.keys(s).sort(), [
    'bytesAdmitted', 'counters', 'earlyWindowMs', 'failureReason',
    'maxEarlyBytes', 'maxEarlyMessages', 'messagesAdmitted', 'state',
    'status',
  ]);
  assert.equal(JSON.stringify(s).includes('12345'), false);
});

// Independent reference model, written from the documented
// semantics only, driven by a seeded PRNG against the guard.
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

test('randomized differential model (seeded, 4000 ops)', () => {
  const rand = mulberry32(0x5eed57);
  const opts = { earlyWindowMs: 500, maxEarlyBytes: 300, maxEarlyMessages: 5 };
  const g = enabled(opts);
  // Model state.
  let state = 'idle';
  let deadline = null;
  let lastNow = null;
  let failed = false;
  let bytes = 0;
  let messages = 0;
  let expirations = 0;
  let now = 0;
  const reasonFor = () => ({
    idle: 'not-begun', rejected: 'early-rejected',
    expired: 'early-window-expired', established: 'handshake-confirmed',
  }[state] || 'already-begun');

  for (let i = 0; i < 4000; i += 1) {
    // Mostly advance, sometimes regress to exercise the latch.
    now += Math.floor(rand() * 200);
    const at = rand() < 0.02 ? Math.max(0, now - 1000) : now;
    const op = Math.floor(rand() * 7);
    const sendBytes = 1 + Math.floor(rand() * 200);
    const replaySafe = rand() < 0.8;
    let expected;
    let actual;
    // Model advance.
    let stop = null;
    if (failed) {
      stop = { status: 'failed', reason: 'clock-regressed' };
    } else if (lastNow !== null && at < lastNow) {
      failed = true;
      stop = { status: 'failed', reason: 'clock-regressed' };
    } else {
      lastNow = at;
      if (state === 'early' && at >= deadline) {
        state = 'expired';
        expirations += 1;
      }
    }
    if (op === 6) { // reset (also clears failure)
      actual = g.reset();
      expected = { status: 'accepted' };
      state = 'idle'; deadline = null; lastNow = null;
      failed = false; bytes = 0; messages = 0; expirations = 0;
    } else if (stop) {
      actual = [() => g.beginEarly(at), () => g.trySendEarly(at, sendBytes, replaySafe),
        () => g.acceptEarly(at), () => g.rejectEarly(at),
        () => g.confirmHandshake(at), () => g.poll(at)][op]();
      expected = stop;
    } else if (op === 0) {
      actual = g.beginEarly(at);
      if (state === 'idle') {
        state = 'early'; deadline = at + opts.earlyWindowMs;
        expected = { status: 'accepted', state };
      } else {
        expected = { status: 'denied', reason: reasonFor(), state };
      }
    } else if (op === 1) {
      actual = g.trySendEarly(at, sendBytes, replaySafe);
      if (state !== 'early' && state !== 'accepted') {
        expected = { status: 'denied', reason: reasonFor(), state };
      } else if (!replaySafe) {
        expected = { status: 'denied', reason: 'not-replay-safe', state };
      } else if (messages >= opts.maxEarlyMessages) {
        expected = { status: 'denied', reason: 'early-message-limit', state };
      } else if (sendBytes > opts.maxEarlyBytes - bytes) {
        expected = { status: 'denied', reason: 'early-byte-limit', state };
      } else {
        bytes += sendBytes; messages += 1;
        expected = { status: 'accepted', state };
      }
    } else if (op === 2 || op === 3) {
      const target = op === 2 ? 'accepted' : 'rejected';
      actual = op === 2 ? g.acceptEarly(at) : g.rejectEarly(at);
      if (state === 'early') {
        state = target;
        expected = { status: 'accepted', state };
      } else if (state === target) {
        expected = { status: 'accepted', duplicate: true, state };
      } else {
        const reason = state === 'accepted' ? 'already-accepted'
          : state === 'rejected' ? 'already-rejected' : reasonFor();
        expected = { status: 'denied', reason, state };
      }
    } else if (op === 4) {
      actual = g.confirmHandshake(at);
      if (state === 'established') {
        expected = { status: 'accepted', duplicate: true, state };
      } else {
        state = 'established';
        expected = { status: 'accepted', state };
      }
    } else {
      actual = g.poll(at);
      expected = { status: 'accepted', state };
    }
    assert.deepEqual(actual, expected, `op ${i} kind ${op} at ${at}`);
    const s = g.snapshot();
    assert.equal(s.state, state, `state after op ${i}`);
    assert.equal(s.bytesAdmitted, bytes, `bytes after op ${i}`);
    assert.equal(s.messagesAdmitted, messages, `messages after op ${i}`);
    assert.equal(s.counters.expirations, expirations, `expirations op ${i}`);
    assert.equal(s.status, failed ? 'failed' : 'active', `status op ${i}`);
  }
});
