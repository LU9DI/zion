
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochAckFrequencyGuard } from '../src/epoch-ack-frequency-guard.js';

const req = (sequence, ackElicitingThreshold = 4, maxAckDelayMs = 50,
  reorderingThreshold = 2) => ({
  sequence, ackElicitingThreshold, maxAckDelayMs, reorderingThreshold,
});
const INITIAL = {
  status: 'active',
  ackElicitingThreshold: 2,
  maxAckDelayMs: 25,
  reorderingThreshold: 3,
};

test('disabled by default: no state, reset throws, wire unchanged', () => {
  const g = new EpochAckFrequencyGuard();
  assert.deepEqual(g.tryApply(req(0), 0), { status: 'disabled' });
  assert.deepEqual(g.tryApply(null, 'junk'), { status: 'disabled' });
  assert.deepEqual(g.current(), { status: 'disabled' });
  assert.deepEqual(g.snapshot(), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
});

test('constructor validation: unknown/inverted/out-of-bounds options throw', () => {
  assert.throws(() => new EpochAckFrequencyGuard(null), TypeError);
  assert.throws(() => new EpochAckFrequencyGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochAckFrequencyGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochAckFrequencyGuard(
    { thresholdFloor: 10, thresholdCeiling: 9 }), RangeError);
  assert.throws(() => new EpochAckFrequencyGuard(
    { thresholdFloor: 0 }), RangeError);
  assert.throws(() => new EpochAckFrequencyGuard(
    { ackDelayFloorMs: 300, ackDelayCeilingMs: 250 }), RangeError);
  assert.throws(() => new EpochAckFrequencyGuard(
    { initialMaxAckDelayMs: 251 }), RangeError);
  assert.throws(() => new EpochAckFrequencyGuard(
    { initialAckElicitingThreshold: 65 }), RangeError);
  assert.throws(() => new EpochAckFrequencyGuard(
    { maxAcceptedUpdates: 0 }), RangeError);
  assert.throws(() => new EpochAckFrequencyGuard(
    { initialSequence: -2 }), RangeError);
  assert.throws(() => new EpochAckFrequencyGuard(
    { minUpdateIntervalMs: 1.5 }), RangeError);
});

test('accepts an in-range request atomically and exposes current()', () => {
  const g = new EpochAckFrequencyGuard({ enabled: true });
  assert.deepEqual(g.current(), INITIAL);
  assert.deepEqual(g.tryApply(req(0), 1000),
    { status: 'accepted', changed: true });
  assert.deepEqual(g.current(), {
    status: 'active',
    ackElicitingThreshold: 4,
    maxAckDelayMs: 50,
    reorderingThreshold: 2,
  });
});

test('inclusive bounds: floors and ceilings are accepted', () => {
  const g = new EpochAckFrequencyGuard(
    { enabled: true, minUpdateIntervalMs: 0 });
  assert.deepEqual(g.tryApply(req(0, 1, 1, 0), 0),
    { status: 'accepted', changed: true });
  assert.deepEqual(g.tryApply(req(1, 64, 250, 32), 0),
    { status: 'accepted', changed: true });
});

test('every denial reason, in order, unmutated and sequence unconsumed', () => {
  const g = new EpochAckFrequencyGuard(
    { enabled: true, minUpdateIntervalMs: 1000, maxAcceptedUpdates: 1 });
  assert.deepEqual(g.tryApply(req(5), 10000),
    { status: 'accepted', changed: true });
  const before = g.current();
  // Replay / reorder beats every other defect.
  assert.deepEqual(g.tryApply(req(5, 9999, 9999, 9999), 20000),
    { status: 'denied', reason: 'sequence-not-monotonic' });
  assert.deepEqual(g.tryApply(req(4), 20000),
    { status: 'denied', reason: 'sequence-not-monotonic' });
  // Range denials in field order; budget/too-soon would also apply.
  assert.deepEqual(g.tryApply(req(6, 65, 9999, 9999), 10001),
    { status: 'denied', reason: 'ack-eliciting-threshold-out-of-range' });
  assert.deepEqual(g.tryApply(req(6, 0), 10001),
    { status: 'denied', reason: 'ack-eliciting-threshold-out-of-range' });
  assert.deepEqual(g.tryApply(req(6, 4, 0), 10001),
    { status: 'denied', reason: 'ack-delay-out-of-range' });
  assert.deepEqual(g.tryApply(req(6, 4, 251), 10001),
    { status: 'denied', reason: 'ack-delay-out-of-range' });
  assert.deepEqual(g.tryApply(req(6, 4, 50, 33), 10001),
    { status: 'denied', reason: 'reordering-threshold-out-of-range' });
  // In range but budget (1) spent: budget beats too-soon.
  assert.deepEqual(g.tryApply(req(6, 8, 60, 1), 10001),
    { status: 'denied', reason: 'update-budget-exhausted' });
  assert.deepEqual(g.current(), before);
  const snap = g.snapshot();
  assert.equal(snap.counters.applied, 1);
  assert.equal(snap.counters.denied, 8);
  assert.deepEqual(snap.counters.deniedByReason, {
    'sequence-not-monotonic': 2,
    'ack-eliciting-threshold-out-of-range': 2,
    'ack-delay-out-of-range': 2,
    'reordering-threshold-out-of-range': 1,
    'update-budget-exhausted': 1,
    'update-too-soon': 0,
  });
});

test('denied request does not consume its sequence', () => {
  const g = new EpochAckFrequencyGuard({ enabled: true });
  assert.deepEqual(g.tryApply(req(7, 9999), 0),
    { status: 'denied', reason: 'ack-eliciting-threshold-out-of-range' });
  assert.deepEqual(g.tryApply(req(7), 0),
    { status: 'accepted', changed: true });
});

test('anti-flap: too-soon and clock regression denied, exact interval ok', () => {
  const g = new EpochAckFrequencyGuard(
    { enabled: true, minUpdateIntervalMs: 1000 });
  assert.deepEqual(g.tryApply(req(0), 5000),
    { status: 'accepted', changed: true });
  assert.deepEqual(g.tryApply(req(1, 8), 5999),
    { status: 'denied', reason: 'update-too-soon' });
  assert.deepEqual(g.tryApply(req(1, 8), 4000),
    { status: 'denied', reason: 'update-too-soon' });
  assert.deepEqual(g.tryApply(req(1, 8), 6000),
    { status: 'accepted', changed: true });
});

test('no-op advances sequence but consumes neither budget nor interval', () => {
  const g = new EpochAckFrequencyGuard(
    { enabled: true, minUpdateIntervalMs: 100000, maxAcceptedUpdates: 1 });
  // Repeat of the initial parameters.
  assert.deepEqual(g.tryApply(req(0, 2, 25, 3), 0),
    { status: 'accepted', changed: false });
  assert.deepEqual(g.tryApply(req(0, 2, 25, 3), 0),
    { status: 'denied', reason: 'sequence-not-monotonic' });
  // Real change immediately after: interval and budget untouched.
  assert.deepEqual(g.tryApply(req(1), 1),
    { status: 'accepted', changed: true });
  // No-op still accepted after budget is spent.
  assert.deepEqual(g.tryApply(req(2), 2),
    { status: 'accepted', changed: false });
  const snap = g.snapshot();
  assert.equal(snap.counters.applied, 1);
  assert.equal(snap.counters.noops, 2);
});

test('initialSequence seeds replay protection for mid-stream joins', () => {
  const g = new EpochAckFrequencyGuard(
    { enabled: true, initialSequence: 41 });
  assert.deepEqual(g.tryApply(req(41), 0),
    { status: 'denied', reason: 'sequence-not-monotonic' });
  assert.deepEqual(g.tryApply(req(42), 0),
    { status: 'accepted', changed: true });
});

test('invalid request/nowMs throws unmutated', () => {
  const g = new EpochAckFrequencyGuard({ enabled: true });
  assert.deepEqual(g.tryApply(req(0), 0),
    { status: 'accepted', changed: true });
  const before = g.snapshot();
  assert.throws(() => g.tryApply(null, 0), TypeError);
  assert.throws(() => g.tryApply([0], 0), TypeError);
  assert.throws(() => g.tryApply({ ...req(1), extra: 1 }, 0), TypeError);
  const missing = req(1); delete missing.maxAckDelayMs;
  assert.throws(() => g.tryApply(missing, 0), TypeError);
  assert.throws(() => g.tryApply(req(1.5), 0), RangeError);
  assert.throws(() => g.tryApply(req(-1), 0), RangeError);
  assert.throws(() => g.tryApply(req(1, '4'), 0), RangeError);
  assert.throws(() => g.tryApply(req(1), -1), RangeError);
  assert.throws(() => g.tryApply(req(1), 0.5), RangeError);
  assert.deepEqual(g.snapshot(), before);
});

test('reset restores initials and clears counters; snapshot has no values', () => {
  const g = new EpochAckFrequencyGuard({ enabled: true });
  g.tryApply(req(3), 0);
  g.tryApply(req(3), 0);
  const snap = g.snapshot();
  assert.equal(snap.hasAcceptedUpdate, true);
  assert.equal(snap.hasChangedParameters, true);
  assert.ok(!('ackElicitingThreshold' in snap));
  assert.ok(!('sequence' in snap));
  assert.deepEqual(Object.keys(snap).sort(), [
    'ackDelayCeilingMs', 'ackDelayFloorMs', 'counters',
    'hasAcceptedUpdate', 'hasChangedParameters', 'maxAcceptedUpdates',
    'minUpdateIntervalMs', 'reorderingCeiling', 'reorderingFloor',
    'status', 'thresholdCeiling', 'thresholdFloor',
  ]);
  assert.deepEqual(g.reset(), { status: 'accepted' });
  assert.deepEqual(g.current(), INITIAL);
  assert.equal(g.snapshot().counters.applied, 0);
  assert.equal(g.snapshot().hasAcceptedUpdate, false);
  // Sequence space is fresh again after reset (new connection only).
  assert.deepEqual(g.tryApply(req(0), 0),
    { status: 'accepted', changed: true });
});

test('custom bounds are honoured (operator-raised floors)', () => {
  const g = new EpochAckFrequencyGuard({
    enabled: true,
    thresholdFloor: 2,
    ackDelayFloorMs: 5,
    initialAckElicitingThreshold: 2,
    initialMaxAckDelayMs: 25,
  });
  assert.deepEqual(g.tryApply(req(0, 1, 50, 2), 0),
    { status: 'denied', reason: 'ack-eliciting-threshold-out-of-range' });
  assert.deepEqual(g.tryApply(req(0, 4, 4, 2), 0),
    { status: 'denied', reason: 'ack-delay-out-of-range' });
  assert.deepEqual(g.tryApply(req(0, 2, 5, 2), 0),
    { status: 'accepted', changed: true });
});

// Deterministic randomized differential model: an independent plain
// reimplementation of the documented semantics, compared exactly
// (result, current parameters, counters) after every operation.
test('randomized seeded differential model (4000 ops)', () => {
  let state = 0x5eed59;
  const rand = () => { // mulberry32
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];

  const opts = {
    enabled: true,
    thresholdFloor: 1, thresholdCeiling: 8,
    ackDelayFloorMs: 1, ackDelayCeilingMs: 100,
    reorderingFloor: 0, reorderingCeiling: 4,
    minUpdateIntervalMs: 500, maxAcceptedUpdates: 25,
    initialAckElicitingThreshold: 2, initialMaxAckDelayMs: 25,
    initialReorderingThreshold: 3, initialSequence: 10,
  };
  const g = new EpochAckFrequencyGuard(opts);

  const model = {
    cur: { ackElicitingThreshold: 2, maxAckDelayMs: 25, reorderingThreshold: 3 },
    lastSeq: 10, lastChangeAt: null,
    applied: 0, noops: 0, denied: 0,
    byReason: {
      'sequence-not-monotonic': 0,
      'ack-eliciting-threshold-out-of-range': 0,
      'ack-delay-out-of-range': 0,
      'reordering-threshold-out-of-range': 0,
      'update-budget-exhausted': 0,
      'update-too-soon': 0,
    },
  };
  const modelApply = (r, nowMs) => {
    const deny = (reason) => {
      model.denied += 1; model.byReason[reason] += 1;
      return { status: 'denied', reason };
    };
    if (r.sequence <= model.lastSeq) return deny('sequence-not-monotonic');
    if (r.ackElicitingThreshold < 1 || r.ackElicitingThreshold > 8) {
      return deny('ack-eliciting-threshold-out-of-range');
    }
    if (r.maxAckDelayMs < 1 || r.maxAckDelayMs > 100) {
      return deny('ack-delay-out-of-range');
    }
    if (r.reorderingThreshold > 4) {
      return deny('reordering-threshold-out-of-range');
    }
    const changed = r.ackElicitingThreshold !== model.cur.ackElicitingThreshold
      || r.maxAckDelayMs !== model.cur.maxAckDelayMs
      || r.reorderingThreshold !== model.cur.reorderingThreshold;
    if (!changed) {
      model.lastSeq = r.sequence; model.noops += 1;
      return { status: 'accepted', changed: false };
    }
    if (model.applied >= 25) return deny('update-budget-exhausted');
    if (model.lastChangeAt !== null && nowMs - model.lastChangeAt < 500) {
      return deny('update-too-soon');
    }
    model.cur = {
      ackElicitingThreshold: r.ackElicitingThreshold,
      maxAckDelayMs: r.maxAckDelayMs,
      reorderingThreshold: r.reorderingThreshold,
    };
    model.lastSeq = r.sequence; model.lastChangeAt = nowMs;
    model.applied += 1;
    return { status: 'accepted', changed: true };
  };
  const modelReset = () => {
    model.cur = { ackElicitingThreshold: 2, maxAckDelayMs: 25, reorderingThreshold: 3 };
    model.lastSeq = 10; model.lastChangeAt = null;
    model.applied = 0; model.noops = 0; model.denied = 0;
    for (const k of Object.keys(model.byReason)) model.byReason[k] = 0;
    return { status: 'accepted' };
  };

  let nowMs = 0;
  for (let i = 0; i < 4000; i += 1) {
    if (rand() < 0.02) {
      assert.deepEqual(g.reset(), modelReset(), `reset at op ${i}`);
    } else {
      nowMs = Math.max(0, nowMs + pick([-2000, -1, 0, 1, 499, 500, 501, 5000]));
      const r = {
        sequence: pick([0, 9, 10, 11, model.lastSeq, model.lastSeq + 1,
          model.lastSeq + 2, Math.floor(rand() * 60)]),
        ackElicitingThreshold: pick([0, 1, 2, 4, 8, 9, 64,
          model.cur.ackElicitingThreshold]),
        maxAckDelayMs: pick([0, 1, 25, 50, 100, 101, 250,
          model.cur.maxAckDelayMs]),
        reorderingThreshold: pick([0, 1, 3, 4, 5, 32,
          model.cur.reorderingThreshold]),
      };
      assert.deepEqual(g.tryApply(r, nowMs), modelApply(r, nowMs),
        `op ${i}: ${JSON.stringify(r)} @ ${nowMs}`);
    }
    assert.deepEqual(g.current(), { status: 'active', ...model.cur },
      `current at op ${i}`);
    const snap = g.snapshot();
    assert.equal(snap.counters.applied, model.applied, `applied op ${i}`);
    assert.equal(snap.counters.noops, model.noops, `noops op ${i}`);
    assert.equal(snap.counters.denied, model.denied, `denied op ${i}`);
    assert.deepEqual(snap.counters.deniedByReason, model.byReason,
      `byReason op ${i}`);
    assert.equal(snap.hasChangedParameters, model.lastChangeAt !== null);
  }
});
