
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EpochTransportParameterGuard,
} from '../src/epoch-transport-parameter-guard.js';

const v = (id, value) => ({ id, kind: 'varint', value });
const b = (id, value) => ({ id, kind: 'bytes', value });
const f = (id, value = 0) => ({ id, kind: 'flag', value });

// Minimal legal server set: original DCID + initial SCID.
const serverSet = () => [b(0x00, 8), b(0x0f, 8)];
// Minimal legal client set: initial SCID only.
const clientSet = () => [b(0x0f, 8)];

test('disabled by default: no state, reset throws, snapshot zeroed', () => {
  const g = new EpochTransportParameterGuard();
  assert.deepEqual(g.admit({ entries: serverSet() }), { status: 'disabled' });
  assert.deepEqual(g.admit({ entries: [] }), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.admittedSets, 0);
  assert.equal(s.denied, 0);
  assert.equal(s.violations, 0);
  assert.equal(s.failed, false);
});

test('constructor validation', () => {
  assert.throws(() => new EpochTransportParameterGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochTransportParameterGuard({ peerRole: 'relay' }), TypeError);
  assert.throws(() => new EpochTransportParameterGuard({ maxParameters: 0 }), TypeError);
  assert.throws(() => new EpochTransportParameterGuard({ maxToleratedParameters: -1 }), TypeError);
  assert.throws(() => new EpochTransportParameterGuard({ maxViolations: 1.5 }), TypeError);
  assert.throws(() => new EpochTransportParameterGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochTransportParameterGuard(null), TypeError);
  assert.ok(new EpochTransportParameterGuard({
    enabled: true, peerRole: 'client', maxParameters: 1,
    maxToleratedParameters: 0, maxViolations: 1,
  }));
});

test('legal server and client sets admitted exactly once', () => {
  const gs = new EpochTransportParameterGuard({ enabled: true });
  assert.deepEqual(gs.admit({ entries: [...serverSet(), v(0x04, 1 << 20), v(0x0a, 3), v(0x0b, 25), v(0x0e, 4), f(0x0c)] }),
    { status: 'admitted', parameters: 7, tolerated: 0 });
  // Immutable per connection: second set denied, not a violation.
  assert.deepEqual(gs.admit({ entries: serverSet() }),
    { status: 'denied', reason: 'already-admitted', failed: false });
  assert.equal(gs.snapshot().violations, 0);
  gs.reset();
  assert.equal(gs.admit({ entries: serverSet() }).status, 'admitted');

  const gc = new EpochTransportParameterGuard({ enabled: true, peerRole: 'client' });
  assert.equal(gc.admit({ entries: clientSet() }).status, 'admitted');
});

test('missing required parameters denied', () => {
  const gs = new EpochTransportParameterGuard({ enabled: true });
  assert.equal(gs.admit({ entries: [b(0x0f, 8)] }).reason, 'missing-required-parameter');
  assert.equal(gs.admit({ entries: [b(0x00, 8)] }).reason, 'missing-required-parameter');
  assert.equal(gs.admit({ entries: [] }).reason, 'missing-required-parameter');
  const gc = new EpochTransportParameterGuard({ enabled: true, peerRole: 'client' });
  assert.equal(gc.admit({ entries: [v(0x04, 100)] }).reason, 'missing-required-parameter');
  assert.equal(gs.snapshot().violations, 3);
});

test('server-only parameters from a client denied', () => {
  const gc = new EpochTransportParameterGuard({ enabled: true, peerRole: 'client' });
  for (const entry of [b(0x00, 8), b(0x02, 16), b(0x0d, 42), b(0x10, 8)]) {
    assert.equal(gc.admit({ entries: [...clientSet(), entry] }).reason,
      'server-only-parameter');
  }
  // Same entries are legal from a server.
  const gs = new EpochTransportParameterGuard({ enabled: true });
  assert.equal(gs.admit({
    entries: [...serverSet(), b(0x02, 16), b(0x0d, 61), b(0x10, 0)],
  }).status, 'admitted');
});

test('per-parameter value bounds', () => {
  const cases = [
    [v(0x03, 1199), 'parameter-value-out-of-range'],
    [v(0x03, 65528), 'parameter-value-out-of-range'],
    [v(0x0a, 21), 'parameter-value-out-of-range'],
    [v(0x0b, 2 ** 14), 'parameter-value-out-of-range'],
    [v(0x0e, 1), 'parameter-value-out-of-range'],
    [b(0x02, 15), 'parameter-value-out-of-range'],
    [b(0x02, 17), 'parameter-value-out-of-range'],
    [b(0x0d, 41), 'parameter-value-out-of-range'],
    [b(0x0d, 62), 'parameter-value-out-of-range'],
    [b(0x0f, 21), 'parameter-value-out-of-range'],
  ];
  for (const [entry, reason] of cases) {
    const g = new EpochTransportParameterGuard({ enabled: true });
    const entries = entry.id === 0x0f ? [b(0x00, 8), entry] : [...serverSet(), entry];
    assert.equal(g.admit({ entries }).reason, reason, `id ${entry.id}`);
  }
  // Boundary values admitted.
  const g = new EpochTransportParameterGuard({ enabled: true });
  assert.equal(g.admit({
    entries: [...serverSet(), v(0x03, 1200), v(0x0a, 20), v(0x0b, 2 ** 14 - 1),
      v(0x0e, 2), v(0x08, 2 ** 53 - 1), v(0x01, 0), v(0x11, 0)],
  }).status, 'admitted');
});

test('kind mismatch and duplicate denied; first offender decides', () => {
  const g = new EpochTransportParameterGuard({ enabled: true });
  assert.equal(g.admit({ entries: [...serverSet(), b(0x04, 4)] }).reason,
    'parameter-kind-mismatch');
  assert.equal(g.admit({ entries: [...serverSet(), f(0x0c, 1)] }).reason,
    'parameter-value-out-of-range'); // flag with non-zero length
  assert.equal(g.admit({ entries: [...serverSet(), v(0x04, 1), v(0x04, 2)] }).reason,
    'duplicate-parameter');
  // Duplicate of an unknown id is still a duplicate.
  assert.equal(g.admit({ entries: [...serverSet(), v(0x99, 1), v(0x99, 1)] }).reason,
    'duplicate-parameter');
});

test('unknown and grease tolerated within budget, bounded beyond', () => {
  const g = new EpochTransportParameterGuard({ enabled: true, maxToleratedParameters: 2 });
  assert.deepEqual(g.admit({ entries: [...serverSet(), v(0x1b, 7), b(0x99, 3)] }),
    { status: 'admitted', parameters: 4, tolerated: 2 });
  assert.equal(g.snapshot().toleratedParameters, 2);

  const g2 = new EpochTransportParameterGuard({ enabled: true, maxToleratedParameters: 1 });
  assert.equal(g2.admit({ entries: [...serverSet(), v(0x1b, 7), v(0x3a, 7)] }).reason,
    'tolerated-budget-exceeded');
  const g3 = new EpochTransportParameterGuard({ enabled: true, maxToleratedParameters: 0 });
  assert.equal(g3.admit({ entries: [...serverSet(), v(0x1b, 7)] }).reason,
    'tolerated-budget-exceeded');
});

test('too many parameters denied before per-entry checks', () => {
  const g = new EpochTransportParameterGuard({ enabled: true, maxParameters: 3 });
  assert.equal(g.admit({ entries: [...serverSet(), v(0x04, 1), v(0x04, 1)] }).reason,
    'too-many-parameters');
});

test('violation budget latches failed until reset', () => {
  const g = new EpochTransportParameterGuard({ enabled: true, maxViolations: 2 });
  assert.equal(g.admit({ entries: [] }).failed, false);
  assert.deepEqual(g.admit({ entries: [] }),
    { status: 'denied', reason: 'missing-required-parameter', failed: true });
  assert.deepEqual(g.admit({ entries: serverSet() }),
    { status: 'denied', reason: 'guard-failed', failed: true });
  g.reset();
  assert.equal(g.admit({ entries: serverSet() }).status, 'admitted');
});

test('invalid input shape throws unmutated', () => {
  const g = new EpochTransportParameterGuard({ enabled: true });
  const before = g.snapshot();
  for (const bad of [
    null, {}, { entries: 'x' }, { entries: [], extra: 1 },
    { entries: [null] }, { entries: [{ id: 1, kind: 'varint' }] },
    { entries: [{ id: -1, kind: 'varint', value: 0 }] },
    { entries: [{ id: 1.5, kind: 'varint', value: 0 }] },
    { entries: [{ id: 1, kind: 'string', value: 0 }] },
    { entries: [{ id: 1, kind: 'varint', value: -1 }] },
    { entries: [{ id: 1, kind: 'varint', value: 2 ** 53 }] },
  ]) {
    assert.throws(() => g.admit(bad), TypeError);
  }
  assert.deepEqual(g.snapshot(), before);
});

test('snapshot counts/flags only, frozen', () => {
  const g = new EpochTransportParameterGuard({ enabled: true });
  g.admit({ entries: [...serverSet(), v(0x1b, 1)] });
  const s = g.snapshot();
  assert.deepEqual(Object.keys(s).sort(), [
    'admittedParameters', 'admittedSets', 'denied', 'enabled', 'failed',
    'maxParameters', 'maxToleratedParameters', 'maxViolations',
    'toleratedParameters', 'violations',
  ]);
  assert.ok(Object.isFrozen(s));
  for (const value of Object.values(s)) {
    assert.ok(typeof value === 'number' || typeof value === 'boolean');
  }
});

// Seeded randomized model: independent reimplementation of the
// documented semantics, compared step by step.
test('randomized model (seeded, 40000 steps)', () => {
  let seed = 0x61_2026;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];

  const SPECS = {
    0x00: ['bytes', true, 0, 20], 0x01: ['varint', false, 0, Infinity],
    0x02: ['bytes', true, 16, 16], 0x03: ['varint', false, 1200, 65527],
    0x04: ['varint', false, 0, Infinity], 0x05: ['varint', false, 0, Infinity],
    0x06: ['varint', false, 0, Infinity], 0x07: ['varint', false, 0, Infinity],
    0x08: ['varint', false, 0, 2 ** 60], 0x09: ['varint', false, 0, 2 ** 60],
    0x0a: ['varint', false, 0, 20], 0x0b: ['varint', false, 0, 16383],
    0x0c: ['flag', false, 0, 0], 0x0d: ['bytes', true, 42, 61],
    0x0e: ['varint', false, 2, Infinity], 0x0f: ['bytes', false, 0, 20],
    0x10: ['bytes', true, 0, 20], 0x11: ['varint', false, 0, Infinity],
  };
  const IDS = [...Object.keys(SPECS).map(Number), 0x1b, 0x3a, 0x99, 0x1234];
  const VALUES = [0, 1, 2, 8, 15, 16, 20, 21, 41, 42, 61, 62, 1199, 1200,
    16383, 16384, 65527, 65528, 1 << 20];

  for (const peerRole of ['server', 'client']) {
    const opts = {
      enabled: true, peerRole, maxParameters: 8,
      maxToleratedParameters: 2, maxViolations: 5,
    };
    const g = new EpochTransportParameterGuard(opts);
    const m = { sets: 0, params: 0, tolerated: 0, denied: 0, violations: 0, failed: false };
    const modelDeny = (reason, violation) => {
      m.denied += 1;
      if (violation) {
        m.violations += 1;
        if (m.violations >= opts.maxViolations) m.failed = true;
      }
      return { status: 'denied', reason, failed: m.failed };
    };
    const model = (entries) => {
      if (m.failed) return modelDeny('guard-failed', false);
      if (m.sets > 0) return modelDeny('already-admitted', false);
      if (entries.length > opts.maxParameters) return modelDeny('too-many-parameters', true);
      const seen = new Set();
      let tolerated = 0;
      for (const e of entries) {
        if (seen.has(e.id)) return modelDeny('duplicate-parameter', true);
        seen.add(e.id);
        const spec = SPECS[e.id];
        if (!spec) { tolerated += 1; continue; }
        if (spec[1] && peerRole !== 'server') return modelDeny('server-only-parameter', true);
        if (e.kind !== spec[0]) return modelDeny('parameter-kind-mismatch', true);
        if (e.value < spec[2] || e.value > spec[3]) return modelDeny('parameter-value-out-of-range', true);
      }
      if (tolerated > opts.maxToleratedParameters) return modelDeny('tolerated-budget-exceeded', true);
      if (!seen.has(0x0f)) return modelDeny('missing-required-parameter', true);
      if (peerRole === 'server' && !seen.has(0x00)) return modelDeny('missing-required-parameter', true);
      m.sets += 1; m.params = entries.length; m.tolerated = tolerated;
      return { status: 'admitted', parameters: entries.length, tolerated };
    };

    for (let step = 0; step < 20000; step += 1) {
      if (rand() < 0.02) {
        g.reset();
        Object.assign(m, { sets: 0, params: 0, tolerated: 0, denied: 0, violations: 0, failed: false });
        continue;
      }
      const n = Math.floor(rand() * 10);
      const entries = [];
      for (let i = 0; i < n; i += 1) {
        entries.push({ id: pick(IDS), kind: pick(['varint', 'bytes', 'flag']), value: pick(VALUES) });
      }
      // Bias toward legal sets so admission paths are exercised.
      if (rand() < 0.3) {
        entries.length = 0;
        if (peerRole === 'server') entries.push(b(0x00, 8));
        entries.push(b(0x0f, 8));
        if (rand() < 0.5) entries.push(v(0x04, 1024));
      }
      assert.deepEqual(g.admit({ entries }), model(entries),
        `${peerRole} step ${step}`);
      const s = g.snapshot();
      assert.equal(s.admittedSets, m.sets);
      assert.equal(s.admittedParameters, m.params);
      assert.equal(s.toleratedParameters, m.tolerated);
      assert.equal(s.denied, m.denied);
      assert.equal(s.violations, m.violations);
      assert.equal(s.failed, m.failed);
    }
  }
});
