
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochFrameAdmissionGuard } from '../src/epoch-frame-admission-guard.js';

const LEVELS = ['initial', 'handshake', 'early', 'application'];

test('disabled by default: no state, reset throws, snapshot zeroed', () => {
  const g = new EpochFrameAdmissionGuard();
  assert.deepEqual(g.admit({ frameType: 0x07, level: 'initial' }), { status: 'disabled' });
  assert.deepEqual(g.admit({ frameType: 0x99, level: 'application' }), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.admitted, 0);
  assert.equal(s.denied, 0);
  assert.equal(s.violations, 0);
  assert.equal(s.failed, false);
});

test('constructor validation', () => {
  assert.throws(() => new EpochFrameAdmissionGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochFrameAdmissionGuard({ maxGreaseFrames: -1 }), TypeError);
  assert.throws(() => new EpochFrameAdmissionGuard({ maxGreaseFrames: 1.5 }), TypeError);
  assert.throws(() => new EpochFrameAdmissionGuard({ maxViolations: 0 }), TypeError);
  assert.throws(() => new EpochFrameAdmissionGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochFrameAdmissionGuard(null), TypeError);
  assert.ok(new EpochFrameAdmissionGuard({ enabled: true, maxGreaseFrames: 0, maxViolations: 1 }));
});

test('known frames admitted at allowed levels only', () => {
  const g = new EpochFrameAdmissionGuard({ enabled: true });
  for (const level of LEVELS) {
    assert.equal(g.admit({ frameType: 0x00, level }).status, 'admitted'); // PADDING
    assert.equal(g.admit({ frameType: 0x01, level }).status, 'admitted'); // PING
  }
  // ACK / CRYPTO: never early.
  assert.equal(g.admit({ frameType: 0x02, level: 'initial' }).status, 'admitted');
  assert.deepEqual(
    g.admit({ frameType: 0x02, level: 'early' }),
    { status: 'denied', reason: 'frame-not-allowed-at-level', failed: false },
  );
  assert.equal(g.admit({ frameType: 0x06, level: 'handshake' }).status, 'admitted');
  assert.equal(g.admit({ frameType: 0x06, level: 'early' }).status, 'denied');
  // NEW_TOKEN / HANDSHAKE_DONE: application only.
  for (const ft of [0x07, 0x1e]) {
    assert.equal(g.admit({ frameType: ft, level: 'application' }).status, 'admitted');
    assert.equal(g.admit({ frameType: ft, level: 'early' }).status, 'denied');
    assert.equal(g.admit({ frameType: ft, level: 'initial' }).status, 'denied');
  }
  // STREAM range and DATAGRAM: early/application, not initial/handshake.
  for (const ft of [0x08, 0x0f, 0x30, 0x31]) {
    assert.equal(g.admit({ frameType: ft, level: 'early' }).status, 'admitted');
    assert.equal(g.admit({ frameType: ft, level: 'handshake' }).status, 'denied');
  }
  // Application CONNECTION_CLOSE (0x1d) not in initial; transport (0x1c) is.
  assert.equal(g.admit({ frameType: 0x1c, level: 'initial' }).status, 'admitted');
  assert.equal(g.admit({ frameType: 0x1d, level: 'initial' }).status, 'denied');
  assert.equal(g.admit({ frameType: 0x1d, level: 'early' }).status, 'admitted');
});

test('unknown non-grease types fail closed as violations', () => {
  const g = new EpochFrameAdmissionGuard({ enabled: true });
  for (const ft of [0x1f, 0x20, 0x22, 0x32, 0x1234]) {
    assert.deepEqual(
      g.admit({ frameType: ft, level: 'application' }),
      { status: 'denied', reason: 'unknown-frame-type', failed: false },
    );
  }
  assert.equal(g.snapshot().violations, 5);
  assert.equal(g.snapshot().admitted, 0);
});

test('grease types admitted at any level up to budget, then violation', () => {
  const g = new EpochFrameAdmissionGuard({ enabled: true, maxGreaseFrames: 3 });
  assert.deepEqual(g.admit({ frameType: 0x21, level: 'initial' }), { status: 'admitted', grease: true });
  assert.deepEqual(g.admit({ frameType: 0x40, level: 'early' }), { status: 'admitted', grease: true });
  assert.deepEqual(g.admit({ frameType: 0x5f, level: 'application' }), { status: 'admitted', grease: true });
  assert.deepEqual(
    g.admit({ frameType: 0x21, level: 'application' }),
    { status: 'denied', reason: 'grease-budget-exhausted', failed: false },
  );
  const s = g.snapshot();
  assert.equal(s.greaseAdmitted, 3);
  assert.equal(s.admitted, 3);
  assert.equal(s.violations, 1);
  // Known frames still admitted after grease budget is spent.
  assert.equal(g.admit({ frameType: 0x01, level: 'application' }).status, 'admitted');
});

test('zero grease budget denies the first grease frame', () => {
  const g = new EpochFrameAdmissionGuard({ enabled: true, maxGreaseFrames: 0 });
  assert.equal(g.admit({ frameType: 0x21, level: 'application' }).reason, 'grease-budget-exhausted');
});

test('violation budget latches failed; even legal frames denied until reset', () => {
  const g = new EpochFrameAdmissionGuard({ enabled: true, maxViolations: 2 });
  assert.equal(g.admit({ frameType: 0x99, level: 'application' }).failed, false);
  assert.equal(g.admit({ frameType: 0x07, level: 'initial' }).failed, true);
  assert.deepEqual(
    g.admit({ frameType: 0x01, level: 'application' }),
    { status: 'denied', reason: 'guard-failed', failed: true },
  );
  // guard-failed denials do not add violations.
  assert.equal(g.snapshot().violations, 2);
  g.reset();
  assert.equal(g.snapshot().failed, false);
  assert.equal(g.admit({ frameType: 0x01, level: 'application' }).status, 'admitted');
});

test('invalid input throws unmutated', () => {
  const g = new EpochFrameAdmissionGuard({ enabled: true });
  g.admit({ frameType: 0x01, level: 'initial' });
  const before = g.snapshot();
  for (const bad of [
    null, [], {}, { frameType: 1 }, { level: 'initial' },
    { frameType: 1, level: 'initial', extra: 1 },
    { frameType: -1, level: 'initial' },
    { frameType: 1.5, level: 'initial' },
    { frameType: '1', level: 'initial' },
    { frameType: 1, level: 'Initial' },
    { frameType: 1, level: 'retry' },
    { frameType: Number.MAX_SAFE_INTEGER + 1, level: 'initial' },
  ]) {
    assert.throws(() => g.admit(bad), TypeError);
  }
  assert.deepEqual(g.snapshot(), before);
});

test('snapshot carries counts/flags/config only', () => {
  const g = new EpochFrameAdmissionGuard({ enabled: true, maxGreaseFrames: 5, maxViolations: 7 });
  g.admit({ frameType: 0x21, level: 'early' });
  assert.deepEqual(Object.keys(g.snapshot()).sort(), [
    'admitted', 'denied', 'enabled', 'failed', 'greaseAdmitted',
    'maxGreaseFrames', 'maxViolations', 'violations',
  ]);
});

// Independent model: table rebuilt as explicit per-level sets.
const MODEL_TABLE = {
  initial: new Set([0x00, 0x01, 0x02, 0x03, 0x06, 0x1c]),
  handshake: new Set([0x00, 0x01, 0x02, 0x03, 0x06, 0x1c]),
  early: new Set([
    0x00, 0x01, 0x04, 0x05, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
    0x1d, 0x30, 0x31,
  ]),
  application: new Set([
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x30, 0x31,
  ]),
};
const MODEL_KNOWN = new Set(LEVELS.flatMap((l) => [...MODEL_TABLE[l]]));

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

test('seeded randomized model: 40000 steps vs independent table', () => {
  const rand = mulberry32(0x5eed60);
  const maxGreaseFrames = 40;
  const maxViolations = 25;
  const g = new EpochFrameAdmissionGuard({ enabled: true, maxGreaseFrames, maxViolations });
  const m = { admitted: 0, grease: 0, denied: 0, violations: 0, failed: false };
  const deny = (reason, violation) => {
    m.denied += 1;
    if (violation) {
      m.violations += 1;
      if (m.violations >= maxViolations) m.failed = true;
    }
    return { status: 'denied', reason, failed: m.failed };
  };
  for (let step = 0; step < 40000; step += 1) {
    if (rand() < 0.02) {
      g.reset();
      m.admitted = 0; m.grease = 0; m.denied = 0; m.violations = 0; m.failed = false;
      continue;
    }
    // Bias toward the interesting range, include grease + far unknowns.
    const pick = rand();
    const frameType = pick < 0.7
      ? Math.floor(rand() * 0x40)
      : pick < 0.85
        ? 0x21 + 0x1f * Math.floor(rand() * 20)
        : Math.floor(rand() * 0x10000);
    const level = LEVELS[Math.floor(rand() * LEVELS.length)];
    let expected;
    if (m.failed) expected = deny('guard-failed', false);
    else if (MODEL_KNOWN.has(frameType)) {
      if (MODEL_TABLE[level].has(frameType)) {
        m.admitted += 1;
        expected = { status: 'admitted', grease: false };
      } else expected = deny('frame-not-allowed-at-level', true);
    } else if (frameType >= 0x21 && (frameType - 0x21) % 0x1f === 0) {
      if (m.grease >= maxGreaseFrames) expected = deny('grease-budget-exhausted', true);
      else {
        m.grease += 1; m.admitted += 1;
        expected = { status: 'admitted', grease: true };
      }
    } else expected = deny('unknown-frame-type', true);
    assert.deepEqual(g.admit({ frameType, level }), expected, `step ${step}`);
    const s = g.snapshot();
    assert.equal(s.admitted, m.admitted);
    assert.equal(s.greaseAdmitted, m.grease);
    assert.equal(s.denied, m.denied);
    assert.equal(s.violations, m.violations);
    assert.equal(s.failed, m.failed);
  }
});
