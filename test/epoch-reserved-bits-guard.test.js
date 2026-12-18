
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochReservedBitsGuard } from '../src/epoch-reserved-bits-guard.js';

const on = (opts = {}) => new EpochReservedBitsGuard({ enabled: true, ...opts });
const FORM = { initial: 1, 'zero-rtt': 1, handshake: 1, 'one-rtt': 0 };
const hdr = (kind, fixedBit = 1, reservedBits = 0) =>
  ({ kind, formBit: FORM[kind], fixedBit, reservedBits });

test('disabled by default: no state, reset throws, wire unchanged', () => {
  const g = new EpochReservedBitsGuard();
  assert.deepEqual(g.observeIncomingHeader(hdr('one-rtt', 1, 3)),
    { status: 'disabled' });
  assert.deepEqual(g.checkOutgoingHeader(hdr('initial', 0, 3)),
    { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled EpochReservedBitsGuard/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.failed, false);
  assert.equal(s.incomingAccepted + s.outgoingAccepted + s.violations +
    s.droppedFixedBitClear + s.localFaults + s.guardFailedDenied, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochReservedBitsGuard(null), TypeError);
  assert.throws(() => new EpochReservedBitsGuard([]), TypeError);
  assert.throws(() => new EpochReservedBitsGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochReservedBitsGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochReservedBitsGuard({ maxViolations: 0 }), TypeError);
  assert.throws(() => new EpochReservedBitsGuard({ maxViolations: 1001 }), TypeError);
  assert.throws(() => new EpochReservedBitsGuard({ maxViolations: 1.5 }), TypeError);
  assert.ok(new EpochReservedBitsGuard({ enabled: true, maxViolations: 1000 }));
});

test('happy path: every kind accepted in both directions', () => {
  const g = on();
  for (const kind of Object.keys(FORM)) {
    assert.deepEqual(g.observeIncomingHeader(hdr(kind)),
      { status: 'accepted', kind });
    assert.deepEqual(g.checkOutgoingHeader(hdr(kind)),
      { status: 'accepted', kind });
  }
  const s = g.snapshot();
  assert.equal(s.incomingAccepted, 4);
  assert.equal(s.outgoingAccepted, 4);
  assert.deepEqual(s.acceptedByKind,
    { initial: 1, 'zero-rtt': 1, handshake: 1, 'one-rtt': 1 });
  assert.equal(s.violations, 0);
  assert.equal(s.failed, false);
});

test('fixed-bit-clear incoming is dropped, never a violation, never latches', () => {
  const g = on(); // maxViolations defaults to 1
  for (let i = 0; i < 100; i += 1) {
    assert.deepEqual(g.observeIncomingHeader(hdr('one-rtt', 0, 0)),
      { status: 'dropped', reason: 'fixed-bit-clear', kind: 'one-rtt' });
  }
  // Reserved bits are not judged on a non-version packet:
  // fixed-clear wins the check order even with reservedBits set.
  assert.deepEqual(g.observeIncomingHeader(hdr('initial', 0, 3)),
    { status: 'dropped', reason: 'fixed-bit-clear', kind: 'initial' });
  const s = g.snapshot();
  assert.equal(s.droppedFixedBitClear, 101);
  assert.equal(s.droppedByKind['one-rtt'], 100);
  assert.equal(s.droppedByKind.initial, 1);
  assert.equal(s.violations, 0);
  assert.equal(s.failed, false);
  // Connection still fully usable after the drop flood.
  assert.equal(g.observeIncomingHeader(hdr('one-rtt')).status, 'accepted');
});

test('reserved-bits-set is a violation and latches immediately by default', () => {
  for (const reservedBits of [1, 2, 3]) {
    const g = on();
    assert.deepEqual(g.observeIncomingHeader(hdr('handshake', 1, reservedBits)),
      { status: 'denied', reason: 'reserved-bits-set' });
    assert.equal(g.snapshot().failed, true);
    assert.equal(g.snapshot().violations, 1);
    assert.deepEqual(g.snapshot().violationsByReason,
      { 'reserved-bits-set': 1 });
    // Both directions denied once failed.
    assert.deepEqual(g.observeIncomingHeader(hdr('one-rtt')),
      { status: 'denied', reason: 'guard-failed' });
    assert.deepEqual(g.checkOutgoingHeader(hdr('one-rtt')),
      { status: 'denied', reason: 'guard-failed' });
    assert.equal(g.snapshot().guardFailedDenied, 2);
    assert.equal(g.snapshot().incomingAccepted, 0);
  }
});

test('raised maxViolations tolerates, then latches exactly at the bound', () => {
  const g = on({ maxViolations: 3 });
  for (let i = 0; i < 2; i += 1) {
    assert.equal(g.observeIncomingHeader(hdr('one-rtt', 1, 2)).reason,
      'reserved-bits-set');
    assert.equal(g.snapshot().failed, false);
    // Still accepts clean packets between violations.
    assert.equal(g.observeIncomingHeader(hdr('one-rtt')).status, 'accepted');
  }
  assert.equal(g.observeIncomingHeader(hdr('one-rtt', 1, 2)).reason,
    'reserved-bits-set');
  assert.equal(g.snapshot().failed, true);
  assert.equal(g.snapshot().violations, 3);
  assert.equal(g.snapshot().incomingAccepted, 2);
});

test('outgoing bad bits are a local fault: denied, not a violation, no latch', () => {
  const g = on();
  for (const bad of [hdr('initial', 0, 0), hdr('one-rtt', 1, 1),
    hdr('handshake', 0, 3)]) {
    assert.deepEqual(g.checkOutgoingHeader(bad),
      { status: 'denied', reason: 'local-header-bits', kind: bad.kind });
  }
  const s = g.snapshot();
  assert.equal(s.localFaults, 3);
  assert.equal(s.violations, 0);
  assert.equal(s.failed, false);
  assert.equal(s.outgoingAccepted, 0);
  assert.equal(g.checkOutgoingHeader(hdr('one-rtt')).status, 'accepted');
});

test('invalid shape throws unmutated (incl. retry/VN kinds, form mismatch)', () => {
  const g = on();
  g.observeIncomingHeader(hdr('one-rtt'));
  const before = g.snapshot();
  const bad = [
    null, [], 'x',
    { kind: 'one-rtt', formBit: 0, fixedBit: 1 }, // missing key
    { ...hdr('one-rtt'), extra: 1 },
    hdr('retry'), hdr('version-negotiation'), // out of scope by design
    { kind: 'one-rtt', formBit: 1, fixedBit: 1, reservedBits: 0 },
    { kind: 'initial', formBit: 0, fixedBit: 1, reservedBits: 0 },
    { kind: 'one-rtt', formBit: 2, fixedBit: 1, reservedBits: 0 },
    { kind: 'one-rtt', formBit: 0, fixedBit: 2, reservedBits: 0 },
    { kind: 'one-rtt', formBit: 0, fixedBit: 1, reservedBits: 4 },
    { kind: 'one-rtt', formBit: 0, fixedBit: 1, reservedBits: -1 },
    { kind: 'one-rtt', formBit: 0, fixedBit: 1, reservedBits: 0.5 },
    { kind: 'one-rtt', formBit: 0, fixedBit: true, reservedBits: 0 },
  ];
  for (const input of bad) {
    assert.throws(() => g.observeIncomingHeader(input), TypeError);
    assert.throws(() => g.checkOutgoingHeader(input), TypeError);
  }
  assert.deepEqual(g.snapshot(), before);
});

test('shape is validated before the guard-failed verdict', () => {
  const g = on();
  g.observeIncomingHeader(hdr('one-rtt', 1, 1)); // latch
  assert.equal(g.snapshot().failed, true);
  assert.throws(() => g.observeIncomingHeader(hdr('retry')), TypeError);
  assert.equal(g.snapshot().guardFailedDenied, 0);
});

test('reset restores a fresh connection and zeroes counters', () => {
  const g = on();
  g.observeIncomingHeader(hdr('one-rtt'));
  g.observeIncomingHeader(hdr('one-rtt', 0, 0));
  g.checkOutgoingHeader(hdr('initial', 1, 2));
  g.observeIncomingHeader(hdr('one-rtt', 1, 1)); // latch
  g.observeIncomingHeader(hdr('one-rtt')); // guard-failed
  g.reset();
  assert.deepEqual(g.snapshot(), {
    enabled: true,
    failed: false,
    incomingAccepted: 0,
    acceptedByKind: { initial: 0, 'zero-rtt': 0, handshake: 0, 'one-rtt': 0 },
    droppedFixedBitClear: 0,
    droppedByKind: { initial: 0, 'zero-rtt': 0, handshake: 0, 'one-rtt': 0 },
    outgoingAccepted: 0,
    localFaults: 0,
    violations: 0,
    violationsByReason: {},
    guardFailedDenied: 0,
  });
  assert.equal(g.observeIncomingHeader(hdr('one-rtt')).status, 'accepted');
});

test('snapshot exposes counts/flags only and is a copy', () => {
  const g = on();
  g.observeIncomingHeader(hdr('initial'));
  const s = g.snapshot();
  assert.deepEqual(Object.keys(s).sort(), [
    'acceptedByKind', 'droppedByKind', 'droppedFixedBitClear', 'enabled',
    'failed', 'guardFailedDenied', 'incomingAccepted', 'localFaults',
    'outgoingAccepted', 'violations', 'violationsByReason',
  ]);
  for (const value of Object.values(s)) {
    assert.ok(['boolean', 'number', 'object'].includes(typeof value));
  }
  s.acceptedByKind.initial = 999;
  s.violationsByReason.x = 1;
  assert.equal(g.snapshot().acceptedByKind.initial, 1);
  assert.deepEqual(g.snapshot().violationsByReason, {});
});

// Seeded randomized model: independent reimplementation of the
// semantics, driven against the guard for 40,000 steps including
// invalid shapes, latch and reset. Every result and every
// snapshot counter is compared.
test('randomized model (seeded, 40000 steps)', () => {
  let seed = 0x9e3779b9;
  const rand = () => {
    seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5;
    seed >>>= 0;
    return seed / 0x100000000;
  };
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];

  const maxViolations = 4;
  const g = on({ maxViolations });
  const m = {
    failed: false, incomingAccepted: 0, outgoingAccepted: 0,
    dropped: 0, localFaults: 0, violations: 0, guardFailedDenied: 0,
    acceptedByKind: { initial: 0, 'zero-rtt': 0, handshake: 0, 'one-rtt': 0 },
    droppedByKind: { initial: 0, 'zero-rtt': 0, handshake: 0, 'one-rtt': 0 },
  };
  const kinds = Object.keys(FORM);

  const modelCall = (dir, input) => {
    const valid = input !== null && typeof input === 'object' &&
      !Array.isArray(input) &&
      Object.keys(input).sort().join(',') ===
        'fixedBit,formBit,kind,reservedBits' &&
      Object.hasOwn(FORM, input.kind) &&
      (input.formBit === 0 || input.formBit === 1) &&
      input.formBit === FORM[input.kind] &&
      (input.fixedBit === 0 || input.fixedBit === 1) &&
      Number.isSafeInteger(input.reservedBits) &&
      input.reservedBits >= 0 && input.reservedBits <= 3;
    if (!valid) return 'throw';
    if (m.failed) {
      m.guardFailedDenied += 1;
      return { status: 'denied', reason: 'guard-failed' };
    }
    if (dir === 'in') {
      if (input.fixedBit === 0) {
        m.dropped += 1;
        m.droppedByKind[input.kind] += 1;
        return { status: 'dropped', reason: 'fixed-bit-clear', kind: input.kind };
      }
      if (input.reservedBits !== 0) {
        m.violations += 1;
        if (m.violations >= maxViolations) m.failed = true;
        return { status: 'denied', reason: 'reserved-bits-set' };
      }
      m.incomingAccepted += 1;
      m.acceptedByKind[input.kind] += 1;
      return { status: 'accepted', kind: input.kind };
    }
    if (input.fixedBit === 0 || input.reservedBits !== 0) {
      m.localFaults += 1;
      return { status: 'denied', reason: 'local-header-bits', kind: input.kind };
    }
    m.outgoingAccepted += 1;
    return { status: 'accepted', kind: input.kind };
  };

  for (let step = 0; step < 40000; step += 1) {
    const roll = rand();
    if (roll < 0.02) {
      g.reset();
      Object.assign(m, {
        failed: false, incomingAccepted: 0, outgoingAccepted: 0,
        dropped: 0, localFaults: 0, violations: 0, guardFailedDenied: 0,
        acceptedByKind: { initial: 0, 'zero-rtt': 0, handshake: 0, 'one-rtt': 0 },
        droppedByKind: { initial: 0, 'zero-rtt': 0, handshake: 0, 'one-rtt': 0 },
      });
      continue;
    }
    const kind = pick([...kinds, 'retry', 'bogus']);
    const input = {
      kind,
      formBit: rand() < 0.85 ? (FORM[kind] ?? pick([0, 1])) : pick([0, 1, 2]),
      fixedBit: pick([0, 1, 1, 1]),
      reservedBits: pick([0, 0, 0, 1, 2, 3, 4]),
    };
    if (rand() < 0.03) input.extra = 1;
    const dir = rand() < 0.6 ? 'in' : 'out';
    const expected = modelCall(dir, input);
    const call = () => (dir === 'in'
      ? g.observeIncomingHeader(input)
      : g.checkOutgoingHeader(input));
    if (expected === 'throw') {
      assert.throws(call, TypeError, `step ${step}`);
    } else {
      assert.deepEqual(call(), expected, `step ${step}`);
    }
    const s = g.snapshot();
    assert.equal(s.failed, m.failed, `step ${step}`);
    assert.equal(s.incomingAccepted, m.incomingAccepted, `step ${step}`);
    assert.equal(s.outgoingAccepted, m.outgoingAccepted, `step ${step}`);
    assert.equal(s.droppedFixedBitClear, m.dropped, `step ${step}`);
    assert.equal(s.localFaults, m.localFaults, `step ${step}`);
    assert.equal(s.violations, m.violations, `step ${step}`);
    assert.equal(s.guardFailedDenied, m.guardFailedDenied, `step ${step}`);
    assert.deepEqual(s.acceptedByKind, m.acceptedByKind, `step ${step}`);
    assert.deepEqual(s.droppedByKind, m.droppedByKind, `step ${step}`);
    assert.deepEqual(s.violationsByReason,
      m.violations === 0 ? {} : { 'reserved-bits-set': m.violations },
      `step ${step}`);
  }
});
