
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  EpochPacketCoalescingGuard,
} from '../src/epoch-packet-coalescing-guard.js';

const dg = (...pairs) => ({
  packets: pairs.map(([kind, bytes]) => ({ kind, bytes })),
});
const on = (opts = {}) =>
  new EpochPacketCoalescingGuard({ enabled: true, ...opts });

test('disabled by default: no state, reset throws', () => {
  const g = new EpochPacketCoalescingGuard();
  assert.deepEqual(g.observeDatagram(dg(['initial', 1200])),
    { status: 'disabled' });
  assert.deepEqual(g.noteHandshakeComplete(), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.datagramsAccepted, 0);
  assert.equal(s.violations, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochPacketCoalescingGuard({ nope: 1 }),
    /unknown option/);
  assert.throws(() => new EpochPacketCoalescingGuard({ enabled: 'yes' }),
    /enabled must be a boolean/);
  assert.throws(() => on({ maxPacketsPerDatagram: 0 }),
    /maxPacketsPerDatagram/);
  assert.throws(() => on({ maxPacketsPerDatagram: 65 }),
    /maxPacketsPerDatagram/);
  assert.throws(() => on({ maxDatagramBytes: 63 }), /maxDatagramBytes/);
  assert.throws(() => on({ maxDatagramBytes: 65536 }), /maxDatagramBytes/);
  assert.throws(() => on({ maxViolations: 0 }), /maxViolations/);
  assert.throws(() => new EpochPacketCoalescingGuard(null),
    /options must be an object/);
});

test('happy paths: client and server flights, then established', () => {
  const g = on();
  assert.deepEqual(g.observeDatagram(dg(['initial', 1200], ['zero-rtt', 300])),
    { status: 'accepted', packets: 2, bytes: 1500, coalesced: true,
      phase: 'handshaking' });
  assert.equal(g.observeDatagram(
    dg(['initial', 800], ['handshake', 900], ['one-rtt', 200])).status,
    'accepted');
  assert.equal(g.observeDatagram(dg(['retry', 100])).status, 'accepted');
  assert.equal(g.observeDatagram(
    dg(['version-negotiation', 60])).status, 'accepted');
  assert.deepEqual(g.noteHandshakeComplete(),
    { status: 'ok', phase: 'established', alreadyEstablished: false });
  assert.deepEqual(g.noteHandshakeComplete(),
    { status: 'ok', phase: 'established', alreadyEstablished: true });
  assert.equal(g.observeDatagram(dg(['one-rtt', 500])).status, 'accepted');
  const s = g.snapshot();
  assert.equal(s.datagramsAccepted, 5);
  assert.equal(s.coalescedDatagrams, 2);
  assert.equal(s.packetsAccepted, 8);
  assert.equal(s.maxPacketsSeen, 3);
  assert.equal(s.packetsByKind.initial, 2);
  assert.equal(s.packetsByKind['one-rtt'], 2);
  assert.equal(s.handshakeCompletions, 1);
  assert.equal(s.violations, 0);
});

test('each composition breach is a named, unmutated violation', () => {
  const cases = [
    [dg(), 'empty-datagram'],
    [dg(['retry', 100], ['initial', 100]), 'uncoalescable-packet'],
    [dg(['initial', 100], ['version-negotiation', 60]),
      'uncoalescable-packet'],
    [dg(['initial', 100], ['initial', 100]), 'duplicate-packet-kind'],
    [dg(['one-rtt', 100], ['one-rtt', 100]), 'duplicate-packet-kind'],
    [dg(['zero-rtt', 100], ['handshake', 100]),
      'incompatible-packet-kinds'],
    [dg(['one-rtt', 100], ['handshake', 100]), 'one-rtt-not-last'],
    [dg(['handshake', 100], ['initial', 100]), 'packet-order'],
    [dg(['zero-rtt', 100], ['initial', 100]), 'packet-order'],
  ];
  const g = on({ maxViolations: 100 });
  for (const [input, reason] of cases) {
    assert.deepEqual(g.observeDatagram(input),
      { status: 'denied', reason }, reason);
  }
  const s = g.snapshot();
  assert.equal(s.datagramsAccepted, 0);
  assert.equal(s.packetsAccepted, 0);
  assert.equal(s.violations, cases.length);
  assert.equal(s.violationsByReason['packet-order'], 2);
  assert.equal(s.failed, false);
});

test('bounds: packet count and total bytes, exact boundary accepted', () => {
  const g = on({ maxPacketsPerDatagram: 2, maxDatagramBytes: 1500,
    maxViolations: 100 });
  assert.deepEqual(
    g.observeDatagram(dg(['initial', 10], ['handshake', 10], ['one-rtt', 10])),
    { status: 'denied', reason: 'too-many-packets' });
  assert.deepEqual(g.observeDatagram(dg(['initial', 1501])),
    { status: 'denied', reason: 'datagram-too-large' });
  assert.equal(g.observeDatagram(dg(['initial', 1200], ['zero-rtt', 300]))
    .status, 'accepted');
});

test('check order is deterministic: one violation per datagram', () => {
  const g = on({ maxViolations: 100 });
  // Uncoalescable wins over duplicate/order/phase.
  assert.equal(g.observeDatagram(
    dg(['retry', 10], ['retry', 10])).reason, 'uncoalescable-packet');
  // Duplicate wins over one-rtt-not-last.
  assert.equal(g.observeDatagram(
    dg(['one-rtt', 10], ['initial', 10], ['one-rtt', 10])).reason,
    'duplicate-packet-kind');
  assert.equal(g.snapshot().violations, 2);
});

test('after established only one-rtt; sole retry also denied', () => {
  const g = on({ maxViolations: 100 });
  g.noteHandshakeComplete();
  for (const kind of ['initial', 'zero-rtt', 'handshake', 'retry',
    'version-negotiation']) {
    assert.deepEqual(g.observeDatagram(dg([kind, 100])),
      { status: 'denied', reason: 'packet-after-established' }, kind);
  }
  assert.equal(g.observeDatagram(dg(['one-rtt', 100])).status, 'accepted');
});

test('invalid shape throws unmutated', () => {
  const g = on();
  g.observeDatagram(dg(['initial', 100]));
  const before = g.snapshot();
  const bad = [
    null, {}, { packets: [], extra: 1 }, { packets: 'x' },
    { packets: [null] }, { packets: [{ kind: 'initial' }] },
    { packets: [{ kind: 'initial', bytes: 10, x: 1 }] },
    { packets: [{ kind: 'bogus', bytes: 10 }] },
    { packets: [{ kind: 'initial', bytes: 0 }] },
    { packets: [{ kind: 'initial', bytes: -5 }] },
    { packets: [{ kind: 'initial', bytes: 1.5 }] },
    { packets: [{ kind: 'initial', bytes: '10' }] },
  ];
  for (const input of bad) {
    assert.throws(() => g.observeDatagram(input), TypeError);
  }
  assert.deepEqual(g.snapshot(), before);
});

test('violation latch, guard-failed, reset restores', () => {
  const g = on({ maxViolations: 2 });
  assert.equal(g.observeDatagram(dg()).reason, 'empty-datagram');
  assert.equal(g.snapshot().failed, false);
  assert.equal(g.observeDatagram(dg()).reason, 'empty-datagram');
  assert.equal(g.snapshot().failed, true);
  assert.deepEqual(g.observeDatagram(dg(['one-rtt', 10])),
    { status: 'denied', reason: 'guard-failed' });
  assert.deepEqual(g.noteHandshakeComplete(),
    { status: 'denied', reason: 'guard-failed' });
  assert.equal(g.snapshot().guardFailedDenied, 2);
  g.reset();
  const s = g.snapshot();
  assert.equal(s.failed, false);
  assert.equal(s.phase, 'handshaking');
  assert.equal(s.violations, 0);
  assert.deepEqual(s.violationsByReason, {});
  assert.equal(g.observeDatagram(dg(['initial', 10])).status, 'accepted');
});

test('snapshot carries counts/flags only and is a copy', () => {
  const g = on();
  g.observeDatagram(dg(['initial', 100], ['zero-rtt', 50]));
  const s = g.snapshot();
  assert.deepEqual(Object.keys(s).sort(), [
    'bytesAccepted', 'coalescedDatagrams', 'datagramsAccepted', 'enabled',
    'failed', 'guardFailedDenied', 'handshakeCompletions', 'maxPacketsSeen',
    'packetsAccepted', 'packetsByKind', 'phase', 'violations',
    'violationsByReason',
  ]);
  s.packetsByKind.initial = 999;
  s.violationsByReason.x = 1;
  assert.equal(g.snapshot().packetsByKind.initial, 1);
  assert.deepEqual(g.snapshot().violationsByReason, {});
});

// Independent model of the same rules, driven by a seeded PRNG.
test('randomized model: 40000 steps vs independent model', () => {
  const OPTS = { maxPacketsPerDatagram: 3, maxDatagramBytes: 2000,
    maxViolations: 5 };
  const RANK = { initial: 0, 'zero-rtt': 1, handshake: 1, 'one-rtt': 2,
    retry: 0, 'version-negotiation': 0 };
  const KINDS = Object.keys(RANK);
  let seed = 0x2f6e2b1;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0x100000000;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];

  const freshModel = () => ({
    phase: 'handshaking', failed: false, datagramsAccepted: 0,
    coalescedDatagrams: 0, packetsAccepted: 0, bytesAccepted: 0,
    maxPacketsSeen: 0, handshakeCompletions: 0, violations: 0,
    guardFailedDenied: 0,
    packetsByKind: Object.fromEntries(KINDS.map((k) => [k, 0])),
    violationsByReason: {},
  });
  let m = freshModel();
  const violate = (reason) => {
    m.violations += 1;
    m.violationsByReason[reason] = (m.violationsByReason[reason] || 0) + 1;
    if (m.violations >= OPTS.maxViolations) m.failed = true;
    return { status: 'denied', reason };
  };
  const modelObserve = (packets) => {
    if (m.failed) {
      m.guardFailedDenied += 1;
      return { status: 'denied', reason: 'guard-failed' };
    }
    const kinds = packets.map((p) => p.kind);
    const bytes = packets.reduce((a, p) => a + p.bytes, 0);
    if (packets.length === 0) return violate('empty-datagram');
    if (packets.length > OPTS.maxPacketsPerDatagram) {
      return violate('too-many-packets');
    }
    if (bytes > OPTS.maxDatagramBytes) return violate('datagram-too-large');
    if (packets.length > 1 &&
        kinds.some((k) => k === 'retry' || k === 'version-negotiation')) {
      return violate('uncoalescable-packet');
    }
    if (new Set(kinds).size !== kinds.length) {
      return violate('duplicate-packet-kind');
    }
    if (kinds.includes('zero-rtt') && kinds.includes('handshake')) {
      return violate('incompatible-packet-kinds');
    }
    const at = kinds.indexOf('one-rtt');
    if (at !== -1 && at !== kinds.length - 1) {
      return violate('one-rtt-not-last');
    }
    for (let i = 1; i < kinds.length; i += 1) {
      if (RANK[kinds[i]] < RANK[kinds[i - 1]]) return violate('packet-order');
    }
    if (m.phase === 'established' && kinds.some((k) => k !== 'one-rtt')) {
      return violate('packet-after-established');
    }
    m.datagramsAccepted += 1;
    if (packets.length > 1) m.coalescedDatagrams += 1;
    m.packetsAccepted += packets.length;
    m.bytesAccepted += bytes;
    m.maxPacketsSeen = Math.max(m.maxPacketsSeen, packets.length);
    for (const k of kinds) m.packetsByKind[k] += 1;
    return { status: 'accepted', packets: packets.length, bytes,
      coalesced: packets.length > 1, phase: m.phase };
  };

  const g = on(OPTS);
  for (let step = 0; step < 40000; step += 1) {
    const roll = rnd();
    if (roll < 0.02) {
      g.reset();
      m = freshModel();
    } else if (roll < 0.07) {
      const expected = m.failed
        ? (m.guardFailedDenied += 1,
          { status: 'denied', reason: 'guard-failed' })
        : { status: 'ok', phase: 'established',
          alreadyEstablished: m.phase === 'established' };
      if (!m.failed && m.phase !== 'established') {
        m.phase = 'established';
        m.handshakeCompletions += 1;
      }
      assert.deepEqual(g.noteHandshakeComplete(), expected, `step ${step}`);
    } else if (roll < 0.09) {
      const before = g.snapshot();
      assert.throws(() => g.observeDatagram(
        { packets: [{ kind: pick(KINDS), bytes: 0 }] }), TypeError);
      assert.deepEqual(g.snapshot(), before, `step ${step}`);
    } else {
      const n = Math.floor(rnd() * 5);
      const packets = Array.from({ length: n }, () => ({
        kind: pick(KINDS),
        bytes: pick([10, 100, 700, 1200, 2500]),
      }));
      assert.deepEqual(g.observeDatagram({ packets }),
        modelObserve(packets), `step ${step}`);
    }
    const s = g.snapshot();
    assert.deepEqual({ ...s, enabled: undefined },
      { ...m, enabled: undefined }, `snapshot step ${step}`);
  }
});
