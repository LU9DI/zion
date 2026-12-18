
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochStreamIdGuard, MAX_STREAM_ID } from '../src/epoch-stream-id-guard.js';

test('disabled by default: no state, reset throws', () => {
  const g = new EpochStreamIdGuard();
  assert.deepEqual(g.observe({ streamId: 1 }), { status: 'disabled' });
  assert.deepEqual(g.retire({ streamId: 1 }), { status: 'disabled' });
  assert.throws(() => g.reset());
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.openCount, 0);
  assert.equal(s.violations, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochStreamIdGuard(null));
  assert.throws(() => new EpochStreamIdGuard({ nope: 1 }));
  assert.throws(() => new EpochStreamIdGuard({ enabled: 'yes' }));
  assert.throws(() => new EpochStreamIdGuard({ peerRole: 'peer' }));
  assert.throws(() => new EpochStreamIdGuard({ allowUnidirectional: 1 }));
  assert.throws(() => new EpochStreamIdGuard({ maxImplicitGap: -1 }));
  assert.throws(() => new EpochStreamIdGuard({ maxTrackedStreams: 0 }));
  assert.throws(() => new EpochStreamIdGuard({ maxViolations: 1.5 }));
});

test('server peer: bidi ids 1,5,9 and uni 3,7 open; already-open is not a violation', () => {
  const g = new EpochStreamIdGuard({ enabled: true }); // peerRole server
  assert.deepEqual(g.observe({ streamId: 1 }), { status: 'opened', implicitOpened: 0 });
  assert.deepEqual(g.observe({ streamId: 5 }), { status: 'opened', implicitOpened: 0 });
  assert.deepEqual(g.observe({ streamId: 3 }), { status: 'opened', implicitOpened: 0 });
  assert.deepEqual(g.observe({ streamId: 5 }), { status: 'already-open' });
  const s = g.snapshot();
  assert.equal(s.openCount, 3);
  assert.equal(s.bidiOpen, 2);
  assert.equal(s.uniOpen, 1);
  assert.equal(s.alreadyOpen, 1);
  assert.equal(s.violations, 0);
});

test('client peer uses even ids; wrong initiator is a violation', () => {
  const g = new EpochStreamIdGuard({ enabled: true, peerRole: 'client' });
  assert.equal(g.observe({ streamId: 0 }).status, 'opened');
  assert.equal(g.observe({ streamId: 2 }).status, 'opened');
  assert.deepEqual(g.observe({ streamId: 1 }), { status: 'denied', reason: 'wrong-initiator' });
  assert.deepEqual(g.retire({ streamId: 4 + 1 }), { status: 'denied', reason: 'wrong-initiator' });
  assert.equal(g.snapshot().wrongInitiator, 2);
  assert.equal(g.snapshot().openCount, 2);
});

test('implicit opening: jump opens skipped ids of same type only, bounded by gap', () => {
  const g = new EpochStreamIdGuard({ enabled: true, maxImplicitGap: 2 });
  // First bidi-server id is 13: implicitly opens 1, 5, 9 -> gap 3 > 2, denied unmutated.
  assert.deepEqual(g.observe({ streamId: 13 }), { status: 'denied', reason: 'stream-id-gap-too-large' });
  assert.equal(g.snapshot().openCount, 0);
  // 9 implicitly opens 1 and 5 (gap exactly 2, allowed).
  assert.deepEqual(g.observe({ streamId: 9 }), { status: 'opened', implicitOpened: 2 });
  assert.deepEqual(g.observe({ streamId: 5 }), { status: 'already-open' });
  // Uni type is independent: 3 opens with no implicit, bidi jump unaffected.
  assert.deepEqual(g.observe({ streamId: 3 }), { status: 'opened', implicitOpened: 0 });
  const s = g.snapshot();
  assert.equal(s.openedExplicit, 2);
  assert.equal(s.openedImplicit, 2);
  assert.equal(s.gapTooLarge, 1);
});

test('retire tombstones: reuse is a violation, double/unknown retire are not', () => {
  const g = new EpochStreamIdGuard({ enabled: true });
  g.observe({ streamId: 9 }); // implicit 1, 5
  assert.deepEqual(g.retire({ streamId: 5 }), { status: 'retired' }); // implicit id retirable
  assert.deepEqual(g.observe({ streamId: 5 }), { status: 'denied', reason: 'stream-id-reuse' });
  assert.deepEqual(g.retire({ streamId: 5 }), { status: 'denied', reason: 'already-retired' });
  assert.deepEqual(g.retire({ streamId: 13 }), { status: 'denied', reason: 'unknown-stream' });
  const s = g.snapshot();
  assert.equal(s.violations, 1);
  assert.equal(s.reuse, 1);
  assert.equal(s.alreadyRetired, 1);
  assert.equal(s.unknownRetire, 1);
  assert.equal(s.retiredCount, 1);
  assert.equal(s.openCount, 2);
});

test('unidirectional disallowed when configured; check order before reuse/gap', () => {
  const g = new EpochStreamIdGuard({ enabled: true, allowUnidirectional: false });
  assert.deepEqual(g.observe({ streamId: 3 }), { status: 'denied', reason: 'unidirectional-not-allowed' });
  assert.equal(g.observe({ streamId: 1 }).status, 'opened');
  assert.equal(g.snapshot().unidirectionalNotAllowed, 1);
});

test('range: 2^62-1 boundary via BigInt, above is out-of-range', () => {
  const g = new EpochStreamIdGuard({ enabled: true, maxImplicitGap: 1000000 });
  // MAX_STREAM_ID is odd (server-initiated) and uni (bit1 set); gap check
  // would fire, so use a fresh guard where range is checked first.
  assert.deepEqual(g.observe({ streamId: MAX_STREAM_ID + 1n }),
    { status: 'denied', reason: 'stream-id-out-of-range' });
  assert.deepEqual(g.observe({ streamId: MAX_STREAM_ID }),
    { status: 'denied', reason: 'stream-id-gap-too-large' }); // in range, gap bounded
  assert.equal(g.snapshot().outOfRange, 1);
});

test('capacity: open + tombstones bounded, never evicted, unmutated on denial', () => {
  const g = new EpochStreamIdGuard({ enabled: true, maxTrackedStreams: 3 });
  assert.equal(g.observe({ streamId: 9 }).status, 'opened'); // 1,5 implicit + 9 = 3 tracked
  assert.deepEqual(g.observe({ streamId: 13 }),
    { status: 'denied', reason: 'tracked-capacity-exceeded' });
  g.retire({ streamId: 1 }); // tombstone still counts
  assert.deepEqual(g.observe({ streamId: 13 }),
    { status: 'denied', reason: 'tracked-capacity-exceeded' });
  assert.equal(g.snapshot().capacityExceeded, 2);
  assert.equal(g.snapshot().openCount, 2);
});

test('violation latch: failed denies even legal ids until reset', () => {
  const g = new EpochStreamIdGuard({ enabled: true, maxViolations: 2 });
  g.observe({ streamId: 0 }); // wrong initiator
  g.observe({ streamId: 4 }); // wrong initiator -> latch
  assert.equal(g.snapshot().failed, true);
  assert.deepEqual(g.observe({ streamId: 1 }), { status: 'denied', reason: 'guard-failed' });
  assert.deepEqual(g.retire({ streamId: 1 }), { status: 'denied', reason: 'guard-failed' });
  assert.equal(g.snapshot().guardFailedDenied, 2);
  g.reset();
  assert.equal(g.snapshot().failed, false);
  assert.equal(g.snapshot().violations, 0);
  assert.equal(g.observe({ streamId: 1 }).status, 'opened');
});

test('invalid shape throws unmutated', () => {
  const g = new EpochStreamIdGuard({ enabled: true });
  g.observe({ streamId: 1 });
  const before = g.snapshot();
  for (const bad of [null, {}, { streamId: 1, extra: 2 }, { streamId: -1 },
    { streamId: 1.5 }, { streamId: '1' }, { streamId: Number.MAX_SAFE_INTEGER + 1 },
    { streamId: -1n }, { streamId: NaN }]) {
    assert.throws(() => g.observe(bad));
    assert.throws(() => g.retire(bad));
  }
  assert.deepEqual(g.snapshot(), before);
});

test('snapshot exposes counts/flags only, no ids', () => {
  const g = new EpochStreamIdGuard({ enabled: true });
  g.observe({ streamId: 9 });
  const s = g.snapshot();
  for (const v of Object.values(s)) assert.ok(typeof v === 'number' || typeof v === 'boolean');
});

// Seeded randomized model: independent reimplementation of the
// contract compared step-by-step (result + snapshot counters).
test('randomized model, both peer roles', () => {
  let seed = 0x5eed62;
  const rand = () => { // mulberry32
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };

  for (const peerRole of ['server', 'client']) {
    const opts = {
      enabled: true, peerRole, allowUnidirectional: peerRole === 'server',
      maxImplicitGap: 3, maxTrackedStreams: 40, maxViolations: 500,
    };
    const g = new EpochStreamIdGuard(opts);
    // Model state
    const open = new Set(); const retired = new Set(); const highest = new Map();
    const m = {
      openedExplicit: 0, openedImplicit: 0, alreadyOpen: 0, retiredTotal: 0,
      alreadyRetired: 0, unknownRetire: 0, violations: 0, guardFailedDenied: 0,
      outOfRange: 0, wrongInitiator: 0, unidirectionalNotAllowed: 0,
      reuse: 0, gapTooLarge: 0, capacityExceeded: 0,
    };
    const peerBit = peerRole === 'server' ? 1 : 0;
    let failed=false;
    const violate = (reason, key) => { m.violations += 1; m[key] += 1; if (m.violations >= opts.maxViolations) failed = true; return { status: 'denied', reason }; };
    const legal = (id) => {
      if (id > Number(MAX_STREAM_ID)) return violate('stream-id-out-of-range', 'outOfRange');
      if ((id & 1) !== peerBit) return violate('wrong-initiator', 'wrongInitiator');
      if (!opts.allowUnidirectional && (id & 2)) {
        return violate('unidirectional-not-allowed', 'unidirectionalNotAllowed');
      }
      return null;
    };
    const modelObserve = (id) => {
      if (failed) { m.guardFailedDenied += 1; return { status: 'denied', reason: 'guard-failed' }; }
      const bad = legal(id); if (bad) return bad;
      if (retired.has(id)) return violate('stream-id-reuse', 'reuse');
      if (open.has(id)) { m.alreadyOpen += 1; return { status: 'already-open' }; }
      const type = id & 3;
      const expected = highest.has(type) ? highest.get(type) + 4 : type;
      const implicit = id > expected ? (id - expected) / 4 : 0;
      if (implicit > opts.maxImplicitGap) return violate('stream-id-gap-too-large', 'gapTooLarge');
      if (open.size + retired.size + implicit + 1 > opts.maxTrackedStreams) {
        return violate('tracked-capacity-exceeded', 'capacityExceeded');
      }
      for (let i = 0; i < implicit; i += 1) open.add(expected + i * 4);
      open.add(id); highest.set(type, id);
      m.openedExplicit += 1; m.openedImplicit += implicit;
      return { status: 'opened', implicitOpened: implicit };
    };
    const modelRetire = (id) => {
      if (failed) { m.guardFailedDenied += 1; return { status: 'denied', reason: 'guard-failed' }; }
      const bad = legal(id); if (bad) return bad;
      if (retired.has(id)) { m.alreadyRetired += 1; return { status: 'denied', reason: 'already-retired' }; }
      if (!open.has(id)) { m.unknownRetire += 1; return { status: 'denied', reason: 'unknown-stream' }; }
      open.delete(id); retired.add(id); m.retiredTotal += 1;
      return { status: 'retired' };
    };

    for (let step = 0; step < 20000; step += 1) {
      // Small id space (0..63) so opens/retires/reuse/gaps/capacity
      // all collide often; occasionally a huge BigInt for range.
      const huge = rand() < 0.01;
      const id = Math.floor(rand() * 64);
      const input = huge ? MAX_STREAM_ID + 1n : (rand() < 0.3 ? BigInt(id) : id);
      const retire = rand() < 0.4;
      const expected = failed
        ? (m.guardFailedDenied += 1, { status: 'denied', reason: 'guard-failed' })
        : huge
          ? violate('stream-id-out-of-range', 'outOfRange')
          : (retire ? modelRetire(id) : modelObserve(id));
      const actual = retire ? g.retire({ streamId: input }) : g.observe({ streamId: input });
      assert.deepEqual(actual, expected, `${peerRole} step ${step} id=${input} retire=${retire}`);
      const s = g.snapshot();
      assert.equal(s.openCount, open.size);
      assert.equal(s.retiredCount, retired.size);
      for (const key of Object.keys(m)) assert.equal(s[key], m[key], `${peerRole} step ${step} ${key}`);
    }
  }
});
