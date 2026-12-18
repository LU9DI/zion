
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochSpinBitGuard } from '../src/epoch-spin-bit-guard.js';

const on = (opts = {}) => new EpochSpinBitGuard({ enabled: true, ...opts });
const inc = (g, spinBit, packetNumber) => g.observeIncoming({ spinBit, packetNumber });

test('disabled by default: no state, reset throws', () => {
  const g = new EpochSpinBitGuard();
  assert.deepEqual(inc(g, 1, 0), { status: 'disabled' });
  assert.deepEqual(g.nextOutgoing(), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.incomingAccepted, 0);
  assert.equal(s.outgoingPackets, 0);
  assert.equal(s.violations, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochSpinBitGuard(null), TypeError);
  assert.throws(() => new EpochSpinBitGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochSpinBitGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochSpinBitGuard({ localRole: 'relay' }), TypeError);
  assert.throws(() => new EpochSpinBitGuard({ spinMode: 'flip' }), TypeError);
  assert.throws(() => new EpochSpinBitGuard({ initialSpinBit: 2 }), TypeError);
  assert.throws(() => new EpochSpinBitGuard({ edgeWindowPackets: 0 }), TypeError);
  assert.throws(() => new EpochSpinBitGuard({ maxEdgesInWindow: -1 }), TypeError);
  assert.throws(() => new EpochSpinBitGuard(
    { edgeWindowPackets: 4, maxEdgesInWindow: 5 }), TypeError);
  assert.throws(() => new EpochSpinBitGuard({ maxViolations: 0 }), TypeError);
});

test('client inverts, server echoes, one edge per RTT round', () => {
  const client = on({ localRole: 'client', initialSpinBit: 1 });
  assert.deepEqual(client.nextOutgoing(), { status: 'ok', spinBit: 1, edge: false });
  // Server echoes 1; client inverts to 0. Repeated echoes
  // within the same RTT change nothing.
  assert.deepEqual(inc(client, 1, 10), { status: 'accepted', edge: false });
  assert.deepEqual(inc(client, 1, 11), { status: 'accepted', edge: false });
  assert.deepEqual(client.nextOutgoing(), { status: 'ok', spinBit: 0, edge: true });
  assert.deepEqual(client.nextOutgoing(), { status: 'ok', spinBit: 0, edge: false });
  assert.deepEqual(inc(client, 0, 12), { status: 'accepted', edge: true });
  assert.deepEqual(client.nextOutgoing(), { status: 'ok', spinBit: 1, edge: true });

  const server = on({ localRole: 'server' });
  assert.deepEqual(server.nextOutgoing(), { status: 'ok', spinBit: 0, edge: false });
  assert.deepEqual(inc(server, 1, 0), { status: 'accepted', edge: false });
  assert.deepEqual(server.nextOutgoing(), { status: 'ok', spinBit: 1, edge: true });
  assert.deepEqual(inc(server, 1, 1), { status: 'accepted', edge: false });
  assert.deepEqual(inc(server, 0, 2), { status: 'accepted', edge: true });
  assert.deepEqual(server.nextOutgoing(), { status: 'ok', spinBit: 0, edge: true });
  const s = server.snapshot();
  assert.equal(s.incomingAccepted, 3);
  assert.equal(s.incomingEdges, 1);
  assert.equal(s.outgoingEdges, 2);
  assert.equal(s.hasPeerSpin, true);
});

test('stale/reordered packets never flip the outgoing value', () => {
  const g = on({ localRole: 'server' });
  inc(g, 1, 100);
  assert.equal(g.nextOutgoing().spinBit, 1);
  assert.deepEqual(inc(g, 0, 99), { status: 'ignored', reason: 'stale-packet' });
  assert.deepEqual(inc(g, 0, 100), { status: 'ignored', reason: 'stale-packet' });
  assert.equal(g.nextOutgoing().spinBit, 1);
  const s = g.snapshot();
  assert.equal(s.incomingStale, 2);
  assert.equal(s.incomingEdges, 0);
  assert.equal(s.violations, 0);
});

test('zero and random modes disable measurability explicitly', () => {
  const zero = on({ spinMode: 'zero', initialSpinBit: 1 });
  inc(zero, 1, 0);
  assert.deepEqual(zero.nextOutgoing(), { status: 'ok', spinBit: 0, edge: false });
  assert.throws(() => zero.nextOutgoing({ randomBit: 1 }), TypeError);
  assert.equal(zero.snapshot().outgoingSpinBit, 0);

  const random = on({ spinMode: 'random' });
  assert.throws(() => random.nextOutgoing(), TypeError);
  assert.throws(() => random.nextOutgoing({ randomBit: 2 }), TypeError);
  assert.deepEqual(random.nextOutgoing({ randomBit: 1 }),
    { status: 'ok', spinBit: 1, edge: false });
  assert.deepEqual(random.nextOutgoing({ randomBit: 1 }),
    { status: 'ok', spinBit: 1, edge: false });
  assert.deepEqual(random.nextOutgoing({ randomBit: 0 }),
    { status: 'ok', spinBit: 0, edge: true });
  // Incoming accounting still runs in random mode.
  assert.deepEqual(inc(random, 1, 0), { status: 'accepted', edge: false });
  assert.deepEqual(inc(random, 0, 1), { status: 'accepted', edge: true });
});

test('edge flood bound: boundary, unmutated denial, window drain', () => {
  const g = on({ edgeWindowPackets: 4, maxEdgesInWindow: 2, maxViolations: 10 });
  assert.deepEqual(inc(g, 0, 0), { status: 'accepted', edge: false });
  assert.deepEqual(inc(g, 1, 1), { status: 'accepted', edge: true });
  assert.deepEqual(inc(g, 0, 2), { status: 'accepted', edge: true });
  // Third edge inside the window crosses the bound.
  assert.deepEqual(inc(g, 1, 3), { status: 'denied', reason: 'spin-edge-flood' });
  let s = g.snapshot();
  assert.equal(s.incomingAccepted, 3);
  assert.equal(s.edgesInWindow, 2);
  assert.equal(s.edgeFlood, 1);
  // Denial was unmutated: peer baseline is still 0, so a
  // non-edge packet is accepted and drains the window.
  assert.deepEqual(inc(g, 0, 4), { status: 'accepted', edge: false });
  assert.deepEqual(inc(g, 0, 5), { status: 'accepted', edge: false });
  s = g.snapshot();
  assert.equal(s.edgesInWindow, 2);
  // Now an edge fits again: accepting it evicts the oldest
  // edge flag from the window, staying at the bound.
  assert.deepEqual(inc(g, 1, 6), { status: 'accepted', edge: true });
});

test('maxEdgesInWindow == window disables the flood bound', () => {
  const g = on({ edgeWindowPackets: 4, maxEdgesInWindow: 4 });
  for (let i = 0; i < 20; i += 1) {
    assert.equal(inc(g, i % 2, i).status, 'accepted');
  }
  assert.equal(g.snapshot().violations, 0);
});

test('violation latch and reset', () => {
  const g = on({
    localRole: 'server', edgeWindowPackets: 2, maxEdgesInWindow: 0, maxViolations: 2,
  });
  inc(g, 0, 0);
  assert.deepEqual(inc(g, 1, 1), { status: 'denied', reason: 'spin-edge-flood' });
  assert.equal(g.snapshot().failed, false);
  assert.deepEqual(inc(g, 1, 2), { status: 'denied', reason: 'spin-edge-flood' });
  assert.equal(g.snapshot().failed, true);
  assert.deepEqual(inc(g, 0, 3), { status: 'denied', reason: 'guard-failed' });
  assert.deepEqual(g.nextOutgoing(), { status: 'denied', reason: 'guard-failed' });
  assert.equal(g.snapshot().guardFailedDenied, 2);
  g.reset();
  const s = g.snapshot();
  assert.equal(s.failed, false);
  assert.equal(s.violations, 0);
  assert.equal(s.hasPeerSpin, false);
  assert.deepEqual(inc(g, 1, 0), { status: 'accepted', edge: false });
  assert.equal(g.nextOutgoing().spinBit, 1);
});

test('invalid shape throws unmutated', () => {
  const g = on();
  inc(g, 1, 5);
  const before = g.snapshot();
  assert.throws(() => g.observeIncoming(null), TypeError);
  assert.throws(() => g.observeIncoming({ spinBit: 1 }), TypeError);
  assert.throws(() => g.observeIncoming(
    { spinBit: 1, packetNumber: 6, extra: 1 }), TypeError);
  assert.throws(() => inc(g, 2, 6), TypeError);
  assert.throws(() => inc(g, 1, -1), TypeError);
  assert.throws(() => inc(g, 1, 1.5), TypeError);
  assert.throws(() => g.nextOutgoing({ randomBit: 1 }), TypeError);
  assert.deepEqual(g.snapshot(), before);
});

test('snapshot carries counts/flags only, no packet numbers', () => {
  const g = on();
  inc(g, 1, 123456789);
  g.nextOutgoing();
  const s = g.snapshot();
  assert.deepEqual(Object.keys(s).sort(), [
    'edgeFlood', 'edgesInWindow', 'enabled', 'failed',
    'guardFailedDenied', 'hasPeerSpin', 'incomingAccepted',
    'incomingEdges', 'incomingStale', 'outgoingEdges',
    'outgoingPackets', 'outgoingSpinBit', 'violations',
  ]);
  assert.ok(!JSON.stringify(s).includes('123456789'));
});

// Independent model: same contract, re-derived with plain
// arrays/objects, driven by a seeded PRNG against the guard.
test('seeded randomized model vs independent model', () => {
  let seed = 0x5eed65;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x80000000;
  };
  const configs = [
    { localRole: 'client', spinMode: 'spin', initialSpinBit: 1 },
    { localRole: 'server', spinMode: 'spin', initialSpinBit: 0 },
    { localRole: 'client', spinMode: 'zero', initialSpinBit: 1 },
    { localRole: 'server', spinMode: 'random', initialSpinBit: 0 },
  ];
  for (const cfg of configs) {
    const opts = {
      enabled: true, edgeWindowPackets: 8, maxEdgesInWindow: 6,
      maxViolations: 5, ...cfg,
    };
    const g = new EpochSpinBitGuard(opts);
    const m = {
      outgoing: cfg.spinMode === 'zero' ? 0 : cfg.initialSpinBit,
      peer: null, largest: -1, window: [], edgesInWindow: 0,
      lastSent: null, failed: false,
      accepted: 0, stale: 0, inEdges: 0, outPackets: 0,
      outEdges: 0, violations: 0, failedDenied: 0, flood: 0,
    };
    let nextPn = 0;
    for (let step = 0; step < 10000; step += 1) {
      const roll = rnd();
      if (roll < 0.55) {
        const spinBit = rnd() < 0.5 ? 0 : 1;
        // Mostly increasing packet numbers, sometimes stale.
        const pn = rnd() < 0.2
          ? Math.max(0, nextPn - 1 - Math.floor(rnd() * 3))
          : nextPn++;
        let expected;
        if (m.failed) {
          m.failedDenied += 1;
          expected = { status: 'denied', reason: 'guard-failed' };
        } else if (pn <= m.largest) {
          m.stale += 1;
          expected = { status: 'ignored', reason: 'stale-packet' };
        } else {
          const edge = m.peer !== null && spinBit !== m.peer;
          let after = m.edgesInWindow + (edge ? 1 : 0);
          if (m.window.length === 8 && m.window[0]) after -= 1;
          if (edge && after > 6) {
            m.violations += 1; m.flood += 1;
            if (m.violations >= 5) m.failed = true;
            expected = { status: 'denied', reason: 'spin-edge-flood' };
          } else {
            m.window.push(edge);
            if (m.window.length > 8) m.window.shift();
            m.edgesInWindow = after;
            m.peer = spinBit; m.largest = pn; m.accepted += 1;
            if (edge) m.inEdges += 1;
            if (cfg.spinMode === 'spin') {
              m.outgoing = cfg.localRole === 'server' ? spinBit : 1 - spinBit;
            }
            expected = { status: 'accepted', edge };
          }
        }
        assert.deepEqual(inc(g, spinBit, pn), expected,
          `incoming step ${step} ${JSON.stringify(cfg)}`);
      } else if (roll < 0.9) {
        const randomBit = rnd() < 0.5 ? 0 : 1;
        let expected;
        if (m.failed) {
          m.failedDenied += 1;
          expected = { status: 'denied', reason: 'guard-failed' };
        } else {
          const spinBit = cfg.spinMode === 'random' ? randomBit
            : cfg.spinMode === 'zero' ? 0 : m.outgoing;
          const edge = m.lastSent !== null && spinBit !== m.lastSent;
          m.lastSent = spinBit; m.outPackets += 1;
          if (edge) m.outEdges += 1;
          expected = { status: 'ok', spinBit, edge };
        }
        const got = cfg.spinMode === 'random'
          ? g.nextOutgoing({ randomBit }) : g.nextOutgoing();
        assert.deepEqual(got, expected, `outgoing step ${step}`);
      } else {
        g.reset();
        m.outgoing = cfg.spinMode === 'zero' ? 0 : cfg.initialSpinBit;
        m.peer = null; m.largest = -1; m.window = [];
        m.edgesInWindow = 0; m.lastSent = null; m.failed = false;
        m.accepted = 0; m.stale = 0; m.inEdges = 0;
        m.outPackets = 0; m.outEdges = 0; m.violations = 0;
        m.failedDenied = 0; m.flood = 0;
        nextPn = 0;
      }
      const s = g.snapshot();
      assert.equal(s.failed, m.failed);
      assert.equal(s.hasPeerSpin, m.peer !== null);
      assert.equal(s.outgoingSpinBit, cfg.spinMode === 'zero' ? 0 : m.outgoing);
      assert.equal(s.incomingAccepted, m.accepted);
      assert.equal(s.incomingStale, m.stale);
      assert.equal(s.incomingEdges, m.inEdges);
      assert.equal(s.edgesInWindow, m.edgesInWindow);
      assert.equal(s.outgoingPackets, m.outPackets);
      assert.equal(s.outgoingEdges, m.outEdges);
      assert.equal(s.violations, m.violations);
      assert.equal(s.guardFailedDenied, m.failedDenied);
      assert.equal(s.edgeFlood, m.flood);
    }
  }
});
