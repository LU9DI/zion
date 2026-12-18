import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochHeartbeatMonitor } from '../src/epoch-heartbeat-monitor.js';

const on = (o = {}) => new EpochHeartbeatMonitor(
  { enabled: true, intervalMs: 1000, suspectAfterMissed: 2, deadAfterMissed: 4, ...o });

test('disabled by default: records nothing, no probes/transitions', () => {
  const m = new EpochHeartbeatMonitor();
  assert.deepEqual(m.observe('p1', 0), { accepted: false, reason: 'disabled' });
  assert.deepEqual(m.tick(100000), []);
  assert.deepEqual(m.dueProbes(100000), []);
  assert.equal(m.status('p1'), 'disabled');
  assert.equal(m.snapshot().peers, 0);
});

test('alive -> suspect -> dead transitions exactly once each', () => {
  const m = on(); m.observe('p1', 0);
  assert.deepEqual(m.tick(1999), []);
  assert.deepEqual(m.tick(2000), [{ peerId: 'p1', from: 'alive', to: 'suspect' }]);
  assert.deepEqual(m.tick(3999), []);
  assert.deepEqual(m.tick(4000), [{ peerId: 'p1', from: 'suspect', to: 'dead' }]);
  assert.deepEqual(m.tick(99999), []); // dead is terminal, no repeats
  assert.equal(m.status('p1'), 'dead');
});

test('observe refreshes and clears suspect', () => {
  const m = on(); m.observe('p1', 0); m.tick(2000);
  assert.equal(m.status('p1'), 'suspect');
  assert.deepEqual(m.observe('p1', 2500), { accepted: true, state: 'alive' });
  assert.deepEqual(m.tick(4499), []);
});

test('dead peer not revived by observe; forget + re-observe readmits', () => {
  const m = on(); m.observe('p1', 0); m.tick(4000);
  assert.deepEqual(m.observe('p1', 4001), { accepted: false, reason: 'dead' });
  assert.equal(m.status('p1'), 'dead');
  assert.equal(m.forget('p1'), true);
  assert.deepEqual(m.observe('p1', 4002), { accepted: true, state: 'alive' });
});

test('observe after dead-threshold without tick also fails closed', () => {
  const m = on(); m.observe('p1', 0);
  assert.deepEqual(m.observe('p1', 4000), { accepted: false, reason: 'dead' });
});

test('probe due after one interval, at most one per interval', () => {
  const m = on(); m.observe('p1', 0);
  assert.deepEqual(m.dueProbes(999), []);
  assert.deepEqual(m.dueProbes(1000), ['p1']);
  assert.equal(m.markProbeSent('p1', 1000), true);
  assert.deepEqual(m.dueProbes(1999), []);
  assert.throws(() => m.markProbeSent('p1', 1999), /not due/);
  assert.deepEqual(m.dueProbes(2000), ['p1']);
});

test('no probes for dead or unknown peers; marking throws, mutates nothing', () => {
  const m = on(); m.observe('p1', 0); m.tick(4000);
  assert.deepEqual(m.dueProbes(4000), []);
  const before = m.snapshot();
  assert.throws(() => m.markProbeSent('p1', 4000), /not due/);
  assert.throws(() => m.markProbeSent('ghost', 4000), /not due/);
  assert.deepEqual(m.snapshot(), before);
});

test('activity clears outstanding probe', () => {
  const m = on(); m.observe('p1', 0);
  m.markProbeSent('p1', 1000); m.observe('p1', 1500);
  assert.deepEqual(m.dueProbes(2499), []);
  assert.deepEqual(m.dueProbes(2500), ['p1']);
});

test('table full fails closed without eviction', () => {
  const m = on({ maxPeers: 2 });
  m.observe('a', 0); m.observe('b', 0);
  assert.deepEqual(m.observe('c', 0), { accepted: false, reason: 'table-full' });
  assert.equal(m.status('a'), 'alive');
  assert.equal(m.snapshot().tableFullRejections, 1);
  m.forget('a');
  assert.deepEqual(m.observe('c', 0), { accepted: true, state: 'alive' });
});

test('clock regression throws and mutates nothing', () => {
  const m = on(); m.observe('p1', 5000);
  const before = m.snapshot();
  assert.throws(() => m.tick(4999), /monotonic/);
  assert.throws(() => m.observe('p2', 4999), /monotonic/);
  assert.deepEqual(m.snapshot(), before);
  assert.equal(m.status('p2'), 'unknown');
});

test('status never creates a peer; peers are independent', () => {
  const m = on(); m.observe('a', 0); m.observe('b', 3000);
  assert.equal(m.status('ghost'), 'unknown');
  assert.equal(m.snapshot().peers, 2);
  assert.deepEqual(m.tick(4000), [{ peerId: 'a', from: 'alive', to: 'dead' }]);
  assert.equal(m.status('b'), 'alive');
});

test('invalid options and inputs throw', () => {
  assert.throws(() => new EpochHeartbeatMonitor({ enabled: 'yes' }), TypeError);
  assert.throws(() => on({ intervalMs: 10 }), RangeError);
  assert.throws(() => on({ suspectAfterMissed: 4, deadAfterMissed: 4 }), RangeError);
  assert.throws(() => on({ maxPeers: 0 }), RangeError);
  const m = on();
  assert.throws(() => m.observe('', 0), TypeError);
  assert.throws(() => m.observe('x'.repeat(129), 0), TypeError);
  assert.throws(() => m.observe('p', -1), RangeError);
  assert.throws(() => m.tick(NaN), RangeError);
});

test('snapshot counts only, no peer IDs', () => {
  const m = on(); m.observe('secret-peer-id', 0); m.tick(2000);
  const s = m.snapshot();
  assert.equal(s.suspect, 1); assert.equal(s.peers, 1);
  assert.ok(!JSON.stringify(s).includes('secret-peer-id'));
});

test('randomized run: states valid, dead never revives without forget', () => {
  const m = on({ maxPeers: 16 });
  let seed = 42; const rnd = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
  const dead = new Set(); let now = 0;
  for (let i = 0; i < 10000; i++) {
    now += Math.floor(rnd() * 500);
    const id = `p${Math.floor(rnd() * 20)}`;
    const r = rnd();
    if (r < 0.5) {
      const res = m.observe(id, now);
      if (dead.has(id)) assert.equal(res.accepted, false);
    } else if (r < 0.8) {
      for (const t of m.tick(now)) if (t.to === 'dead') dead.add(t.peerId);
    } else if (r < 0.9) {
      for (const id2 of m.dueProbes(now)) m.markProbeSent(id2, now);
    } else if (m.forget(id)) dead.delete(id);
    const s = m.snapshot();
    assert.equal(s.alive + s.suspect + s.dead, s.peers);
    assert.ok(s.peers <= 16);
  }
});
