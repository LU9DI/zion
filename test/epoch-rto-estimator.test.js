
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochRtoEstimator } from '../src/epoch-rto-estimator.js';

test('disabled by default: records nothing, reports initial RTO', () => {
  const e = new EpochRtoEstimator();
  assert.deepEqual(e.observe('peer-a', 50),
    { accepted: false, rtoMs: 1000, reason: 'disabled' });
  assert.deepEqual(e.onTimeout('peer-a'),
    { backedOff: false, rtoMs: 1000, reason: 'disabled' });
  assert.equal(e.rto('peer-a'), 1000);
  assert.equal(e.snapshot().peers, 0);
  assert.equal(e.snapshot().accepted, 0);
});

test('first sample: SRTT=R, RTTVAR=R/2, RTO=R+4*(R/2)=3R', () => {
  const e = new EpochRtoEstimator({ enabled: true });
  assert.deepEqual(e.observe('p', 200),
    { accepted: true, rtoMs: 600, reason: 'accepted' });
  assert.equal(e.rto('p'), 600);
});

test('steady samples converge RTO toward the RTT', () => {
  const e = new EpochRtoEstimator({ enabled: true });
  let rto;
  for (let i = 0; i < 50; i += 1) rto = e.observe('p', 200).rtoMs;
  assert.ok(rto > 200 && rto < 210, 'rto=' + rto);
});

test('a latency spike raises RTO above the new RTT', () => {
  const e = new EpochRtoEstimator({ enabled: true });
  for (let i = 0; i < 20; i += 1) e.observe('p', 100);
  const rto = e.observe('p', 800).rtoMs;
  assert.ok(rto > 800, 'rto=' + rto);
});

test('RTO is clamped to [minRtoMs, maxRtoMs]', () => {
  const e = new EpochRtoEstimator({
    enabled: true, minRtoMs: 100, maxRtoMs: 5000, initialRtoMs: 1000,
  });
  assert.equal(e.observe('fast', 1).rtoMs, 100); // 3ms -> floor
  assert.equal(e.observe('slow', 60000).rtoMs, 5000); // 180s -> cap
});

test("Karn's rule: retransmitted sample ignored, mutates nothing, creates no peer", () => {
  const e = new EpochRtoEstimator({ enabled: true });
  e.observe('p', 200);
  assert.deepEqual(e.observe('p', 5000, { retransmitted: true }),
    { accepted: false, rtoMs: 600, reason: 'karn-ignored' });
  assert.equal(e.rto('p'), 600);
  assert.equal(e.observe('ghost', 10, { retransmitted: true }).reason, 'karn-ignored');
  assert.equal(e.snapshot().peers, 1);
  assert.equal(e.snapshot().karnIgnored, 2);
});

test('timeout doubles effective RTO, capped at maxRtoMs', () => {
  const e = new EpochRtoEstimator({ enabled: true, maxRtoMs: 4000 });
  e.observe('p', 200); // base 600
  assert.equal(e.onTimeout('p').rtoMs, 1200);
  assert.equal(e.onTimeout('p').rtoMs, 2400);
  assert.equal(e.onTimeout('p').rtoMs, 4000); // 4800 -> cap
  assert.equal(e.onTimeout('p').rtoMs, 4000); // stays capped
  assert.equal(e.snapshot().timeouts, 4);
  assert.equal(e.snapshot().backedOffPeers, 1);
});

test('timeout for unknown peer backs off from initial RTO', () => {
  const e = new EpochRtoEstimator({ enabled: true });
  assert.equal(e.onTimeout('new').rtoMs, 2000);
  assert.equal(e.snapshot().peers, 1);
});

test('accepted sample resets backoff exponent', () => {
  const e = new EpochRtoEstimator({ enabled: true });
  e.observe('p', 200);
  e.onTimeout('p'); e.onTimeout('p');
  assert.equal(e.rto('p'), 2400);
  const r = e.observe('p', 200);
  assert.ok(r.rtoMs < 600, 'rto=' + r.rtoMs); // recomputed, no backoff
  assert.equal(e.snapshot().backedOffPeers, 0);
});

test('peers are independent', () => {
  const e = new EpochRtoEstimator({ enabled: true });
  e.observe('p1', 100);
  e.observe('p2', 1000);
  assert.equal(e.rto('p1'), 300);
  assert.equal(e.rto('p2'), 3000);
  e.onTimeout('p1');
  assert.equal(e.rto('p2'), 3000);
});

test('full table fails closed for unknown peers, never evicts', () => {
  const e = new EpochRtoEstimator({ enabled: true, maxPeers: 2 });
  e.observe('p1', 100); e.observe('p2', 100);
  assert.deepEqual(e.observe('p3', 100),
    { accepted: false, rtoMs: 1000, reason: 'table-full' });
  assert.equal(e.onTimeout('p3').reason, 'table-full');
  assert.equal(e.rto('p1'), 300); // tracked peer untouched
  assert.equal(e.snapshot().peers, 2);
  assert.equal(e.snapshot().tableFull, 2);
  assert.equal(e.forget('p1'), true);
  assert.equal(e.observe('p3', 100).accepted, true); // slot freed
});

test('rto() never creates a peer', () => {
  const e = new EpochRtoEstimator({ enabled: true });
  assert.equal(e.rto('nobody'), 1000);
  assert.equal(e.snapshot().peers, 0);
});

test('invalid input/options throw and mutate nothing', () => {
  const e = new EpochRtoEstimator({ enabled: true });
  e.observe('p', 200);
  for (const bad of ['', 42, null, 'x'.repeat(129)]) {
    assert.throws(() => e.observe(bad, 100), TypeError);
    assert.throws(() => e.onTimeout(bad), TypeError);
    assert.throws(() => e.rto(bad), TypeError);
  }
  for (const bad of [0, -1, NaN, Infinity, '100', 60001]) {
    assert.throws(() => e.observe('p', bad), RangeError);
  }
  assert.throws(() => e.observe('p', 100, { retransmitted: 'yes' }), TypeError);
  assert.throws(() => new EpochRtoEstimator({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochRtoEstimator({ maxPeers: 0 }), RangeError);
  assert.throws(() => new EpochRtoEstimator({ minRtoMs: 2000, maxRtoMs: 1000 }), RangeError);
  assert.throws(() => new EpochRtoEstimator({ initialRtoMs: 50 }), RangeError);
  assert.equal(e.rto('p'), 600);
  assert.equal(e.snapshot().accepted, 1);
  assert.equal(e.snapshot().peers, 1);
});

test('snapshot is counts only, no peer IDs', () => {
  const e = new EpochRtoEstimator({ enabled: true });
  e.observe('secret-peer-id', 200);
  e.onTimeout('secret-peer-id');
  const snap = e.snapshot();
  assert.deepEqual(Object.keys(snap).sort(),
    ['accepted', 'backedOffPeers', 'enabled', 'karnIgnored', 'peers', 'tableFull', 'timeouts']);
  assert.ok(!JSON.stringify(snap).includes('secret-peer-id'));
});

test('10,000 samples: RTO always finite and within clamps', () => {
  const e = new EpochRtoEstimator({ enabled: true });
  let seed = 42;
  const rand = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
  for (let i = 0; i < 10000; i += 1) {
    const r = e.observe('p', 1 + rand() * 5000, { retransmitted: rand() < 0.1 });
    assert.ok(Number.isFinite(r.rtoMs) && r.rtoMs >= 100 && r.rtoMs <= 60000);
    if (i % 997 === 0) e.onTimeout('p');
  }
  const snap = e.snapshot();
  assert.equal(snap.accepted + snap.karnIgnored, 10000);
  assert.equal(snap.peers, 1);
});
