
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochMtuGuard } from '../src/epoch-mtu-guard.js';

function enabled(opts) {
  return new EpochMtuGuard({ enabled: true, ...(opts || {}) });
}

test('disabled never withholds and holds no state', () => {
  const g = new EpochMtuGuard();
  assert.equal(g.enabled, false);
  assert.deepEqual(g.trySend('p1', 65536, 0),
    { allowed: true, reason: 'disabled', currentMtuBytes: null });
  assert.deepEqual(g.status('p1', 0),
    { state: 'disabled', currentMtuBytes: null });
  for (const fn of [
    () => g.register('p1', 0),
    () => g.beginProbe('p1', 1400, 0),
    () => g.confirmProbe('p1', 1, 0),
    () => g.failProbe('p1', 1, 0),
    () => g.expire('p1', 0),
    () => g.noteAcked('p1', 1200, 0),
    () => g.noteLost('p1', 1200, 0),
    () => g.notePathChange('p1', 0),
    () => g.unregister('p1'),
    () => g.abandon('p1'),
  ]) assert.throws(fn, /disabled/);
  const s = g.snapshot();
  assert.equal(s.peers, 0);
  assert.equal(s.registered, 0);
});

test('base mtu admits at/below, denies above whole unmutated', () => {
  const g = enabled();
  assert.deepEqual(g.register('p1', 100),
    { registered: true, currentMtuBytes: 1200 });
  assert.equal(g.trySend('p1', 1200, 100).reason, 'within-mtu');
  assert.equal(g.trySend('p1', 1, 100).allowed, true);
  const denied = g.trySend('p1', 1201, 100);
  assert.deepEqual(denied, { allowed: false, reason: 'exceeds-mtu',
    expired: false, currentMtuBytes: 1200 });
  assert.equal(g.status('p1', 100).currentMtuBytes, 1200);
  assert.equal(g.snapshot().deniedBytes, 1201);
});

test('probe lifecycle: bounded probe sends, confirm promotes', () => {
  const g = enabled();
  g.register('p1', 0);
  const p = g.beginProbe('p1', 1400, 0);
  assert.equal(p.started, true);
  assert.equal(p.probeSeq, 1);
  assert.equal(p.deadlineMs, 5000);
  // Oversized up to probeBytes admitted only as probes, max 3.
  for (let i = 0; i < 3; i++) {
    const r = g.trySend('p1', 1400, 10 + i);
    assert.equal(r.reason, 'mtu-probe');
    assert.equal(r.probeSendsRemaining, 2 - i);
  }
  const over = g.trySend('p1', 1400, 20);
  assert.equal(over.allowed, false);
  assert.equal(over.reason, 'probe-send-budget');
  // Above probeBytes still denied; within-mtu unaffected.
  assert.equal(g.trySend('p1', 1401, 21).reason, 'exceeds-mtu');
  assert.equal(g.trySend('p1', 1200, 22).reason, 'within-mtu');
  const c = g.confirmProbe('p1', 1, 30);
  assert.deepEqual(c, { confirmed: true, reason: 'mtu-promoted',
    currentMtuBytes: 1400 });
  assert.equal(g.trySend('p1', 1400, 31).reason, 'within-mtu');
  assert.equal(g.snapshot().peersAboveBase, 1);
});

test('re-begin while pending refused, resets nothing', () => {
  const g = enabled();
  g.register('p1', 0);
  g.beginProbe('p1', 1400, 0);
  g.trySend('p1', 1400, 10);
  for (const size of [1400, 1500]) {
    const r = g.beginProbe('p1', size, 100);
    assert.equal(r.started, false);
    assert.equal(r.reason, 'probe-pending');
    assert.equal(r.probeBytes, 1400);
    assert.equal(r.deadlineMs, 5000);
  }
  assert.equal(g.status('p1', 100).probeSendsRemaining, 2);
  assert.equal(g.snapshot().probesRefusedPending, 2);
});

test('probe not above current / above max refused or throws', () => {
  const g = enabled();
  g.register('p1', 0);
  const r = g.beginProbe('p1', 1200, 0);
  assert.equal(r.started, false);
  assert.equal(r.reason, 'not-above-current');
  assert.throws(() => g.beginProbe('p1', 9001, 0), /probeBytes/);
  assert.equal(g.snapshot().probesStarted, 0);
});

test('cooldown after fail blocks re-probe with exact retryAfter', () => {
  const g = enabled();
  g.register('p1', 0);
  g.beginProbe('p1', 1400, 0);
  g.failProbe('p1', 1, 1000);
  const r = g.beginProbe('p1', 1400, 2000);
  assert.equal(r.started, false);
  assert.equal(r.reason, 'probe-cooldown');
  assert.equal(r.retryAfterMs, 29000);
  const ok = g.beginProbe('p1', 1400, 31000);
  assert.equal(ok.started, true);
  assert.equal(ok.probeSeq, 2);
});

test('expiry at exactly deadline, counted once, never promotes', () => {
  const g = enabled();
  g.register('p1', 0);
  g.beginProbe('p1', 1400, 0);
  assert.equal(g.expire('p1', 4999).expired, false);
  assert.equal(g.expire('p1', 5000).expired, true);
  assert.equal(g.expire('p1', 5001).expired, false);
  assert.throws(() => g.confirmProbe('p1', 1, 5002), /no such probe/);
  assert.equal(g.status('p1', 5002).currentMtuBytes, 1200);
  assert.equal(g.snapshot().probesExpired, 1);
});

test('lazy expiry on trySend denies oversized, reason exact', () => {
  const g = enabled();
  g.register('p1', 0);
  g.beginProbe('p1', 1400, 0);
  const r = g.trySend('p1', 1400, 5000);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'exceeds-mtu');
  assert.equal(r.expired, true);
  // Cooldown runs from the observed resolution.
  const again = g.beginProbe('p1', 1400, 5000);
  assert.equal(again.reason, 'probe-cooldown');
  assert.equal(again.retryAfterMs, 30000);
});

test('confirm mismatch throws unmutated; probe still confirmable', () => {
  const g = enabled();
  g.register('p1', 0);
  g.beginProbe('p1', 1400, 0);
  assert.throws(() => g.confirmProbe('p1', 99, 10), /no such probe/);
  assert.throws(() => g.failProbe('p1', 99, 10), /no such probe/);
  assert.equal(g.confirmProbe('p1', 1, 20).currentMtuBytes, 1400);
});

test('black-hole: 3 consecutive large losses step down 3/4', () => {
  const g = enabled();
  g.register('p1', 0);
  assert.equal(g.noteLost('p1', 1200, 0).consecutiveLargeLosses, 1);
  assert.equal(g.noteLost('p1', 1200, 1).consecutiveLargeLosses, 2);
  const r = g.noteLost('p1', 1200, 2);
  assert.equal(r.reason, 'blackhole-stepdown');
  assert.equal(r.steppedDown, true);
  assert.equal(r.currentMtuBytes, 900);
  assert.equal(g.trySend('p1', 901, 3).allowed, false);
  assert.equal(g.trySend('p1', 900, 3).allowed, true);
  // Further streaks keep stepping toward the floor.
  for (let i = 0; i < 3; i++) g.noteLost('p1', 900, 10 + i);
  assert.equal(g.status('p1', 20).currentMtuBytes, 675);
  for (let i = 0; i < 3; i++) g.noteLost('p1', 675, 30 + i);
  assert.equal(g.status('p1', 40).currentMtuBytes, 576);
  assert.equal(g.snapshot().peersAtMin, 1);
  assert.equal(g.snapshot().blackholeStepdowns, 3);
});

test('large ack resets streak; small ack/loss touch nothing', () => {
  const g = enabled();
  g.register('p1', 0);
  g.noteLost('p1', 1200, 0);
  g.noteLost('p1', 1200, 1);
  assert.equal(g.noteLost('p1', 576, 2).reason, 'small-lost');
  assert.equal(g.noteAcked('p1', 100, 3).consecutiveLargeLosses, 2);
  assert.equal(g.noteAcked('p1', 577, 4).reason, 'large-acked');
  assert.equal(g.status('p1', 4).consecutiveLargeLosses, 0);
  g.noteLost('p1', 1200, 5);
  g.noteLost('p1', 1200, 6);
  assert.equal(g.status('p1', 6).currentMtuBytes, 1200);
});

test('mtu never below floor; no large streak at min', () => {
  const g = enabled({ baseMtuBytes: 576 });
  g.register('p1', 0);
  // 576 is not > min, so use a raised-then-stepped peer instead.
  const g2 = enabled();
  g2.register('p1', 0);
  let now = 0;
  while (g2.status('p1', now).currentMtuBytes > 576) {
    const mtu = g2.status('p1', now).currentMtuBytes;
    for (let i = 0; i < 3; i++) g2.noteLost('p1', mtu, now++);
  }
  // At 576 no datagram is "large", streak cannot build: floor holds.
  for (let i = 0; i < 5; i++) {
    assert.equal(g2.noteLost('p1', 576, now++).reason, 'small-lost');
  }
  assert.equal(g2.status('p1', now).currentMtuBytes, 576);
  assert.equal(g.snapshot().peersAtBase, 1);
});

test('step-down cancels outstanding probe and starts cooldown', () => {
  const g = enabled();
  g.register('p1', 0);
  g.beginProbe('p1', 1400, 0);
  g.noteLost('p1', 1200, 1);
  g.noteLost('p1', 1200, 2);
  const r = g.noteLost('p1', 1200, 3);
  assert.equal(r.currentMtuBytes, 900);
  assert.equal(g.status('p1', 3).state, 'settled');
  assert.equal(g.snapshot().probesCancelledBlackhole, 1);
  assert.throws(() => g.confirmProbe('p1', 1, 4), /no such probe/);
  assert.equal(g.beginProbe('p1', 1000, 4).reason, 'probe-cooldown');
});

test('probe-sized loss counted, does not feed black-hole streak', () => {
  const g = enabled();
  g.register('p1', 0);
  g.beginProbe('p1', 1400, 0);
  g.trySend('p1', 1400, 1);
  const r = g.noteLost('p1', 1400, 2);
  assert.equal(r.reason, 'probe-loss');
  assert.equal(r.consecutiveLargeLosses, 0);
  assert.equal(r.currentMtuBytes, 1200);
  // Probe still resolvable by caller.
  assert.equal(g.failProbe('p1', 1, 3).failed, true);
});

test('ack/loss above current mtu (non-probe) throws unmutated', () => {
  const g = enabled();
  g.register('p1', 0);
  g.noteLost('p1', 1200, 0);
  assert.throws(() => g.noteLost('p1', 1201, 1), /above current mtu/);
  assert.throws(() => g.noteAcked('p1', 1201, 1), /above current mtu/);
  assert.equal(g.status('p1', 1).consecutiveLargeLosses, 1);
  assert.equal(g.snapshot().largeLost, 1);
});

test('path change resets to base, cancels probe, keeps cooldown', () => {
  const g = enabled();
  g.register('p1', 0);
  g.beginProbe('p1', 1400, 0);
  g.confirmProbe('p1', 1, 10);
  assert.equal(g.status('p1', 10).currentMtuBytes, 1400);
  const r = g.notePathChange('p1', 40000);
  assert.equal(r.changed, true);
  assert.equal(r.currentMtuBytes, 1200);
  // Probe pending at path change: cancelled + counted.
  g.beginProbe('p1', 1400, 40000);
  const r2 = g.notePathChange('p1', 40100);
  assert.equal(r2.probeCooldownRemainingMs, 30000);
  assert.equal(g.snapshot().probesCancelledPathChange, 1);
  assert.equal(g.snapshot().pathResets, 2);
  assert.equal(g.beginProbe('p1', 1400, 40200).reason,
    'probe-cooldown');
});

test('bounds: table full, duplicate, unknown, clock regression', () => {
  const g = enabled({ maxPeers: 2 });
  g.register('a', 10);
  g.register('b', 10);
  assert.throws(() => g.register('c', 10), /peer table full/);
  assert.throws(() => g.register('a', 10), /already registered/);
  assert.throws(() => g.trySend('nope', 100, 10), /unknown peer/);
  assert.throws(() => g.beginProbe('nope', 1400, 10), /unknown peer/);
  assert.equal(g.snapshot().peers, 2);
  g.trySend('a', 100, 20);
  assert.throws(() => g.trySend('a', 100, 19), /clock regression/);
  assert.throws(() => g.noteLost('a', 1200, 19), /clock regression/);
  assert.equal(g.status('a', 20).consecutiveLargeLosses, 0);
});

test('invalid options and inputs throw', () => {
  assert.throws(() => new EpochMtuGuard({ enabled: 'yes' }), /boolean/);
  assert.throws(() => enabled({ minMtuBytes: 1300 }), /minMtuBytes <=/);
  assert.throws(() => enabled({ baseMtuBytes: 9500 }), /minMtuBytes <=/);
  assert.throws(() => enabled({ maxMtuBytes: 100 }), /maxMtuBytes/);
  assert.throws(() => enabled({ probeTtlMs: 0 }), /probeTtlMs/);
  assert.throws(() => enabled({ maxDatagramBytes: 1000 }),
    /maxDatagramBytes/);
  const g = enabled();
  g.register('p1', 0);
  assert.throws(() => g.trySend('p1', 0, 0), /bytes/);
  assert.throws(() => g.trySend('p1', 65537, 0), /bytes/);
  assert.throws(() => g.trySend('p1', 1.5, 0), /bytes/);
  assert.throws(() => g.register('', 0), /peerId/);
  assert.throws(() => g.register('x'.repeat(129), 0), /peerId/);
  assert.throws(() => g.trySend('p1', 100, -1), /nowMs/);
});

test('probe deadline overflow throws unmutated', () => {
  const g = enabled();
  const t0 = Number.MAX_SAFE_INTEGER - 1000;
  g.register('p1', t0);
  assert.throws(() => g.beginProbe('p1', 1400, t0), /overflow/);
  assert.equal(g.snapshot().probesStarted, 0);
  assert.equal(g.status('p1', t0).state, 'settled');
});

test('unregister refuses pending probe; abandon is counted', () => {
  const g = enabled();
  g.register('p1', 0);
  g.beginProbe('p1', 1400, 0);
  assert.throws(() => g.unregister('p1'), /probe pending/);
  assert.deepEqual(g.abandon('p1'), { abandoned: true });
  assert.throws(() => g.abandon('p1'), /unknown peer/);
  g.register('p2', 0);
  assert.deepEqual(g.unregister('p2'), { unregistered: true });
  const s = g.snapshot();
  assert.equal(s.abandoned, 1);
  assert.equal(s.unregistered, 1);
  assert.equal(s.peers, 0);
});

test('peer isolation: mtu/probe/streak not shared', () => {
  const g = enabled();
  g.register('a', 0);
  g.register('b', 0);
  g.beginProbe('a', 1400, 0);
  g.confirmProbe('a', 1, 1);
  for (let i = 0; i < 3; i++) g.noteLost('b', 1200, 2 + i);
  assert.equal(g.status('a', 10).currentMtuBytes, 1400);
  assert.equal(g.status('b', 10).currentMtuBytes, 900);
  const s = g.snapshot();
  assert.equal(s.peersAboveBase, 1);
  assert.equal(s.peersBelowBase, 1);
  assert.equal(s.peersAtBase, 0);
});

test('snapshot counts only, no peer ids', () => {
  const g = enabled();
  g.register('secret-peer-id', 0);
  g.beginProbe('secret-peer-id', 1400, 0);
  const s = g.snapshot();
  assert.equal(JSON.stringify(s).includes('secret-peer-id'), false);
  assert.equal(s.peers, 1);
  assert.equal(s.peersWithProbe, 1);
  for (const v of Object.values(s)) {
    assert.ok(typeof v === 'number' || typeof v === 'boolean');
  }
});

test('randomized run vs model invariants (seeded, 10000 steps)', () => {
  const g = enabled({ probeCooldownMs: 100, probeTtlMs: 50 });
  const peers = ['a', 'b', 'c'];
  for (const p of peers) g.register(p, 0);
  let seed = 0x2f6e2b1;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };
  let now = 0;
  let confirmed = 0;
  for (let step = 0; step < 10000; step++) {
    now += Math.floor(rnd() * 20);
    const peer = peers[Math.floor(rnd() * peers.length)];
    const st = g.status(peer, now);
    assert.ok(st.currentMtuBytes >= 576 && st.currentMtuBytes <= 9000);
    if (st.probeBytes !== null) {
      assert.ok(st.probeBytes > st.currentMtuBytes);
      assert.ok(st.probeSendsRemaining >= 0);
    }
    const op = Math.floor(rnd() * 6);
    try {
      if (op === 0) {
        const bytes = 1 + Math.floor(rnd() * 2000);
        const r = g.trySend(peer, bytes, now);
        if (r.allowed && r.reason === 'within-mtu') {
          assert.ok(bytes <= r.currentMtuBytes);
        }
        if (r.allowed && r.reason === 'mtu-probe') {
          assert.ok(bytes > r.currentMtuBytes &&
            bytes <= r.probeBytes);
        }
        if (!r.allowed) assert.ok(bytes > r.currentMtuBytes);
      } else if (op === 1) {
        g.beginProbe(peer, 577 + Math.floor(rnd() * 2000), now);
      } else if (op === 2) {
        const seq = 1 + Math.floor(rnd() * 20);
        const before = g.status(peer, now).currentMtuBytes;
        const r = g.confirmProbe(peer, seq, now);
        confirmed += 1;
        assert.ok(r.currentMtuBytes > before);
      } else if (op === 3) {
        g.failProbe(peer, 1 + Math.floor(rnd() * 20), now);
      } else if (op === 4) {
        const mtu = g.status(peer, now).currentMtuBytes;
        g.noteLost(peer, 1 + Math.floor(rnd() * mtu), now);
      } else {
        const mtu = g.status(peer, now).currentMtuBytes;
        if (rnd() < 0.1) g.notePathChange(peer, now);
        else g.noteAcked(peer, 1 + Math.floor(rnd() * mtu), now);
      }
    } catch (err) {
      assert.match(err.message,
        /no such probe|expired before confirmation/);
    }
  }
  const s = g.snapshot();
  assert.equal(s.probesConfirmed, confirmed);
  assert.equal(s.peers, 3);
  assert.equal(s.peersAtMin + 0 <= 3, true);
  assert.equal(
    s.probesStarted,
    s.probesConfirmed + s.probesFailed + s.probesExpired +
      s.probesCancelledBlackhole + s.probesCancelledPathChange +
      s.peersWithProbe);
});
