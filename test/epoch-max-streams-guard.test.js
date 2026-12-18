
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochMaxStreamsGuard } from '../src/epoch-max-streams-guard.js';

function enabled(extra = {}) {
  return new EpochMaxStreamsGuard({
    enabled: true,
    initialBidiLimit: 2, initialUniLimit: 1,
    advertisedBidiLimit: 2, advertisedUniLimit: 1,
    maxLimitCap: 10,
    ...extra,
  });
}

test('disabled by default: holds no state, reset throws', () => {
  const g = new EpochMaxStreamsGuard();
  assert.equal(g.openStream('bidi').status, 'disabled');
  assert.equal(g.closeStream('bidi').status, 'disabled');
  assert.equal(g.noteLimitUpdate('bidi', 99).status, 'disabled');
  assert.equal(g.notePeerStreamOpened('uni').status, 'disabled');
  assert.equal(g.raiseAdvertisedLimit('uni', 99).status, 'disabled');
  assert.equal(g.noteBlockedSent('bidi').status, 'disabled');
  assert.deepEqual(g.canOpen('bidi'), { allowed: false, reason: 'disabled' });
  assert.equal(g.available('bidi'), 0);
  assert.throws(() => g.reset(), RangeError);
  const s = g.snapshot();
  assert.equal(s.state, 'disabled');
  assert.equal(s.bidi.opened + s.uni.peerOpened + s.counts.opened, 0);
});

test('cumulative limit: closing never refunds credit', () => {
  const g = enabled();
  assert.deepEqual(g.openStream('bidi'), { status: 'ok', kind: 'bidi', sequence: 0 });
  assert.deepEqual(g.openStream('bidi'), { status: 'ok', kind: 'bidi', sequence: 1 });
  g.closeStream('bidi');
  g.closeStream('bidi');
  assert.equal(g.snapshot().bidi.active, 0);
  // Both slots spent forever until the peer raises the limit.
  assert.deepEqual(g.openStream('bidi'),
    { status: 'denied', reason: 'stream-limit', kind: 'bidi' });
  assert.equal(g.available('bidi'), 0);
  assert.equal(g.canOpen('bidi').allowed, false);
  // Classes are independent.
  assert.equal(g.openStream('uni').status, 'ok');
});

test('limit update: raise admits more, equal is retransmit, blocked clears', () => {
  const g = enabled();
  g.openStream('uni');
  assert.equal(g.openStream('uni').status, 'denied');
  assert.equal(g.shouldSendBlocked('uni').allowed, true);
  assert.deepEqual(g.noteLimitUpdate('uni', 1),
    { status: 'ok', kind: 'uni', limit: 1, raised: false });
  assert.equal(g.shouldSendBlocked('uni').allowed, true); // retransmit clears nothing
  assert.deepEqual(g.noteLimitUpdate('uni', 3),
    { status: 'ok', kind: 'uni', limit: 3, raised: true });
  assert.equal(g.shouldSendBlocked('uni').allowed, false);
  assert.equal(g.available('uni'), 2);
  assert.equal(g.openStream('uni').sequence, 1); // sequence never reused
  const c = g.snapshot().counts;
  assert.equal(c.limitRetransmits, 1);
  assert.equal(c.limitUpdates, 1);
  assert.equal(c.deniedOpens, 1);
});

test('blocked episode: one signal per episode, spurious signal throws unmutated', () => {
  const g = enabled();
  assert.throws(() => g.noteBlockedSent('bidi'), RangeError);
  g.openStream('bidi'); g.openStream('bidi');
  g.openStream('bidi'); g.openStream('bidi'); // two denials, one episode
  assert.equal(g.noteBlockedSent('bidi').status, 'ok');
  assert.equal(g.shouldSendBlocked('bidi').allowed, false);
  assert.throws(() => g.noteBlockedSent('bidi'), RangeError);
  assert.equal(g.snapshot().counts.blockedSent, 1);
  assert.equal(g.snapshot().counts.deniedOpens, 2);
});

test('regressed or over-cap peer limit latches failed, only reset clears', () => {
  for (const bad of [1, 11]) { // below current 2; above cap 10
    const g = enabled();
    g.openStream('bidi');
    const r = g.noteLimitUpdate('bidi', bad);
    assert.equal(r.status, 'failed');
    assert.equal(g.snapshot().state, 'failed');
    assert.equal(g.snapshot().bidi.limit, 2); // unmutated besides latch
    assert.equal(g.openStream('bidi').status, 'failed');
    assert.equal(g.noteLimitUpdate('bidi', 5).status, 'failed'); // good event, still latched
    assert.equal(g.snapshot().counts.rejectedAfterFailure, 2);
    assert.equal(g.canOpen('bidi').reason, 'latched-failed');
    g.reset();
    assert.equal(g.snapshot().state, 'active');
    assert.equal(g.openStream('bidi').sequence, 0);
  }
});

test('receiver side: peer exceeding advertised cumulative limit latches', () => {
  const g = enabled();
  assert.equal(g.notePeerStreamOpened('bidi').sequence, 0);
  assert.equal(g.notePeerStreamOpened('bidi').sequence, 1);
  g.notePeerStreamClosed('bidi');
  g.notePeerStreamClosed('bidi');
  // Closed both, still no refund: third peer stream violates.
  const r = g.notePeerStreamOpened('bidi');
  assert.deepEqual(r, { status: 'failed', reason: 'peer-exceeded-advertised-limit' });
  assert.equal(g.snapshot().bidi.peerOpened, 2);
});

test('raiseAdvertisedLimit: strictly increasing within cap, denied unmutated', () => {
  const g = enabled();
  assert.deepEqual(g.raiseAdvertisedLimit('uni', 1),
    { status: 'denied', reason: 'not-increasing', kind: 'uni' });
  assert.deepEqual(g.raiseAdvertisedLimit('uni', 11),
    { status: 'denied', reason: 'over-cap', kind: 'uni' });
  assert.equal(g.snapshot().uni.advertised, 1);
  assert.deepEqual(g.raiseAdvertisedLimit('uni', 4),
    { status: 'ok', kind: 'uni', advertised: 4 });
  assert.equal(g.snapshot().counts.deniedRaises, 2);
  assert.equal(g.snapshot().counts.advertisedRaises, 1);
  // Raised advertised limit now admits the peer.
  g.notePeerStreamOpened('uni');
  assert.equal(g.notePeerStreamOpened('uni').status, 'ok');
});

test('caller bugs and invalid input throw unmutated', () => {
  const g = enabled();
  const before = JSON.stringify(g.snapshot());
  assert.throws(() => g.closeStream('bidi'), RangeError);
  assert.throws(() => g.notePeerStreamClosed('uni'), RangeError);
  assert.throws(() => g.openStream('both'), TypeError);
  assert.throws(() => g.noteLimitUpdate('bidi', -1), RangeError);
  assert.throws(() => g.noteLimitUpdate('bidi', 1.5), RangeError);
  assert.throws(() => g.raiseAdvertisedLimit('bidi', 'x'), RangeError);
  assert.equal(JSON.stringify(g.snapshot()), before);
  assert.throws(() => new EpochMaxStreamsGuard({ enabled: true, nope: 1 }), TypeError);
  assert.throws(() => new EpochMaxStreamsGuard({ enabled: 'yes' }), TypeError);
  assert.throws(
    () => new EpochMaxStreamsGuard({ enabled: true, initialBidiLimit: 5, maxLimitCap: 4 }),
    RangeError);
});

test('snapshot is counts/limits only, frozen, no IDs', () => {
  const g = enabled();
  g.openStream('bidi');
  const s = g.snapshot();
  assert.ok(Object.isFrozen(s) && Object.isFrozen(s.bidi) && Object.isFrozen(s.counts));
  assert.deepEqual(Object.keys(s).sort(), ['bidi', 'counts', 'state', 'uni']);
  assert.deepEqual(Object.keys(s.bidi).sort(),
    ['active', 'advertised', 'blockedPending', 'limit', 'opened', 'peerActive', 'peerOpened']);
});

// Deterministic PRNG (mulberry32) for the randomized model check.
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test('randomized model: 200 trials x 200 steps vs independent model', () => {
  const CAP = 12;
  const rand = rng(0x5eed49);
  let steps = 0;
  for (let trial = 0; trial < 200; trial += 1) {
    const g = new EpochMaxStreamsGuard({
      enabled: true, initialBidiLimit: 3, initialUniLimit: 2,
      advertisedBidiLimit: 3, advertisedUniLimit: 2, maxLimitCap: CAP,
    });
    // Independent model, written from the spec, not the code.
    const m = {
      failed: false,
      per: {
        bidi: { limit: 3, opened: 0, active: 0, blocked: false, adv: 3, pOpened: 0, pActive: 0 },
        uni: { limit: 2, opened: 0, active: 0, blocked: false, adv: 2, pOpened: 0, pActive: 0 },
      },
    };
    for (let step = 0; step < 200; step += 1) {
      steps += 1;
      const kind = rand() < 0.5 ? 'bidi' : 'uni';
      const p = m.per[kind];
      const op = Math.floor(rand() * 7);
      if (op === 0) { // open
        const r = g.openStream(kind);
        if (m.failed) assert.equal(r.status, 'failed');
        else if (p.opened >= p.limit) {
          assert.equal(r.status, 'denied'); p.blocked = true;
        } else {
          assert.equal(r.status, 'ok'); assert.equal(r.sequence, p.opened);
          p.opened += 1; p.active += 1;
        }
      } else if (op === 1) { // close
        if (!m.failed && p.active === 0) assert.throws(() => g.closeStream(kind), RangeError);
        else {
          const r = g.closeStream(kind);
          if (m.failed) assert.equal(r.status, 'failed');
          else { assert.equal(r.status, 'ok'); p.active -= 1; }
        }
      } else if (op === 2) { // peer limit update, sometimes violating
        const nl = Math.floor(rand() * (CAP + 4));
        const r = g.noteLimitUpdate(kind, nl);
        if (m.failed) assert.equal(r.status, 'failed');
        else if (nl < p.limit || nl > CAP) { assert.equal(r.status, 'failed'); m.failed = true; }
        else {
          assert.equal(r.status, 'ok');
          if (nl > p.limit) { p.limit = nl; p.blocked = false; }
        }
      } else if (op === 3) { // peer opens
        const r = g.notePeerStreamOpened(kind);
        if (m.failed) assert.equal(r.status, 'failed');
        else if (p.pOpened >= p.adv) { assert.equal(r.status, 'failed'); m.failed = true; }
        else {
          assert.equal(r.status, 'ok'); assert.equal(r.sequence, p.pOpened);
          p.pOpened += 1; p.pActive += 1;
        }
      } else if (op === 4) { // peer closes
        if (!m.failed && p.pActive === 0) {
          assert.throws(() => g.notePeerStreamClosed(kind), RangeError);
        } else {
          const r = g.notePeerStreamClosed(kind);
          if (m.failed) assert.equal(r.status, 'failed');
          else { assert.equal(r.status, 'ok'); p.pActive -= 1; }
        }
      } else if (op === 5) { // raise advertised
        const nl = Math.floor(rand() * (CAP + 4));
        const r = g.raiseAdvertisedLimit(kind, nl);
        if (m.failed) assert.equal(r.status, 'failed');
        else if (nl <= p.adv || nl > CAP) assert.equal(r.status, 'denied');
        else { assert.equal(r.status, 'ok'); p.adv = nl; }
      } else { // blocked signal
        if (!m.failed && !p.blocked) assert.throws(() => g.noteBlockedSent(kind), RangeError);
        else {
          const r = g.noteBlockedSent(kind);
          if (m.failed) assert.equal(r.status, 'failed');
          else { assert.equal(r.status, 'ok'); p.blocked = false; }
        }
      }
      const s = g.snapshot();
      assert.equal(s.state, m.failed ? 'failed' : 'active');
      for (const k of ['bidi', 'uni']) {
        assert.equal(s[k].limit, m.per[k].limit);
        assert.equal(s[k].opened, m.per[k].opened);
        assert.equal(s[k].active, m.per[k].active);
        assert.equal(s[k].blockedPending, m.per[k].blocked ? 1 : 0);
        assert.equal(s[k].advertised, m.per[k].adv);
        assert.equal(s[k].peerOpened, m.per[k].pOpened);
        assert.equal(s[k].peerActive, m.per[k].pActive);
        assert.ok(s[k].opened <= s[k].limit, 'cumulative bound never exceeded');
        assert.ok(s[k].peerOpened <= s[k].advertised, 'advertised bound never exceeded');
      }
    }
  }
  assert.equal(steps, 40000);
});
