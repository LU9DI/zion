
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochKeyUpdateGuard } from '../src/epoch-key-update-guard.js';

function enabled(extra = {}) {
  return new EpochKeyUpdateGuard({
    enabled: true, minCellsBetweenUpdates: 4, minUpdateIntervalMs: 100,
    minPeerUpdateIntervalMs: 100, oldKeyGraceMs: 300, ...extra,
  });
}

test('disabled by default: no state, everything disabled, reset throws', () => {
  const g = new EpochKeyUpdateGuard();
  assert.equal(g.initiate(0).status, 'disabled');
  assert.equal(g.notePeerUpdate(0).status, 'disabled');
  assert.equal(g.noteHandshakeConfirmed(0).status, 'disabled');
  assert.equal(g.noteCellsSent(10, 0).status, 'disabled');
  assert.deepEqual(g.canInitiate(0), { allowed: false, reason: 'disabled' });
  assert.equal(g.classifyPhase(1, 0).class, null);
  assert.throws(() => g.reset(), RangeError);
  const s = g.snapshot();
  assert.equal(s.state, 'disabled');
  assert.equal(s.generation, 0);
  assert.ok(Object.values(s.counts).every((v) => v === 0));
});

test('constructor validates options strictly', () => {
  assert.throws(() => new EpochKeyUpdateGuard({ bogus: 1 }), TypeError);
  assert.throws(() => new EpochKeyUpdateGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochKeyUpdateGuard({ minCellsBetweenUpdates: -1 }), RangeError);
  assert.throws(() => new EpochKeyUpdateGuard({ oldKeyGraceMs: 1.5 }), RangeError);
  assert.throws(() => new EpochKeyUpdateGuard(null), TypeError);
});

test('initiate denied before handshake confirmation, unmutated', () => {
  const g = enabled();
  g.noteCellsSent(100, 0);
  assert.deepEqual(g.initiate(0), { status: 'denied', reason: 'handshake-not-confirmed' });
  assert.equal(g.snapshot().generation, 0);
  assert.equal(g.snapshot().counts.deniedInitiations, 1);
});

test('cooldowns: cells floor then time floor, then success flips phase', () => {
  const g = enabled();
  g.noteHandshakeConfirmed(0);
  assert.equal(g.initiate(0).reason, 'cooldown-cells');
  g.noteCellsSent(4, 0);
  const r = g.initiate(0);
  assert.deepEqual(r, { status: 'ok', generation: 1, phase: 1 });
  assert.equal(g.initiate(10).reason, 'update-in-flight');
  g.noteUpdateAcked(10);
  g.noteCellsSent(4, 10);
  assert.equal(g.initiate(50).reason, 'cooldown-time');
  assert.deepEqual(g.initiate(100), { status: 'ok', generation: 2, phase: 0 });
});

test('acking with nothing in flight / no ack owed throws unmutated', () => {
  const g = enabled();
  g.noteHandshakeConfirmed(0);
  assert.throws(() => g.noteUpdateAcked(0), RangeError);
  assert.throws(() => g.noteAckSent(0), RangeError);
  assert.equal(g.snapshot().generation, 0);
  assert.equal(g.snapshot().counts.updateAcks, 0);
});

test('peer update: ack owed blocks own initiation until ack sent', () => {
  const g = enabled();
  g.noteHandshakeConfirmed(0);
  const r = g.notePeerUpdate(0);
  assert.deepEqual(r, { status: 'ok', generation: 1, phase: 1, ackOwed: true });
  g.noteCellsSent(100, 1000);
  assert.equal(g.initiate(1000).reason, 'peer-update-unacked');
  g.noteAckSent(1000);
  assert.equal(g.initiate(1000).status, 'ok');
  assert.equal(g.snapshot().generation, 2);
});

test('peer violations latch failed and only reset clears', () => {
  // before handshake
  let g = enabled();
  assert.deepEqual(g.notePeerUpdate(0),
    { status: 'failed', reason: 'peer-update-before-handshake' });
  assert.equal(g.noteHandshakeConfirmed(1).status, 'failed');
  assert.equal(g.snapshot().counts.rejectedAfterFailure, 1);
  g.reset();
  assert.equal(g.snapshot().state, 'active');
  assert.equal(g.snapshot().generation, 0);

  // second peer update before our ack
  g = enabled();
  g.noteHandshakeConfirmed(0);
  g.notePeerUpdate(0);
  assert.equal(g.notePeerUpdate(1000).reason, 'peer-update-before-ack');
  assert.equal(g.snapshot().generation, 1); // latching event mutated nothing else

  // simultaneous update
  g = enabled();
  g.noteHandshakeConfirmed(0);
  g.noteCellsSent(4, 0);
  g.initiate(0);
  assert.equal(g.notePeerUpdate(10).reason, 'simultaneous-update');

  // churn: acked promptly but faster than floor interval
  g = enabled();
  g.noteHandshakeConfirmed(0);
  g.notePeerUpdate(0);
  g.noteAckSent(0);
  assert.equal(g.notePeerUpdate(50).reason, 'peer-update-churn');
  g.reset();
  g.noteHandshakeConfirmed(0);
  g.notePeerUpdate(0);
  g.noteAckSent(0);
  assert.equal(g.notePeerUpdate(100).status, 'ok'); // exactly at floor: allowed
});

test('old-key grace: previous phase only inside window, discard gated', () => {
  const g = enabled();
  g.noteHandshakeConfirmed(0);
  assert.equal(g.classifyPhase(1, 0).class, 'stale'); // gen 0: no previous
  g.noteCellsSent(4, 0);
  g.initiate(0); // gen 1, deadline 300
  assert.equal(g.classifyPhase(1, 0).class, 'current');
  assert.equal(g.classifyPhase(0, 299).class, 'previous');
  assert.deepEqual(g.canDiscardOldKeys(299),
    { allowed: false, reason: 'grace-not-elapsed' });
  assert.throws(() => g.noteOldKeysDiscarded(299), RangeError);
  assert.equal(g.classifyPhase(0, 300).class, 'stale'); // deadline exclusive
  assert.equal(g.canDiscardOldKeys(300).allowed, true);
  g.noteOldKeysDiscarded(300);
  assert.equal(g.snapshot().oldKeysHeld, 0);
  assert.throws(() => g.noteOldKeysDiscarded(300), RangeError);
  const c = g.snapshot().counts;
  assert.equal(c.phaseCurrent, 1);
  assert.equal(c.phasePrevious, 1);
  assert.equal(c.phaseStale, 2);
});

test('invalid input and clock regression throw unmutated', () => {
  const g = enabled();
  g.noteHandshakeConfirmed(100);
  assert.throws(() => g.initiate(99), RangeError);
  assert.throws(() => g.noteCellsSent(0, 100), RangeError);
  assert.throws(() => g.classifyPhase(2, 100), RangeError);
  assert.throws(() => g.notePeerUpdate(-1), RangeError);
  assert.equal(g.snapshot().generation, 0);
  assert.equal(g.snapshot().counts.failures, 0);
});

test('snapshot carries counts/flags only, no timestamps or ids', () => {
  const g = enabled();
  g.noteHandshakeConfirmed(12345);
  g.noteCellsSent(4, 12345);
  g.initiate(12345);
  const s = g.snapshot();
  assert.deepEqual(Object.keys(s).sort(), [
    'counts', 'generation', 'handshakeConfirmed', 'oldKeysHeld',
    'ownUpdateInFlight', 'peerAckOwed', 'state',
  ]);
  assert.ok(!JSON.stringify(s).includes('12345'));
});

// Deterministic randomized model: independent re-derivation of the
// spec, compared step by step (generation, flags, latch, counts).
test('randomized seeded model vs implementation', () => {
  let seed = 0x5eed48;
  const rnd = () => { // mulberry32
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const OPTS = {
    enabled: true, minCellsBetweenUpdates: 4, minUpdateIntervalMs: 100,
    minPeerUpdateIntervalMs: 100, oldKeyGraceMs: 300,
  };
  for (let trial = 0; trial < 200; trial++) {
    const g = new EpochKeyUpdateGuard(OPTS);
    const m = {
      failed: false, gen: 0, hs: false, own: false, owed: false,
      cells: 0, lastUpd: null, lastPeer: null, discardAt: null,
      ownUpd: 0, peerUpd: 0, denied: 0, failures: 0,
    };
    let now = 0;
    for (let step = 0; step < 200; step++) {
      now += Math.floor(rnd() * 160);
      const op = Math.floor(rnd() * 7);
      if (op === 0) { // handshake
        const r = g.noteHandshakeConfirmed(now);
        if (m.failed) assert.equal(r.status, 'failed');
        else { assert.equal(r.status, 'ok'); m.hs = true; }
      } else if (op === 1) { // cells
        const n = 1 + Math.floor(rnd() * 8);
        const r = g.noteCellsSent(n, now);
        if (m.failed) assert.equal(r.status, 'failed');
        else { assert.equal(r.status, 'ok'); m.cells += n; }
      } else if (op === 2) { // initiate
        const r = g.initiate(now);
        if (m.failed) assert.equal(r.status, 'failed');
        else if (!m.hs || m.own || m.owed || m.cells < 4 ||
                 (m.lastUpd !== null && now - m.lastUpd < 100)) {
          assert.equal(r.status, 'denied'); m.denied += 1;
        } else {
          assert.equal(r.status, 'ok');
          m.gen += 1; m.own = true; m.cells = 0; m.lastUpd = now;
          m.discardAt = now + 300; m.ownUpd += 1;
          assert.equal(r.generation, m.gen);
          assert.equal(r.phase, m.gen % 2);
        }
      } else if (op === 3) { // peer update
        const r = g.notePeerUpdate(now);
        if (m.failed) assert.equal(r.status, 'failed');
        else if (!m.hs || m.own || m.owed ||
                 (m.lastPeer !== null && now - m.lastPeer < 100)) {
          assert.equal(r.status, 'failed');
          m.failed = true; m.failures += 1;
        } else {
          assert.equal(r.status, 'ok');
          m.gen += 1; m.owed = true; m.cells = 0; m.lastUpd = now;
          m.lastPeer = now; m.discardAt = now + 300; m.peerUpd += 1;
        }
      } else if (op === 4) { // ack own update (caller may err)
        if (!m.failed && !m.own) {
          assert.throws(() => g.noteUpdateAcked(now), RangeError);
        } else {
          const r = g.noteUpdateAcked(now);
          if (m.failed) assert.equal(r.status, 'failed');
          else { assert.equal(r.status, 'ok'); m.own = false; }
        }
      } else if (op === 5) { // ack sent (caller may err)
        if (!m.failed && !m.owed) {
          assert.throws(() => g.noteAckSent(now), RangeError);
        } else {
          const r = g.noteAckSent(now);
          if (m.failed) assert.equal(r.status, 'failed');
          else { assert.equal(r.status, 'ok'); m.owed = false; }
        }
      } else { // classify phase
        const bit = Math.floor(rnd() * 2);
        const r = g.classifyPhase(bit, now);
        if (m.failed) assert.equal(r.class, null);
        else {
          const want = bit === m.gen % 2 ? 'current'
            : (m.gen >= 1 && m.discardAt !== null && now < m.discardAt)
              ? 'previous' : 'stale';
          assert.equal(r.class, want);
        }
      }
      const s = g.snapshot();
      assert.equal(s.state, m.failed ? 'failed' : 'active');
      assert.equal(s.generation, m.gen);
      assert.equal(s.handshakeConfirmed, m.hs);
      assert.equal(s.ownUpdateInFlight, m.own);
      assert.equal(s.peerAckOwed, m.owed);
      assert.equal(s.counts.ownUpdates, m.ownUpd);
      assert.equal(s.counts.peerUpdates, m.peerUpd);
      assert.equal(s.counts.deniedInitiations, m.denied);
      assert.equal(s.counts.failures, m.failures);
    }
  }
});
