import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochPendingHandshakeGuard } from '../src/epoch-pending-handshake-guard.js';

const A = (n) => `attempt-${String(n).padStart(10, '0')}`; // >=16 chars
const on = (o = {}) => new EpochPendingHandshakeGuard({ enabled: true, ...o });

test('disabled by default: pass-through, no state, state calls throw', () => {
  const g = new EpochPendingHandshakeGuard();
  assert.equal(g.begin('p1', A(1), 5, 1000).status, 'disabled');
  assert.equal(g.complete('p1', A(1), 5, 1000).status, 'disabled');
  assert.throws(() => g.prune(1000));
  assert.throws(() => g.abortPeer('p1'));
  assert.throws(() => g.abort('p1', A(1)));
  assert.deepEqual(g.snapshot(), {
    enabled: false, peers: 0, attempts: 0, begun: 0, completed: 0,
    denied: 0, duplicate: 0, unknown: 0, peerMismatch: 0,
    epochMismatch: 0, expired: 0, aborted: 0,
  });
});

test('begin then complete is single-use; replay is unknown', () => {
  const g = on();
  assert.deepEqual(g.begin('p1', A(1), 5, 1000),
    { status: 'begun', expiresAtMs: 11000 });
  assert.deepEqual(g.complete('p1', A(1), 5, 2000),
    { status: 'completed', begunEpoch: 5 });
  assert.equal(g.complete('p1', A(1), 5, 2000).status, 'unknown');
  assert.equal(g.snapshot().attempts, 0);
});

test('duplicate begin denied for same and other peer, deadline not extended', () => {
  const g = on({ handshakeTimeoutMs: 1000 });
  g.begin('p1', A(1), 5, 0);
  assert.equal(g.begin('p1', A(1), 5, 900).status, 'duplicate');
  assert.equal(g.begin('p2', A(1), 5, 900).status, 'duplicate');
  assert.equal(g.snapshot().attempts, 1);
  // slowloris check: original deadline (1000) still applies
  assert.equal(g.complete('p1', A(1), 5, 1000).status, 'expired');
});

test('peer mismatch does not burn the owner attempt', () => {
  const g = on();
  g.begin('p1', A(1), 5, 0);
  assert.equal(g.complete('p2', A(1), 5, 0).status, 'peer-mismatch');
  assert.equal(g.complete('p1', A(1), 5, 0).status, 'completed');
});

test('epoch binding is exact: earlier and later epochs denied, unburned', () => {
  const g = on();
  g.begin('p1', A(1), 5, 0);
  assert.equal(g.complete('p1', A(1), 4, 0).status, 'epoch-mismatch');
  assert.equal(g.complete('p1', A(1), 6, 0).status, 'epoch-mismatch');
  assert.equal(g.complete('p1', A(1), 5, 0).status, 'completed');
});

test('expiry absolute at boundary; expired dropped and re-beginnable', () => {
  const g = on({ handshakeTimeoutMs: 1000 });
  g.begin('p1', A(1), 5, 0);
  g.begin('p1', A(2), 5, 0);
  assert.equal(g.complete('p1', A(1), 5, 999).status, 'completed');
  assert.equal(g.complete('p1', A(2), 5, 1000).status, 'expired');
  assert.equal(g.snapshot().expired, 1);
  assert.equal(g.begin('p1', A(2), 6, 1000).status, 'begun');
});

test('bounds fail closed without eviction; expired sweep frees room', () => {
  const g = on({ maxPeers: 2, maxAttemptsPerPeer: 2, maxAttemptsGlobal: 3, handshakeTimeoutMs: 100 });
  g.begin('p1', A(1), 0, 0); g.begin('p1', A(2), 0, 0);
  assert.equal(g.begin('p1', A(3), 0, 0).status, 'peer-attempt-limit');
  g.begin('p2', A(4), 0, 0);
  assert.equal(g.begin('p3', A(5), 0, 0).status, 'table-full');
  // p2 under per-peer limit but global (3) is full:
  assert.equal(g.begin('p2', A(5), 0, 0).status, 'global-attempt-limit');
  assert.equal(g.snapshot().attempts, 3); // nothing evicted
  // after timeout, begin sweeps corpses first:
  assert.equal(g.begin('p3', A(5), 0, 100).status, 'begun');
  assert.equal(g.snapshot().expired, 3);
});

test('abort/abortPeer/prune counted, wrong peer cannot abort', () => {
  const g = on({ handshakeTimeoutMs: 100 });
  g.begin('p1', A(1), 0, 0); g.begin('p1', A(2), 0, 0); g.begin('p2', A(3), 0, 50);
  assert.equal(g.abort('p2', A(1)), false);
  assert.equal(g.abort('p1', A(1)), true);
  assert.equal(g.abortPeer('p1'), 1);
  assert.equal(g.abortPeer('nobody'), 0);
  assert.equal(g.prune(149), 0);
  assert.equal(g.prune(150), 1);
  const s = g.snapshot();
  assert.equal(s.aborted, 2); assert.equal(s.expired, 1); assert.equal(s.attempts, 0);
});

test('invalid input and clock regression throw unmutated', () => {
  const g = on();
  g.begin('p1', A(1), 5, 1000);
  assert.throws(() => g.begin('', A(2), 5, 1000), TypeError);
  assert.throws(() => g.begin('p1', 'short', 5, 1000), TypeError);
  assert.throws(() => g.begin('p1', A(2), -1, 1000), TypeError);
  assert.throws(() => g.complete('p1', A(1), 5, 999), RangeError);
  assert.throws(() => new EpochPendingHandshakeGuard({ nope: 1 }), TypeError);
  assert.throws(() => on({ maxPeers: 0 }), RangeError);
  assert.equal(g.snapshot().attempts, 1);
  assert.equal(g.complete('p1', A(1), 5, 1000).status, 'completed');
});

test('snapshot is counts only, no IDs', () => {
  const g = on();
  g.begin('secret-peer', A(42), 5, 0);
  const s = JSON.stringify(g.snapshot());
  assert.ok(!s.includes('secret-peer') && !s.includes(A(42)));
});

test('seeded randomized 10000 steps vs reference model', () => {
  let seed = 0x85ebca6b;
  const rnd = () => { // mulberry32
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const cfg = { maxPeers: 3, maxAttemptsPerPeer: 2, maxAttemptsGlobal: 5, handshakeTimeoutMs: 500 };
  const g = on(cfg);
  // model: Map attemptId -> {peer, epoch, begunAt}
  const model = new Map();
  const expired = (a, now) => now >= a.begunAt + cfg.handshakeTimeoutMs;
  let now = 0;
  const peers = ['p1', 'p2', 'p3', 'p4'];
  for (let step = 0; step < 10000; step++) {
    now += Math.floor(rnd() * 120);
    const peer = peers[Math.floor(rnd() * peers.length)];
    const aid = A(Math.floor(rnd() * 12));
    const epoch = Math.floor(rnd() * 4);
    const op = rnd();
    let got, want;
    if (op < 0.45) {
      for (const [id, a] of model) if (expired(a, now)) model.delete(id);
      const perPeer = [...model.values()].filter((a) => a.peer === peer).length;
      const peerCount = new Set([...model.values()].map((a) => a.peer)).size;
      if (model.has(aid)) want = 'duplicate';
      else if (perPeer === 0 && peerCount >= cfg.maxPeers) want = 'table-full';
      else if (perPeer >= cfg.maxAttemptsPerPeer) want = 'peer-attempt-limit';
      else if (model.size >= cfg.maxAttemptsGlobal) want = 'global-attempt-limit';
      else { want = 'begun'; model.set(aid, { peer, epoch, begunAt: now }); }
      got = g.begin(peer, aid, epoch, now).status;
    } else if (op < 0.85) {
      const a = model.get(aid);
      if (!a) want = 'unknown';
      else if (expired(a, now)) { want = 'expired'; model.delete(aid); }
      else if (a.peer !== peer) want = 'peer-mismatch';
      else if (epoch !== a.epoch) want = 'epoch-mismatch';
      else { want = 'completed'; model.delete(aid); }
      got = g.complete(peer, aid, epoch, now).status;
    } else if (op < 0.93) {
      let n = 0;
      for (const [id, a] of model) if (a.peer === peer) { model.delete(id); n++; }
      want = n; got = g.abortPeer(peer);
    } else {
      let n = 0;
      for (const [id, a] of model) if (expired(a, now)) { model.delete(id); n++; }
      want = n; got = g.prune(now);
    }
    assert.equal(got, want, `step ${step}`);
    const s = g.snapshot();
    assert.equal(s.attempts, model.size, `attempts step ${step}`);
    assert.equal(s.peers, new Set([...model.values()].map((a) => a.peer)).size, `peers step ${step}`);
  }
});
