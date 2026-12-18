import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochSessionTicketGuard } from '../src/epoch-session-ticket-guard.js';

const T = (n) => `ticket-${String(n).padStart(10, '0')}`; // >=16 chars
const on = (o = {}) => new EpochSessionTicketGuard({ enabled: true, ...o });

test('disabled by default: pass-through, no state, state calls throw', () => {
  const g = new EpochSessionTicketGuard();
  assert.equal(g.issue('p1', T(1), 5, 1000).status, 'disabled');
  assert.equal(g.consume('p1', T(1), 5, 1000).status, 'disabled');
  assert.throws(() => g.prune(1000));
  assert.throws(() => g.revokePeer('p1'));
  assert.throws(() => g.revokeTicket('p1', T(1)));
  assert.deepEqual(g.snapshot(), {
    enabled: false, peers: 0, tickets: 0, issued: 0, consumed: 0,
    denied: 0, duplicate: 0, unknown: 0, peerMismatch: 0,
    epochMismatch: 0, expired: 0, revoked: 0,
  });
});

test('issue then consume is single-use; replay is unknown', () => {
  const g = on();
  assert.deepEqual(g.issue('p1', T(1), 5, 1000),
    { status: 'issued', expiresAtMs: 301000 });
  assert.deepEqual(g.consume('p1', T(1), 5, 2000),
    { status: 'consumed', issuedEpoch: 5 });
  assert.equal(g.consume('p1', T(1), 5, 2000).status, 'unknown');
  assert.equal(g.snapshot().tickets, 0);
});

test('duplicate ticketId denied for same and other peer, unmutated', () => {
  const g = on();
  g.issue('p1', T(1), 5, 0);
  assert.equal(g.issue('p1', T(1), 5, 0).status, 'duplicate');
  assert.equal(g.issue('p2', T(1), 5, 0).status, 'duplicate');
  assert.equal(g.snapshot().tickets, 1);
  assert.equal(g.consume('p1', T(1), 5, 0).status, 'consumed');
});

test('peer mismatch does not burn the owner ticket', () => {
  const g = on();
  g.issue('p1', T(1), 5, 0);
  assert.equal(g.consume('p2', T(1), 5, 0).status, 'peer-mismatch');
  assert.equal(g.consume('p1', T(1), 5, 0).status, 'consumed');
});

test('epoch binding: rollover within advance, never earlier or later', () => {
  const g = on({ maxEpochAdvance: 1 });
  g.issue('p1', T(1), 5, 0);
  assert.equal(g.consume('p1', T(1), 4, 0).status, 'epoch-mismatch');
  assert.equal(g.consume('p1', T(1), 7, 0).status, 'epoch-mismatch');
  assert.equal(g.consume('p1', T(1), 6, 0).status, 'consumed');
  const strict = on({ maxEpochAdvance: 0 });
  strict.issue('p1', T(1), 5, 0);
  assert.equal(strict.consume('p1', T(1), 6, 0).status, 'epoch-mismatch');
});

test('expiry absolute at boundary; expired dropped and reissuable', () => {
  const g = on({ ticketTtlMs: 1000 });
  g.issue('p1', T(1), 5, 0);
  g.issue('p1', T(2), 5, 0);
  assert.equal(g.consume('p1', T(1), 5, 999).status, 'consumed');
  assert.equal(g.consume('p1', T(2), 5, 1000).status, 'expired');
  assert.equal(g.snapshot().expired, 1);
  assert.equal(g.issue('p1', T(2), 6, 1000).status, 'issued');
});

test('bounds fail closed without eviction; expired sweep frees room', () => {
  const g = on({ maxPeers: 2, maxTicketsPerPeer: 2, maxTicketsGlobal: 3, ticketTtlMs: 100 });
  g.issue('p1', T(1), 0, 0); g.issue('p1', T(2), 0, 0);
  assert.equal(g.issue('p1', T(3), 0, 0).status, 'peer-ticket-limit');
  g.issue('p2', T(4), 0, 0);
  assert.equal(g.issue('p3', T(5), 0, 0).status, 'table-full');
  // p2 under per-peer limit but global (3) is full:
  assert.equal(g.issue('p2', T(5), 0, 0).status, 'global-ticket-limit');
  assert.equal(g.snapshot().tickets, 3); // nothing evicted
  // after TTL, issue sweeps corpses first:
  assert.equal(g.issue('p3', T(5), 0, 100).status, 'issued');
  assert.equal(g.snapshot().expired, 3);
});

test('revokeTicket/revokePeer/prune counted, wrong peer cannot revoke', () => {
  const g = on({ ticketTtlMs: 100 });
  g.issue('p1', T(1), 0, 0); g.issue('p1', T(2), 0, 0); g.issue('p2', T(3), 0, 50);
  assert.equal(g.revokeTicket('p2', T(1)), false);
  assert.equal(g.revokeTicket('p1', T(1)), true);
  assert.equal(g.revokePeer('p1'), 1);
  assert.equal(g.revokePeer('nobody'), 0);
  assert.equal(g.prune(149), 0);
  assert.equal(g.prune(150), 1);
  const s = g.snapshot();
  assert.equal(s.revoked, 2); assert.equal(s.expired, 1); assert.equal(s.tickets, 0);
});

test('invalid input and clock regression throw unmutated', () => {
  const g = on();
  g.issue('p1', T(1), 5, 1000);
  assert.throws(() => g.issue('', T(2), 5, 1000), TypeError);
  assert.throws(() => g.issue('p1', 'short', 5, 1000), TypeError);
  assert.throws(() => g.issue('p1', T(2), -1, 1000), TypeError);
  assert.throws(() => g.consume('p1', T(1), 5, 999), RangeError);
  assert.throws(() => new EpochSessionTicketGuard({ nope: 1 }), TypeError);
  assert.throws(() => on({ maxPeers: 0 }), RangeError);
  assert.equal(g.snapshot().tickets, 1);
  assert.equal(g.consume('p1', T(1), 5, 1000).status, 'consumed');
});

test('snapshot is counts only, no IDs', () => {
  const g = on();
  g.issue('secret-peer', T(42), 5, 0);
  const s = JSON.stringify(g.snapshot());
  assert.ok(!s.includes('secret-peer') && !s.includes(T(42)));
});

test('seeded randomized 10000 steps vs reference model', () => {
  let seed = 0x9e3779b9;
  const rnd = () => { // mulberry32
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const cfg = { maxPeers: 3, maxTicketsPerPeer: 2, maxTicketsGlobal: 5, ticketTtlMs: 500, maxEpochAdvance: 1 };
  const g = on(cfg);
  // model: Map ticketId -> {peer, epoch, issuedAt}
  const model = new Map();
  const expired = (t, now) => now >= t.issuedAt + cfg.ticketTtlMs;
  let now = 0;
  const peers = ['p1', 'p2', 'p3', 'p4'];
  for (let step = 0; step < 10000; step++) {
    now += Math.floor(rnd() * 120);
    const peer = peers[Math.floor(rnd() * peers.length)];
    const tid = T(Math.floor(rnd() * 12));
    const epoch = Math.floor(rnd() * 4);
    const op = rnd();
    let got, want;
    if (op < 0.45) {
      for (const [id, t] of model) if (expired(t, now)) model.delete(id);
      const perPeer = [...model.values()].filter((t) => t.peer === peer).length;
      const peerCount = new Set([...model.values()].map((t) => t.peer)).size;
      if (model.has(tid)) want = 'duplicate';
      else if (perPeer === 0 && peerCount >= cfg.maxPeers) want = 'table-full';
      else if (perPeer >= cfg.maxTicketsPerPeer) want = 'peer-ticket-limit';
      else if (model.size >= cfg.maxTicketsGlobal) want = 'global-ticket-limit';
      else { want = 'issued'; model.set(tid, { peer, epoch, issuedAt: now }); }
      got = g.issue(peer, tid, epoch, now).status;
    } else if (op < 0.85) {
      const t = model.get(tid);
      if (!t) want = 'unknown';
      else if (expired(t, now)) { want = 'expired'; model.delete(tid); }
      else if (t.peer !== peer) want = 'peer-mismatch';
      else if (epoch < t.epoch || epoch > t.epoch + cfg.maxEpochAdvance) want = 'epoch-mismatch';
      else { want = 'consumed'; model.delete(tid); }
      got = g.consume(peer, tid, epoch, now).status;
    } else if (op < 0.93) {
      let n = 0;
      for (const [id, t] of model) if (t.peer === peer) { model.delete(id); n++; }
      want = n; got = g.revokePeer(peer);
    } else {
      let n = 0;
      for (const [id, t] of model) if (expired(t, now)) { model.delete(id); n++; }
      want = n; got = g.prune(now);
    }
    assert.equal(got, want, `step ${step}`);
    const s = g.snapshot();
    assert.equal(s.tickets, model.size, `tickets step ${step}`);
    assert.equal(s.peers, new Set([...model.values()].map((t) => t.peer)).size, `peers step ${step}`);
  }
});
