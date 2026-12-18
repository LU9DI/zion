
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochPingGuard } from '../src/epoch-ping-guard.js';

const on = (extra = {}) => new EpochPingGuard({ enabled: true, ...extra });

test('disabled by default: admits everything, records nothing', () => {
  const g = new EpochPingGuard();
  assert.deepEqual(g.trySendPing({ atMs: 0, pingId: 1 }),
    { admitted: true, reason: 'disabled' });
  assert.deepEqual(g.notePingAcked({ atMs: 1, pingId: 1 }),
    { admitted: true, reason: 'disabled' });
  assert.deepEqual(g.receivePing({ atMs: 2 }),
    { admitted: true, reason: 'disabled' });
  assert.deepEqual(g.noteAckSent({ atMs: 3 }),
    { admitted: true, reason: 'disabled' });
  assert.deepEqual(g.expirePings({ atMs: 4 }),
    { admitted: true, reason: 'disabled', expired: 0 });
  assert.throws(() => g.reset());
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.sends + s.inboundAdmitted + s.acks, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochPingGuard(null), TypeError);
  assert.throws(() => new EpochPingGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochPingGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochPingGuard({ maxOutstandingPings: 0 }),
    RangeError);
  assert.throws(() => new EpochPingGuard({ pingTimeoutMs: 0 }), RangeError);
  assert.throws(() => new EpochPingGuard({ inboundWindowMs: 1.5 }),
    RangeError);
});

test('outbound: interval, duplicate, outstanding cap, ack rtt, reuse', () => {
  const g = on({ maxOutstandingPings: 2, minPingIntervalMs: 250 });
  assert.deepEqual(g.trySendPing({ atMs: 1000, pingId: 7 }),
    { admitted: true, reason: null });
  // Duplicate id wins over too-soon.
  assert.equal(g.trySendPing({ atMs: 1100, pingId: 7 }).reason,
    'duplicate-outstanding');
  const soon = g.trySendPing({ atMs: 1100, pingId: 8 });
  assert.equal(soon.reason, 'too-soon');
  assert.equal(soon.retryAfterMs, 150);
  assert.equal(g.trySendPing({ atMs: 1250, pingId: 8 }).admitted, true);
  // Cap wins over too-soon.
  assert.equal(g.trySendPing({ atMs: 1300, pingId: 9 }).reason,
    'outstanding-full');
  assert.deepEqual(g.notePingAcked({ atMs: 1400, pingId: 7 }),
    { admitted: true, reason: null, rttMs: 400 });
  assert.equal(g.notePingAcked({ atMs: 1400, pingId: 7 }).reason,
    'unknown-ping');
  // Retired id reusable once interval from last send elapsed.
  assert.equal(g.trySendPing({ atMs: 1500, pingId: 7 }).admitted, true);
  const s = g.snapshot();
  assert.equal(s.sends, 3);
  assert.equal(s.sendDenials, 3);
  assert.equal(s.acks, 1);
  assert.equal(s.unknownAcks, 1);
  assert.equal(s.outstanding, 2);
});

test('lazy expiry frees budget; ack after timeout is unknown', () => {
  const g = on({ maxOutstandingPings: 1, minPingIntervalMs: 0,
    pingTimeoutMs: 1000 });
  g.trySendPing({ atMs: 0, pingId: 1 });
  assert.equal(g.trySendPing({ atMs: 999, pingId: 2 }).reason,
    'outstanding-full');
  // Age == timeout expires (inclusive) before the send check.
  assert.equal(g.trySendPing({ atMs: 1000, pingId: 2 }).admitted, true);
  assert.equal(g.snapshot().expirations, 1);
  assert.equal(g.notePingAcked({ atMs: 1000, pingId: 1 }).reason,
    'unknown-ping');
  assert.deepEqual(g.expirePings({ atMs: 2000 }),
    { admitted: true, reason: null, expired: 1 });
  assert.equal(g.snapshot().outstanding, 0);
});

test('inbound: window cap, ack owed coalescing, discharge', () => {
  const g = on({ maxInboundPingsPerWindow: 2, inboundWindowMs: 1000 });
  assert.equal(g.noteAckSent({ atMs: 0 }).reason, 'no-ack-owed');
  assert.equal(g.receivePing({ atMs: 100 }).admitted, true);
  assert.equal(g.receivePing({ atMs: 200 }).admitted, true);
  const denied = g.receivePing({ atMs: 300 });
  assert.equal(denied.reason, 'inbound-rate');
  assert.equal(denied.retryAfterMs, 800);
  let s = g.snapshot();
  assert.equal(s.ackOwed, true);
  assert.equal(s.ackCoalesced, 1);
  assert.equal(g.noteAckSent({ atMs: 400 }).admitted, true);
  assert.equal(g.snapshot().ackOwed, false);
  // Denied ping created no obligation; new window at boundary.
  assert.equal(g.receivePing({ atMs: 1100 }).admitted, true);
  s = g.snapshot();
  assert.equal(s.inboundAdmitted, 3);
  assert.equal(s.inboundDenied, 1);
  assert.equal(s.acksSent, 1);
  assert.equal(s.ackSentDenials, 1);
});

test('invalid input and clock regression throw unmutated', () => {
  const g = on({ pingTimeoutMs: 10 });
  g.trySendPing({ atMs: 100, pingId: 1 });
  const before = g.snapshot();
  assert.throws(() => g.trySendPing({ atMs: 200 }), TypeError);
  assert.throws(() => g.trySendPing({ atMs: 200, pingId: -1 }), RangeError);
  assert.throws(() => g.receivePing({ atMs: 200, extra: 1 }), TypeError);
  assert.throws(() => g.receivePing({ atMs: 99 }), RangeError);
  assert.throws(() => g.receivePing(null), TypeError);
  // No lazy expiry happened behind the throws.
  assert.deepEqual(g.snapshot(), before);
});

test('reset zeroes; snapshot is counts/flags only and copy-isolated', () => {
  const g = on();
  g.trySendPing({ atMs: 0, pingId: 42 });
  g.receivePing({ atMs: 0 });
  const s = g.snapshot();
  assert.deepEqual(Object.keys(s).sort(), [
    'ackCoalesced', 'ackOwed', 'ackSentDenials', 'acks', 'acksSent',
    'enabled', 'expirations', 'inboundAdmitted', 'inboundDenied',
    'outstanding', 'sendDenials', 'sends', 'unknownAcks',
  ]);
  s.sends = 999;
  assert.equal(g.snapshot().sends, 1);
  g.reset();
  const z = g.snapshot();
  assert.equal(z.sends + z.outstanding + z.inboundAdmitted, 0);
  assert.equal(z.ackOwed, false);
  // Clock also reset: earlier timestamp accepted again.
  assert.equal(g.trySendPing({ atMs: 0, pingId: 42 }).admitted, true);
});

test('seeded randomized model vs independent plain-object model', () => {
  // mulberry32
  let seed = 0x71beef;
  const rnd = () => {
    seed |= 0; seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const cfg = { maxOutstandingPings: 3, minPingIntervalMs: 100,
    pingTimeoutMs: 1000, maxInboundPingsPerWindow: 3,
    inboundWindowMs: 500 };
  const g = on(cfg);
  const m = { out: {}, lastSend: null, winStart: null, winCount: 0,
    ackOwed: false, sends: 0, sendDenials: 0, acks: 0, unknownAcks: 0,
    expirations: 0, inboundAdmitted: 0, inboundDenied: 0,
    ackCoalesced: 0, acksSent: 0, ackSentDenials: 0 };
  const expire = (at) => {
    let n = 0;
    for (const id of Object.keys(m.out)) {
      if (at - m.out[id] >= cfg.pingTimeoutMs) { delete m.out[id]; n++; }
    }
    m.expirations += n;
    return n;
  };
  let at = 0;
  const seen = new Set();
  for (let i = 0; i < 20000; i++) {
    at += Math.floor(rnd() * 400);
    const op = Math.floor(rnd() * 6);
    const id = Math.floor(rnd() * 6);
    let got; let want;
    if (op === 0) {
      expire(at);
      if (id in m.out) {
        m.sendDenials++; want = { admitted: false, reason: 'duplicate-outstanding' };
      } else if (Object.keys(m.out).length >= cfg.maxOutstandingPings) {
        m.sendDenials++; want = { admitted: false, reason: 'outstanding-full' };
      } else if (m.lastSend !== null && at - m.lastSend < cfg.minPingIntervalMs) {
        m.sendDenials++;
        want = { admitted: false, reason: 'too-soon',
          retryAfterMs: cfg.minPingIntervalMs - (at - m.lastSend) };
      } else {
        m.out[id] = at; m.lastSend = at; m.sends++;
        want = { admitted: true, reason: null };
      }
      got = g.trySendPing({ atMs: at, pingId: id });
    } else if (op === 1) {
      expire(at);
      if (id in m.out) {
        want = { admitted: true, reason: null, rttMs: at - m.out[id] };
        delete m.out[id]; m.acks++;
      } else {
        m.unknownAcks++; want = { admitted: false, reason: 'unknown-ping' };
      }
      got = g.notePingAcked({ atMs: at, pingId: id });
    } else if (op === 2) {
      want = { admitted: true, reason: null, expired: expire(at) };
      got = g.expirePings({ atMs: at });
    } else if (op === 3) {
      expire(at);
      if (m.winStart === null || at - m.winStart >= cfg.inboundWindowMs) {
        m.winStart = at; m.winCount = 0;
      }
      if (m.winCount >= cfg.maxInboundPingsPerWindow) {
        m.inboundDenied++;
        want = { admitted: false, reason: 'inbound-rate',
          retryAfterMs: cfg.inboundWindowMs - (at - m.winStart) };
      } else {
        m.winCount++; m.inboundAdmitted++;
        if (m.ackOwed) m.ackCoalesced++;
        m.ackOwed = true;
        want = { admitted: true, reason: null, ackOwed: true };
      }
      got = g.receivePing({ atMs: at });
    } else if (op === 4) {
      expire(at);
      if (!m.ackOwed) {
        m.ackSentDenials++; want = { admitted: false, reason: 'no-ack-owed' };
      } else {
        m.ackOwed = false; m.acksSent++;
        want = { admitted: true, reason: null };
      }
      got = g.noteAckSent({ atMs: at });
    } else {
      g.reset();
      Object.assign(m, { out: {}, lastSend: null, winStart: null,
        winCount: 0, ackOwed: false, sends: 0, sendDenials: 0, acks: 0,
        unknownAcks: 0, expirations: 0, inboundAdmitted: 0,
        inboundDenied: 0, ackCoalesced: 0, acksSent: 0,
        ackSentDenials: 0 });
      at = 0;
      continue;
    }
    seen.add(want.reason || 'ok');
    assert.deepEqual(got, want, `step ${i} op ${op}`);
    assert.deepEqual(g.snapshot(), {
      enabled: true, outstanding: Object.keys(m.out).length,
      ackOwed: m.ackOwed, sends: m.sends, sendDenials: m.sendDenials,
      acks: m.acks, unknownAcks: m.unknownAcks,
      expirations: m.expirations, inboundAdmitted: m.inboundAdmitted,
      inboundDenied: m.inboundDenied, ackCoalesced: m.ackCoalesced,
      acksSent: m.acksSent, ackSentDenials: m.ackSentDenials,
    }, `snapshot step ${i}`);
  }
  for (const r of ['duplicate-outstanding', 'outstanding-full', 'too-soon',
    'unknown-ping', 'inbound-rate', 'no-ack-owed', 'ok']) {
    assert.ok(seen.has(r), `path exercised: ${r}`);
  }
});
