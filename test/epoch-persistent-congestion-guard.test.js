
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EpochPersistentCongestionGuard,
} from '../src/epoch-persistent-congestion-guard.js';

const on = (opts = {}) =>
  new EpochPersistentCongestionGuard({ enabled: true, ...opts });
// Default duration with srtt=100, rttvar=10, maxAckDelay=25,
// granularity=1, threshold=3: (100 + 40 + 25) * 3 = 495ms.
const sample = (g, atMs = 0, smoothedRttMs = 100, rttVarMs = 10) =>
  g.observeRttSample({ smoothedRttMs, rttVarMs, atMs });
const send = (g, seq, sentAtMs, ackEliciting = true) =>
  g.noteSent({ seq, sentAtMs, ackEliciting });

test('disabled by default: admits, records nothing, reset throws', () => {
  const g = new EpochPersistentCongestionGuard();
  assert.deepEqual(send(g, 0, 0), { admitted: true, tracked: false });
  assert.deepEqual(sample(g),
    { persistentCongestion: false, tracked: false });
  assert.deepEqual(g.declareLost({ seq: 0, atMs: 10000 }),
    { persistentCongestion: false, tracked: false });
  assert.throws(() => g.reset(), /disabled EpochPersistentCongestionGuard/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.trackedPackets, 0);
  assert.equal(s.declarations, 0);
  assert.equal(s.durationMs, null);
});

test('constructor validation', () => {
  assert.throws(() => new EpochPersistentCongestionGuard({ bogus: 1 }),
    TypeError);
  assert.throws(() => new EpochPersistentCongestionGuard({ enabled: 1 }),
    TypeError);
  assert.throws(() => on({ maxAckDelayMs: -1 }), RangeError);
  assert.throws(() => on({ persistentCongestionThreshold: 0 }), RangeError);
  assert.throws(() => on({ maxTrackedPackets: 1 }), RangeError);
  assert.throws(() => on({ minimumWindowCells: 0 }), RangeError);
  assert.throws(() => on({ granularityMs: Number.NaN }), RangeError);
});

test('declares when lost ack-eliciting span strictly exceeds duration', () => {
  const g = on();
  sample(g, 0);
  assert.equal(g.snapshot().durationMs, 495);
  send(g, 0, 0);
  send(g, 1, 200);
  send(g, 2, 496);
  assert.equal(g.declareLost({ seq: 0, atMs: 500 }).persistentCongestion,
    false);
  assert.equal(g.declareLost({ seq: 1, atMs: 501 }).persistentCongestion,
    false);
  const v = g.declareLost({ seq: 2, atMs: 502 });
  assert.deepEqual(v, {
    persistentCongestion: true,
    collapseToCells: 2,
    periodSpanMs: 496,
    durationMs: 495,
    lostInPeriod: 3,
    tracked: true,
  });
  // Watermark: evidence pruned, same period cannot re-declare.
  assert.equal(g.snapshot().trackedPackets, 0);
  assert.equal(g.snapshot().declarations, 1);
  assert.throws(() => g.declareLost({ seq: 2, atMs: 503 }), /unknown seq/);
});

test('span exactly equal to duration does not declare', () => {
  const g = on();
  sample(g, 0);
  send(g, 0, 0);
  send(g, 1, 495);
  g.declareLost({ seq: 0, atMs: 500 });
  assert.equal(g.declareLost({ seq: 1, atMs: 501 }).persistentCongestion,
    false);
  assert.equal(g.snapshot().declarations, 0);
});

test('an acknowledged packet between endpoints breaks the period', () => {
  const g = on();
  sample(g, 0);
  send(g, 0, 0);
  send(g, 1, 300, false); // non-ack-eliciting, but acked = barrier
  send(g, 2, 600);
  g.declareLost({ seq: 0, atMs: 650 });
  g.noteAcked({ seq: 1, atMs: 651 });
  assert.equal(g.declareLost({ seq: 2, atMs: 652 }).persistentCongestion,
    false);
  // A fresh lost packet after the barrier can still form a period
  // with seq 2 as its start.
  send(g, 3, 1100);
  const v = g.declareLost({ seq: 3, atMs: 1150 });
  assert.equal(v.persistentCongestion, true);
  assert.equal(v.periodSpanMs, 500);
  assert.equal(v.lostInPeriod, 2);
});

test('non-ack-eliciting and in-flight packets are not endpoints/barriers', () => {
  const g = on();
  sample(g, 0);
  send(g, 0, 0, false);
  send(g, 1, 100);
  send(g, 2, 300); // stays in flight between the endpoints
  send(g, 3, 700);
  g.declareLost({ seq: 0, atMs: 750 });
  g.declareLost({ seq: 1, atMs: 751 });
  const v = g.declareLost({ seq: 3, atMs: 752 });
  assert.equal(v.persistentCongestion, true);
  assert.equal(v.periodSpanMs, 600); // from seq 1, not the non-eliciting 0
  assert.equal(v.lostInPeriod, 2);
  // In-flight seq 2 was pruned by the watermark (seq <= endSeq).
  assert.throws(() => g.noteAcked({ seq: 2, atMs: 753 }), /unknown seq/);
});

test('no declaration without a prior RTT sample at send time', () => {
  const g = on();
  send(g, 0, 0);
  send(g, 1, 1000);
  g.declareLost({ seq: 0, atMs: 1100 });
  assert.equal(g.declareLost({ seq: 1, atMs: 1101 }).persistentCongestion,
    false);
  // A late first sample does not retroactively qualify them.
  assert.equal(sample(g, 1200).persistentCongestion, false);
  assert.equal(g.snapshot().declarations, 0);
  // Packets sent after the sample can qualify.
  send(g, 2, 1300);
  send(g, 3, 1900);
  g.declareLost({ seq: 2, atMs: 1950 });
  assert.equal(g.declareLost({ seq: 3, atMs: 1951 }).persistentCongestion,
    true);
});

test('RTT sample update can trigger declaration with new duration', () => {
  const g = on();
  sample(g, 0, 1000, 100); // duration (1000+400+25)*3 = 4275
  send(g, 0, 0);
  send(g, 1, 600);
  g.declareLost({ seq: 0, atMs: 700 });
  assert.equal(g.declareLost({ seq: 1, atMs: 701 }).persistentCongestion,
    false);
  const v = sample(g, 800, 100, 10); // duration drops to 495 < 600
  assert.equal(v.persistentCongestion, true);
  assert.equal(v.durationMs, 495);
});

test('granularity floor and custom threshold/window are honored', () => {
  const g = on({
    persistentCongestionThreshold: 2,
    granularityMs: 5,
    maxAckDelayMs: 0,
    minimumWindowCells: 1,
  });
  sample(g, 0, 10, 0); // (10 + max(0,5) + 0) * 2 = 30
  assert.equal(g.snapshot().durationMs, 30);
  send(g, 0, 0);
  send(g, 1, 31);
  g.declareLost({ seq: 0, atMs: 40 });
  const v = g.declareLost({ seq: 1, atMs: 41 });
  assert.equal(v.persistentCongestion, true);
  assert.equal(v.collapseToCells, 1);
});

test('table-full fails closed, mutates no packet state, retry works', () => {
  const g = on({ maxTrackedPackets: 2 });
  sample(g, 0);
  send(g, 0, 0);
  send(g, 1, 600);
  assert.deepEqual(send(g, 2, 601),
    { admitted: false, reason: 'table-full', tracked: false });
  assert.equal(g.snapshot().tableFullDenials, 1);
  assert.equal(g.snapshot().trackedPackets, 2);
  // Declaration prunes the table; the denied seq may be retried.
  g.declareLost({ seq: 0, atMs: 650 });
  assert.equal(g.declareLost({ seq: 1, atMs: 651 }).persistentCongestion,
    true);
  assert.deepEqual(send(g, 2, 652), { admitted: true, tracked: true });
});

test('invalid shape/order/resolution throws unmutated', () => {
  const g = on();
  sample(g, 10);
  send(g, 5, 20);
  const before = g.snapshot();
  assert.throws(() => g.noteSent({ seq: 6, sentAtMs: 21 }), TypeError);
  assert.throws(() => send(g, 5, 21), /strictly increase/);
  assert.throws(() => send(g, 4, 21), /strictly increase/);
  assert.throws(() => send(g, 6, 19), /non-decreasing/);
  assert.throws(() => g.noteAcked({ seq: 99, atMs: 21 }), /unknown seq/);
  assert.throws(() => g.observeRttSample(
    { smoothedRttMs: 0, rttVarMs: 0, atMs: 21 }), RangeError);
  assert.throws(() => g.declareLost({ seq: 5, atMs: 21, extra: 1 }),
    TypeError);
  assert.deepEqual(g.snapshot(), before);
  g.noteAcked({ seq: 5, atMs: 30 });
  assert.throws(() => g.declareLost({ seq: 5, atMs: 31 }),
    /already resolved/);
  assert.equal(g.snapshot().lost, 0);
});

test('reset zeroes state and allows seq reuse', () => {
  const g = on();
  sample(g, 0);
  send(g, 0, 0);
  send(g, 1, 600);
  g.declareLost({ seq: 0, atMs: 650 });
  g.declareLost({ seq: 1, atMs: 651 });
  g.reset();
  const s = g.snapshot();
  assert.deepEqual(
    [s.trackedPackets, s.declarations, s.hasRttSample, s.durationMs],
    [0, 0, false, null]);
  sample(g, 0);
  assert.deepEqual(send(g, 0, 0), { admitted: true, tracked: true });
});

test('snapshot is counts/flags only and copy-isolated', () => {
  const g = on();
  sample(g, 0);
  send(g, 7, 0);
  const s = g.snapshot();
  assert.deepEqual(Object.keys(s).sort(), [
    'acked', 'ackedTracked', 'declarations', 'durationMs', 'enabled',
    'hasRttSample', 'inflight', 'lost', 'lostTracked', 'rttSamples',
    'sentAdmitted', 'tableFullDenials', 'trackedPackets',
  ]);
  s.trackedPackets = 999;
  assert.equal(g.snapshot().trackedPackets, 1);
});

// Independent brute-force model: keeps the full packet list and
// searches every (start, end) pair for the RFC conditions,
// choosing the smallest end seq, then smallest start seq.
class Model {
  constructor(cap) {
    this.cap = cap;
    this.packets = []; // {seq, sentAtMs, ackEliciting, state}
    this.lastSeq = null;
    this.lastAt = null;
    this.firstSampleAt = null;
    this.srtt = null;
    this.rttvar = null;
    this.counters = {
      sentAdmitted: 0, tableFullDenials: 0, acked: 0, lost: 0,
      declarations: 0, rttSamples: 0,
    };
  }

  duration() {
    if (this.srtt === null) return null;
    return (this.srtt + Math.max(4 * this.rttvar, 1) + 25) * 3;
  }

  verdict() {
    const d = this.duration();
    if (d === null) return { persistentCongestion: false };
    const eligible = (p) => p.state === 'lost' && p.ackEliciting &&
      p.sentAtMs >= this.firstSampleAt;
    let best = null;
    for (const end of this.packets) {
      if (!eligible(end)) continue;
      for (const start of this.packets) {
        if (!eligible(start) || start.seq >= end.seq) continue;
        if (end.sentAtMs - start.sentAtMs <= d) continue;
        const ackedBetween = this.packets.some((p) =>
          p.seq > start.seq && p.seq < end.seq && p.state === 'acked');
        if (ackedBetween) continue;
        if (!best || end.seq < best.end.seq ||
            (end.seq === best.end.seq && start.seq < best.start.seq)) {
          best = { start, end };
        }
      }
    }
    if (!best) return { persistentCongestion: false };
    const lostInPeriod = this.packets.filter((p) =>
      eligible(p) && p.seq >= best.start.seq && p.seq <= best.end.seq).length;
    const out = {
      persistentCongestion: true,
      collapseToCells: 2,
      periodSpanMs: best.end.sentAtMs - best.start.sentAtMs,
      durationMs: d,
      lostInPeriod,
    };
    this.packets = this.packets.filter((p) => p.seq > best.end.seq);
    this.counters.declarations += 1;
    return out;
  }
}

test('seeded randomized model vs brute-force pair search (20000 steps)', () => {
  let seed = 0x9e3779b9;
  const rnd = () => { // mulberry32
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = seed;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const CAP = 48;
  const g = on({ maxTrackedPackets: CAP });
  const m = new Model(CAP);
  let now = 0;
  let nextSeq = 0;
  let declarationsSeen = 0;

  const checkSnapshot = () => {
    const s = g.snapshot();
    assert.equal(s.trackedPackets, m.packets.length);
    assert.equal(s.inflight,
      m.packets.filter((p) => p.state === 'inflight').length);
    assert.equal(s.ackedTracked,
      m.packets.filter((p) => p.state === 'acked').length);
    assert.equal(s.lostTracked,
      m.packets.filter((p) => p.state === 'lost').length);
    assert.equal(s.hasRttSample, m.firstSampleAt !== null);
    assert.equal(s.durationMs, m.duration());
    for (const k of Object.keys(m.counters)) {
      assert.equal(s[k], m.counters[k], `counter ${k}`);
    }
  };

  for (let step = 0; step < 20000; step += 1) {
    now += Math.floor(rnd() * 120);
    const roll = rnd();
    if (roll < 0.12) { // RTT sample
      const srtt = 20 + Math.floor(rnd() * 300);
      const rttvar = Math.floor(rnd() * 80);
      const got = g.observeRttSample(
        { smoothedRttMs: srtt, rttVarMs: rttvar, atMs: now });
      if (m.firstSampleAt === null) m.firstSampleAt = now;
      m.srtt = srtt; m.rttvar = rttvar; m.lastAt = now;
      m.counters.rttSamples += 1;
      assert.deepEqual(got, { ...m.verdict(), tracked: true });
      if (got.persistentCongestion) declarationsSeen += 1;
    } else if (roll < 0.55) { // send
      const ackEliciting = rnd() < 0.85;
      const got = send(g, nextSeq, now, ackEliciting);
      if (m.packets.length >= CAP) {
        assert.deepEqual(got,
          { admitted: false, reason: 'table-full', tracked: false });
        m.counters.tableFullDenials += 1;
      } else {
        assert.deepEqual(got, { admitted: true, tracked: true });
        m.packets.push(
          { seq: nextSeq, sentAtMs: now, ackEliciting, state: 'inflight' });
        m.lastSeq = nextSeq; m.lastAt = now;
        m.counters.sentAdmitted += 1;
        nextSeq += 1;
      }
    } else if (roll < 0.97) { // resolve a random in-flight packet
      const inflight = m.packets.filter((p) => p.state === 'inflight');
      if (inflight.length === 0) continue;
      const p = inflight[Math.floor(rnd() * inflight.length)];
      const lost = rnd() < 0.65;
      const got = lost
        ? g.declareLost({ seq: p.seq, atMs: now })
        : g.noteAcked({ seq: p.seq, atMs: now });
      p.state = lost ? 'lost' : 'acked';
      m.lastAt = now;
      m.counters[lost ? 'lost' : 'acked'] += 1;
      assert.deepEqual(got, { ...m.verdict(), tracked: true });
      if (got.persistentCongestion) declarationsSeen += 1;
    } else { // reset
      g.reset();
      Object.assign(m, new Model(CAP));
      now = 0;
      nextSeq = 0;
    }
    if (step % 97 === 0) checkSnapshot();
  }
  checkSnapshot();
  assert.ok(declarationsSeen > 0,
    `random walk must exercise declarations (saw ${declarationsSeen})`);
});
