
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochLossDetector } from '../src/epoch-loss-detector.js';

function enabled(extra = {}) {
  return new EpochLossDetector({ enabled: true, ...extra });
}

test('disabled by default: no state, declares nothing, reset throws', () => {
  const d = new EpochLossDetector();
  assert.equal(d.recordSent(0, 0).status, 'disabled');
  assert.equal(d.onAck([0], 0).status, 'disabled');
  assert.deepEqual(d.detect(100000, 100, 100).lost, []);
  assert.equal(d.nextLossDeadlineMs(100, 100), null);
  assert.throws(() => d.reset());
  assert.deepEqual(d.snapshot(), {
    enabled: false, inFlight: 0, sent: 0, acked: 0,
    lostPacketThreshold: 0, lostTimeThreshold: 0,
    spuriousLosses: 0, duplicateAcks: 0, tableFull: 0,
  });
});

test('constructor validation fails closed', () => {
  assert.throws(() => new EpochLossDetector(null));
  assert.throws(() => new EpochLossDetector({ bogus: 1 }));
  assert.throws(() => new EpochLossDetector({ enabled: 'yes' }));
  assert.throws(() => new EpochLossDetector({ packetThreshold: 0 }));
  assert.throws(() => new EpochLossDetector({ packetThreshold: 65 }));
  assert.throws(() => new EpochLossDetector({ timeThresholdNum: 7, timeThresholdDen: 8 }));
  assert.throws(() => new EpochLossDetector({ maxInFlight: 0 }));
});

test('packet threshold: 3 later acks declare the gap lost, exactly once', () => {
  const d = enabled();
  for (let s = 0; s < 6; s += 1) d.recordSent(s, s);
  d.onAck([3, 4, 5], 10);
  // largestAcked=5; seq 2 is 3 behind -> lost; seq 0,1 further -> lost.
  const r = d.detect(10, 1000, 1000); // huge RTT: time rule cannot fire
  assert.deepEqual(r.byPacketThreshold, [0, 1, 2]);
  assert.deepEqual(r.byTimeThreshold, []);
  assert.deepEqual(d.detect(10, 1000, 1000).lost, []); // once only
  assert.equal(d.snapshot().lostPacketThreshold, 3);
});

test('packet threshold boundary: 2 later acks are reordering, not loss', () => {
  const d = enabled();
  for (let s = 0; s < 4; s += 1) d.recordSent(s, 0);
  d.onAck([2, 3], 1); // seq 1 is 2 behind largestAcked=3? 3-1=2 < 3
  const r = d.detect(1, 1000, 1000);
  assert.deepEqual(r.byPacketThreshold, [0]); // 3-0=3 meets threshold
  assert.equal(d.snapshot().inFlight, 1); // seq 1 still tracked
});

test('time threshold: 9/8 * max RTT, only for cells older than largest acked', () => {
  const d = enabled();
  d.recordSent(0, 0);
  d.recordSent(1, 0);
  d.recordSent(2, 0);
  d.onAck([2], 10);
  // delay = 9/8 * max(80, 64) = 90 ms from sentAt=0.
  assert.equal(d.nextLossDeadlineMs(80, 64), 90);
  assert.deepEqual(d.detect(89, 80, 64).lost, []);
  const r = d.detect(90, 80, 64);
  assert.deepEqual(r.byTimeThreshold, [0, 1]);
  assert.equal(d.nextLossDeadlineMs(80, 64), null);
});

test('no ack beyond a cell means no declaration, however old (RTO path owns silence)', () => {
  const d = enabled();
  d.recordSent(0, 0);
  d.recordSent(1, 0);
  assert.deepEqual(d.detect(10000000, 10, 10).lost, []);
  assert.equal(d.nextLossDeadlineMs(10, 10), null);
  d.onAck([0], 10000000); // ack only the oldest; seq 1 is after largestAcked
  assert.deepEqual(d.detect(10000000, 10, 10).lost, []);
  assert.equal(d.snapshot().inFlight, 1);
});

test('late ack of a declared-lost cell counts as spurious loss', () => {
  const d = enabled();
  for (let s = 0; s < 5; s += 1) d.recordSent(s, 0);
  d.onAck([4], 1);
  assert.deepEqual(d.detect(1, 1000, 1000).lost, [0, 1]); // 4-1=3, 4-0=4
  const r = d.onAck([1], 2);
  assert.equal(r.spuriousLosses, 1);
  assert.equal(d.snapshot().spuriousLosses, 1);
  // Second ack of the same cell is a plain duplicate.
  assert.equal(d.onAck([1], 3).duplicateAcks, 1);
});

test('duplicate acks counted, ack of never-sent throws unmutated', () => {
  const d = enabled();
  d.recordSent(0, 0);
  d.recordSent(1, 0);
  assert.equal(d.onAck([0, 1], 1).acked, 2);
  assert.equal(d.onAck([0], 2).duplicateAcks, 1);
  const before = d.snapshot();
  assert.throws(() => d.onAck([2], 3)); // never sent
  assert.throws(() => d.onAck([0, 0], 3)); // duplicate in batch
  assert.throws(() => d.onAck([-1], 3));
  assert.throws(() => d.onAck('0', 3));
  assert.deepEqual(d.snapshot(), before);
});

test('seq regression/duplicate throws; table-full fails closed without eviction', () => {
  const d = enabled({ maxInFlight: 2 });
  d.recordSent(10, 0);
  assert.throws(() => d.recordSent(10, 1));
  assert.throws(() => d.recordSent(9, 1));
  assert.throws(() => d.recordSent(-1, 1));
  assert.throws(() => d.recordSent(1.5, 1));
  d.recordSent(11, 1);
  assert.equal(d.recordSent(12, 2).status, 'table-full');
  assert.equal(d.snapshot().inFlight, 2); // nothing evicted
  d.onAck([10], 3);
  assert.equal(d.recordSent(12, 4).status, 'recorded'); // same seq retryable
  assert.equal(d.snapshot().tableFull, 1);
});

test('clock regression and invalid RTT throw unmutated', () => {
  const d = enabled();
  d.recordSent(0, 100);
  const before = d.snapshot();
  assert.throws(() => d.recordSent(1, 99));
  assert.throws(() => d.onAck([0], 50));
  assert.throws(() => d.detect(99, 10, 10));
  assert.throws(() => d.detect(100, 0, 10));
  assert.throws(() => d.detect(100, 10, Number.NaN));
  assert.throws(() => d.detect(100, 60001, 10));
  assert.throws(() => d.nextLossDeadlineMs(-1, 10));
  assert.deepEqual(d.snapshot(), before);
  assert.equal(d.recordSent(1, 100).status, 'recorded'); // equal time is fine
});

test('reset clears state and counts; snapshot leaks no seqs', () => {
  const d = enabled();
  d.recordSent(424242, 0);
  const snap = d.snapshot();
  assert.ok(!JSON.stringify(snap).includes('424242'));
  d.reset();
  assert.equal(d.snapshot().sent, 0);
  assert.equal(d.recordSent(0, 0).status, 'recorded'); // seq space reusable after reset
});

test('seeded randomized 10,000-step run vs independent reference model', () => {
  let seed = 0x43e10c;
  const rand = () => {
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const packetThreshold = 3;
  const maxInFlight = 32;
  const d = enabled({ packetThreshold, maxInFlight });
  // Reference model: plain structures, rules restated independently.
  const inFlight = new Map();
  const lostHist = new Set();
  let highestSent = -1;
  let largestAcked = -1;
  let nextSeq = 0;
  let now = 0;
  const counts = { sent: 0, acked: 0, lostP: 0, lostT: 0, spurious: 0, dup: 0, full: 0 };

  for (let step = 0; step < 10000; step += 1) {
    now += Math.floor(rand() * 20);
    const roll = rand();
    if (roll < 0.45) {
      const seq = nextSeq;
      const r = d.recordSent(seq, now);
      if (inFlight.size >= maxInFlight) {
        assert.equal(r.status, 'table-full', `step ${step}`);
        counts.full += 1;
      } else {
        assert.equal(r.status, 'recorded', `step ${step}`);
        inFlight.set(seq, now);
        highestSent = seq;
        nextSeq += 1;
        counts.sent += 1;
      }
    } else if (roll < 0.8 && highestSent >= 0) {
      const batch = [];
      const n = 1 + Math.floor(rand() * 4);
      const seen = new Set();
      for (let i = 0; i < n; i += 1) {
        const seq = Math.floor(rand() * (highestSent + 1));
        if (!seen.has(seq)) { seen.add(seq); batch.push(seq); }
      }
      const r = d.onAck(batch, now);
      let acked = 0; let spurious = 0; let dup = 0;
      for (const seq of batch) {
        if (seq > largestAcked) largestAcked = seq;
        if (inFlight.delete(seq)) acked += 1;
        else if (lostHist.delete(seq)) spurious += 1;
        else dup += 1;
      }
      counts.acked += acked; counts.spurious += spurious; counts.dup += dup;
      assert.equal(r.acked, acked, `step ${step}`);
      assert.equal(r.spuriousLosses, spurious, `step ${step}`);
      assert.equal(r.duplicateAcks, dup, `step ${step}`);
    } else {
      const smoothed = 10 + Math.floor(rand() * 200);
      const latest = 10 + Math.floor(rand() * 200);
      const delay = (Math.max(smoothed, latest) * 9) / 8;
      const byP = []; const byT = [];
      if (largestAcked >= 0) {
        for (const [seq, sentAt] of inFlight) {
          if (seq >= largestAcked) continue;
          if (largestAcked - seq >= packetThreshold) byP.push(seq);
          else if (now - sentAt >= delay) byT.push(seq);
        }
      }
      const r = d.detect(now, smoothed, latest);
      assert.deepEqual(r.byPacketThreshold, byP.sort((a, b) => a - b), `step ${step}`);
      assert.deepEqual(r.byTimeThreshold, byT.sort((a, b) => a - b), `step ${step}`);
      for (const seq of [...byP, ...byT]) {
        inFlight.delete(seq);
        lostHist.add(seq);
        while (lostHist.size > maxInFlight) lostHist.delete(lostHist.values().next().value);
      }
      counts.lostP += byP.length; counts.lostT += byT.length;
    }
    const snap = d.snapshot();
    assert.equal(snap.inFlight, inFlight.size, `step ${step}`);
    assert.equal(snap.sent, counts.sent, `step ${step}`);
    assert.equal(snap.acked, counts.acked, `step ${step}`);
    assert.equal(snap.lostPacketThreshold, counts.lostP, `step ${step}`);
    assert.equal(snap.lostTimeThreshold, counts.lostT, `step ${step}`);
    assert.equal(snap.spuriousLosses, counts.spurious, `step ${step}`);
    assert.equal(snap.duplicateAcks, counts.dup, `step ${step}`);
    assert.equal(snap.tableFull, counts.full, `step ${step}`);
    // Conservation: every sent cell is acked, lost, spurious-acked, or in flight.
    assert.equal(
      counts.sent,
      counts.acked + counts.lostP + counts.lostT + inFlight.size,
      `conservation step ${step}`,
    );
  }
  // The run must actually exercise the interesting paths.
  assert.ok(counts.lostP > 0, 'packet-threshold losses exercised');
  assert.ok(counts.lostT > 0, 'time-threshold losses exercised');
  assert.ok(counts.spurious > 0, 'spurious losses exercised');
  assert.ok(counts.dup > 0, 'duplicate acks exercised');
});
