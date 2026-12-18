import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochAckFrameGuard } from '../src/epoch-ack-frame-guard.js';

function enabled(opts = {}) {
  return new EpochAckFrameGuard({ enabled: true, ...opts });
}
function sendRange(g, lo, hi) {
  for (let s = lo; s <= hi; s += 1) assert.equal(g.noteSent({ seq: s }).admitted, true);
}

test('disabled by default admits everything, records nothing, reset throws', () => {
  const g = new EpochAckFrameGuard();
  assert.deepEqual(g.noteSent({ seq: 5 }), { admitted: true, reason: 'disabled' });
  assert.deepEqual(
    g.receiveAck({ largestAcked: 99, ackDelayMs: 99999, ranges: [{ start: 0, end: 99 }] }),
    { admitted: true, reason: 'disabled', newlyAcked: 0, duplicateAcked: 0, stale: false });
  assert.throws(() => g.reset());
  const snap = g.snapshot();
  assert.equal(snap.enabled, false);
  assert.equal(snap.trackedSent, 0);
  assert.equal(snap.ackFramesAdmitted, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochAckFrameGuard({ enabled: 'yes' }));
  assert.throws(() => new EpochAckFrameGuard({ bogus: 1 }));
  assert.throws(() => new EpochAckFrameGuard({ maxAckRanges: 0 }));
  assert.throws(() => new EpochAckFrameGuard({ maxAckRanges: 257 }));
  assert.throws(() => new EpochAckFrameGuard({ maxAckedPerFrame: 1.5 }));
  assert.throws(() => new EpochAckFrameGuard({ maxAckDelayMs: -1 }));
  assert.throws(() => new EpochAckFrameGuard({ maxTrackedSent: 0 }));
  assert.ok(enabled({ maxAckDelayMs: 0 }));
});

test('noteSent monotonicity and table-full fail closed', () => {
  const g = enabled({ maxTrackedSent: 3 });
  assert.equal(g.noteSent({ seq: 10 }).admitted, true);
  assert.deepEqual(g.noteSent({ seq: 10 }), { admitted: false, reason: 'seq-not-increasing' });
  assert.deepEqual(g.noteSent({ seq: 9 }), { admitted: false, reason: 'seq-not-increasing' });
  sendRange(g, 11, 12);
  assert.deepEqual(g.noteSent({ seq: 13 }), { admitted: false, reason: 'table-full' });
  // Denied send did not become ackable history.
  assert.equal(g.receiveAck({
    largestAcked: 12, ackDelayMs: 0, ranges: [{ start: 10, end: 12 }],
  }).newlyAcked, 3);
  assert.equal(g.snapshot().sendDenials, 3);
});

test('admitted ACK: newly vs duplicate, gaps, stale flag', () => {
  const g = enabled();
  sendRange(g, 0, 9);
  let r = g.receiveAck({
    largestAcked: 9, ackDelayMs: 25,
    ranges: [{ start: 7, end: 9 }, { start: 3, end: 5 }, { start: 0, end: 1 }],
  });
  assert.deepEqual(r, { admitted: true, reason: null, newlyAcked: 8, duplicateAcked: 0, stale: false });
  assert.equal(g.snapshot().outstanding, 2); // 2 and 6
  r = g.receiveAck({ largestAcked: 9, ackDelayMs: 0, ranges: [{ start: 7, end: 9 }] });
  assert.deepEqual(r, { admitted: true, reason: null, newlyAcked: 0, duplicateAcked: 3, stale: false });
  r = g.receiveAck({ largestAcked: 6, ackDelayMs: 0, ranges: [{ start: 6, end: 6 }] });
  assert.deepEqual(r, { admitted: true, reason: null, newlyAcked: 1, duplicateAcked: 0, stale: true });
  assert.equal(g.snapshot().staleAckFrames, 1);
});

test('peer-semantic denials in order, whole frame unmutated', () => {
  const g = enabled({ maxAckRanges: 2, maxAckedPerFrame: 4, maxAckDelayMs: 100 });
  sendRange(g, 0, 9);
  const before = g.snapshot();
  const cases = [
    // too-many-ranges beats everything else
    [{ largestAcked: 9, ackDelayMs: 999, ranges: [{ start: 9, end: 9 }, { start: 7, end: 7 }, { start: 5, end: 5 }] }, 'too-many-ranges'],
    // first range end != largestAcked
    [{ largestAcked: 8, ackDelayMs: 0, ranges: [{ start: 7, end: 9 }] }, 'ranges-invalid'],
    // start > end
    [{ largestAcked: 9, ackDelayMs: 0, ranges: [{ start: 9, end: 9 }, { start: 5, end: 4 }] }, 'ranges-invalid'],
    // adjacent ranges (no unacked gap) must have been merged
    [{ largestAcked: 9, ackDelayMs: 0, ranges: [{ start: 8, end: 9 }, { start: 6, end: 7 }] }, 'ranges-invalid'],
    // overlapping / ascending
    [{ largestAcked: 9, ackDelayMs: 0, ranges: [{ start: 5, end: 9 }, { start: 3, end: 6 }] }, 'ranges-invalid'],
    // total acked over cap (span not iterated)
    [{ largestAcked: 9, ackDelayMs: 0, ranges: [{ start: 0, end: 9 }] }, 'ack-too-large'],
    [{ largestAcked: 3, ackDelayMs: 101, ranges: [{ start: 0, end: 3 }] }, 'ack-delay-too-large'],
    [{ largestAcked: 10, ackDelayMs: 0, ranges: [{ start: 10, end: 10 }] }, 'future-ack'],
  ];
  for (const [input, reason] of cases) {
    assert.deepEqual(g.receiveAck(input),
      { admitted: false, reason, newlyAcked: 0, duplicateAcked: 0, stale: false }, reason);
  }
  const after = g.snapshot();
  assert.equal(after.outstanding, before.outstanding);
  assert.equal(after.newlyAckedTotal, 0);
  assert.equal(after.ackFramesDenied, cases.length);
  // Boundary values admitted: delay == cap, total == cap.
  assert.equal(g.receiveAck({
    largestAcked: 3, ackDelayMs: 100, ranges: [{ start: 0, end: 3 }],
  }).newlyAcked, 4);
});

test('ack-of-unsent: holes and non-ack-eliciting seqs, future before any send', () => {
  const g = enabled();
  assert.equal(g.receiveAck({
    largestAcked: 0, ackDelayMs: 0, ranges: [{ start: 0, end: 0 }],
  }).reason, 'future-ack');
  // Only even seqs noted (odd = non-ack-eliciting sends).
  for (const s of [0, 2, 4, 6]) g.noteSent({ seq: s });
  assert.equal(g.receiveAck({
    largestAcked: 6, ackDelayMs: 0, ranges: [{ start: 4, end: 6 }],
  }).reason, 'ack-of-unsent'); // covers 5
  assert.equal(g.snapshot().outstanding, 4); // unmutated
  assert.equal(g.receiveAck({
    largestAcked: 6, ackDelayMs: 0,
    ranges: [{ start: 6, end: 6 }, { start: 4, end: 4 }, { start: 2, end: 2 }, { start: 0, end: 0 }],
  }).newlyAcked, 4);
});

test('invalid shape throws unmutated; reset; snapshot counts/flags only', () => {
  const g = enabled();
  sendRange(g, 0, 2);
  const before = g.snapshot();
  assert.throws(() => g.noteSent({ seq: 3, extra: 1 }));
  assert.throws(() => g.noteSent({ seq: -1 }));
  assert.throws(() => g.receiveAck({ largestAcked: 2, ackDelayMs: 0, ranges: [] }));
  assert.throws(() => g.receiveAck({ largestAcked: 2, ackDelayMs: 0, ranges: [{ start: 0 }] }));
  assert.throws(() => g.receiveAck({ largestAcked: 2.5, ackDelayMs: 0, ranges: [{ start: 0, end: 2 }] }));
  assert.throws(() => g.receiveAck(null));
  assert.deepEqual(g.snapshot(), before);
  for (const v of Object.values(before)) {
    assert.ok(typeof v === 'number' || typeof v === 'boolean');
  }
  g.reset();
  assert.deepEqual(g.snapshot(), enabled().snapshot());
  assert.equal(g.receiveAck({
    largestAcked: 2, ackDelayMs: 0, ranges: [{ start: 0, end: 2 }],
  }).reason, 'future-ack');
});

// Independent plain-object model, same contract, no shared code.
function makeModel(cfg) {
  return {
    cfg, sent: {}, outstanding: {}, lastSent: null, maxLargest: null,
    sends: 0, sendDenials: 0, admitted: 0, denied: 0,
    newly: 0, dup: 0, stale: 0,
    noteSent(seq) {
      if (this.lastSent !== null && seq <= this.lastSent) {
        this.sendDenials += 1; return { admitted: false, reason: 'seq-not-increasing' };
      }
      if (Object.keys(this.sent).length >= cfg.maxTrackedSent) {
        this.sendDenials += 1; return { admitted: false, reason: 'table-full' };
      }
      this.sent[seq] = true; this.outstanding[seq] = true;
      this.lastSent = seq; this.sends += 1;
      return { admitted: true, reason: null };
    },
    receiveAck(largestAcked, ackDelayMs, ranges) {
      const deny = (reason) => {
        this.denied += 1;
        return { admitted: false, reason, newlyAcked: 0, duplicateAcked: 0, stale: false };
      };
      if (ranges.length > cfg.maxAckRanges) return deny('too-many-ranges');
      if (ranges[0].end !== largestAcked) return deny('ranges-invalid');
      for (let i = 0; i < ranges.length; i += 1) {
        if (ranges[i].start > ranges[i].end) return deny('ranges-invalid');
        if (i > 0 && ranges[i].end >= ranges[i - 1].start - 1) return deny('ranges-invalid');
      }
      let total = 0;
      for (const r of ranges) {
        total += r.end - r.start + 1;
        if (total > cfg.maxAckedPerFrame) return deny('ack-too-large');
      }
      if (ackDelayMs > cfg.maxAckDelayMs) return deny('ack-delay-too-large');
      if (this.lastSent === null || largestAcked > this.lastSent) return deny('future-ack');
      let newlyAcked = 0; let duplicateAcked = 0;
      for (const r of ranges) {
        for (let s = r.start; s <= r.end; s += 1) {
          if (!this.sent[s]) return deny('ack-of-unsent');
          if (this.outstanding[s]) newlyAcked += 1; else duplicateAcked += 1;
        }
      }
      for (const r of ranges) {
        for (let s = r.start; s <= r.end; s += 1) delete this.outstanding[s];
      }
      const stale = this.maxLargest !== null && largestAcked < this.maxLargest;
      if (this.maxLargest === null || largestAcked > this.maxLargest) {
        this.maxLargest = largestAcked;
      }
      this.admitted += 1; this.newly += newlyAcked; this.dup += duplicateAcked;
      if (stale) this.stale += 1;
      return { admitted: true, reason: null, newlyAcked, duplicateAcked, stale };
    },
    snapshot() {
      return {
        enabled: true, hasSent: this.lastSent !== null,
        trackedSent: Object.keys(this.sent).length,
        outstanding: Object.keys(this.outstanding).length,
        sends: this.sends, sendDenials: this.sendDenials,
        ackFramesAdmitted: this.admitted, ackFramesDenied: this.denied,
        newlyAckedTotal: this.newly, duplicateAckedTotal: this.dup,
        staleAckFrames: this.stale,
      };
    },
  };
}

test('seeded randomized model vs independent model (20000 steps)', () => {
  const cfg = { maxAckRanges: 3, maxAckedPerFrame: 6, maxAckDelayMs: 50, maxTrackedSent: 40 };
  let g = enabled(cfg);
  let m = makeModel(cfg);
  let seed = 0x9e3779b9;
  const rnd = () => { // mulberry32
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const ri = (n) => Math.floor(rnd() * n);
  const reasons = new Set();
  let nextSeq = 0;
  for (let step = 0; step < 20000; step += 1) {
    const roll = rnd();
    if (roll < 0.45) {
      // Mostly increasing sends, sometimes replay/regression, gaps allowed.
      const seq = rnd() < 0.85 ? nextSeq + ri(3) : ri(Math.max(nextSeq, 1));
      const got = g.noteSent({ seq });
      const want = m.noteSent(seq);
      assert.deepEqual(got, want, `step ${step} noteSent ${seq}`);
      if (got.admitted) nextSeq = seq + 1;
      if (got.reason) reasons.add(got.reason);
    } else if (roll < 0.97) {
      const nRanges = 1 + ri(5);
      const ranges = [];
      let hi = ri(Math.max(nextSeq + 3, 4));
      for (let i = 0; i < nRanges; i += 1) {
        const len = ri(5);
        ranges.push({ start: Math.max(0, hi - len), end: hi });
        hi = Math.max(0, hi - len - 1 - ri(3)); // gap 0..2 (0 = invalid adjacency)
        if (hi === 0 && i < nRanges - 1 && rnd() < 0.5) break;
      }
      const largestAcked = rnd() < 0.9 ? ranges[0].end : ranges[0].end + ri(3);
      const ackDelayMs = ri(120);
      const got = g.receiveAck({ largestAcked, ackDelayMs, ranges });
      const want = m.receiveAck(largestAcked, ackDelayMs, ranges);
      assert.deepEqual(got, want, `step ${step} ack ${JSON.stringify({ largestAcked, ackDelayMs, ranges })}`);
      if (got.reason) reasons.add(got.reason);
    } else {
      g.reset(); m = makeModel(cfg); nextSeq = 0;
    }
    assert.deepEqual(g.snapshot(), m.snapshot(), `step ${step} snapshot`);
  }
  for (const r of ['seq-not-increasing', 'table-full', 'too-many-ranges',
    'ranges-invalid', 'ack-too-large', 'ack-delay-too-large',
    'future-ack', 'ack-of-unsent']) {
    assert.ok(reasons.has(r), `reason exercised: ${r}`);
  }
});
