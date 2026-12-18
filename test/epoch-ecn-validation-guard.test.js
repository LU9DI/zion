
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochEcnValidationGuard } from '../src/epoch-ecn-validation-guard.js';

const on = (opts = {}) => new EpochEcnValidationGuard({ enabled: true, ...opts });
const ack = (newlyAcked, newlyAckedEct, ect0, ect1 = 0, ce = 0) =>
  ({ newlyAcked, newlyAckedEct, ect0, ect1, ce });

test('disabled by default: holds no state, decides nothing, reset throws', () => {
  const g = new EpochEcnValidationGuard();
  assert.equal(g.noteSent({ packets: 10, ectPackets: 10 }).status, 'disabled');
  assert.equal(g.evaluateAck(ack(10, 10, 10)).status, 'disabled');
  assert.equal(g.markDecision().status, 'disabled');
  assert.throws(() => g.reset());
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.sent, 0);
  assert.equal(s.ackReports, 0);
});

test('honest ECT echo validates the path; CE delta is exact', () => {
  const g = on();
  assert.deepEqual(g.markDecision(), { status: 'mark-ect', state: 'validating' });
  g.noteSent({ packets: 100, ectPackets: 100 });
  assert.deepEqual(g.evaluateAck(ack(40, 40, 40)),
    { status: 'ok', ceDelta: 0, state: 'validated' });
  assert.deepEqual(g.evaluateAck(ack(30, 30, 65, 0, 5)),
    { status: 'ce-marked', ceDelta: 5, state: 'validated' });
  // Same cumulative counters again with no new acks: no phantom CE.
  assert.deepEqual(g.evaluateAck(ack(0, 0, 65, 0, 5)),
    { status: 'ok', ceDelta: 0, state: 'validated' });
  const s = g.snapshot();
  assert.equal(s.cePacketsTotal, 5);
  assert.equal(s.ceMarkedAcks, 1);
  assert.equal(s.acked, 70);
});

test('counter regression latches failed; later good feedback does not clear it', () => {
  const g = on();
  g.noteSent({ packets: 100, ectPackets: 100 });
  g.evaluateAck(ack(50, 50, 48, 0, 2));
  assert.equal(g.evaluateAck(ack(10, 10, 48, 0, 1)).status, 'invalid-regression');
  assert.equal(g.markDecision().status, 'do-not-mark');
  // Perfectly consistent feedback afterwards is still not trusted.
  assert.equal(g.evaluateAck(ack(10, 10, 58, 0, 2)).status, 'ecn-failed');
  const s = g.snapshot();
  assert.equal(s.state, 'failed');
  assert.equal(s.failuresRegression, 1);
  assert.equal(s.acksAfterFailure, 1);
  // Failed ACK did not commit local acked accounting.
  assert.equal(s.acked, 50);
});

test('forged CE jump beyond newly acked is invalid-excess, never fed onward', () => {
  const g = on();
  g.noteSent({ packets: 1000, ectPackets: 1000 });
  g.evaluateAck(ack(100, 100, 100));
  const r = g.evaluateAck(ack(10, 10, 100, 0, 500)); // 500 CE from 10 acks
  assert.equal(r.status, 'invalid-excess');
  assert.equal(r.ceDelta, 0);
  assert.equal(g.snapshot().cePacketsTotal, 0);
});

test('cumulative counted total beyond cumulative acked is invalid-excess', () => {
  const g = on();
  g.noteSent({ packets: 100, ectPackets: 50 });
  // Delta (60) fits newlyAcked, but only 50 acked were ever ECT and
  // 60 counted > ... still <= 100 acked, so use a tighter case:
  assert.equal(g.evaluateAck(ack(100, 50, 60)).status, 'ok');
  const h = on();
  h.noteSent({ packets: 100, ectPackets: 100 });
  assert.equal(h.evaluateAck(ack(30, 30, 31)).status, 'invalid-excess');
});

test('bleaching: strikes accumulate, a moving counter clears them, limit latches', () => {
  const g = on({ maxBleachStrikes: 3 });
  g.noteSent({ packets: 100, ectPackets: 100 });
  assert.equal(g.evaluateAck(ack(10, 10, 0)).status, 'bleach-suspected');
  assert.equal(g.evaluateAck(ack(10, 10, 0)).status, 'bleach-suspected');
  // Counters move: strikes cleared, path validated.
  assert.equal(g.evaluateAck(ack(10, 10, 10)).status, 'ok');
  assert.equal(g.snapshot().bleachStrikes, 0);
  assert.equal(g.evaluateAck(ack(10, 10, 10)).status, 'bleach-suspected');
  assert.equal(g.evaluateAck(ack(10, 10, 10)).status, 'bleach-suspected');
  assert.equal(g.evaluateAck(ack(10, 10, 10)).status, 'invalid-bleaching');
  assert.equal(g.markDecision().status, 'do-not-mark');
  assert.equal(g.snapshot().failuresBleaching, 1);
});

test('non-ECT acks with still counters are not bleach strikes', () => {
  const g = on({ maxBleachStrikes: 1 });
  g.noteSent({ packets: 100, ectPackets: 0 });
  assert.equal(g.evaluateAck(ack(50, 0, 0)).status, 'ok');
  assert.equal(g.snapshot().state, 'validating'); // never validated, never failed
});

test('caller accounting bugs throw unmutated, even after failure', () => {
  const g = on();
  g.noteSent({ packets: 10, ectPackets: 5 });
  const before = g.snapshot();
  assert.throws(() => g.evaluateAck(ack(11, 0, 0)), RangeError);
  assert.throws(() => g.evaluateAck(ack(10, 6, 0)), RangeError);
  assert.throws(() => g.evaluateAck(ack(5, 6, 0)), RangeError);
  assert.deepEqual(g.snapshot(), before);
  // Latch a failure, then confirm local bugs still throw loudly.
  g.evaluateAck(ack(10, 5, 99));
  assert.equal(g.snapshot().state, 'failed');
  assert.throws(() => g.evaluateAck(ack(11, 0, 99)), RangeError);
});

test('invalid input throws unmutated', () => {
  const g = on();
  g.noteSent({ packets: 10, ectPackets: 10 });
  const before = g.snapshot();
  assert.throws(() => g.noteSent({ packets: 5, ectPackets: 6 }), RangeError);
  assert.throws(() => g.noteSent({ packets: -1, ectPackets: 0 }), RangeError);
  assert.throws(() => g.noteSent({ packets: 1.5, ectPackets: 0 }), RangeError);
  assert.throws(() => g.noteSent({ packets: 1, ectPackets: 0, extra: 1 }), TypeError);
  assert.throws(() => g.evaluateAck({ newlyAcked: 1 }), TypeError);
  assert.throws(() => g.evaluateAck(ack(1, 1, -1)), RangeError);
  assert.throws(() => new EpochEcnValidationGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochEcnValidationGuard({ maxBleachStrikes: 0 }), RangeError);
  assert.throws(() => new EpochEcnValidationGuard({ bogus: 1 }), TypeError);
  assert.deepEqual(g.snapshot(), before);
});

test('reset clears the latch and all accounting (new path, caller decision)', () => {
  const g = on({ maxBleachStrikes: 1 });
  g.noteSent({ packets: 10, ectPackets: 10 });
  g.evaluateAck(ack(10, 10, 0));
  assert.equal(g.snapshot().state, 'failed');
  g.reset();
  const s = g.snapshot();
  assert.equal(s.state, 'validating');
  assert.equal(s.sent, 0);
  assert.equal(s.failuresBleaching, 0);
  assert.equal(g.markDecision().status, 'mark-ect');
});

test('snapshot is counts only: no IDs, addresses or timestamps', () => {
  const g = on();
  g.noteSent({ packets: 10, ectPackets: 10 });
  g.evaluateAck(ack(10, 10, 9, 0, 1));
  for (const [k, v] of Object.entries(g.snapshot())) {
    assert.ok(typeof v === 'number' || typeof v === 'boolean'
      || ['validating', 'validated', 'failed'].includes(v), `${k}=${v}`);
  }
});

test('randomized seeded model: CE delta exact, failure latch iff peer inconsistency', () => {
  // mulberry32, fixed seed: deterministic.
  let a = 0x5eed46;
  const rnd = () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  for (let trial = 0; trial < 200; trial++) {
    const maxStrikes = 1 + Math.floor(rnd() * 4);
    const g = on({ maxBleachStrikes: maxStrikes });
    // Model state.
    let sent = 0; let sentEct = 0; let acked = 0; let ackedEct = 0;
    let last = { ect0: 0, ect1: 0, ce: 0 };
    let strikes = 0; let failed = false; let validated = false;
    let ceTotal = 0;
    for (let step = 0; step < 200; step++) {
      if (rnd() < 0.4) {
        const packets = Math.floor(rnd() * 50);
        const ectPackets = Math.floor(rnd() * (packets + 1));
        g.noteSent({ packets, ectPackets });
        sent += packets; sentEct += ectPackets;
        continue;
      }
      const newlyAcked = Math.floor(rnd() * (sent - acked + 1));
      const newlyAckedEct = Math.floor(rnd() * (Math.min(newlyAcked, sentEct - ackedEct) + 1));
      // Peer counters: mostly honest, sometimes forged/bleached.
      const mode = rnd();
      let ect0 = last.ect0; let ect1 = last.ect1; let ce = last.ce;
      if (mode < 0.6) { // honest: distribute newlyAckedEct over ect0/ce
        const marked = Math.floor(rnd() * (newlyAckedEct + 1));
        ce += marked; ect0 += newlyAckedEct - marked;
      } else if (mode < 0.75) { // bleached: counters frozen
      } else if (mode < 0.85) { // regression
        ect0 = Math.max(0, ect0 - 1 - Math.floor(rnd() * 5));
        if (ect0 === last.ect0) ce = Math.max(0, ce - 1);
      } else { // excess jump
        ce += newlyAcked + 1 + Math.floor(rnd() * 20);
      }
      const r = g.evaluateAck(ack(newlyAcked, newlyAckedEct, ect0, ect1, ce));
      if (failed) {
        assert.equal(r.status, 'ecn-failed');
        assert.equal(r.ceDelta, 0);
        continue;
      }
      const dEct0 = ect0 - last.ect0; const dCe = ce - last.ce;
      const delta = dEct0 + dCe;
      if (dEct0 < 0 || dCe < 0) {
        assert.equal(r.status, 'invalid-regression');
        failed = true;
      } else if (ect0 + ect1 + ce > acked + newlyAcked || delta > newlyAcked) {
        assert.equal(r.status, 'invalid-excess');
        failed = true;
      } else {
        acked += newlyAcked; ackedEct += newlyAckedEct;
        last = { ect0, ect1, ce };
        if (newlyAckedEct > 0 && delta === 0) {
          strikes += 1;
          if (strikes >= maxStrikes) {
            assert.equal(r.status, 'invalid-bleaching');
            failed = true;
          } else {
            assert.equal(r.status, 'bleach-suspected');
          }
        } else {
          if (delta > 0) { strikes = 0; validated = true; }
          if (dCe > 0) {
            assert.equal(r.status, 'ce-marked');
            assert.equal(r.ceDelta, dCe);
            ceTotal += dCe;
          } else {
            assert.equal(r.status, 'ok');
            assert.equal(r.ceDelta, 0);
          }
        }
      }
      const s = g.snapshot();
      assert.equal(s.state, failed ? 'failed' : (validated ? 'validated' : 'validating'));
      assert.equal(s.cePacketsTotal, ceTotal);
      assert.equal(g.markDecision().status, failed ? 'do-not-mark' : 'mark-ect');
    }
  }
});
