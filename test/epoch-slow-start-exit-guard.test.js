
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochSlowStartExitGuard } from '../src/epoch-slow-start-exit-guard.js';

function round(g, rttMs, n = 8) {
  for (let i = 0; i < n; i += 1) g.observeRtt({ rttMs });
  return g.endRound();
}

test('disabled by default: admits everything, records nothing', () => {
  const g = new EpochSlowStartExitGuard();
  assert.deepEqual(g.observeRtt({ rttMs: 999999 }),
    { admitted: true, reason: 'disabled', phase: 'slow-start', growthDivisor: 1 });
  assert.equal(g.endRound().reason, 'disabled');
  assert.equal(g.noteLoss().reason, 'disabled');
  assert.throws(() => g.reset(), /enabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.samples, 0);
  assert.equal(s.rounds, 0);
  assert.equal(s.exited, false);
});

test('constructor validation', () => {
  assert.throws(() => new EpochSlowStartExitGuard(null), TypeError);
  assert.throws(() => new EpochSlowStartExitGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochSlowStartExitGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochSlowStartExitGuard({ minSamplesPerRound: 0 }), TypeError);
  assert.throws(() => new EpochSlowStartExitGuard({ minSamplesPerRound: 1025 }), TypeError);
  assert.throws(() => new EpochSlowStartExitGuard({ cssMaxRounds: 0 }), TypeError);
  assert.throws(() => new EpochSlowStartExitGuard({ cssMaxRounds: 33 }), TypeError);
  assert.throws(() => new EpochSlowStartExitGuard({ maxRttMs: 0 }), TypeError);
  assert.throws(() => new EpochSlowStartExitGuard({ maxRttMs: 1.5 }), TypeError);
  assert.ok(new EpochSlowStartExitGuard({
    enabled: true, minSamplesPerRound: 1, cssMaxRounds: 1, maxRttMs: 1,
  }));
});

test('flat delay stays in slow start; first round has no baseline', () => {
  const g = new EpochSlowStartExitGuard({ enabled: true });
  // Even a huge first-round minimum cannot enter CSS: no prevMin.
  assert.deepEqual(round(g, 500),
    { admitted: true, reason: null, phase: 'slow-start', growthDivisor: 1 });
  assert.equal(round(g, 500).phase, 'slow-start');
  assert.equal(round(g, 490).phase, 'slow-start');
  const s = g.snapshot();
  assert.equal(s.rounds, 3);
  assert.equal(s.cssEntries, 0);
  assert.equal(s.inSlowStart, true);
});

test('eta boundary: clamp(prevMin/8, 4, 16) enters CSS exactly at threshold', () => {
  // prevMin 64 -> eta 8 -> threshold 72.
  const g = new EpochSlowStartExitGuard({ enabled: true });
  round(g, 64);
  assert.equal(round(g, 71).phase, 'slow-start'); // 71 < 64+8
  // prevMin now 71 -> eta 8 -> threshold 79.
  const v = round(g, 79);
  assert.deepEqual(v,
    { admitted: true, reason: null, phase: 'css', growthDivisor: 4 });
  assert.equal(g.snapshot().cssEntries, 1);

  // Floor: prevMin 16 -> eta max(4, 2) = 4 -> threshold 20.
  const lo = new EpochSlowStartExitGuard({ enabled: true });
  round(lo, 16);
  assert.equal(round(lo, 19).phase, 'slow-start');
  const lo2 = new EpochSlowStartExitGuard({ enabled: true });
  round(lo2, 16);
  assert.equal(round(lo2, 20).phase, 'css');

  // Cap: prevMin 800 -> eta min(16, 100) = 16 -> threshold 816.
  const hi = new EpochSlowStartExitGuard({ enabled: true });
  round(hi, 800);
  assert.equal(round(hi, 815).phase, 'slow-start');
  const hi2 = new EpochSlowStartExitGuard({ enabled: true });
  round(hi2, 800);
  assert.equal(round(hi2, 816).phase, 'css');
});

test('CSS: delay subsiding returns to slow start', () => {
  const g = new EpochSlowStartExitGuard({ enabled: true });
  round(g, 64);
  assert.equal(round(g, 80).phase, 'css'); // threshold 72
  // 71 < 72: subsided.
  assert.deepEqual(round(g, 71),
    { admitted: true, reason: null, phase: 'slow-start', growthDivisor: 1 });
  const s = g.snapshot();
  assert.equal(s.cssReturns, 1);
  assert.equal(s.cssRounds, 0);
  assert.equal(s.exits, 0);
});

test('CSS: cssMaxRounds elevated rounds exit slow start terminally', () => {
  const g = new EpochSlowStartExitGuard({ enabled: true, cssMaxRounds: 3 });
  round(g, 64);
  assert.equal(round(g, 80).phase, 'css');
  assert.equal(round(g, 80).phase, 'css');
  assert.equal(round(g, 80).phase, 'css');
  assert.deepEqual(round(g, 80),
    { admitted: true, reason: null, phase: 'exited', growthDivisor: 0 });
  // Terminal: flat/low delay never re-enters.
  assert.equal(round(g, 10).phase, 'exited');
  assert.equal(g.snapshot().exits, 1);
  assert.equal(g.snapshot().exited, true);
});

test('loss exits immediately from slow start and CSS; duplicates counted', () => {
  const g = new EpochSlowStartExitGuard({ enabled: true });
  assert.deepEqual(g.noteLoss(),
    { admitted: true, reason: null, phase: 'exited', growthDivisor: 0 });
  assert.equal(g.noteLoss().phase, 'exited');
  const s = g.snapshot();
  assert.equal(s.exits, 1);
  assert.equal(s.lossExits, 1);
  assert.equal(s.duplicateLosses, 1);

  const g2 = new EpochSlowStartExitGuard({ enabled: true });
  round(g2, 64);
  round(g2, 80);
  assert.equal(g2.snapshot().inCss, true);
  assert.equal(g2.noteLoss().phase, 'exited');
  assert.equal(g2.snapshot().lossExits, 1);
});

test('denials are unmutated: round-too-short and rtt-too-large', () => {
  const g = new EpochSlowStartExitGuard({ enabled: true, maxRttMs: 1000 });
  round(g, 64);
  const before = g.snapshot();
  assert.deepEqual(g.observeRtt({ rttMs: 1001 }),
    { admitted: false, reason: 'rtt-too-large', phase: 'slow-start', growthDivisor: 1 });
  // Absurd sample does not count toward the quorum.
  for (let i = 0; i < 7; i += 1) g.observeRtt({ rttMs: 200 });
  assert.deepEqual(g.endRound(),
    { admitted: false, reason: 'round-too-short', phase: 'slow-start', growthDivisor: 1 });
  const mid = g.snapshot();
  assert.equal(mid.rounds, before.rounds);
  assert.equal(mid.samplesInRound, 7);
  assert.equal(mid.sampleDenials, 1);
  assert.equal(mid.roundDenials, 1);
  // Boundary sample admitted; round then completes and enters CSS.
  assert.equal(g.observeRtt({ rttMs: 1000 }).admitted, true);
  assert.equal(g.endRound().phase, 'css'); // round min 200 >= 72
});

test('round minimum, not mean: one low sample holds the round down', () => {
  const g = new EpochSlowStartExitGuard({ enabled: true });
  round(g, 64);
  for (let i = 0; i < 7; i += 1) g.observeRtt({ rttMs: 500 });
  g.observeRtt({ rttMs: 65 });
  assert.equal(g.endRound().phase, 'slow-start');
});

test('invalid shape throws unmutated; reset zeroes', () => {
  const g = new EpochSlowStartExitGuard({ enabled: true });
  round(g, 64);
  const before = g.snapshot();
  assert.throws(() => g.observeRtt({ rttMs: 0 }), TypeError);
  assert.throws(() => g.observeRtt({ rttMs: -5 }), TypeError);
  assert.throws(() => g.observeRtt({ rttMs: 1.5 }), TypeError);
  assert.throws(() => g.observeRtt({}), TypeError);
  assert.throws(() => g.observeRtt({ rttMs: 10, extra: 1 }), TypeError);
  assert.throws(() => g.observeRtt(null), TypeError);
  assert.throws(() => g.endRound({ x: 1 }), TypeError);
  assert.throws(() => g.noteLoss({ x: 1 }), TypeError);
  assert.deepEqual(g.snapshot(), before);
  g.reset();
  const s = g.snapshot();
  assert.equal(s.rounds, 0);
  assert.equal(s.samples, 0);
  assert.equal(s.inSlowStart, true);
  // After reset there is no baseline again.
  assert.equal(round(g, 900).phase, 'slow-start');
});

test('snapshot exposes counts/flags only, no RTT values', () => {
  const g = new EpochSlowStartExitGuard({ enabled: true });
  round(g, 64);
  round(g, 80);
  const s = g.snapshot();
  for (const v of Object.values(s)) {
    assert.ok(typeof v === 'boolean' || Number.isInteger(v));
  }
  assert.ok(!Object.values(s).includes(64));
  assert.ok(!Object.values(s).includes(80));
});

// Independent plain-object model, re-derived from the spec.
function makeModel(cfg) {
  return {
    phase: 'slow-start', n: 0, curMin: null, prevMin: null,
    threshold: null, cssRounds: 0,
    c: {
      samples: 0, sampleDenials: 0, rounds: 0, roundDenials: 0,
      cssEntries: 0, cssReturns: 0, exits: 0, lossExits: 0,
      duplicateLosses: 0,
    },
    divisor() {
      return this.phase === 'slow-start' ? 1 : this.phase === 'css' ? 4 : 0;
    },
    verdict(admitted, reason) {
      return { admitted, reason, phase: this.phase, growthDivisor: this.divisor() };
    },
    observe(rttMs) {
      if (rttMs > cfg.maxRttMs) {
        this.c.sampleDenials += 1;
        return this.verdict(false, 'rtt-too-large');
      }
      this.c.samples += 1;
      if (this.phase !== 'exited') {
        this.n += 1;
        this.curMin = this.curMin === null ? rttMs : Math.min(this.curMin, rttMs);
      }
      return this.verdict(true, null);
    },
    endRound() {
      if (this.phase === 'exited') {
        this.c.rounds += 1;
        return this.verdict(true, null);
      }
      if (this.n < cfg.minSamplesPerRound) {
        this.c.roundDenials += 1;
        return this.verdict(false, 'round-too-short');
      }
      const cur = this.curMin;
      this.c.rounds += 1;
      if (this.phase === 'slow-start') {
        if (this.prevMin !== null) {
          const eta = Math.min(16, Math.max(4, Math.floor(this.prevMin / 8)));
          if (cur >= this.prevMin + eta) {
            this.phase = 'css';
            this.threshold = this.prevMin + eta;
            this.cssRounds = 0;
            this.c.cssEntries += 1;
          }
        }
      } else {
        this.cssRounds += 1;
        if (cur < this.threshold) {
          this.phase = 'slow-start';
          this.threshold = null;
          this.cssRounds = 0;
          this.c.cssReturns += 1;
        } else if (this.cssRounds >= cfg.cssMaxRounds) {
          this.phase = 'exited';
          this.threshold = null;
          this.c.exits += 1;
        }
      }
      this.prevMin = cur;
      this.n = 0;
      this.curMin = null;
      return this.verdict(true, null);
    },
    loss() {
      if (this.phase === 'exited') {
        this.c.duplicateLosses += 1;
        return this.verdict(true, null);
      }
      this.phase = 'exited';
      this.threshold = null;
      this.n = 0;
      this.curMin = null;
      this.c.exits += 1;
      this.c.lossExits += 1;
      return this.verdict(true, null);
    },
    snapshot() {
      return {
        enabled: true,
        inSlowStart: this.phase === 'slow-start',
        inCss: this.phase === 'css',
        exited: this.phase === 'exited',
        samplesInRound: this.n,
        cssRounds: this.cssRounds,
        ...this.c,
      };
    },
  };
}

test('seeded randomized model: 20000 steps vs independent model', () => {
  const cfg = { minSamplesPerRound: 4, cssMaxRounds: 3, maxRttMs: 2000 };
  const g = new EpochSlowStartExitGuard({ enabled: true, ...cfg });
  let m = makeModel(cfg);
  // mulberry32, fixed seed.
  let a = 0x73_2026_1218 % 0x100000000;
  const rnd = () => {
    a = (a + 0x6d2b79f5) % 0x100000000;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 0x100000000;
  };
  const reasons = new Set();
  const phases = new Set();
  let base = 60;
  for (let step = 0; step < 20000; step += 1) {
    const r = rnd();
    let got;
    let want;
    if (r < 0.62) {
      // RTT wandering around a drifting base, sometimes absurd.
      if (rnd() < 0.05) base = 20 + Math.floor(rnd() * 400);
      const rttMs = rnd() < 0.03
        ? 2001 + Math.floor(rnd() * 5000)
        : Math.max(1, base + Math.floor(rnd() * 41) - 10);
      got = g.observeRtt({ rttMs });
      want = m.observe(rttMs);
    } else if (r < 0.92) {
      got = g.endRound();
      want = m.endRound();
    } else if (r < 0.97) {
      got = g.noteLoss();
      want = m.loss();
    } else {
      g.reset();
      m = makeModel(cfg);
      got = g.snapshot();
      want = m.snapshot();
    }
    assert.deepEqual(got, want, `step ${step}`);
    assert.deepEqual(g.snapshot(), m.snapshot(), `snapshot step ${step}`);
    if (got.reason) reasons.add(got.reason);
    if (got.phase) phases.add(got.phase);
  }
  assert.deepEqual([...reasons].sort(), ['round-too-short', 'rtt-too-large']);
  assert.deepEqual([...phases].sort(), ['css', 'exited', 'slow-start']);
});
