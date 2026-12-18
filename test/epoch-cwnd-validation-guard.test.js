import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochCwndValidationGuard } from '../src/epoch-cwnd-validation-guard.js';

const on = (opts = {}) => new EpochCwndValidationGuard({ enabled: true, ...opts });

test('disabled by default: admits, records nothing, cap echoes cwnd', () => {
  const g = new EpochCwndValidationGuard();
  assert.equal(g.noteRound({ inflightCells: 100, cwndCells: 100, appLimited: false }).reason, 'disabled');
  assert.equal(g.noteIdle({ idleRtts: 99 }).reason, 'disabled');
  const cap = g.capFor({ cwndCells: 500 });
  assert.equal(cap.capCells, 500);
  assert.equal(cap.reason, 'disabled');
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.rounds, 0);
  assert.equal(s.validatedCells, 10);
  assert.throws(() => g.reset(), /enabled/);
});

test('constructor validation', () => {
  assert.throws(() => new EpochCwndValidationGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochCwndValidationGuard({ bogus: 1 }), TypeError);
  assert.throws(() => on({ initialWindowCells: 0 }), TypeError);
  assert.throws(() => on({ restartWindowCells: 2048 }), TypeError);
  assert.throws(() => on({ maxCells: 5 }), TypeError); // initial 10 > maxCells
  assert.throws(() => on({ idleThresholdRtts: 10, maxIdleRtts: 5 }), TypeError);
  assert.throws(() => new EpochCwndValidationGuard(null), TypeError);
});

test('fully utilized round validates whole cwnd; cap is min(cwnd, validated)', () => {
  const g = on();
  assert.equal(g.capFor({ cwndCells: 100 }).capCells, 10);
  const v = g.noteRound({ inflightCells: 100, cwndCells: 100, appLimited: false });
  assert.equal(v.validatedCells, 100);
  assert.equal(g.capFor({ cwndCells: 100 }).capCells, 100);
  assert.equal(g.capFor({ cwndCells: 40 }).capCells, 40);
  // inflight above cwnd (post-reduction) still fully utilized
  assert.equal(g.noteRound({ inflightCells: 90, cwndCells: 80, appLimited: false }).validatedCells, 80);
});

test('partial rounds decay halfway toward max(restart, inflight), floored at restart', () => {
  const g = on();
  g.noteRound({ inflightCells: 100, cwndCells: 100, appLimited: false });
  assert.equal(g.noteRound({ inflightCells: 0, cwndCells: 100, appLimited: true }).validatedCells, 50);
  assert.equal(g.noteRound({ inflightCells: 0, cwndCells: 100, appLimited: true }).validatedCells, 25);
  assert.equal(g.noteRound({ inflightCells: 20, cwndCells: 100, appLimited: true }).validatedCells, 20);
  assert.equal(g.noteRound({ inflightCells: 0, cwndCells: 100, appLimited: true }).validatedCells, 10);
  assert.equal(g.noteRound({ inflightCells: 0, cwndCells: 100, appLimited: true }).validatedCells, 10);
  const s = g.snapshot();
  assert.equal(s.partialRounds, 5);
  assert.equal(s.appLimitedRounds, 5);
  assert.equal(s.decays, 4);
});

test('partial round with proven inflight raises validated to inflight, never to cwnd', () => {
  const g = on();
  const v = g.noteRound({ inflightCells: 60, cwndCells: 200, appLimited: true });
  assert.equal(v.validatedCells, 60);
  assert.equal(g.snapshot().provenRaises, 1);
  // receiver-limited (appLimited false) partial also decays, not counted app-limited
  const v2 = g.noteRound({ inflightCells: 10, cwndCells: 200, appLimited: false });
  assert.equal(v2.validatedCells, 30);
  assert.equal(g.snapshot().appLimitedRounds, 1);
});

test('idle at/above threshold collapses to restart window; short idle is a no-op', () => {
  const g = on({ idleThresholdRtts: 3 });
  g.noteRound({ inflightCells: 100, cwndCells: 100, appLimited: false });
  const short = g.noteIdle({ idleRtts: 2 });
  assert.equal(short.validatedCells, 100);
  assert.equal(short.restartPending, false);
  const hit = g.noteIdle({ idleRtts: 3 });
  assert.equal(hit.validatedCells, 10);
  assert.equal(hit.restartPending, true);
  assert.equal(g.capFor({ cwndCells: 100 }).capCells, 10);
  // duplicate idle collapse counted, not an error
  g.noteIdle({ idleRtts: 50 });
  const s = g.snapshot();
  assert.equal(s.restarts, 1);
  assert.equal(s.duplicateRestarts, 1);
  assert.equal(s.shortIdles, 1);
});

test('restartPending clears only on a fully utilized round', () => {
  const g = on();
  g.noteRound({ inflightCells: 100, cwndCells: 100, appLimited: false });
  g.noteIdle({ idleRtts: 1 });
  const partial = g.noteRound({ inflightCells: 5, cwndCells: 100, appLimited: true });
  assert.equal(partial.restartPending, true);
  const full = g.noteRound({ inflightCells: 10, cwndCells: 10, appLimited: false });
  assert.equal(full.restartPending, false);
  assert.equal(full.validatedCells, 10);
});

test('denials are unmutated, boundaries admitted', () => {
  const g = on({ maxCells: 100, maxIdleRtts: 10, initialWindowCells: 10, restartWindowCells: 10 });
  g.noteRound({ inflightCells: 100, cwndCells: 100, appLimited: false });
  const before = g.snapshot();
  assert.equal(g.noteRound({ inflightCells: 101, cwndCells: 100, appLimited: false }).reason, 'cells-too-large');
  assert.equal(g.noteRound({ inflightCells: 0, cwndCells: 101, appLimited: false }).reason, 'cells-too-large');
  assert.equal(g.capFor({ cwndCells: 101 }).admitted, false);
  assert.equal(g.noteIdle({ idleRtts: 11 }).reason, 'idle-too-large');
  const after = g.snapshot();
  assert.equal(after.validatedCells, before.validatedCells);
  assert.equal(after.rounds, before.rounds);
  assert.equal(after.idleReports, before.idleReports);
  assert.equal(after.denials, 4);
  assert.equal(g.noteIdle({ idleRtts: 10 }).admitted, true); // boundary
});

test('invalid shape throws unmutated', () => {
  const g = on();
  g.noteRound({ inflightCells: 50, cwndCells: 50, appLimited: false });
  const before = g.snapshot();
  assert.throws(() => g.noteRound({ inflightCells: 1, cwndCells: 1 }), TypeError);
  assert.throws(() => g.noteRound({ inflightCells: -1, cwndCells: 1, appLimited: false }), TypeError);
  assert.throws(() => g.noteRound({ inflightCells: 1.5, cwndCells: 1, appLimited: false }), TypeError);
  assert.throws(() => g.noteRound({ inflightCells: 1, cwndCells: 1, appLimited: 'no' }), TypeError);
  assert.throws(() => g.noteIdle({ idleRtts: 0 }), TypeError);
  assert.throws(() => g.noteIdle({ idleRtts: 1, extra: 1 }), TypeError);
  assert.throws(() => g.capFor({}), TypeError);
  assert.deepEqual(g.snapshot(), before);
});

test('zero cwnd round is partial, never validates', () => {
  const g = on();
  const v = g.noteRound({ inflightCells: 0, cwndCells: 0, appLimited: false });
  assert.equal(v.validatedCells, 10); // floored at restart
  assert.equal(g.snapshot().fullRounds, 0);
});

test('custom initial/restart windows', () => {
  const g = on({ initialWindowCells: 4, restartWindowCells: 2 });
  assert.equal(g.snapshot().validatedCells, 4);
  g.noteRound({ inflightCells: 64, cwndCells: 64, appLimited: false });
  assert.equal(g.noteIdle({ idleRtts: 1 }).validatedCells, 2);
});

test('reset restores initial state', () => {
  const g = on();
  g.noteRound({ inflightCells: 100, cwndCells: 100, appLimited: false });
  g.noteIdle({ idleRtts: 5 });
  g.reset();
  const s = g.snapshot();
  assert.equal(s.validatedCells, 10);
  assert.equal(s.restartPending, false);
  assert.equal(s.rounds, 0);
  assert.equal(s.restarts, 0);
});

test('snapshot is counts/flags only', () => {
  const g = on();
  g.noteRound({ inflightCells: 30, cwndCells: 30, appLimited: false });
  for (const v of Object.values(g.snapshot())) {
    assert.ok(typeof v === 'number' || typeof v === 'boolean');
  }
});

test('seeded randomized model vs independent model (30000 steps)', () => {
  const cfg = { initialWindowCells: 10, restartWindowCells: 10, idleThresholdRtts: 2, maxCells: 512, maxIdleRtts: 100 };
  const g = on(cfg);
  // Independent plain-object model, re-derived from the doc semantics.
  const m = { validated: 10, pending: false, rounds: 0, full: 0, partial: 0, appLim: 0,
    decays: 0, raises: 0, idles: 0, short: 0, restarts: 0, dup: 0, caps: 0, denials: 0 };
  let seed = 0x9e3779b9;
  const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
  const seen = { full: 0, partial: 0, restart: 0, denial: 0, cap: 0 };
  for (let i = 0; i < 30000; i++) {
    const pick = rnd();
    if (pick < 0.55) {
      const cwnd = Math.floor(rnd() * 700); // sometimes > maxCells
      const inflight = Math.floor(rnd() * 700);
      const appLimited = rnd() < 0.5;
      const v = g.noteRound({ inflightCells: inflight, cwndCells: cwnd, appLimited });
      if (inflight > 512 || cwnd > 512) {
        m.denials += 1; seen.denial += 1;
        assert.equal(v.admitted, false); assert.equal(v.reason, 'cells-too-large');
      } else {
        m.rounds += 1;
        if (cwnd > 0 && inflight >= cwnd) {
          m.full += 1; seen.full += 1; m.validated = cwnd; m.pending = false;
        } else {
          m.partial += 1; seen.partial += 1;
          if (appLimited) m.appLim += 1;
          if (inflight >= m.validated) {
            if (inflight > m.validated) m.raises += 1;
            m.validated = Math.max(10, inflight);
          } else {
            const next = Math.max(10, inflight, Math.ceil(m.validated / 2));
            if (next < m.validated) m.decays += 1;
            m.validated = next;
          }
        }
        assert.equal(v.admitted, true);
      }
      assert.equal(v.validatedCells, m.validated);
      assert.equal(v.restartPending, m.pending);
    } else if (pick < 0.8) {
      const idleRtts = 1 + Math.floor(rnd() * 150);
      const v = g.noteIdle({ idleRtts });
      if (idleRtts > 100) {
        m.denials += 1; seen.denial += 1;
        assert.equal(v.reason, 'idle-too-large');
      } else {
        m.idles += 1;
        if (idleRtts < 2) { m.short += 1; } else {
          seen.restart += 1;
          if (m.pending && m.validated === 10) m.dup += 1; else m.restarts += 1;
          m.validated = 10; m.pending = true;
        }
        assert.equal(v.admitted, true);
      }
      assert.equal(v.validatedCells, m.validated);
      assert.equal(v.restartPending, m.pending);
    } else if (pick < 0.95) {
      const cwnd = Math.floor(rnd() * 700);
      const v = g.capFor({ cwndCells: cwnd });
      seen.cap += 1;
      if (cwnd > 512) {
        m.denials += 1;
        assert.equal(v.admitted, false); assert.equal(v.capCells, m.validated);
      } else {
        m.caps += 1;
        assert.equal(v.capCells, Math.min(cwnd, m.validated));
      }
    } else {
      g.reset();
      Object.assign(m, { validated: 10, pending: false, rounds: 0, full: 0, partial: 0,
        appLim: 0, decays: 0, raises: 0, idles: 0, short: 0, restarts: 0, dup: 0, caps: 0, denials: 0 });
    }
    assert.ok(m.validated >= 1 && m.validated <= 512);
  }
  assert.ok(seen.full > 0 && seen.partial > 0 && seen.restart > 0 && seen.denial > 0 && seen.cap > 0);
  const s = g.snapshot();
  assert.equal(s.validatedCells, m.validated);
  assert.equal(s.restartPending, m.pending);
  assert.equal(s.rounds, m.rounds);
  assert.equal(s.fullRounds, m.full);
  assert.equal(s.partialRounds, m.partial);
  assert.equal(s.appLimitedRounds, m.appLim);
  assert.equal(s.decays, m.decays);
  assert.equal(s.provenRaises, m.raises);
  assert.equal(s.idleReports, m.idles);
  assert.equal(s.shortIdles, m.short);
  assert.equal(s.restarts, m.restarts);
  assert.equal(s.duplicateRestarts, m.dup);
  assert.equal(s.capQueries, m.caps);
  assert.equal(s.denials, m.denials);
});
