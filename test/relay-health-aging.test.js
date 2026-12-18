// Opt-in relay health aging (docs/relay-health-aging.md): default off
// keeps permanent streak/EWMA demotion exactly; staleAfterMs makes a
// long-idle, cooldown-expired entry neutral without ever shortening a
// live cooldown or aging on a broken/backwards clock.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRelayHealth, selectRelays } from '../src/relay-selection.js';

const id = n => n.toString(16).padStart(64, '0');
const cand = (n, host, at) => ({ announcement: { nodeId: id(n), host,
  issuedAt: at, expiresAt: at + 3_600_000 } });

test('default off: streak and EWMA demote forever, legacy snapshot shape', () => {
  let at = 1_000_000;
  const health = createRelayHealth({ baseCooldownMs: 100,
    maxCooldownMs: 1000, now: () => at });
  for (let i = 0; i < 5; i++) health.record(id(1), { ok: false });
  health.record(id(2), { ok: true, latencyMs: 5 });
  at += 365 * 86_400_000; // a year idle, cooldown long expired
  const snap = health.snapshot(id(1));
  assert.equal(snap.failureStreak, 5);
  assert.equal('stale' in snap, false);
  assert.equal(health.snapshot(id(2)).ewmaLatencyMs, 5);
  // A year-old failure still ranks below a never-tried relay.
  const ranked = selectRelays(
    [cand(1, '45.33.10.1', at), cand(3, '91.198.5.1', at)],
    { health, limit: 2, now: at, seed: 'aging-seed-1' });
  assert.equal(ranked.selected[0].announcement.nodeId, id(3));
  assert.equal(ranked.selected[1].coolingDown, false);
});

test('staleAfterMs: idle entry neutralizes, counts preserved, record restarts', () => {
  let at = 1_000_000;
  const health = createRelayHealth({ baseCooldownMs: 100,
    maxCooldownMs: 1000, staleAfterMs: 10_000, now: () => at });
  for (let i = 0; i < 5; i++) health.record(id(1), { ok: false });
  health.record(id(2), { ok: true, latencyMs: 5 });
  at += 9_999; // not yet stale
  assert.equal(health.snapshot(id(1)).stale, false);
  assert.equal(health.snapshot(id(1)).failureStreak, 5);
  at += 1; // exactly staleAfterMs idle
  const snap = health.snapshot(id(1));
  assert.deepEqual([snap.stale, snap.failureStreak, snap.ewmaLatencyMs,
    snap.failures], [true, 0, null, 5]);
  assert.equal(health.snapshot(id(2)).stale, true);
  assert.equal(health.snapshot(id(2)).ewmaLatencyMs, null);
  assert.equal(health.snapshot(id(2)).successes, 1);
  // Neutral in ranking: no longer pinned below a never-tried relay by
  // streak; both are streak 0 / no EWMA, seeded tie-break decides.
  const ranked = selectRelays(
    [cand(1, '45.33.10.1', at), cand(3, '91.198.5.1', at)],
    { health, limit: 2, now: at, seed: 'aging-seed-1' });
  assert.equal(ranked.selected.length, 2);
  assert.ok(ranked.selected.every(s => s.coolingDown === false));
  // Next failure starts a fresh streak with base cooldown, not 6.
  health.record(id(1), { ok: false });
  assert.equal(health.snapshot(id(1)).failureStreak, 1);
  assert.equal(health.snapshot(id(1)).cooldownUntil, at + 100);
  assert.equal(health.snapshot(id(1)).failures, 6);
  // Next success starts a fresh EWMA, not a blend with the stale one.
  health.record(id(2), { ok: true, latencyMs: 205 });
  assert.equal(health.snapshot(id(2)).ewmaLatencyMs, 205);
});

test('aging never shortens a live cooldown; invalid config fails closed', () => {
  let at = 1_000_000;
  const health = createRelayHealth({ baseCooldownMs: 100,
    maxCooldownMs: 1000, staleAfterMs: 1000, now: () => at });
  for (let i = 0; i < 6; i++) health.record(id(1), { ok: false });
  const until = health.snapshot(id(1)).cooldownUntil;
  assert.equal(until, at + 1000); // capped at maxCooldownMs
  at += 999; // idle almost staleAfterMs, still cooling
  assert.equal(health.snapshot(id(1)).stale, false);
  assert.equal(health.snapshot(id(1)).failureStreak, 6);
  assert.equal(health.snapshot(id(1)).cooldownUntil, until);
  // Backwards clock never ages; broken clock never ages.
  at = 500_000;
  assert.equal(health.snapshot(id(1)).stale, false);
  const broken = createRelayHealth({ baseCooldownMs: 100,
    maxCooldownMs: 1000, staleAfterMs: 1000,
    now: () => Number.NaN });
  assert.equal(broken.record(id(1), { ok: false }), false);
  // staleAfterMs below maxCooldownMs would promise aging during a
  // possible live cooldown: refused at construction.
  assert.throws(() => createRelayHealth({ baseCooldownMs: 100,
    maxCooldownMs: 1000, staleAfterMs: 999 }), RangeError);
  assert.throws(() => createRelayHealth({ staleAfterMs: 1.5 }), RangeError);
  assert.throws(() => createRelayHealth({ staleAfterMs: '1000' }),
    RangeError);
  // Explicit null is off, like omission.
  const off = createRelayHealth({ staleAfterMs: null, now: () => at });
  off.record(id(1), { ok: false });
  assert.equal('stale' in off.snapshot(id(1)), false);
});
