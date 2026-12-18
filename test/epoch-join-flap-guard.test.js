import assert from 'node:assert/strict';
import test from 'node:test';
import { EpochJoinFlapGuard } from
  '../src/epoch-join-flap-guard.js';

const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const C = 'c'.repeat(64);

function guard(now, extra = {}) {
  return new EpochJoinFlapGuard({
    enabled: true, minSessionMs: 30000, baseCooldownMs: 5000,
    maxCooldownMs: 20000, flapDecayMs: 3600000,
    maxJoinsPerWindow: 64, windowMs: 60000,
    now: () => now.t, ...extra,
  });
}

test('disabled is not a passthrough', () => {
  const g = new EpochJoinFlapGuard();
  assert.deepEqual(g.tryJoin(A),
    { accepted: false, reason: 'disabled', retryAfterMs: null });
  assert.throws(() => g.noteLeft(A), /disabled/);
  assert.throws(() => g.abortJoin(A), /disabled/);
  assert.equal(g.snapshot().enabled, false);
  assert.equal(g.snapshot().tracked, 0);
});

test('malformed ids and options throw; unknown leave throws', () => {
  const now = { t: 0 };
  const g = guard(now);
  assert.throws(() => g.tryJoin('nope'), TypeError);
  assert.throws(() => g.noteLeft(A), /not joined/);
  assert.throws(() => g.abortJoin(A), /not joined/);
  assert.throws(() => new EpochJoinFlapGuard({ bogus: 1 }),
    TypeError);
  assert.throws(() => new EpochJoinFlapGuard(
    { baseCooldownMs: 10, maxCooldownMs: 5 }), TypeError);
  assert.equal(g.snapshot().tracked, 0);
});

test('long session leaves clean and may rejoin immediately', () => {
  const now = { t: 0 };
  const g = guard(now);
  assert.equal(g.tryJoin(A).accepted, true);
  now.t = 30000; // exactly minSessionMs: not a flap
  assert.deepEqual(g.noteLeft(A), { flap: false, cooldownMs: 0 });
  assert.equal(g.tryJoin(A).accepted, true);
  assert.equal(g.snapshot().flaps, 0);
});

test('short session flaps: cooldown, retryAfter, then rejoin', () => {
  const now = { t: 0 };
  const g = guard(now);
  g.tryJoin(A);
  now.t = 1000;
  assert.deepEqual(g.noteLeft(A),
    { flap: true, cooldownMs: 5000 });
  assert.deepEqual(g.tryJoin(A),
    { accepted: false, reason: 'cooldown', retryAfterMs: 5000 });
  now.t = 4000;
  assert.equal(g.tryJoin(A).retryAfterMs, 2000);
  // Cooldown rejections consume no global join budget.
  assert.equal(g.snapshot().joinsInWindow, 1);
  now.t = 6000;
  assert.equal(g.tryJoin(A).accepted, true);
});

test('consecutive flaps double cooldown, capped; long session resets', () => {
  const now = { t: 0 };
  const g = guard(now);
  const flapOnce = () => {
    assert.equal(g.tryJoin(A).accepted, true);
    now.t += 100;
    return g.noteLeft(A).cooldownMs;
  };
  assert.equal(flapOnce(), 5000);
  now.t += 5000;
  assert.equal(flapOnce(), 10000);
  now.t += 10000;
  assert.equal(flapOnce(), 20000);
  now.t += 20000;
  assert.equal(flapOnce(), 20000); // capped, not 40000
  now.t += 20000;
  // A long session clears the escalation.
  assert.equal(g.tryJoin(A).accepted, true);
  now.t += 30000;
  assert.deepEqual(g.noteLeft(A), { flap: false, cooldownMs: 0 });
  assert.equal(flapOnce(), 5000);
});

test('flap history decays: old flap does not escalate a new one', () => {
  const now = { t: 0 };
  const g = guard(now, { flapDecayMs: 60000 });
  g.tryJoin(A);
  now.t = 100;
  assert.equal(g.noteLeft(A).cooldownMs, 5000);
  now.t = 100 + 60001; // past cooldown and decay
  g.tryJoin(A);
  now.t += 100;
  assert.equal(g.noteLeft(A).cooldownMs, 5000); // not 10000
});

test('global join window bounds churn across identities', () => {
  const now = { t: 0 };
  const g = guard(now, { maxJoinsPerWindow: 2 });
  assert.equal(g.tryJoin(A).accepted, true);
  assert.equal(g.tryJoin(B).accepted, true);
  assert.deepEqual(g.tryJoin(C),
    { accepted: false, reason: 'join-rate-limited',
      retryAfterMs: 60000 });
  // Rate-limited join created no state for C.
  assert.equal(g.snapshot().tracked, 2);
  now.t = 60000;
  assert.equal(g.tryJoin(C).accepted, true);
});

test('already-joined rejected; abortJoin has no flap but no refund', () => {
  const now = { t: 0 };
  const g = guard(now, { maxJoinsPerWindow: 1 });
  g.tryJoin(A);
  assert.deepEqual(g.tryJoin(A),
    { accepted: false, reason: 'already-joined',
      retryAfterMs: null });
  g.abortJoin(A); // downstream register failed
  assert.equal(g.snapshot().flaps, 0);
  // Budget stays spent, so the join/abort loop is still bounded.
  assert.equal(g.tryJoin(A).reason, 'join-rate-limited');
  now.t = 60000;
  assert.equal(g.tryJoin(A).accepted, true);
});

test('full table fails closed, never evicts live cooldown; stale pruned', () => {
  const now = { t: 0 };
  const g = guard(now, { maxTracked: 1, flapDecayMs: 60000 });
  g.tryJoin(A);
  now.t = 100;
  g.noteLeft(A); // A cooling down until 5100
  assert.deepEqual(g.tryJoin(B),
    { accepted: false, reason: 'table-full', retryAfterMs: null });
  now.t = 5100; // cooldown over, history not yet decayed
  assert.equal(g.tryJoin(B).reason, 'table-full');
  now.t = 100 + 60001; // stale: pruned, B admitted
  assert.equal(g.tryJoin(B).accepted, true);
  assert.equal(g.snapshot().tracked, 1);
});

test('backwards clock never shortens cooldown or reopens window', () => {
  const now = { t: 100000 };
  const g = guard(now, { maxJoinsPerWindow: 1 });
  g.tryJoin(A);
  now.t = 101000;
  g.noteLeft(A); // cooldown until 106000
  now.t = 0; // clock regression: frozen at 101000
  assert.deepEqual(g.tryJoin(A),
    { accepted: false, reason: 'cooldown', retryAfterMs: 5000 });
  assert.equal(g.tryJoin(B).reason, 'join-rate-limited');
});

test('snapshot counts only, no peer ids', () => {
  const now = { t: 0 };
  const g = guard(now);
  g.tryJoin(A);
  g.tryJoin(B);
  now.t = 100;
  g.noteLeft(B);
  const s = g.snapshot();
  assert.equal(s.joined, 1);
  assert.equal(s.coolingDown, 1);
  assert.equal(s.tracked, 2);
  assert.ok(!JSON.stringify(s).includes(A));
  assert.ok(!JSON.stringify(s).includes(B));
});
