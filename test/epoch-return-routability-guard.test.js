
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochReturnRoutabilityGuard } from '../src/epoch-return-routability-guard.js';

const SECRET = 's'.repeat(32);
const SECRET2 = 't'.repeat(32);
const SECRET3 = 'u'.repeat(32);
const nonce = (i) => `nonce-${String(i).padStart(12, '0')}`;
const on = (extra = {}) =>
  new EpochReturnRoutabilityGuard({ enabled: true, secret: SECRET, ...extra });

test('disabled by default: pass-through, no state, state calls throw', () => {
  const g = new EpochReturnRoutabilityGuard();
  assert.equal(g.issue('ep-a', 1, nonce(1), 1000).status, 'disabled');
  assert.equal(g.verify('ep-a', 1, 'rr1.1000.x.y', 1000).status, 'disabled');
  assert.throws(() => g.prune(1000), /disabled/);
  assert.throws(() => g.rotate(SECRET), /disabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.issued, 0);
  assert.equal(s.redeemed, 0);
});

test('enabled requires a real secret; secret while disabled is a wiring error', () => {
  assert.throws(() => new EpochReturnRoutabilityGuard({ enabled: true }), /secret is required/);
  assert.throws(() => on({ secret: 'short' }), /32\.\.1024/);
  assert.throws(() => on({ secret: Buffer.alloc(31) }), /32\.\.1024/);
  assert.throws(
    () => new EpochReturnRoutabilityGuard({ secret: SECRET }), /require enabled/);
  assert.throws(() => on({ previousSecret: SECRET }), /must differ/);
  assert.throws(() => on({ bogus: 1 }), /unknown option/);
  assert.throws(() => on({ cookieTtlMs: 999 }), /cookieTtlMs/);
  assert.throws(() => on({ maxRedeemed: 0 }), /maxRedeemed/);
});

test('issue is stateless and deterministic; verify succeeds exactly once', () => {
  const g = on();
  let cookie;
  for (let i = 0; i < 5000; i++) {
    cookie = g.issue(`spoofed-${i}`, 7, nonce(i), 10000).cookie;
  }
  // 5000 issues to 5000 endpoints allocated nothing.
  assert.equal(g.snapshot().redeemed, 0);
  assert.equal(g.snapshot().issued, 5000);
  const again = g.issue('spoofed-4999', 7, nonce(4999), 10000).cookie;
  assert.equal(again, cookie); // identical inputs, identical cookie
  assert.ok(!cookie.includes('spoofed')); // endpoint never in cookie
  assert.equal(g.verify('spoofed-4999', 7, cookie, 10001).status, 'verified');
  assert.equal(g.verify('spoofed-4999', 7, cookie, 10002).status, 'replayed');
  assert.equal(g.snapshot().redeemed, 1);
});

test('wrong endpoint, wrong epoch, tampered nonce/MAC are all plain invalid', () => {
  const g = on();
  const { cookie } = g.issue('ep-a', 3, nonce(1), 5000);
  assert.equal(g.verify('ep-b', 3, cookie, 5001).status, 'invalid');
  assert.equal(g.verify('ep-a', 4, cookie, 5001).status, 'invalid'); // rollover: fresh cookie
  const parts = cookie.split('.');
  const tamperedNonce = ['rr1', parts[1], nonce(2), parts[3]].join('.');
  assert.equal(g.verify('ep-a', 3, tamperedNonce, 5001).status, 'invalid');
  const flipped = (parts[3][0] === '0' ? '1' : '0') + parts[3].slice(1);
  const tamperedMac = ['rr1', parts[1], parts[2], flipped].join('.');
  assert.equal(g.verify('ep-a', 3, tamperedMac, 5001).status, 'invalid');
  // None of the failures burned the cookie.
  assert.equal(g.verify('ep-a', 3, cookie, 5002).status, 'verified');
});

test('expiry is absolute at issuedAt+ttl; future cookies denied', () => {
  const g = on({ cookieTtlMs: 30000 });
  const a = g.issue('ep-a', 1, nonce(1), 10000).cookie;
  const b = g.issue('ep-a', 1, nonce(2), 10000).cookie;
  assert.equal(g.verify('ep-a', 1, a, 39999).status, 'verified');
  assert.equal(g.verify('ep-a', 1, b, 40000).status, 'expired'); // exactly at deadline
  const c = g.issue('ep-a', 1, nonce(3), 50000).cookie;
  // Clock is monotonic per guard, so a future-issued cookie can only
  // arrive from a peer/other instance: craft via a second guard.
  const other = on();
  const future = other.issue('ep-a', 1, nonce(4), 90000).cookie;
  assert.equal(g.verify('ep-a', 1, future, 50001).status, 'not-yet-valid');
  assert.equal(g.verify('ep-a', 1, c, 50001).status, 'verified');
});

test('malformed cookies denied, including non-canonical issuedAt replay bypass', () => {
  const g = on();
  const { cookie } = g.issue('ep-a', 1, nonce(1), 7000);
  for (const bad of [
    'garbage', 'rr1.7000', 'rr2.' + cookie.slice(4),
    cookie + '.extra', cookie.toUpperCase(),
    cookie.replace(nonce(1), 'short'),
  ]) {
    assert.equal(g.verify('ep-a', 1, bad, 7001).status, 'malformed', bad);
  }
  assert.equal(g.verify('ep-a', 1, cookie, 7001).status, 'verified');
  // Same MAC, reformatted timestamp: must not bypass single-use.
  const reformatted = cookie.replace('rr1.7000.', 'rr1.07000.');
  assert.equal(g.verify('ep-a', 1, reformatted, 7002).status, 'malformed');
});

test('redeemed cache bound fails closed; sweep after expiry frees it', () => {
  const g = on({ maxRedeemed: 2, cookieTtlMs: 10000 });
  const c1 = g.issue('ep-a', 1, nonce(1), 0).cookie;
  const c2 = g.issue('ep-b', 1, nonce(2), 0).cookie;
  const c3 = g.issue('ep-c', 1, nonce(3), 0).cookie;
  assert.equal(g.verify('ep-a', 1, c1, 1).status, 'verified');
  assert.equal(g.verify('ep-b', 1, c2, 1).status, 'verified');
  // Full: deny rather than accept unrecorded (which re-enables replay).
  assert.equal(g.verify('ep-c', 1, c3, 1).status, 'redeemed-full');
  // Replay of a spent cookie still reads replayed, not full.
  assert.equal(g.verify('ep-a', 1, c1, 1).status, 'replayed');
  assert.equal(g.prune(10000), 2);
  const c4 = g.issue('ep-c', 1, nonce(4), 10000).cookie;
  assert.equal(g.verify('ep-c', 1, c4, 10001).status, 'verified');
});

test('rotation: previous secret verifies, second rotation drops it', () => {
  const g = on();
  const old = g.issue('ep-a', 1, nonce(1), 1000).cookie;
  assert.throws(() => g.rotate(SECRET), /must differ/);
  assert.equal(g.rotate(SECRET2).status, 'rotated');
  assert.equal(g.verify('ep-a', 1, old, 1001).status, 'verified'); // in-flight survives
  const mid = g.issue('ep-a', 1, nonce(2), 1002).cookie; // under SECRET2
  g.rotate(SECRET3);
  assert.equal(g.verify('ep-a', 1, mid, 1003).status, 'verified'); // now previous
  const ancient = on().issue('ep-a', 1, nonce(3), 1000).cookie; // under SECRET
  assert.equal(g.verify('ep-a', 1, ancient, 1004).status, 'invalid'); // dropped
  assert.equal(g.snapshot().rotations, 2);
  assert.equal(g.snapshot().hasPreviousSecret, true);
});

test('constructor previousSecret verifies cookies from before restart/rotation', () => {
  const before = on();
  const cookie = before.issue('ep-a', 2, nonce(1), 1000).cookie;
  const after = on({ secret: SECRET2, previousSecret: SECRET });
  assert.equal(after.verify('ep-a', 2, cookie, 1001).status, 'verified');
});

test('caller mutating its secret Buffer does not rekey the guard', () => {
  const buf = Buffer.alloc(32, 0x61);
  const g = on({ secret: buf });
  const { cookie } = g.issue('ep-a', 1, nonce(1), 1000);
  buf.fill(0x62);
  assert.equal(g.verify('ep-a', 1, cookie, 1001).status, 'verified');
});

test('clock regression and invalid inputs throw unmutated', () => {
  const g = on();
  const { cookie } = g.issue('ep-a', 1, nonce(1), 5000);
  assert.throws(() => g.issue('ep-a', 1, nonce(2), 4999), /clock regression/);
  assert.throws(() => g.verify('ep-a', 1, cookie, 4999), /clock regression/);
  assert.throws(() => g.issue('', 1, nonce(2), 5000), /endpointId/);
  assert.throws(() => g.issue('ep\u0000a', 1, nonce(2), 5000), /endpointId/);
  assert.throws(() => g.issue('ep-a', -1, nonce(2), 5000), /epoch/);
  assert.throws(() => g.issue('ep-a', 1, 'has spaces in it!!', 5000), /nonce/);
  assert.throws(() => g.verify('ep-a', 1, '', 5000), /cookie/);
  assert.throws(() => g.prune(-1), /nowMs/);
  // Nothing above consumed or issued anything.
  assert.equal(g.snapshot().issued, 1);
  assert.equal(g.verify('ep-a', 1, cookie, 5000).status, 'verified');
});

test('snapshot is counts only: no endpoint, nonce, cookie or secret', () => {
  const g = on();
  const { cookie } = g.issue('ep-secret-endpoint', 1, nonce(9), 1000);
  g.verify('ep-secret-endpoint', 1, cookie, 1001);
  const text = JSON.stringify(g.snapshot());
  for (const leak of ['ep-secret-endpoint', nonce(9), cookie, SECRET]) {
    assert.ok(!text.includes(leak), leak);
  }
});

test('seeded randomized run vs independent model (10000 steps)', () => {
  let seed = 0x9e3779b9;
  const rnd = () => { // mulberry32
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const TTL = 5000;
  const g = on({ cookieTtlMs: TTL, maxRedeemed: 8 });
  const endpoints = ['ep-a', 'ep-b', 'ep-c'];
  const issued = []; // {cookie, endpoint, epoch, issuedAt, spent}
  let now = 0;
  let nonceSeq = 0;
  let modelVerified = 0;
  const liveRedeemed = () =>
    issued.filter((r) => r.spent && now < r.issuedAt + TTL).length;

  for (let step = 0; step < 10000; step++) {
    now += Math.floor(rnd() * 700);
    const roll = rnd();
    if (roll < 0.45 || issued.length === 0) {
      const endpoint = endpoints[Math.floor(rnd() * endpoints.length)];
      const epoch = 1 + Math.floor(rnd() * 2);
      const { cookie, status } = g.issue(endpoint, epoch, nonce(nonceSeq++), now);
      assert.equal(status, 'issued');
      issued.push({ cookie, endpoint, epoch, issuedAt: now, spent: false });
    } else if (roll < 0.9) {
      const rec = issued[Math.floor(rnd() * issued.length)];
      const wrongEndpoint = rnd() < 0.25;
      const wrongEpoch = !wrongEndpoint && rnd() < 0.25;
      const endpoint = wrongEndpoint ? 'ep-other' : rec.endpoint;
      const epoch = wrongEpoch ? rec.epoch + 5 : rec.epoch;
      let expected;
      if (now >= rec.issuedAt + TTL) expected = 'expired';
      else if (wrongEndpoint || wrongEpoch) expected = 'invalid';
      else if (rec.spent) expected = 'replayed';
      else if (liveRedeemed() >= 8) expected = 'redeemed-full';
      else expected = 'verified';
      const got = g.verify(endpoint, epoch, rec.cookie, now).status;
      assert.equal(got, expected, `step ${step}`);
      if (expected === 'verified') { rec.spent = true; modelVerified++; }
    } else {
      const expected = issued.filter(
        (r) => r.spent && !r.pruned && now >= r.issuedAt + TTL).length;
      // Guard sweeps lazily inside verify too, so prune may find fewer;
      // only assert it never exceeds the model and counts reconcile.
      const pruned = g.prune(now);
      assert.ok(pruned <= expected, `step ${step}`);
      for (const r of issued) if (r.spent && now >= r.issuedAt + TTL) r.pruned = true;
    }
    const snap = g.snapshot();
    assert.ok(snap.redeemed <= 8, `step ${step}`);
    assert.equal(snap.verified, modelVerified, `step ${step}`);
    assert.equal(snap.issued, issued.length, `step ${step}`);
  }
});
