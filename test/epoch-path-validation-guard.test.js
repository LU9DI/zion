
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochPathValidationGuard } from '../src/epoch-path-validation-guard.js';

function enabled(opts) {
  return new EpochPathValidationGuard({ enabled: true, ...opts });
}

test('disabled never withholds and holds no state', () => {
  const g = new EpochPathValidationGuard();
  assert.deepEqual(g.trySend('p1', 'ep-a', 100, 0),
    { allowed: true, reason: 'disabled', remainingBudgetBytes: null });
  assert.deepEqual(g.status('p1', 'ep-a', 0),
    { state: 'disabled', remainingBudgetBytes: null });
  for (const fn of [
    () => g.register('p1', 'ep-a', 0),
    () => g.beginValidation('p1', 'ep-b', 0),
    () => g.noteReceived('p1', 'ep-b', 1, 0),
    () => g.confirmValidation('p1', 'ep-b', 0),
    () => g.failValidation('p1', 'ep-b', 0),
    () => g.expire('p1', 0),
    () => g.unregister('p1'),
    () => g.abandon('p1'),
  ]) assert.throws(fn, /disabled/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.peers, 0);
  assert.equal(s.challengesStarted, 0);
});

test('validated endpoint sends without candidate budget', () => {
  const g = enabled();
  g.register('p1', 'ep-a', 100);
  const r = g.trySend('p1', 'ep-a', 65536, 100);
  assert.equal(r.allowed, true);
  assert.equal(r.reason, 'validated-endpoint');
  assert.equal(g.status('p1', 'ep-a', 100).state, 'validated');
  assert.equal(g.beginValidation('p1', 'ep-a', 100).reason,
    'already-validated');
  assert.equal(g.noteReceived('p1', 'ep-a', 10, 100).creditedBytes, 0);
});

test('candidate budget is 3x credited received, zero before any', () => {
  const g = enabled();
  g.register('p1', 'ep-a', 0);
  assert.equal(g.beginValidation('p1', 'ep-b', 0).started, true);
  // No bytes received from candidate yet: even 1 byte denied.
  let r = g.trySend('p1', 'ep-b', 1, 0);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'amplification-budget');
  assert.equal(r.remainingBudgetBytes, 0);
  // 100 bytes in -> 300 budget.
  assert.equal(g.noteReceived('p1', 'ep-b', 100, 10).creditedBytes, 100);
  r = g.trySend('p1', 'ep-b', 250, 10);
  assert.equal(r.allowed, true);
  assert.equal(r.remainingBudgetBytes, 50);
  // Over-budget denied whole, nothing deducted.
  r = g.trySend('p1', 'ep-b', 51, 10);
  assert.equal(r.allowed, false);
  assert.equal(r.remainingBudgetBytes, 50);
  assert.equal(g.trySend('p1', 'ep-b', 50, 10).allowed, true);
  assert.equal(g.trySend('p1', 'ep-b', 1, 10).allowed, false);
  // More received bytes reopen budget proportionally.
  g.noteReceived('p1', 'ep-b', 10, 20);
  assert.equal(g.status('p1', 'ep-b', 20).remainingBudgetBytes, 30);
});

test('unknown endpoint denied and credited nothing, creates nothing', () => {
  const g = enabled();
  g.register('p1', 'ep-a', 0);
  const r = g.trySend('p1', 'ep-x', 10, 0);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'unknown-endpoint');
  assert.equal(g.noteReceived('p1', 'ep-x', 1000, 0).creditedBytes, 0);
  assert.equal(g.status('p1', 'ep-x', 0).state, 'unknown-endpoint');
  assert.equal(g.snapshot().peersWithCandidate, 0);
  assert.throws(() => g.trySend('ghost', 'ep-a', 1, 0), /unknown peer/);
  assert.equal(g.snapshot().peers, 1);
});

test('re-begin same candidate resets no budget; other candidate refused', () => {
  const g = enabled();
  g.register('p1', 'ep-a', 0);
  g.beginValidation('p1', 'ep-b', 0);
  g.noteReceived('p1', 'ep-b', 100, 0);
  g.trySend('p1', 'ep-b', 300, 0);
  const again = g.beginValidation('p1', 'ep-b', 10);
  assert.equal(again.started, false);
  assert.equal(again.reason, 'already-pending');
  assert.equal(again.remainingBudgetBytes, 0);
  const other = g.beginValidation('p1', 'ep-c', 10);
  assert.equal(other.started, false);
  assert.equal(other.reason, 'candidate-pending');
  assert.equal(g.status('p1', 'ep-b', 10).state, 'candidate');
  assert.equal(g.status('p1', 'ep-c', 10).state, 'unknown-endpoint');
});

test('confirm promotes candidate, old endpoint becomes unknown', () => {
  const g = enabled();
  g.register('p1', 'ep-a', 0);
  g.beginValidation('p1', 'ep-b', 0);
  g.noteReceived('p1', 'ep-b', 100, 0);
  assert.throws(() => g.confirmValidation('p1', 'ep-c', 10),
    /no such candidate/);
  assert.equal(g.status('p1', 'ep-b', 10).state, 'candidate');
  assert.equal(g.confirmValidation('p1', 'ep-b', 10).confirmed, true);
  assert.equal(g.trySend('p1', 'ep-b', 65536, 10).allowed, true);
  assert.equal(g.trySend('p1', 'ep-a', 1, 10).allowed, false);
  assert.equal(g.snapshot().challengesConfirmed, 1);
  assert.equal(g.snapshot().peersWithCandidate, 0);
});

test('expiry at deadline exclusive, counted once, never promotes', () => {
  const g = enabled({ challengeTtlMs: 1000 });
  g.register('p1', 'ep-a', 0);
  g.beginValidation('p1', 'ep-b', 100);
  g.noteReceived('p1', 'ep-b', 100, 100);
  assert.equal(g.expire('p1', 1099).expired, false);
  assert.equal(g.status('p1', 'ep-b', 1099).state, 'candidate');
  assert.throws(() => g.confirmValidation('p1', 'ep-b', 1100),
    /expired/);
  assert.equal(g.snapshot().challengesExpired, 1);
  assert.equal(g.expire('p1', 1200).expired, false);
  assert.equal(g.snapshot().challengesExpired, 1);
  const r = g.trySend('p1', 'ep-b', 1, 1200);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'unknown-endpoint');
  // A fresh challenge after expiry starts from zero budget.
  assert.equal(g.beginValidation('p1', 'ep-b', 1200).started, true);
  assert.equal(g.trySend('p1', 'ep-b', 1, 1200).allowed, false);
});

test('lazy expiry on trySend reports candidate-expired', () => {
  const g = enabled({ challengeTtlMs: 100 });
  g.register('p1', 'ep-a', 0);
  g.beginValidation('p1', 'ep-b', 0);
  g.noteReceived('p1', 'ep-b', 100, 0);
  const r = g.trySend('p1', 'ep-b', 10, 100);
  assert.equal(r.allowed, false);
  assert.equal(r.reason, 'candidate-expired');
  assert.equal(g.snapshot().challengesExpired, 1);
});

test('credit cap and absolute unvalidated cap both bind', () => {
  const g = enabled({ maxReceivedCreditBytes: 100,
    maxUnvalidatedBytes: 250, maxBytesPerCall: 1000 });
  g.register('p1', 'ep-a', 0);
  g.beginValidation('p1', 'ep-b', 0);
  let r = g.noteReceived('p1', 'ep-b', 80, 0);
  assert.equal(r.creditedBytes, 80);
  assert.equal(r.remainingBudgetBytes, 240);
  r = g.noteReceived('p1', 'ep-b', 80, 0);
  assert.equal(r.creditedBytes, 20);
  assert.equal(r.reason, 'credit-capped');
  // 3*100=300 but absolute cap is 250.
  assert.equal(r.remainingBudgetBytes, 250);
  assert.equal(g.snapshot().uncreditedReceivedBytes, 60);
});

test('failValidation discards; mismatch throws unmutated', () => {
  const g = enabled();
  g.register('p1', 'ep-a', 0);
  g.beginValidation('p1', 'ep-b', 0);
  assert.throws(() => g.failValidation('p1', 'ep-c', 0),
    /no such candidate/);
  assert.equal(g.status('p1', 'ep-b', 0).state, 'candidate');
  assert.equal(g.failValidation('p1', 'ep-b', 0).failed, true);
  assert.equal(g.beginValidation('p1', 'ep-c', 0).started, true);
  assert.equal(g.snapshot().challengesFailed, 1);
});

test('unregister refuses pending candidate; abandon discards counted', () => {
  const g = enabled();
  g.register('p1', 'ep-a', 0);
  g.register('p2', 'ep-a', 0);
  g.beginValidation('p1', 'ep-b', 0);
  assert.throws(() => g.unregister('p1'), /candidate pending/);
  assert.equal(g.unregister('p2').unregistered, true);
  assert.equal(g.abandon('p1').abandoned, true);
  assert.throws(() => g.abandon('p1'), /unknown peer/);
  const s = g.snapshot();
  assert.equal(s.peers, 0);
  assert.equal(s.abandoned, 1);
  assert.equal(s.unregistered, 1);
});

test('bounded peer table, duplicate register, peer isolation', () => {
  const g = enabled({ maxPeers: 2 });
  g.register('p1', 'ep-a', 0);
  g.register('p2', 'ep-a', 0);
  assert.throws(() => g.register('p1', 'ep-a', 0), /already registered/);
  assert.throws(() => g.register('p3', 'ep-a', 0), /peer table full/);
  g.beginValidation('p1', 'ep-b', 0);
  g.noteReceived('p1', 'ep-b', 100, 0);
  // p2 has no candidate: ep-b is unknown for p2, budget not shared.
  assert.equal(g.trySend('p2', 'ep-b', 1, 0).allowed, false);
  assert.equal(g.trySend('p1', 'ep-b', 300, 0).allowed, true);
});

test('clock regression throws unmutated', () => {
  const g = enabled();
  g.register('p1', 'ep-a', 100);
  g.beginValidation('p1', 'ep-b', 100);
  g.noteReceived('p1', 'ep-b', 100, 100);
  assert.throws(() => g.trySend('p1', 'ep-b', 10, 99),
    /clock regression/);
  assert.throws(() => g.noteReceived('p1', 'ep-b', 10, 99),
    /clock regression/);
  assert.equal(g.status('p1', 'ep-b', 100).remainingBudgetBytes, 300);
});

test('invalid options and inputs fail closed', () => {
  assert.throws(() => new EpochPathValidationGuard({ enabled: 'yes' }),
    TypeError);
  assert.throws(() => enabled({ amplificationFactor: 0 }), TypeError);
  assert.throws(() => enabled({ amplificationFactor: 11 }), TypeError);
  assert.throws(() => enabled({ challengeTtlMs: 0 }), TypeError);
  assert.throws(() => enabled({ maxPeers: 0 }), TypeError);
  const g = enabled({ maxBytesPerCall: 100 });
  g.register('p1', 'ep-a', 0);
  assert.throws(() => g.trySend('p1', 'ep-a', 0, 0), TypeError);
  assert.throws(() => g.trySend('p1', 'ep-a', 101, 0), TypeError);
  assert.throws(() => g.trySend('p1', 'ep-a', 1.5, 0), TypeError);
  assert.throws(() => g.register('', 'ep-a', 0), TypeError);
  assert.throws(() => g.register('p2', '', 0), TypeError);
  assert.throws(() => g.register('p2', 'x'.repeat(129), 0), TypeError);
  assert.throws(() => g.beginValidation('p1', 'ep-b', -1), TypeError);
  assert.equal(g.snapshot().peers, 1);
  assert.equal(g.snapshot().peersWithCandidate, 0);
});

test('deadline overflow throws unmutated', () => {
  const g = enabled({ challengeTtlMs: 10000 });
  g.register('p1', 'ep-a', Number.MAX_SAFE_INTEGER - 5);
  assert.throws(
    () => g.beginValidation('p1', 'ep-b', Number.MAX_SAFE_INTEGER - 5),
    /overflow/);
  assert.equal(g.snapshot().peersWithCandidate, 0);
  assert.equal(g.snapshot().challengesStarted, 0);
});

test('snapshot counts only, no peer or endpoint IDs', () => {
  const g = enabled();
  g.register('peer-secret-1', 'endpoint-secret-a', 0);
  g.beginValidation('peer-secret-1', 'endpoint-secret-b', 0);
  g.noteReceived('peer-secret-1', 'endpoint-secret-b', 100, 0);
  g.trySend('peer-secret-1', 'endpoint-secret-b', 120, 0);
  const s = g.snapshot();
  const json = JSON.stringify(s);
  assert.ok(!json.includes('peer-secret'));
  assert.ok(!json.includes('endpoint-secret'));
  assert.equal(s.peers, 1);
  assert.equal(s.peersWithCandidate, 1);
  assert.equal(s.candidateRemainingBudgetBytes, 180);
  assert.equal(s.candidateSentBytes, 120);
  assert.equal(s.creditedReceivedBytes, 100);
});

test('randomized run vs model: budget never exceeded, promotion only via confirm', () => {
  let seed = 0x9e3779b9;
  const rnd = () => {
    seed ^= seed << 13; seed >>>= 0;
    seed ^= seed >> 17;
    seed ^= seed << 5; seed >>>= 0;
    return seed / 4294967296;
  };
  const TTL = 5000; const FACTOR = 3;
  const CREDIT_CAP = 5000; const UNVAL_CAP = 9000;
  const g = enabled({ challengeTtlMs: TTL, amplificationFactor: FACTOR,
    maxReceivedCreditBytes: CREDIT_CAP,
    maxUnvalidatedBytes: UNVAL_CAP, maxBytesPerCall: 4096 });
  const peers = ['rp0', 'rp1', 'rp2'];
  const endpoints = ['re0', 're1', 're2', 're3'];
  const model = new Map();
  let now = 0;
  for (const p of peers) {
    g.register(p, 're0', 0);
    model.set(p, { validated: 're0', candidate: null });
  }
  const expireModel = (m) => {
    if (m.candidate && now >= m.candidate.deadline) {
      m.candidate = null; return true;
    }
    return false;
  };
  const remaining = (m) => Math.min(
    FACTOR * m.candidate.credited, UNVAL_CAP) - m.candidate.sent;

  for (let step = 0; step < 10000; step++) {
    now += Math.floor(rnd() * 800);
    const p = peers[Math.floor(rnd() * peers.length)];
    const ep = endpoints[Math.floor(rnd() * endpoints.length)];
    const m = model.get(p);
    const op = Math.floor(rnd() * 6);
    if (op === 0) { // begin
      const expired = expireModel(m);
      const r = g.beginValidation(p, ep, now);
      assert.equal(r.expired, expired);
      if (ep === m.validated) {
        assert.equal(r.reason, 'already-validated');
      } else if (m.candidate && ep === m.candidate.ep) {
        assert.equal(r.reason, 'already-pending');
        assert.equal(r.remainingBudgetBytes, remaining(m));
      } else if (m.candidate) {
        assert.equal(r.reason, 'candidate-pending');
      } else {
        assert.equal(r.started, true);
        m.candidate = { ep, credited: 0, sent: 0, deadline: now + TTL };
      }
    } else if (op === 1) { // noteReceived
      const bytes = 1 + Math.floor(rnd() * 2000);
      const expired = expireModel(m);
      const r = g.noteReceived(p, ep, bytes, now);
      assert.equal(r.expired, expired);
      if (ep === m.validated) {
        assert.equal(r.creditedBytes, 0);
      } else if (m.candidate && ep === m.candidate.ep) {
        const credited = Math.min(bytes, CREDIT_CAP - m.candidate.credited);
        m.candidate.credited += credited;
        assert.equal(r.creditedBytes, credited);
        assert.equal(r.remainingBudgetBytes, remaining(m));
      } else {
        assert.equal(r.creditedBytes, 0);
      }
    } else if (op === 2) { // trySend
      const bytes = 1 + Math.floor(rnd() * 2000);
      const expired = expireModel(m);
      const r = g.trySend(p, ep, bytes, now);
      assert.equal(r.expired, expired);
      if (ep === m.validated) {
        assert.equal(r.allowed, true);
      } else if (m.candidate && ep === m.candidate.ep) {
        const rem = remaining(m);
        assert.equal(r.allowed, bytes <= rem);
        if (r.allowed) m.candidate.sent += bytes;
        assert.equal(r.remainingBudgetBytes, remaining(m));
        // Core anti-amplification invariant.
        assert.ok(m.candidate.sent <=
          Math.min(FACTOR * m.candidate.credited, UNVAL_CAP));
      } else {
        assert.equal(r.allowed, false);
      }
    } else if (op === 3) { // confirm
      expireModel(m);
      if (m.candidate && ep === m.candidate.ep) {
        assert.equal(g.confirmValidation(p, ep, now).confirmed, true);
        m.validated = ep; m.candidate = null;
      } else {
        assert.throws(() => g.confirmValidation(p, ep, now));
      }
    } else if (op === 4) { // fail
      expireModel(m);
      if (m.candidate && ep === m.candidate.ep) {
        assert.equal(g.failValidation(p, ep, now).failed, true);
        m.candidate = null;
      } else {
        assert.throws(() => g.failValidation(p, ep, now));
      }
    } else { // status
      expireModel(m);
      const r = g.status(p, ep, now);
      if (ep === m.validated) assert.equal(r.state, 'validated');
      else if (m.candidate && ep === m.candidate.ep) {
        assert.equal(r.state, 'candidate');
        assert.equal(r.remainingBudgetBytes, remaining(m));
      } else assert.equal(r.state, 'unknown-endpoint');
    }
  }
  const s = g.snapshot();
  let withCandidate = 0; let remSum = 0;
  for (const m of model.values()) {
    if (m.candidate) { withCandidate += 1; remSum += remaining(m); }
  }
  assert.equal(s.peersWithCandidate, withCandidate);
  assert.equal(s.candidateRemainingBudgetBytes, remSum);
  assert.ok(s.candidateSentBytes <=
    FACTOR * s.creditedReceivedBytes);
});
