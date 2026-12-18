
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochAntiAmplificationGuard } from '../src/epoch-anti-amplification-guard.js';

test('disabled by default: holds no state, reset throws', () => {
  const g = new EpochAntiAmplificationGuard();
  assert.equal(g.recordReceived(100).status, 'disabled');
  assert.equal(g.trySend(100).status, 'disabled');
  assert.equal(g.markValidated().status, 'disabled');
  assert.equal(g.allowanceBytes(), null);
  assert.throws(() => g.reset());
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.receivedBytes, 0);
  assert.equal(s.sentBytesTotal, 0);
});

test('zero received means zero allowance (fail-closed)', () => {
  const g = new EpochAntiAmplificationGuard({ enabled: true });
  const r = g.trySend(1);
  assert.equal(r.status, 'blocked');
  assert.equal(r.allowanceBytes, 0);
});

test('3x budget: exact boundary allowed, one byte over blocked unmutated', () => {
  const g = new EpochAntiAmplificationGuard({ enabled: true });
  g.recordReceived(100);
  assert.equal(g.allowanceBytes(), 300);
  assert.equal(g.trySend(301).status, 'blocked');
  assert.equal(g.allowanceBytes(), 300);
  assert.equal(g.trySend(300).status, 'allowed');
  assert.equal(g.allowanceBytes(), 0);
  assert.equal(g.trySend(1).status, 'blocked');
  g.recordReceived(10);
  assert.equal(g.allowanceBytes(), 30);
  assert.equal(g.trySend(30).status, 'allowed');
  const s = g.snapshot();
  assert.equal(s.blockedSends, 2);
  assert.equal(s.sentBytesTotal, 330);
});

test('credit cap: flood cannot bank unbounded allowance', () => {
  const g = new EpochAntiAmplificationGuard({ enabled: true, maxCreditBytes: 1000 });
  const r = g.recordReceived(5000);
  assert.equal(r.creditedBytes, 1000);
  assert.equal(r.droppedCreditBytes, 4000);
  assert.equal(g.allowanceBytes(), 3000);
  g.recordReceived(5000);
  assert.equal(g.allowanceBytes(), 3000);
  assert.equal(g.snapshot().droppedCreditBytes, 9000);
});

test('validation lifts budget one-way; repeats counted; no un-validate', () => {
  const g = new EpochAntiAmplificationGuard({ enabled: true });
  assert.equal(g.trySend(100).status, 'blocked');
  assert.equal(g.markValidated().status, 'validated');
  assert.equal(g.trySend(1000000).status, 'allowed');
  assert.equal(g.markValidated().status, 'already-validated');
  // Received after validation grants no credit (budget gone, not banked).
  const r = g.recordReceived(100);
  assert.equal(r.creditedBytes, 0);
  const s = g.snapshot();
  assert.equal(s.validated, true);
  assert.equal(s.allowanceBytes, null);
  assert.equal(s.validations, 1);
  assert.equal(s.repeatValidations, 1);
  assert.equal(typeof g.unvalidate, 'undefined');
});

test('custom factor 1 means never send more than received', () => {
  const g = new EpochAntiAmplificationGuard({ enabled: true, factor: 1 });
  g.recordReceived(50);
  assert.equal(g.trySend(51).status, 'blocked');
  assert.equal(g.trySend(50).status, 'allowed');
});

test('invalid input throws and mutates nothing', () => {
  const g = new EpochAntiAmplificationGuard({ enabled: true, maxDatagramBytes: 100 });
  g.recordReceived(10);
  const before = g.snapshot();
  for (const bad of [0, -1, 1.5, NaN, Infinity, '10', null, 101]) {
    assert.throws(() => g.recordReceived(bad));
    assert.throws(() => g.trySend(bad));
  }
  assert.deepEqual(g.snapshot(), before);
  assert.throws(() => new EpochAntiAmplificationGuard({ enabled: true, factor: 0 }));
  assert.throws(() => new EpochAntiAmplificationGuard({ enabled: true, factor: 11 }));
  assert.throws(() => new EpochAntiAmplificationGuard({ enabled: 'yes' }));
  assert.throws(() => new EpochAntiAmplificationGuard({ nope: 1 }));
  assert.throws(() => new EpochAntiAmplificationGuard(null));
});

test('reset returns to unvalidated zero credit', () => {
  const g = new EpochAntiAmplificationGuard({ enabled: true });
  g.recordReceived(100);
  g.markValidated();
  g.trySend(9999);
  assert.equal(g.reset().status, 'reset');
  assert.equal(g.allowanceBytes(), 0);
  assert.equal(g.trySend(1).status, 'blocked');
  assert.equal(g.snapshot().sentBytesTotal, 0);
});

test('snapshot carries counts only, no identifiers', () => {
  const g = new EpochAntiAmplificationGuard({ enabled: true });
  g.recordReceived(64);
  g.trySend(64);
  const keys = Object.keys(g.snapshot());
  for (const k of keys) assert.doesNotMatch(k, /peer|addr|timestamp|seq|peerId/i);
});

test('randomized: unvalidated sends never exceed factor x credited received', () => {
  // Deterministic LCG so failures reproduce.
  let seed = 0x2f6e2b1;
  const rand = (n) => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed % n;
  };
  for (let trial = 0; trial < 200; trial++) {
    const factor = 1 + rand(10);
    const maxCreditBytes = 1 + rand(100000);
    const g = new EpochAntiAmplificationGuard({ enabled: true, factor, maxCreditBytes });
    let credited = 0;
    let sent = 0;
    for (let step = 0; step < 200; step++) {
      const bytes = 1 + rand(5000);
      if (rand(2) === 0) {
        const r = g.recordReceived(bytes);
        credited += r.creditedBytes;
        assert.ok(credited <= maxCreditBytes);
      } else {
        const r = g.trySend(bytes);
        if (r.status === 'allowed') sent += bytes;
        else assert.equal(r.status, 'blocked');
      }
      assert.ok(sent <= factor * credited, `sent ${sent} > ${factor} x credited ${credited}`);
      assert.equal(g.allowanceBytes(), factor * credited - sent);
    }
  }
});
