
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochStatelessResetGuard } from '../src/epoch-stateless-reset-guard.js';

const TOKEN = Buffer.alloc(16, 0xaa);
const OTHER = Buffer.alloc(16, 0xbb);
const on = (opts = {}) => new EpochStatelessResetGuard({ enabled: true, ...opts });

test('disabled by default: holds no state, accepts nothing, reset throws', () => {
  const g = new EpochStatelessResetGuard();
  assert.equal(g.arm(TOKEN).status, 'disabled');
  assert.equal(g.evaluateInbound(TOKEN, 0).status, 'disabled');
  assert.equal(g.tryOutbound({ triggerBytes: 100, resetBytes: 50 }, 0).status, 'disabled');
  assert.equal(g.disarm().status, 'disabled');
  assert.throws(() => g.reset());
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.armed, false);
  assert.equal(s.inboundAttempts, 0);
});

test('fail-closed: reset without armed expectation is rejected', () => {
  const g = on();
  assert.equal(g.evaluateInbound(TOKEN, 0).status, 'rejected-not-armed');
  assert.equal(g.snapshot().accepted, 0);
});

test('genuine token accepted exactly once; replay rejected', () => {
  const g = on();
  g.arm(TOKEN);
  assert.equal(g.evaluateInbound(TOKEN, 0).status, 'accepted');
  assert.equal(g.snapshot().armed, false);
  assert.equal(g.evaluateInbound(TOKEN, 1).status, 'rejected-not-armed');
  assert.equal(g.snapshot().accepted, 1);
});

test('forged token rejected, expectation stays armed for the genuine reset', () => {
  const g = on();
  g.arm(TOKEN);
  assert.equal(g.evaluateInbound(OTHER, 0).status, 'rejected-mismatch');
  assert.equal(g.snapshot().armed, true);
  assert.equal(g.evaluateInbound(TOKEN, 1).status, 'accepted');
});

test('inbound attempt budget bounds hashing; rate limit never disarms; window rolls', () => {
  const g = on({ windowMs: 1000, maxInboundAttemptsPerWindow: 3 });
  g.arm(TOKEN);
  for (let i = 0; i < 3; i++) {
    assert.equal(g.evaluateInbound(OTHER, i).status, 'rejected-mismatch');
  }
  // Even the genuine token is rate-limited inside the window...
  assert.equal(g.evaluateInbound(TOKEN, 10).status, 'rate-limited');
  assert.equal(g.snapshot().armed, true);
  // ...and accepted once the caller clock rolls the window.
  assert.equal(g.evaluateInbound(TOKEN, 1000).status, 'accepted');
});

test('clock regression never refills a window', () => {
  const g = on({ windowMs: 1000, maxOutboundResetsPerWindow: 1 });
  assert.equal(g.tryOutbound({ triggerBytes: 100, resetBytes: 50 }, 5000).status, 'allowed');
  assert.equal(g.tryOutbound({ triggerBytes: 100, resetBytes: 50 }, 0).status, 'blocked-rate');
  assert.equal(g.tryOutbound({ triggerBytes: 100, resetBytes: 50 }, 5999).status, 'blocked-rate');
  assert.equal(g.tryOutbound({ triggerBytes: 100, resetBytes: 50 }, 6000).status, 'allowed');
});

test('outbound: never answer a reset with a reset; never amplify', () => {
  const g = on();
  assert.equal(
    g.tryOutbound({ triggerBytes: 100, resetBytes: 50, triggerWasReset: true }, 0).status,
    'blocked-reset-loop',
  );
  assert.equal(
    g.tryOutbound({ triggerBytes: 40, resetBytes: 41 }, 0).status,
    'blocked-amplification',
  );
  assert.equal(g.tryOutbound({ triggerBytes: 41, resetBytes: 41 }, 0).status, 'allowed');
  const s = g.snapshot();
  assert.equal(s.outboundBlockedLoop, 1);
  assert.equal(s.outboundBlockedAmplification, 1);
  assert.equal(s.outboundAllowed, 1);
});

test('rotation replaces expectation; old token then mismatches', () => {
  const g = on();
  g.arm(TOKEN);
  g.arm(OTHER);
  assert.equal(g.snapshot().rotations, 1);
  assert.equal(g.evaluateInbound(TOKEN, 0).status, 'rejected-mismatch');
  assert.equal(g.evaluateInbound(OTHER, 1).status, 'accepted');
});

test('disarm is idempotent and counted once', () => {
  const g = on();
  assert.equal(g.disarm().status, 'already-disarmed');
  g.arm(TOKEN);
  assert.equal(g.disarm().status, 'disarmed');
  assert.equal(g.disarm().status, 'already-disarmed');
  assert.equal(g.snapshot().disarms, 1);
  assert.equal(g.evaluateInbound(TOKEN, 0).status, 'rejected-not-armed');
});

test('invalid input throws and mutates nothing', () => {
  const g = on();
  g.arm(TOKEN);
  const before = g.snapshot();
  assert.throws(() => g.arm(Buffer.alloc(15)));
  assert.throws(() => g.arm(Buffer.alloc(65)));
  assert.throws(() => g.arm('aaaaaaaaaaaaaaaa'));
  assert.throws(() => g.evaluateInbound(TOKEN, -1));
  assert.throws(() => g.evaluateInbound(TOKEN, 1.5));
  assert.throws(() => g.tryOutbound({ triggerBytes: 0, resetBytes: 1 }, 0));
  assert.throws(() => g.tryOutbound({ triggerBytes: 10, resetBytes: 1, extra: 1 }, 0));
  assert.throws(() => new EpochStatelessResetGuard({ enabled: 'yes' }));
  assert.throws(() => new EpochStatelessResetGuard({ nope: 1 }));
  assert.deepEqual(g.snapshot(), before);
});

test('snapshot carries no token or digest material', () => {
  const g = on();
  g.arm(TOKEN);
  const json = JSON.stringify(g.snapshot());
  assert.ok(!json.includes(TOKEN.toString('hex')));
  assert.ok(!json.includes(TOKEN.toString('base64')));
});

test('randomized seeded model: acceptance iff armed with that token, at most once per arm', () => {
  // mulberry32, fixed seed: deterministic.
  let a = 0x5eed45;
  const rnd = () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const tokens = [Buffer.alloc(16, 1), Buffer.alloc(16, 2), Buffer.alloc(16, 3)];
  for (let trial = 0; trial < 200; trial++) {
    // Generous budgets: this model checks acceptance semantics, not rate limits.
    const g = on({ windowMs: 10, maxInboundAttemptsPerWindow: 1_000_000, maxOutboundResetsPerWindow: 1_000_000 });
    let armedIdx = -1;
    let now = 0;
    let acceptedSinceArm = 0;
    for (let step = 0; step < 200; step++) {
      now += Math.floor(rnd() * 5);
      const op = Math.floor(rnd() * 4);
      if (op === 0) {
        armedIdx = Math.floor(rnd() * tokens.length);
        acceptedSinceArm = 0;
        assert.equal(g.arm(tokens[armedIdx]).status, 'armed');
      } else if (op === 1) {
        g.disarm();
        armedIdx = -1;
      } else if (op === 2) {
        const idx = Math.floor(rnd() * tokens.length);
        const r = g.evaluateInbound(tokens[idx], now).status;
        if (armedIdx === -1) assert.equal(r, 'rejected-not-armed');
        else if (idx === armedIdx) {
          assert.equal(r, 'accepted');
          acceptedSinceArm += 1;
          assert.ok(acceptedSinceArm <= 1);
          armedIdx = -1;
        } else assert.equal(r, 'rejected-mismatch');
      } else {
        const triggerBytes = 1 + Math.floor(rnd() * 200);
        const resetBytes = 1 + Math.floor(rnd() * 200);
        const wasReset = rnd() < 0.3;
        const r = g.tryOutbound({ triggerBytes, resetBytes, triggerWasReset: wasReset }, now).status;
        if (wasReset) assert.equal(r, 'blocked-reset-loop');
        else if (resetBytes > triggerBytes) assert.equal(r, 'blocked-amplification');
        else assert.equal(r, 'allowed');
      }
      assert.equal(g.snapshot().armed, armedIdx !== -1);
    }
  }
});
