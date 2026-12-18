import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochPeerCircuitBreaker }
  from '../src/epoch-peer-circuit-breaker.js';
import { EpochCellWire } from '../src/epoch-cell-wire.js';

// In-process only, synthetic IDs, fake clock: proves adaptive
// per-peer quarantine of protocol-invalid epoch frames, not
// WAN/NAT or the external 72h canary (Lucas gate).
const PEER = 'a'.repeat(64);
const OTHER = 'b'.repeat(64);

function rig(options = {}) {
  let at = 1000000;
  const breaker = new EpochPeerCircuitBreaker({
    enabled: true, failureThreshold: 3, cooldownMs: 60000,
    probeTimeoutMs: 5000, now: () => at, ...options });
  return { breaker, advance: ms => { at += ms; },
    set: v => { at = v; }, now: () => at };
}

test('disabled is not a passthrough; options fail closed', () => {
  const off = new EpochPeerCircuitBreaker();
  assert.equal(off.check(PEER).ok, false);
  assert.equal(off.check(PEER).reason, 'disabled');
  assert.throws(() => off.recordFailure(PEER), /disabled/);
  assert.throws(() => off.recordSuccess(PEER), /disabled/);
  assert.throws(() => off.forget(PEER), /disabled/);
  let called = false;
  assert.equal(off.guard(PEER, () => { called = true; }).ok, false);
  assert.equal(called, false);
  assert.throws(() => new EpochPeerCircuitBreaker({ bogus: 1 }),
    TypeError);
  assert.throws(() => new EpochPeerCircuitBreaker(
    { enabled: true, failureThreshold: 0 }), TypeError);
  assert.throws(() => new EpochPeerCircuitBreaker(
    { enabled: true, cooldownMs: 60000, maxCooldownMs: 1000 }),
    TypeError);
});

test('opens at threshold, rejects cheaply, other peers unaffected', () => {
  const { breaker } = rig();
  assert.equal(breaker.check(PEER).state, 'closed');
  assert.equal(breaker.snapshot().tracked, 0); // check creates none
  breaker.recordSuccess(PEER);
  assert.equal(breaker.snapshot().tracked, 0); // success creates none
  assert.equal(breaker.recordFailure(PEER).failures, 1);
  assert.equal(breaker.recordFailure(PEER).failures, 2);
  const opened = breaker.recordFailure(PEER);
  assert.equal(opened.state, 'open');
  assert.equal(opened.retryAfterMs, 60000);
  const gate = breaker.check(PEER);
  assert.equal(gate.ok, false);
  assert.equal(gate.reason, 'circuit-open');
  assert.equal(breaker.check(OTHER).ok, true);
  // Flood while open never extends the cooldown.
  breaker.recordFailure(PEER);
  assert.equal(breaker.check(PEER).retryAfterMs, 60000);
  const snap = breaker.snapshot();
  assert.equal(snap.open, 1);
  assert.equal(snap.opened, 1);
  assert.ok(!JSON.stringify(snap).includes(PEER)); // counts only
});

test('half-open admits one probe; success closes and resets', () => {
  const { breaker, advance } = rig();
  for (let i = 0; i < 3; i++) breaker.recordFailure(PEER);
  advance(59999);
  assert.equal(breaker.check(PEER).ok, false);
  advance(1);
  const probe = breaker.check(PEER);
  assert.deepEqual([probe.ok, probe.state], [true, 'half-open']);
  const second = breaker.check(PEER);
  assert.equal(second.ok, false);
  assert.equal(second.reason, 'probe-in-flight');
  assert.equal(breaker.recordSuccess(PEER).state, 'closed');
  assert.equal(breaker.check(PEER).state, 'closed');
  // Backoff reset: reopening costs the base cooldown again.
  for (let i = 0; i < 3; i++) breaker.recordFailure(PEER);
  assert.equal(breaker.check(PEER).retryAfterMs, 60000);
});

test('failed or abandoned probe reopens with doubled cooldown', () => {
  const { breaker, advance } = rig();
  for (let i = 0; i < 3; i++) breaker.recordFailure(PEER);
  advance(60000);
  assert.equal(breaker.check(PEER).state, 'half-open');
  const reopened = breaker.recordFailure(PEER);
  assert.equal(reopened.state, 'open');
  assert.equal(reopened.retryAfterMs, 120000);
  advance(120000);
  assert.equal(breaker.check(PEER).state, 'half-open');
  advance(5000); // probe abandoned past probeTimeoutMs
  const gate = breaker.check(PEER);
  assert.equal(gate.ok, false);
  assert.equal(gate.reason, 'circuit-open');
  assert.equal(gate.retryAfterMs, 240000);
  assert.equal(breaker.snapshot().probesAbandoned, 1);
});

test('success resets consecutive count; stale failures decay', () => {
  const { breaker, advance } = rig();
  breaker.recordFailure(PEER);
  breaker.recordFailure(PEER);
  breaker.recordSuccess(PEER);
  assert.equal(breaker.recordFailure(PEER).failures, 1);
  advance(60000); // failureWindowMs default
  assert.equal(breaker.recordFailure(PEER).failures, 1);
  assert.equal(breaker.check(PEER).ok, true);
});

test('backwards clock never shortens cooldown; bad input safe', () => {
  const { breaker, advance, set, now } = rig();
  for (let i = 0; i < 3; i++) breaker.recordFailure(PEER);
  const openedAt = now();
  advance(30000);
  assert.equal(breaker.check(PEER).retryAfterMs, 30000);
  set(openedAt - 999999); // clock regression
  assert.equal(breaker.check(PEER).retryAfterMs, 30000);
  assert.equal(breaker.check('not-an-id').reason, 'malformed-peer-id');
  assert.equal(breaker.check(null).ok, false);
  assert.throws(() => breaker.recordFailure('nope'), TypeError);
  const broken = new EpochPeerCircuitBreaker(
    { enabled: true, now: () => NaN });
  assert.equal(broken.check(PEER).reason, 'invalid-clock');
  assert.throws(() => broken.recordFailure(PEER), /invalid clock/);
});

test('full table prunes stale closed, never evicts live open', () => {
  const { breaker, advance } = rig({ maxTracked: 2 });
  for (let i = 0; i < 3; i++) breaker.recordFailure(PEER);
  breaker.recordFailure(OTHER); // closed, one failure
  assert.throws(() => breaker.recordFailure('c'.repeat(64)),
    /maxTracked/);
  assert.equal(breaker.snapshot().trackingRefused, 1);
  advance(60000); // OTHER stale; PEER half-open (still live)
  breaker.recordFailure('c'.repeat(64)); // prunes OTHER, admitted
  assert.equal(breaker.snapshot().tracked, 2);
  assert.equal(breaker.forget(PEER), true);
  assert.equal(breaker.check(PEER).state, 'closed');
});

test('guard counts only protocol failures, never delegates open', () => {
  const { breaker, advance } = rig();
  const bad = () => ({ ok: false, reason: 'invalid-frame' });
  // Non-protocol reasons never trip the breaker.
  for (let i = 0; i < 10; i++) {
    breaker.guard(PEER, () => ({ ok: false, reason: 'rate-limited' }));
    breaker.guard(PEER,
      () => ({ ok: false, reason: 'unauthenticated-peer' }));
  }
  assert.equal(breaker.snapshot().tracked, 0);
  for (let i = 0; i < 3; i++) breaker.guard(PEER, bad);
  let called = false;
  const rejected = breaker.guard(PEER,
    () => { called = true; return { ok: true }; });
  assert.equal(called, false);
  assert.equal(rejected.reason, 'circuit-open');
  advance(60000);
  // Inconclusive probe releases the slot without closing.
  breaker.guard(PEER, () => ({ ok: false, reason: 'rate-limited' }));
  const probe = breaker.guard(PEER, () => ({ ok: true, reason: null }));
  assert.equal(probe.ok, true);
  assert.equal(breaker.check(PEER).state, 'closed');
  // Throwing delegation counts as failure and rethrows.
  assert.throws(() => breaker.guard(OTHER,
    () => { throw new Error('boom'); }), /boom/);
  assert.equal(breaker.snapshot().tracked, 2);
});

test('composes in front of a real EpochCellWire', () => {
  const { breaker } = rig();
  let received = 0;
  const wire = new EpochCellWire({
    transport: { allowEpochCells: true, send() {} },
    receiver: { receive() { received++; return []; } },
    expectedPeerNodeId: PEER, enabled: true });
  const malformed = { type: 'EPOCH_CELL', cell: 'AAAA' };
  for (let i = 0; i < 3; i++) {
    const r = breaker.guard(PEER,
      () => wire.handleFrame(malformed, { fromNodeId: PEER }));
    assert.equal(r.reason, 'invalid-frame');
  }
  const before = wire.snapshot();
  const rejected = breaker.guard(PEER,
    () => wire.handleFrame(malformed, { fromNodeId: PEER }));
  assert.equal(rejected.reason, 'circuit-open');
  // Rejected before delegation: wire saw nothing, receiver idle.
  assert.deepEqual(wire.snapshot(), before);
  assert.equal(received, 0);
});
