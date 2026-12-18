import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochFlowCreditGate } from
  '../src/epoch-flow-credit-gate.js';

// Local ledger only: no wire type, no transport, no WAN/NAT or
// external-canary claim (Lucas gate).
const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const gate = (extra = {}) => {
  let at = 1000000;
  const g = new EpochFlowCreditGate(
    { enabled: true, now: () => at, ...extra });
  return { g, advance: ms => { at += ms; },
    set: v => { at = v; } };
};

test('disabled is not a passthrough; defaults are off', () => {
  const g = new EpochFlowCreditGate();
  assert.equal(g.enabled, false);
  assert.deepEqual(g.tryConsume(A, 1),
    { ok: false, reason: 'disabled', available: null });
  assert.throws(() => g.register(A), /disabled/);
  assert.throws(() => g.grant(A, 64, 1), /disabled/);
  assert.throws(() => g.unregister(A), /disabled/);
  assert.throws(() => new EpochFlowCreditGate({ enabled: 'yes' }),
    TypeError);
  assert.throws(() => new EpochFlowCreditGate({ bogus: 1 }),
    TypeError);
  assert.throws(() => new EpochFlowCreditGate(
    { maxOutstanding: 0 }), TypeError);
  assert.throws(() => new EpochFlowCreditGate(
    { creditTtlMs: Infinity }), TypeError);
});

test('zero credit until grant; batch spend is atomic, no refund',
  () => {
    const { g } = gate();
    assert.equal(g.tryConsume(A, 1).reason, 'unknown-peer');
    g.register(A);
    assert.equal(g.tryConsume(A, 1).reason, 'no-credit');
    assert.deepEqual(g.grant(A, 10, 1),
      { accepted: true, reason: null, available: 10 });
    assert.equal(g.tryConsume(A, 11).reason,
      'insufficient-credit');
    assert.equal(g.status(A).available, 10); // nothing spent
    assert.deepEqual(g.tryConsume(A, 10),
      { ok: true, reason: null, available: 0 });
    assert.equal(g.tryConsume(A, 1).reason,
      'insufficient-credit');
    // Cumulative refresh mints only the newly advertised room.
    assert.equal(g.grant(A, 12, 2).available, 2);
    assert.equal(g.tryConsume(A, 2).ok, true);
  });

test('replayed/stale/decreasing/over-window grants change nothing',
  () => {
    const { g } = gate({ maxOutstanding: 64 });
    g.register(A);
    assert.equal(g.grant(B, 64, 1).reason, 'unknown-peer');
    assert.equal(g.status(B).registered, false); // no state made
    g.grant(A, 64, 5);
    assert.equal(g.grant(A, 64, 5).reason, 'stale-grant');
    assert.equal(g.grant(A, 1000, 4).reason, 'stale-grant');
    assert.equal(g.grant(A, 32, 6).reason, 'limit-decrease');
    assert.equal(g.grant(A, 65, 6).reason, 'over-window');
    assert.equal(g.status(A).available, 64);
    g.tryConsume(A, 64);
    // Same seq still stale even after room frees up.
    assert.equal(g.grant(A, 128, 5).reason, 'stale-grant');
    assert.equal(g.grant(A, 128, 6).available, 64);
    assert.throws(() => g.grant(A, -1, 7), TypeError);
    assert.throws(() => g.grant(A, 128, 1.5), TypeError);
    assert.throws(() => g.tryConsume(A, 0), TypeError);
    assert.throws(() => g.register('not-a-hash'), TypeError);
  });

test('stale credit fails closed; refresh cannot mint credit',
  () => {
    const { g, advance, set } = gate({ creditTtlMs: 30000 });
    g.register(A);
    g.grant(A, 10, 1);
    g.tryConsume(A, 4);
    advance(30000);
    assert.equal(g.status(A).expired, true);
    assert.equal(g.tryConsume(A, 1).reason, 'credit-expired');
    // Backwards clock never revives or extends credit.
    set(0);
    assert.equal(g.tryConsume(A, 1).reason, 'credit-expired');
    // Refresh with same cumulative limit: only the 6 left.
    assert.equal(g.grant(A, 10, 2).available, 6);
    assert.equal(g.tryConsume(A, 6).ok, true);
    assert.equal(g.tryConsume(A, 1).reason,
      'insufficient-credit');
  });

test('invalid clock fails closed on grant and consume', () => {
    let at = 1000;
    const g = new EpochFlowCreditGate(
      { enabled: true, now: () => at });
    g.register(A);
    at = NaN;
    assert.equal(g.grant(A, 10, 1).reason, 'invalid-clock');
    at = 1000;
    assert.equal(g.grant(A, 10, 1).accepted, true);
    at = Infinity;
    assert.equal(g.tryConsume(A, 1).reason, 'invalid-clock');
    assert.equal(g.status(A).available, 10);
  });

test('bounded table, duplicate register, unregister resets session',
  () => {
    const { g } = gate({ maxPeers: 1 });
    g.register(A);
    assert.throws(() => g.register(A), /already registered/);
    assert.throws(() => g.register(B), /table full/);
    g.grant(A, 8, 1);
    g.tryConsume(A, 8);
    assert.equal(g.unregister(A), true);
    assert.equal(g.unregister(A), false);
    g.register(B); // slot freed, new session at zero credit
    assert.equal(g.tryConsume(B, 1).reason, 'no-credit');
    assert.equal(g.grant(B, 8, 1).available, 8);
  });

test('snapshot is counts/aggregates only, no peer IDs', () => {
  const { g } = gate();
  g.register(A); g.register(B);
  g.grant(A, 10, 1); g.grant(B, 20, 1);
  g.tryConsume(A, 3);
  const snap = g.snapshot();
  assert.equal(snap.peers, 2);
  assert.equal(snap.availableCells, 27);
  assert.equal(snap.consumedCells, 3);
  assert.equal(JSON.stringify(snap).includes(A), false);
  assert.equal(JSON.stringify(snap).includes(B), false);
});
