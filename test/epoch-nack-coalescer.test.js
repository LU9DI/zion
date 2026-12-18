import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochNackCoalescer } from
  '../src/epoch-nack-coalescer.js';

// Local pacer only: no wire type, no transport, no WAN/NAT or
// external-canary claim (Lucas gate).
const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const coal = (extra = {}) => {
  let at = 1000000;
  const c = new EpochNackCoalescer(
    { enabled: true, now: () => at, ...extra });
  return { c, advance: ms => { at += ms; },
    set: v => { at = v; } };
};

test('disabled is not a passthrough; defaults are off', () => {
  const c = new EpochNackCoalescer();
  assert.equal(c.enabled, false);
  assert.equal(c.noteMissing(A, [1]).action, 'rejected');
  assert.equal(c.noteMissing(A, [1]).reason, 'disabled');
  assert.equal(c.flush(A).reason, 'disabled');
  assert.throws(() => c.register(A), /disabled/);
  assert.throws(() => c.noteProgress(A, [1]), /disabled/);
  assert.throws(() => c.unregister(A), /disabled/);
  assert.throws(() => new EpochNackCoalescer({ enabled: 'yes' }),
    TypeError);
  assert.throws(() => new EpochNackCoalescer({ bogus: 1 }),
    TypeError);
  assert.throws(() => new EpochNackCoalescer(
    { maxPendingSeqs: 65 }), TypeError);
  assert.throws(() => new EpochNackCoalescer(
    { baseIntervalMs: 100, maxIntervalMs: 50 }), TypeError);
});

test('first note sends now, sorted and deduped; repeats ' +
  'inside the interval coalesce', () => {
  const { c, advance } = coal();
  assert.equal(c.noteMissing(A, [1]).reason, 'unknown-peer');
  c.register(A);
  assert.throws(() => c.register(A), /already registered/);
  const first = c.noteMissing(A, [5, 3, 5, 4]);
  assert.equal(first.action, 'send-now');
  assert.deepEqual(first.seqs, [3, 4, 5]);
  assert.equal(first.retryAfterMs, 250);
  // Re-announcement of the same set: suppressed, no new frame.
  const again = c.noteMissing(A, [3, 4, 5]);
  assert.equal(again.action, 'coalesced');
  assert.deepEqual(again.seqs, []);
  assert.equal(again.pending, 3);
  // New seqs merge into the same pending batch.
  advance(100);
  const merged = c.noteMissing(A, [5, 6]);
  assert.equal(merged.action, 'coalesced');
  assert.equal(merged.pending, 4);
  assert.equal(merged.retryAfterMs, 150);
  assert.equal(c.flush(A).action, 'coalesced');
  advance(150);
  const flushed = c.flush(A);
  assert.equal(flushed.action, 'send-now');
  assert.deepEqual(flushed.seqs, [3, 4, 5, 6]);
  assert.equal(c.flush(A).action, 'idle');
  assert.equal(c.snapshot().stats.sends, 2);
  assert.ok(c.snapshot().stats.duplicatesSuppressed >= 2);
});

test('backoff doubles per round without progress, capped; ' +
  'progress resets it', () => {
  const { c, advance } = coal(
    { baseIntervalMs: 100, maxIntervalMs: 250 });
  c.register(A);
  assert.equal(c.noteMissing(A, [1]).retryAfterMs, 100);
  advance(100);
  assert.equal(c.noteMissing(A, [1]).action, 'send-now');
  assert.equal(c.status(A).retryAfterMs, 200);
  advance(199);
  assert.equal(c.noteMissing(A, [1]).action, 'coalesced');
  advance(1);
  const third = c.flush(A);
  assert.equal(third.action, 'send-now');
  assert.equal(third.retryAfterMs, 250); // capped, not 400
  assert.equal(c.status(A).rounds, 3);
  // Local delivery resets pacing: next gap sends immediately.
  c.noteMissing(A, [1, 2]);
  const prog = c.noteProgress(A, [1]);
  assert.deepEqual(prog, { removed: 1, pending: 1 });
  assert.equal(c.status(A).rounds, 0);
  const next = c.noteMissing(A, [9]);
  assert.equal(next.action, 'send-now');
  assert.deepEqual(next.seqs, [2, 9]);
});

test('pending-full rejects whole and merges nothing; ' +
  'malformed seqs throw', () => {
  const { c } = coal({ maxPendingSeqs: 3 });
  c.register(A);
  assert.equal(c.noteMissing(A, [1, 2, 3]).action, 'send-now');
  const over = c.noteMissing(A, [4, 5, 6, 7]);
  assert.equal(over.action, 'rejected');
  assert.equal(over.reason, 'pending-full');
  assert.equal(over.pending, 0);
  assert.equal(c.status(A).pending, 0);
  assert.throws(() => c.noteMissing(A, []), TypeError);
  assert.throws(() => c.noteMissing(A, [-1]), TypeError);
  assert.throws(() => c.noteMissing(A, [0x100000000]),
    TypeError);
  assert.throws(() => c.noteMissing(A, [1.5]), TypeError);
  assert.throws(() => c.noteMissing('nope', [1]), TypeError);
  assert.throws(() => c.noteProgress(B, [1]), /unknown peer/);
});

test('bounded table fails closed; unregister resets state',
  () => {
    const { c } = coal({ maxPeers: 1 });
    c.register(A);
    assert.throws(() => c.register(B), /table full/);
    c.noteMissing(A, [7]);
    assert.equal(c.unregister(A), true);
    assert.equal(c.unregister(A), false);
    assert.equal(c.status(A).registered, false);
    c.register(B);
    assert.equal(c.noteMissing(B, [7]).action, 'send-now');
    const snap = c.snapshot();
    assert.equal(snap.peers, 1);
    assert.equal(JSON.stringify(snap).includes(B), false);
  });

test('backwards clock cannot shorten the interval; invalid ' +
  'clock fails closed without merging', () => {
  const { c, advance, set } = coal();
  c.register(A);
  assert.equal(c.noteMissing(A, [1]).action, 'send-now');
  set(0); // clock regression: clamped, interval still runs
  assert.equal(c.noteMissing(A, [2]).action, 'coalesced');
  assert.equal(c.status(A).retryAfterMs, 250);
  set(NaN);
  const bad = c.noteMissing(A, [3]);
  assert.equal(bad.reason, 'invalid-clock');
  assert.equal(bad.pending, 1); // [3] not merged
  assert.equal(c.flush(A).reason, 'invalid-clock');
  set(1000000);
  advance(250);
  assert.deepEqual(c.flush(A).seqs, [2]);
});

test('peers pace independently', () => {
  const { c } = coal();
  c.register(A);
  c.register(B);
  assert.equal(c.noteMissing(A, [1]).action, 'send-now');
  assert.equal(c.noteMissing(A, [1]).action, 'coalesced');
  assert.equal(c.noteMissing(B, [1]).action, 'send-now');
});
