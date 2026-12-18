// EpochGapWatchdog: bounded deadline for a wedged reorder
// gap (opt-in, fail-closed, unwired). Local evidence only:
// in-process, synthetic peer IDs, fake clock. No WAN/NAT or
// public-network claim.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochGapWatchdog } from '../src/epoch-gap-watchdog.js';

const A = 'a'.repeat(64);
const B = 'b'.repeat(64);

function rig(options = {}) {
  let at = 1000000;
  const wd = new EpochGapWatchdog({ enabled: true,
    warnAfterMs: 1000, gapDeadlineMs: 3000,
    now: () => at, ...options });
  return { wd, set: v => { at = v; },
    advance: ms => { at += ms; } };
}

test('disabled is not a passthrough', () => {
  const wd = new EpochGapWatchdog();
  assert.equal(wd.enabled, false);
  assert.equal(wd.noteGap(A, 1).action, 'rejected');
  assert.equal(wd.noteGap(A, 1).reason, 'disabled');
  assert.equal(wd.tick(A).reason, 'disabled');
  assert.throws(() => wd.register(A), /disabled/);
  assert.throws(() => wd.unregister(A), /disabled/);
  assert.throws(() => wd.noteProgress(A), /disabled/);
  assert.throws(() => wd.sweep(() => {}), /disabled/);
  assert.equal(wd.snapshot().peers, 0);
});

test('constructor and argument validation fail closed', () => {
  assert.throws(() => new EpochGapWatchdog({ nope: 1 }),
    /Unknown/);
  assert.throws(() => new EpochGapWatchdog(
    { warnAfterMs: 3000, gapDeadlineMs: 3000 }), /deadlines/);
  assert.throws(() => new EpochGapWatchdog({ maxPeers: 0 }),
    /maxPeers/);
  const { wd } = rig();
  assert.throws(() => wd.register('xyz'), /SHA-256/);
  wd.register(A);
  assert.throws(() => wd.register(A), /already registered/);
  assert.throws(() => wd.noteGap(A, 0), /bufferedCells/);
  assert.throws(() => wd.noteGap(A, 65), /bufferedCells/);
  assert.throws(() => wd.noteGap(A, 1.5), /bufferedCells/);
  assert.throws(() => wd.sweep(null), /onExpire/);
});

test('gap anchors once: repeats never extend the deadline', () => {
  const { wd, advance } = rig();
  wd.register(A);
  assert.equal(wd.tick(A).action, 'idle');
  const first = wd.noteGap(A, 3);
  assert.equal(first.action, 'watching');
  assert.equal(first.deadlineInMs, 3000);
  advance(2000);
  const repeat = wd.noteGap(A, 40); // drip-fed successors
  assert.equal(repeat.action, 'warn');
  assert.equal(repeat.gapAgeMs, 2000);
  assert.equal(repeat.deadlineInMs, 1000);
  assert.equal(repeat.peakBuffered, 40);
  advance(1000);
  assert.equal(wd.tick(A).action, 'expired');
  const snap = wd.snapshot();
  assert.equal(snap.gapped, 1);
  assert.equal(snap.warned, 1);
  assert.equal(snap.expired, 1);
  assert.equal(snap.stats.gaps, 1);
  assert.equal(snap.stats.gapNotes, 2);
});

test('warn and expire are each counted once', () => {
  const { wd, advance } = rig();
  wd.register(A);
  wd.noteGap(A, 1);
  advance(1500);
  assert.equal(wd.tick(A).action, 'warn');
  assert.equal(wd.tick(A).action, 'warn');
  advance(2000);
  assert.equal(wd.tick(A).action, 'expired');
  assert.equal(wd.tick(A).action, 'expired');
  assert.equal(wd.snapshot().stats.warned, 1);
  assert.equal(wd.snapshot().stats.expired, 1);
});

test('progress before deadline clears; a new gap re-anchors', () => {
  const { wd, advance } = rig();
  wd.register(A);
  wd.noteGap(A, 5);
  advance(2500);
  assert.equal(wd.noteProgress(A).action, 'clear');
  assert.equal(wd.tick(A).action, 'idle');
  advance(100000); // no phantom expiry from the old gap
  assert.equal(wd.tick(A).action, 'idle');
  const again = wd.noteGap(A, 2);
  assert.equal(again.action, 'watching');
  assert.equal(again.deadlineInMs, 3000);
  assert.equal(wd.snapshot().stats.progressClears, 1);
  assert.equal(wd.snapshot().stats.gaps, 2);
});

test('expiry latches: late progress cannot resurrect', () => {
  const { wd, advance } = rig();
  wd.register(A);
  wd.noteGap(A, 64);
  advance(3000);
  assert.equal(wd.tick(A).action, 'expired');
  assert.equal(wd.noteProgress(A).action, 'expired');
  assert.equal(wd.noteGap(A, 64).action, 'expired');
  wd.unregister(A); // resync is the only exit
  wd.register(A);
  assert.equal(wd.tick(A).action, 'idle');
});

test('unknown peers create nothing; full table fails closed', () => {
  const { wd } = rig({ maxPeers: 1 });
  assert.equal(wd.noteGap(A, 1).reason, 'unknown-peer');
  assert.equal(wd.tick(A).reason, 'unknown-peer');
  assert.throws(() => wd.noteProgress(A), /unknown peer/);
  assert.equal(wd.snapshot().peers, 0);
  wd.register(A);
  assert.throws(() => wd.register(B), /table full/);
  assert.equal(wd.snapshot().peers, 1);
});

test('clock regression freezes; invalid clock rejects', () => {
  const { wd, set, advance } = rig();
  wd.register(A);
  wd.noteGap(A, 1);
  advance(2000);
  assert.equal(wd.tick(A).action, 'warn');
  set(0); // backwards: age must not shrink or grow
  const frozen = wd.tick(A);
  assert.equal(frozen.action, 'warn');
  assert.equal(frozen.gapAgeMs, 2000);
  const bad = rig({ now: () => Number.NaN });
  bad.wd.register(A);
  assert.equal(bad.wd.noteGap(A, 1).reason, 'invalid-clock');
  assert.equal(bad.wd.tick(A).reason, 'invalid-clock');
  assert.equal(bad.wd.sweep(() => {}).reason, 'invalid-clock');
  assert.equal(bad.wd.snapshot().gapped, 0);
});

test('sweep notifies once; throwing callback retries', () => {
  const { wd, advance } = rig();
  wd.register(A);
  wd.register(B);
  wd.noteGap(A, 10);
  wd.noteGap(B, 10);
  advance(3000);
  const seen = [];
  const first = wd.sweep(peer => {
    if (peer === B) throw new Error('teardown failed');
    seen.push(peer);
  });
  assert.deepEqual(seen, [A]);
  assert.equal(first.notified, 1);
  assert.equal(first.pendingNotify, 1);
  const second = wd.sweep(peer => seen.push(peer));
  assert.equal(second.notified, 1);
  assert.equal(second.pendingNotify, 0);
  assert.equal(wd.sweep(() => seen.push('x')).notified, 0);
  assert.deepEqual(seen, [A, B]);
});

test('snapshot exposes counts only, never peer IDs', () => {
  const { wd } = rig();
  wd.register(A);
  wd.noteGap(A, 7);
  const snap = wd.snapshot();
  assert.equal(JSON.stringify(snap).includes(A), false);
  assert.equal(snap.peers, 1);
  assert.equal(snap.gapped, 1);
});
