import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochDrainCoordinator } from
  '../src/epoch-drain-coordinator.js';

// Local only: in-process lifecycle accounting with synthetic peer
// ids and a fake clock. No WAN/NAT claim; the external 72h canary
// remains a Lucas gate.
const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const C = 'c'.repeat(64);

function coord(overrides = {}) {
  let at = 1_000_000;
  const events = [];
  const d = new EpochDrainCoordinator({ enabled: true,
    drainTimeoutMs: 30000, now: () => at,
    onDrained: n => events.push(['drained', n]),
    onForce: n => events.push(['forced', n]), ...overrides });
  return { d, events, advance: ms => { at += ms; },
    setAt: v => { at = v; } };
}

test('disabled rejects admission and throws on lifecycle calls', () => {
  const d = new EpochDrainCoordinator();
  assert.equal(d.enabled, false);
  assert.deepEqual(d.tryAdmit(A, 'join'),
    { accepted: false, reason: 'disabled', state: 'open' });
  assert.throws(() => d.register(A), /disabled/);
  assert.throws(() => d.unregister(A), /disabled/);
  assert.throws(() => d.beginDrain(), /disabled/);
  assert.throws(() => d.poll(), /disabled/);
  assert.equal(d.snapshot().rejectedDisabled, 1);
});

test('invalid options and malformed input throw', () => {
  assert.throws(() => new EpochDrainCoordinator({ nope: 1 }),
    /Unknown epoch drain-coordinator option/);
  assert.throws(() => new EpochDrainCoordinator({ enabled: 'yes' }),
    /enabled must be boolean/);
  assert.throws(() => new EpochDrainCoordinator({ maxPeers: 0 }),
    /maxPeers/);
  // No zero/infinite drain deadline.
  assert.throws(() => new EpochDrainCoordinator(
    { drainTimeoutMs: 0 }), /drainTimeoutMs/);
  assert.throws(() => new EpochDrainCoordinator(
    { onForce: 'x' }), /callbacks/);
  const { d } = coord();
  assert.throws(() => d.register('not-a-hash'), /SHA-256/);
  assert.throws(() => d.tryAdmit(A, 'bogus'), /kind must be/);
  assert.throws(() => d.tryAdmit('zz', 'data'), /SHA-256/);
});

test('open admits joins and registered work, unknown creates none',
  () => {
    const { d } = coord();
    assert.equal(d.tryAdmit(A, 'join').accepted, true);
    assert.equal(d.snapshot().registeredPeers, 0);
    // Admission alone registers nothing: data still unknown-peer.
    assert.equal(d.tryAdmit(A, 'data').reason, 'unknown-peer');
    d.register(A);
    assert.equal(d.tryAdmit(A, 'join').reason, 'already-registered');
    for (const kind of ['data', 'cover', 'retransmit', 'nack',
      'end']) {
      assert.equal(d.tryAdmit(A, kind).accepted, true, kind);
    }
    assert.equal(d.tryAdmit(B, 'retransmit').reason, 'unknown-peer');
    assert.equal(d.snapshot().registeredPeers, 1);
  });

test('full table fails closed, never evicts a live session', () => {
  const { d } = coord({ maxPeers: 2 });
  d.register(A); d.register(B);
  assert.equal(d.tryAdmit(C, 'join').reason, 'full');
  assert.throws(() => d.register(C), /maxPeers/);
  assert.throws(() => d.register(A), /already registered/);
  assert.equal(d.snapshot().registeredPeers, 2);
  assert.equal(d.unregister(A), true);
  assert.equal(d.unregister(A), false);
  d.register(C);
});

test('drain stops new work, completion kinds still close tail loss',
  () => {
    const { d, events } = coord();
    d.register(A); d.register(B);
    const started = d.beginDrain();
    assert.equal(started.state, 'draining');
    assert.equal(started.remainingPeers, 2);
    assert.equal(d.tryAdmit(C, 'join').reason, 'draining');
    assert.throws(() => d.register(C), /while draining/);
    assert.equal(d.tryAdmit(A, 'data').reason, 'draining');
    assert.equal(d.tryAdmit(A, 'cover').reason, 'draining');
    for (const kind of ['retransmit', 'nack', 'end']) {
      assert.equal(d.tryAdmit(A, kind).accepted, true, kind);
    }
    assert.equal(d.tryAdmit(C, 'nack').reason, 'unknown-peer');
    assert.equal(d.unregister(A), true);
    assert.equal(d.state, 'draining');
    assert.equal(d.unregister(B), true);
    assert.equal(d.state, 'drained');
    assert.deepEqual(events, [['drained', 0]]);
    // Terminal: everything rejected, no reopen.
    assert.equal(d.tryAdmit(A, 'retransmit').reason, 'terminal');
    assert.throws(() => d.register(A), /while drained/);
    assert.equal(d.poll(), 'drained');
    assert.deepEqual(events, [['drained', 0]]);
  });

test('drain with no peers completes immediately, once', () => {
  const { d, events } = coord();
  assert.equal(d.beginDrain().state, 'drained');
  assert.equal(d.beginDrain().state, 'drained');
  assert.deepEqual(events, [['drained', 0]]);
  assert.equal(d.snapshot().drainsStarted, 1);
});

test('beginDrain is idempotent and never extends the deadline', () => {
  const { d, advance } = coord();
  d.register(A);
  const first = d.beginDrain();
  advance(20000);
  const second = d.beginDrain();
  assert.equal(second.deadline, first.deadline);
  assert.equal(d.snapshot().drainRemainingMs, 10000);
  assert.equal(d.snapshot().drainsStarted, 1);
});

test('deadline forces once; admission path enforces it too', () => {
  const { d, events, advance } = coord();
  d.register(A); d.register(B);
  d.beginDrain();
  advance(29999);
  assert.equal(d.poll(), 'draining');
  advance(1);
  // No explicit poll: tryAdmit must not admit past the deadline.
  assert.equal(d.tryAdmit(A, 'retransmit').reason, 'terminal');
  assert.equal(d.state, 'forced');
  assert.deepEqual(events, [['forced', 2]]);
  assert.equal(d.poll(), 'forced');
  assert.equal(d.beginDrain().state, 'forced');
  assert.deepEqual(events, [['forced', 2]]);
  // Owner unregisters the remainder; state stays forced.
  d.unregister(A); d.unregister(B);
  assert.equal(d.state, 'forced');
  assert.equal(d.snapshot().forced, 1);
});

test('backwards clock never fires early nor extends deadline', () => {
  const { d, advance, setAt } = coord();
  d.register(A);
  d.beginDrain();
  advance(10000);
  assert.equal(d.poll(), 'draining'); // records max-seen clock
  setAt(0);
  assert.equal(d.poll(), 'draining');
  assert.equal(d.snapshot().drainRemainingMs, 20000);
  setAt(1_030_000);
  assert.equal(d.poll(), 'forced');
});

test('invalid clock refuses to start a drain, state stays open',
  () => {
    const { d, setAt } = coord();
    d.register(A);
    setAt(Number.NaN);
    assert.throws(() => d.beginDrain(), /invalid clock/);
    assert.equal(d.state, 'open');
    setAt(2_000_000);
    assert.equal(d.beginDrain().state, 'draining');
  });

test('throwing callback propagates after commit, never refires',
  () => {
    let calls = 0;
    const { d } = coord({ onDrained: () => {
      calls++; throw new Error('boom');
    } });
    d.register(A);
    d.beginDrain();
    assert.throws(() => d.unregister(A), /boom/);
    assert.equal(d.state, 'drained');
    assert.equal(d.snapshot().callbackErrors, 1);
    assert.equal(d.poll(), 'drained');
    assert.equal(calls, 1);
  });

test('re-entrant callback cannot refire or reopen', () => {
  const seen = [];
  let d;
  let advance;
  ({ d, advance } = coord({ onForce: n => {
    seen.push(n);
    assert.equal(d.poll(), 'forced');
    assert.equal(d.beginDrain().state, 'forced');
    assert.throws(() => d.register(C), /while forced/);
  } }));
  d.register(A);
  d.beginDrain();
  advance(30000);
  assert.equal(d.poll(), 'forced');
  assert.deepEqual(seen, [1]);
});

test('snapshot counts only, no peer IDs', () => {
  const { d } = coord();
  d.register(A);
  d.beginDrain();
  const snap = d.snapshot();
  assert.equal(snap.state, 'draining');
  assert.equal(snap.registeredPeers, 1);
  assert.equal(snap.drainRemainingMs, 30000);
  assert.ok(!JSON.stringify(snap).includes(A));
});
