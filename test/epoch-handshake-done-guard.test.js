
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochHandshakeDoneGuard } from '../src/epoch-handshake-done-guard.js';

const server = (opts = {}) =>
  new EpochHandshakeDoneGuard({ enabled: true, role: 'server', ...opts });
const client = (opts = {}) =>
  new EpochHandshakeDoneGuard({ enabled: true, role: 'client', ...opts });

test('disabled by default: admits, records nothing, reset throws', () => {
  const g = new EpochHandshakeDoneGuard();
  assert.equal(g.trySendHandshakeDone({ atMs: 0 }).admitted, true);
  assert.equal(g.receiveHandshakeDone({ atMs: 0 }).admitted, true);
  assert.equal(g.canDiscardHandshakeKeys(), true);
  assert.throws(() => g.reset(), /disabled EpochHandshakeDoneGuard/);
  const s = g.snapshot();
  assert.equal(s.enabled, false);
  assert.equal(s.sends, 0);
  assert.equal(s.receives, 0);
  assert.equal(s.violations, 0);
});

test('constructor validation', () => {
  assert.throws(() => new EpochHandshakeDoneGuard({ bogus: 1 }), TypeError);
  assert.throws(() => new EpochHandshakeDoneGuard({ enabled: 1 }), TypeError);
  assert.throws(() => new EpochHandshakeDoneGuard({ role: 'peer' }), TypeError);
  assert.throws(() => server({ maxDoneSends: 0 }), RangeError);
  assert.throws(() => server({ maxDoneSends: 1025 }), RangeError);
  assert.throws(() => server({ maxDoneSends: 1.5 }), RangeError);
  assert.throws(() => new EpochHandshakeDoneGuard(null), TypeError);
});

test('server: send only after completion, retransmit until ack, never after', () => {
  const g = server();
  assert.deepEqual(g.trySendHandshakeDone({ atMs: 0 }),
    { admitted: false, reason: 'handshake-incomplete' });
  assert.equal(g.canDiscardHandshakeKeys(), false);
  assert.deepEqual(g.noteHandshakeComplete({ atMs: 1 }),
    { admitted: true, tracked: true, duplicate: false });
  assert.equal(g.canDiscardHandshakeKeys(), true);
  assert.deepEqual(g.noteHandshakeComplete({ atMs: 2 }),
    { admitted: true, tracked: true, duplicate: true });
  assert.deepEqual(g.trySendHandshakeDone({ atMs: 3 }),
    { admitted: true, tracked: true, sendCount: 1, retransmit: false });
  assert.deepEqual(g.trySendHandshakeDone({ atMs: 4 }),
    { admitted: true, tracked: true, sendCount: 2, retransmit: true });
  assert.deepEqual(g.noteHandshakeDoneAcked({ atMs: 5 }),
    { admitted: true, tracked: true, duplicate: false });
  assert.deepEqual(g.noteHandshakeDoneAcked({ atMs: 6 }),
    { admitted: true, tracked: true, duplicate: true });
  assert.deepEqual(g.trySendHandshakeDone({ atMs: 7 }),
    { admitted: false, reason: 'already-acknowledged' });
  const s = g.snapshot();
  assert.equal(s.sends, 2); assert.equal(s.retransmits, 1);
  assert.equal(s.doneAcked, true); assert.equal(s.sendDenials, 2);
});

test('server: send budget fails closed', () => {
  const g = server({ maxDoneSends: 2 });
  g.noteHandshakeComplete({ atMs: 0 });
  assert.equal(g.trySendHandshakeDone({ atMs: 1 }).admitted, true);
  assert.equal(g.trySendHandshakeDone({ atMs: 2 }).admitted, true);
  assert.deepEqual(g.trySendHandshakeDone({ atMs: 3 }),
    { admitted: false, reason: 'send-budget-exhausted' });
  // Ack still accepted after budget exhaustion.
  assert.equal(g.noteHandshakeDoneAcked({ atMs: 4 }).admitted, true);
});

test('client: cannot send; first receipt confirms, duplicates inert', () => {
  const g = client();
  assert.deepEqual(g.trySendHandshakeDone({ atMs: 0 }),
    { admitted: false, reason: 'client-must-not-send' });
  assert.deepEqual(g.noteHandshakeDoneAcked({ atMs: 0 }),
    { admitted: false, reason: 'client-must-not-send' });
  assert.equal(g.canDiscardHandshakeKeys(), false);
  assert.deepEqual(g.noteKeysDiscarded({ atMs: 1 }),
    { admitted: false, reason: 'keys-not-discardable-yet' });
  // Receipt confirms even before a local completion note.
  assert.deepEqual(g.receiveHandshakeDone({ atMs: 2 }),
    { admitted: true, tracked: true, newlyConfirmed: true, duplicate: false });
  assert.equal(g.snapshot().handshakeComplete, true);
  assert.equal(g.canDiscardHandshakeKeys(), true);
  assert.deepEqual(g.receiveHandshakeDone({ atMs: 3 }),
    { admitted: true, tracked: true, newlyConfirmed: false, duplicate: true });
  assert.deepEqual(g.noteKeysDiscarded({ atMs: 4 }),
    { admitted: true, tracked: true, duplicate: false });
  assert.deepEqual(g.noteKeysDiscarded({ atMs: 5 }),
    { admitted: true, tracked: true, duplicate: true });
  assert.equal(g.canDiscardHandshakeKeys(), false);
  const s = g.snapshot();
  assert.equal(s.receives, 1); assert.equal(s.duplicateReceives, 1);
  assert.equal(s.discards, 1); assert.equal(s.discardDenials, 1);
});

test('server receiving HANDSHAKE_DONE latches protocol violation', () => {
  const g = server();
  g.noteHandshakeComplete({ atMs: 0 });
  assert.deepEqual(g.receiveHandshakeDone({ atMs: 1 }), {
    admitted: false,
    reason: 'server-received-handshake-done',
    closeCode: 'PROTOCOL_VIOLATION',
  });
  for (const call of [
    () => g.noteHandshakeComplete({ atMs: 2 }),
    () => g.trySendHandshakeDone({ atMs: 2 }),
    () => g.noteHandshakeDoneAcked({ atMs: 2 }),
    () => g.receiveHandshakeDone({ atMs: 2 }),
    () => g.noteKeysDiscarded({ atMs: 2 }),
  ]) {
    assert.equal(call().admitted, false);
    assert.equal(call().reason, 'violated');
  }
  assert.equal(g.canDiscardHandshakeKeys(), false);
  const s = g.snapshot();
  assert.equal(s.violated, true); assert.equal(s.violations, 1);
  assert.equal(s.handshakeComplete, true); // history not erased
  g.reset();
  assert.equal(g.snapshot().violated, false);
  assert.equal(g.noteHandshakeComplete({ atMs: 0 }).admitted, true);
});

test('ack before send denied; invalid input throws unmutated', () => {
  const g = server();
  assert.deepEqual(g.noteHandshakeDoneAcked({ atMs: 10 }),
    { admitted: false, reason: 'not-sent' });
  const before = g.snapshot();
  for (const bad of [
    () => g.noteHandshakeComplete({}),
    () => g.noteHandshakeComplete({ atMs: 11, extra: 1 }),
    () => g.noteHandshakeComplete({ atMs: '11' }),
    () => g.noteHandshakeComplete({ atMs: -1 }),
    () => g.noteHandshakeComplete({ atMs: NaN }),
    () => g.noteHandshakeComplete({ atMs: 9 }), // clock regression
    () => g.noteHandshakeComplete(null),
  ]) assert.throws(bad);
  assert.deepEqual(g.snapshot(), before);
  // Equal timestamp is allowed (non-decreasing).
  assert.equal(g.noteHandshakeComplete({ atMs: 10 }).admitted, true);
});

test('snapshot is counts/flags only and copy-isolated', () => {
  const g = client();
  g.receiveHandshakeDone({ atMs: 12345 });
  const s = g.snapshot();
  for (const v of Object.values(s)) {
    assert.ok(typeof v === 'number' || typeof v === 'boolean');
  }
  s.receives = 999;
  assert.equal(g.snapshot().receives, 1);
});

// Independent model: plain-object reimplementation of the spec.
function makeModel(role, maxDoneSends) {
  return {
    role, maxDoneSends, phase: 'handshaking', complete: false,
    discarded: false, completions: 0, duplicateCompletions: 0,
    sends: 0, sendDenials: 0, acks: 0, duplicateAcks: 0,
    receives: 0, duplicateReceives: 0, violations: 0,
    discards: 0, duplicateDiscards: 0, discardDenials: 0, denials: 0,
  };
}
function modelCanDiscard(m) {
  if (m.discarded || m.phase === 'violated') return false;
  return m.role === 'server'
    ? ['complete', 'done-sent', 'done-acked'].includes(m.phase)
    : m.phase === 'done-received';
}
function modelStep(m, op) {
  const deny = (reason, extra = {}) => {
    m.denials += 1;
    return { admitted: false, reason, ...extra };
  };
  if (op === 'complete') {
    if (m.phase === 'violated') return deny('violated');
    if (m.phase !== 'handshaking') {
      m.duplicateCompletions += 1;
      return { admitted: true, tracked: true, duplicate: true };
    }
    m.phase = 'complete'; m.complete = true; m.completions += 1;
    return { admitted: true, tracked: true, duplicate: false };
  }
  if (op === 'send') {
    const d = (r) => { m.sendDenials += 1; return deny(r); };
    if (m.phase === 'violated') return d('violated');
    if (m.role !== 'server') return d('client-must-not-send');
    if (m.phase === 'handshaking') return d('handshake-incomplete');
    if (m.phase === 'done-acked') return d('already-acknowledged');
    if (m.sends >= m.maxDoneSends) return d('send-budget-exhausted');
    m.sends += 1; m.phase = 'done-sent';
    return { admitted: true, tracked: true, sendCount: m.sends, retransmit: m.sends > 1 };
  }
  if (op === 'ack') {
    if (m.phase === 'violated') return deny('violated');
    if (m.role !== 'server') return deny('client-must-not-send');
    if (m.phase === 'done-acked') {
      m.duplicateAcks += 1;
      return { admitted: true, tracked: true, duplicate: true };
    }
    if (m.phase !== 'done-sent') return deny('not-sent');
    m.phase = 'done-acked'; m.acks += 1;
    return { admitted: true, tracked: true, duplicate: false };
  }
  if (op === 'receive') {
    if (m.phase === 'violated') return deny('violated');
    if (m.role === 'server') {
      m.phase = 'violated'; m.violations += 1;
      return deny('server-received-handshake-done',
        { closeCode: 'PROTOCOL_VIOLATION' });
    }
    if (m.phase === 'done-received') {
      m.duplicateReceives += 1;
      return { admitted: true, tracked: true, newlyConfirmed: false, duplicate: true };
    }
    m.phase = 'done-received'; m.complete = true; m.receives += 1;
    return { admitted: true, tracked: true, newlyConfirmed: true, duplicate: false };
  }
  // discard
  if (m.discarded && m.phase !== 'violated') {
    m.duplicateDiscards += 1;
    return { admitted: true, tracked: true, duplicate: true };
  }
  if (!modelCanDiscard(m)) {
    m.discardDenials += 1;
    return deny(m.phase === 'violated' ? 'violated' : 'keys-not-discardable-yet');
  }
  m.discarded = true; m.discards += 1;
  return { admitted: true, tracked: true, duplicate: false };
}
function modelSnapshot(m) {
  return {
    enabled: true, handshakeComplete: m.complete, doneSent: m.sends > 0,
    doneAcked: m.phase === 'done-acked', doneReceived: m.receives > 0,
    keysDiscarded: m.discarded, violated: m.phase === 'violated',
    canDiscardHandshakeKeys: modelCanDiscard(m),
    completions: m.completions, duplicateCompletions: m.duplicateCompletions,
    sends: m.sends, retransmits: Math.max(0, m.sends - 1),
    sendDenials: m.sendDenials, acks: m.acks, duplicateAcks: m.duplicateAcks,
    receives: m.receives, duplicateReceives: m.duplicateReceives,
    violations: m.violations, discards: m.discards,
    duplicateDiscards: m.duplicateDiscards,
    discardDenials: m.discardDenials, denials: m.denials,
  };
}

test('seeded randomized model vs independent model (both roles)', () => {
  // mulberry32
  let seed = 0x70_2026_1218 >>> 0;
  const rnd = () => {
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = seed;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const ops = ['complete', 'send', 'ack', 'receive', 'discard', 'reset'];
  const calls = {
    complete: (g, atMs) => g.noteHandshakeComplete({ atMs }),
    send: (g, atMs) => g.trySendHandshakeDone({ atMs }),
    ack: (g, atMs) => g.noteHandshakeDoneAcked({ atMs }),
    receive: (g, atMs) => g.receiveHandshakeDone({ atMs }),
    discard: (g, atMs) => g.noteKeysDiscarded({ atMs }),
  };
  let violations = 0; let confirmations = 0; let steps = 0;
  for (const role of ['server', 'client']) {
    const maxDoneSends = 3;
    const g = new EpochHandshakeDoneGuard(
      { enabled: true, role, maxDoneSends });
    let m = makeModel(role, maxDoneSends);
    let atMs = 0;
    for (let i = 0; i < 10000; i += 1) {
      const op = ops[Math.floor(rnd() * ops.length)];
      atMs += Math.floor(rnd() * 3);
      steps += 1;
      if (op === 'reset') {
        g.reset(); m = makeModel(role, maxDoneSends); atMs = 0;
      } else {
        const got = calls[op](g, atMs);
        const want = modelStep(m, op);
        assert.deepEqual(got, want, `${role} step ${i} op ${op}`);
        if (want.closeCode) violations += 1;
        if (want.newlyConfirmed) confirmations += 1;
      }
      assert.deepEqual(g.snapshot(), modelSnapshot(m),
        `${role} snapshot step ${i} op ${op}`);
      assert.equal(g.canDiscardHandshakeKeys(), modelCanDiscard(m));
    }
  }
  assert.equal(steps, 20000);
  assert.ok(violations > 0, 'violation path exercised');
  assert.ok(confirmations > 0, 'confirmation path exercised');
});
