
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochAckCoalescer } from '../src/epoch-ack-coalescer.js';

function enabled(opts) {
  const c = new EpochAckCoalescer({ enabled: true, ...(opts || {}) });
  c.register('peer-a');
  return c;
}

test('disabled never withholds an ACK and holds no state', () => {
  const c = new EpochAckCoalescer();
  assert.equal(c.enabled, false);
  for (let seq = 0; seq < 5; seq += 1) {
    const r = c.noteDelivered('anyone', seq, seq * 10);
    assert.equal(r.ack, true);
    assert.equal(r.reason, 'disabled');
  }
  assert.throws(() => c.register('peer-a'), /disabled/);
  assert.throws(() => c.poll('peer-a', 0), /disabled/);
  assert.throws(() => c.flush('peer-a'), /disabled/);
  assert.throws(() => c.unregister('peer-a'), /disabled/);
  assert.throws(() => c.abandon('peer-a'), /disabled/);
  assert.equal(c.snapshot().peers, 0);
  assert.equal(c.snapshot().acksEmitted, 0);
});

test('defers below threshold, arms deadline from first pending cell', () => {
  const c = enabled({ ackEveryCells: 4, maxDelayMs: 50 });
  let r = c.noteDelivered('peer-a', 0, 1000);
  assert.deepEqual([r.ack, r.reason, r.pendingCells, r.deadlineMs],
    [false, 'deferred', 1, 1050]);
  r = c.noteDelivered('peer-a', 1, 1030);
  assert.deepEqual([r.ack, r.pendingCells, r.deadlineMs],
    [false, 2, 1050]); // deadline not re-armed by later cells
  r = c.poll('peer-a', 1049);
  assert.deepEqual([r.ack, r.reason], [false, 'waiting']);
  r = c.poll('peer-a', 1050);
  assert.deepEqual([r.ack, r.reason, r.cumulativeSeq, r.pendingCells],
    [true, 'deadline', 1, 0]);
  r = c.poll('peer-a', 2000);
  assert.deepEqual([r.ack, r.reason], [false, 'idle']);
});

test('threshold emits immediately and clears pending', () => {
  const c = enabled({ ackEveryCells: 3, maxDelayMs: 10000 });
  assert.equal(c.noteDelivered('peer-a', 0, 0).ack, false);
  assert.equal(c.noteDelivered('peer-a', 1, 1).ack, false);
  const r = c.noteDelivered('peer-a', 2, 2);
  assert.deepEqual([r.ack, r.reason, r.cumulativeSeq, r.deadlineMs],
    [true, 'threshold', 2, null]);
  // Next batch starts fresh.
  assert.equal(c.noteDelivered('peer-a', 3, 3).pendingCells, 1);
});

test('batch jump counts every cell toward the threshold', () => {
  const c = enabled({ ackEveryCells: 8 });
  const r = c.noteDelivered('peer-a', 7, 0); // seqs 0..7 = 8 cells
  assert.deepEqual([r.ack, r.reason], [true, 'threshold']);
});

test('out-of-order, gap-filled and end-of-epoch never wait', () => {
  for (const [flag, reason] of [
    ['outOfOrder', 'out-of-order'],
    ['gapFilled', 'gap-filled'],
    ['endOfEpoch', 'end-of-epoch'],
  ]) {
    const c = enabled({ ackEveryCells: 100, maxDelayMs: 10000 });
    c.noteDelivered('peer-a', 0, 0);
    const r = c.noteDelivered('peer-a', 1, 1, { [flag]: true });
    assert.deepEqual([r.ack, r.reason, r.pendingCells],
      [true, reason, 0], flag);
  }
});

test('duplicate cumulative seq re-acks immediately', () => {
  const c = enabled({ ackEveryCells: 100, maxDelayMs: 10000 });
  c.noteDelivered('peer-a', 4, 0);
  assert.equal(c.flush('peer-a').ack, true);
  const r = c.noteDelivered('peer-a', 4, 5);
  assert.deepEqual([r.ack, r.reason, r.cumulativeSeq],
    [true, 'duplicate', 4]);
  assert.equal(c.snapshot().duplicateAcks, 1);
});

test('seq regression and oversized batch throw without mutation', () => {
  const c = enabled({ ackEveryCells: 100, maxBatchCells: 10 });
  c.noteDelivered('peer-a', 5, 100);
  const before = c.snapshot();
  assert.throws(() => c.noteDelivered('peer-a', 4, 101), /regression/);
  assert.throws(() => c.noteDelivered('peer-a', 100, 101), /maxBatchCells/);
  assert.deepEqual(c.snapshot(), before);
  // State intact: the pending ACK still flushes at seq 5.
  const r = c.flush('peer-a');
  assert.deepEqual([r.ack, r.cumulativeSeq], [true, 5]);
});

test('unknown peer throws and creates no state', () => {
  const c = enabled();
  assert.throws(() => c.noteDelivered('ghost', 0, 0), /unknown peer/);
  assert.throws(() => c.poll('ghost', 0), /unknown peer/);
  assert.throws(() => c.flush('ghost'), /unknown peer/);
  assert.equal(c.snapshot().peers, 1);
});

test('initial cumulative seq is honored', () => {
  const c = new EpochAckCoalescer({ enabled: true, ackEveryCells: 2 });
  c.register('peer-a', 41);
  assert.equal(c.noteDelivered('peer-a', 42, 0).ack, false);
  assert.throws(() => c.noteDelivered('peer-a', 40, 1), /regression/);
  const r = c.noteDelivered('peer-a', 43, 2);
  assert.deepEqual([r.ack, r.reason], [true, 'threshold']);
});

test('unregister refuses a pending ACK; flush then unregister works', () => {
  const c = enabled({ ackEveryCells: 100 });
  c.noteDelivered('peer-a', 0, 0);
  assert.throws(() => c.unregister('peer-a'), /pending ACK/);
  assert.equal(c.flush('peer-a').reason, 'flush');
  assert.equal(c.flush('peer-a').ack, false); // idle flush emits nothing
  assert.equal(c.unregister('peer-a').peers, 0);
});

test('abandon is the explicit counted discard', () => {
  const c = enabled({ ackEveryCells: 100 });
  c.noteDelivered('peer-a', 2, 0);
  const r = c.abandon('peer-a');
  assert.deepEqual([r.abandoned, r.discardedPendingCells], [true, 3]);
  const s = c.snapshot();
  assert.deepEqual([s.abandonedPeers, s.abandonedPendingCells, s.peers],
    [1, 3, 0]);
});

test('peer table bounded fail-closed, peers isolated', () => {
  const c = new EpochAckCoalescer({
    enabled: true, maxPeers: 2, ackEveryCells: 100,
  });
  c.register('a');
  c.register('b');
  assert.throws(() => c.register('c'), /full/);
  assert.throws(() => c.register('a'), /already registered/);
  c.noteDelivered('a', 0, 0);
  assert.equal(c.poll('b', 0).reason, 'idle');
  assert.equal(c.snapshot().pendingPeers, 1);
  c.flush('a');
  c.unregister('a');
  c.register('c'); // slot freed only by explicit unregister
  assert.equal(c.snapshot().peers, 2);
});

test('clock regression throws without mutation', () => {
  const c = enabled({ ackEveryCells: 100, maxDelayMs: 50 });
  c.noteDelivered('peer-a', 0, 1000);
  const before = c.snapshot();
  assert.throws(() => c.noteDelivered('peer-a', 1, 999), /clock regression/);
  assert.throws(() => c.poll('peer-a', 999), /clock regression/);
  assert.deepEqual(c.snapshot(), before);
  assert.equal(c.poll('peer-a', 1050).reason, 'deadline');
});

test('invalid options and inputs rejected', () => {
  assert.throws(() => new EpochAckCoalescer({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochAckCoalescer({ ackEveryCells: 0 }), TypeError);
  assert.throws(() => new EpochAckCoalescer({ maxDelayMs: -1 }), TypeError);
  assert.throws(() => new EpochAckCoalescer({ maxPeers: 1.5 }), TypeError);
  const c = enabled();
  assert.throws(() => c.register(''), TypeError);
  assert.throws(() => c.register('x'.repeat(129)), TypeError);
  assert.throws(() => c.register('peer-b', -2), TypeError);
  assert.throws(() => c.noteDelivered('peer-a', -1, 0), TypeError);
  assert.throws(() => c.noteDelivered('peer-a', 0, -1), TypeError);
  assert.throws(() => c.noteDelivered('peer-a', 0, 0, { gapFilled: 1 }),
    TypeError);
  // Deadline overflow near MAX_SAFE_INTEGER refuses unmutated.
  const big = enabled({ ackEveryCells: 100, maxDelayMs: 50 });
  assert.throws(
    () => big.noteDelivered('peer-a', 0, Number.MAX_SAFE_INTEGER),
    /overflow/);
  assert.equal(big.snapshot().pendingCells, 0);
});

test('snapshot is counts only, no ids or seqs', () => {
  const c = enabled({ ackEveryCells: 100 });
  c.noteDelivered('peer-a', 3, 0);
  const s = c.snapshot();
  const text = JSON.stringify(s);
  assert.ok(!text.includes('peer-a'));
  for (const v of Object.values(s)) {
    assert.ok(typeof v === 'number' || typeof v === 'boolean');
  }
  assert.deepEqual([s.peers, s.pendingPeers, s.pendingCells], [1, 1, 4]);
});

test('randomized run: acked + pending == delivered, pending bounded', () => {
  let seed = 0x2f6e2b1;
  const rand = () => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed / 2147483648;
  };
  const ackEvery = 8;
  const c = new EpochAckCoalescer({
    enabled: true, ackEveryCells: ackEvery, maxDelayMs: 50,
  });
  c.register('peer-a');
  let seq = -1;
  let now = 0;
  let ackedThrough = -1;
  for (let i = 0; i < 10000; i += 1) {
    now += Math.floor(rand() * 30);
    const roll = rand();
    let r;
    if (roll < 0.7) {
      seq += 1 + Math.floor(rand() * 3);
      const flags = rand() < 0.1 ? { outOfOrder: true } : undefined;
      r = c.noteDelivered('peer-a', seq, now, flags);
    } else if (roll < 0.9) {
      r = c.poll('peer-a', now);
    } else {
      r = c.flush('peer-a');
    }
    if (r.ack) {
      assert.ok(r.cumulativeSeq >= ackedThrough, 'ack never regresses');
      assert.ok(r.cumulativeSeq <= seq, 'ack never beyond delivered');
      ackedThrough = r.cumulativeSeq;
      assert.equal(r.pendingCells, 0);
    } else {
      assert.ok(r.pendingCells < ackEvery + 3, 'pending stays bounded');
      if (r.pendingCells > 0) {
        assert.ok(r.deadlineMs !== null,
          'pending always has an armed deadline');
      }
    }
    const s = c.snapshot();
    assert.equal((ackedThrough + 1) + s.pendingCells, seq + 1,
      'every delivered cell is acked or pending, none lost/doubled');
  }
  const r = c.flush('peer-a');
  if (r.ack) ackedThrough = r.cumulativeSeq;
  assert.equal(ackedThrough, seq);
  assert.equal(c.snapshot().pendingCells, 0);
});
