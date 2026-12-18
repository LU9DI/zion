
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochSequenceAllocator } from '../src/epoch-sequence-allocator.js';

test('disabled by default: allocates and records nothing', () => {
  const a = new EpochSequenceAllocator();
  assert.deepEqual(a.allocate('peer-a', 1),
    { allocated: false, seq: null, epoch: 1, reason: 'disabled' });
  assert.equal(a.peek('peer-a'), null);
  assert.equal(a.snapshot().peers, 0);
  assert.equal(a.snapshot().allocated, 0);
});

test('allocates strictly increasing seqs from startSeq', () => {
  const a = new EpochSequenceAllocator({ enabled: true });
  assert.equal(a.allocate('p', 7).seq, 0);
  assert.equal(a.allocate('p', 7).seq, 1);
  assert.equal(a.allocate('p', 7).seq, 2);
  assert.deepEqual(a.peek('p'), { epoch: 7, next: 3, remaining: 0xffffffff - 2 });
});

test('peers are independent', () => {
  const a = new EpochSequenceAllocator({ enabled: true });
  a.allocate('p1', 1); a.allocate('p1', 1);
  assert.equal(a.allocate('p2', 1).seq, 0);
  assert.equal(a.peek('p1').next, 2);
});

test('greater epoch rolls over and restarts seq', () => {
  const a = new EpochSequenceAllocator({ enabled: true, startSeq: 5 });
  assert.equal(a.allocate('p', 1).seq, 5);
  const r = a.allocate('p', 2);
  assert.deepEqual(r, { allocated: true, seq: 5, epoch: 2, reason: 'allocated' });
  assert.equal(a.snapshot().rollovers, 1);
});

test('epoch regression fails closed and mutates nothing', () => {
  const a = new EpochSequenceAllocator({ enabled: true });
  a.allocate('p', 3);
  const r = a.allocate('p', 2);
  assert.deepEqual(r,
    { allocated: false, seq: null, epoch: 3, reason: 'epoch-regression' });
  assert.equal(a.peek('p').next, 1); // untouched
  assert.equal(a.allocate('p', 3).seq, 1); // current epoch still works
});

test('exhaustion fails closed instead of wrapping', () => {
  const a = new EpochSequenceAllocator({ enabled: true, maxSeq: 2 });
  assert.deepEqual([0, 1, 2].map(() => a.allocate('p', 1).seq), [0, 1, 2]);
  const r = a.allocate('p', 1);
  assert.equal(r.allocated, false);
  assert.equal(r.reason, 'epoch-exhausted');
  assert.equal(a.allocate('p', 1).reason, 'epoch-exhausted'); // stays closed
  assert.equal(a.peek('p').remaining, 0);
});

test('rollover recovers from exhaustion', () => {
  const a = new EpochSequenceAllocator({ enabled: true, maxSeq: 0 });
  assert.equal(a.allocate('p', 1).seq, 0);
  assert.equal(a.allocate('p', 1).reason, 'epoch-exhausted');
  assert.equal(a.allocate('p', 2).seq, 0);
});

test('full table rejects unknown peers without evicting', () => {
  const a = new EpochSequenceAllocator({ enabled: true, maxPeers: 1 });
  a.allocate('p1', 1);
  const r = a.allocate('p2', 1);
  assert.equal(r.reason, 'table-full');
  assert.equal(r.allocated, false);
  assert.equal(a.allocate('p1', 1).seq, 1); // tracked peer unaffected
  assert.equal(a.peek('p2'), null);
});

test('unregister frees a slot', () => {
  const a = new EpochSequenceAllocator({ enabled: true, maxPeers: 1 });
  a.allocate('p1', 1);
  assert.equal(a.unregister('p1'), true);
  assert.equal(a.unregister('p1'), false);
  assert.equal(a.allocate('p2', 1).seq, 0);
});

test('peek never creates a peer', () => {
  const a = new EpochSequenceAllocator({ enabled: true });
  assert.equal(a.peek('ghost'), null);
  assert.equal(a.snapshot().peers, 0);
});

test('invalid input throws and mutates nothing', () => {
  const a = new EpochSequenceAllocator({ enabled: true });
  a.allocate('p', 1);
  for (const [peer, epoch] of [['', 1], ['x'.repeat(129), 1], [42, 1],
      ['p', -1], ['p', 1.5], ['p', NaN], ['p', '1']]) {
    assert.throws(() => a.allocate(peer, epoch));
  }
  assert.equal(a.peek('p').next, 1);
  assert.equal(a.snapshot().allocated, 1);
});

test('invalid options throw', () => {
  assert.throws(() => new EpochSequenceAllocator({ enabled: 'yes' }));
  assert.throws(() => new EpochSequenceAllocator({ maxPeers: 0 }));
  assert.throws(() => new EpochSequenceAllocator({ maxSeq: -1 }));
  assert.throws(() => new EpochSequenceAllocator({ maxSeq: 2, startSeq: 3 }));
  assert.throws(() => new EpochSequenceAllocator({ startSeq: -1 }));
});

test('snapshot is counts-only, no peer IDs', () => {
  const a = new EpochSequenceAllocator({ enabled: true, maxSeq: 0 });
  a.allocate('secret-peer', 1);
  a.allocate('secret-peer', 1);
  a.allocate('secret-peer', 0);
  const snap = a.snapshot();
  assert.ok(!JSON.stringify(snap).includes('secret-peer'));
  assert.deepEqual(snap, {
    enabled: true, peers: 1, allocated: 1, rollovers: 0,
    exhaustedRejections: 1, regressionRejections: 1,
    tableFullRejections: 0,
  });
});

test('no seq is ever reissued within an epoch over many allocations', () => {
  const a = new EpochSequenceAllocator({ enabled: true });
  const seen = new Set();
  for (let i = 0; i < 10000; i += 1) {
    const { seq } = a.allocate('p', 9);
    assert.ok(!seen.has(seq));
    seen.add(seq);
  }
  assert.equal(seen.size, 10000);
});
