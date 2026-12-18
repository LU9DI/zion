import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochPriorityLanes } from '../src/epoch-priority-lanes.js';

const on = (o = {}) => new EpochPriorityLanes({ enabled: true, ...o });

test('disabled by default: queues and dequeues nothing', () => {
  const q = new EpochPriorityLanes();
  assert.deepEqual(q.enqueue('control', 'c1', 0),
    { accepted: false, reason: 'disabled' });
  assert.equal(q.dequeue(0), null);
  assert.equal(q.peek(0), null);
  assert.equal(q.purge('low'), 0);
  assert.equal(q.snapshot().queued, 0);
});

test('strict priority order, FIFO within a lane', () => {
  const q = on({ agingMs: 0 });
  q.enqueue('low', 'l1', 0);
  q.enqueue('normal', 'n1', 0);
  q.enqueue('control', 'c1', 0);
  q.enqueue('high', 'h1', 0);
  q.enqueue('normal', 'n2', 0);
  q.enqueue('control', 'c2', 0);
  const order = [];
  let item;
  while ((item = q.dequeue(0)) !== null) order.push(item.ref);
  assert.deepEqual(order, ['c1', 'c2', 'h1', 'n1', 'n2', 'l1']);
});

test('aging promotes one lane per agingMs, never into control', () => {
  const q = on({ agingMs: 1000 });
  q.enqueue('low', 'l1', 0);
  q.enqueue('normal', 'n1', 2500);
  // At 2500 low waited 2.5 intervals -> effective high, beats fresh normal.
  const first = q.dequeue(2500);
  assert.equal(first.ref, 'l1');
  assert.equal(first.effectiveLane, 'high');
  assert.equal(first.promoted, true);
  assert.equal(first.waitedMs, 2500);

  const q2 = on({ agingMs: 1000 });
  q2.enqueue('low', 'l1', 0);
  q2.enqueue('control', 'c1', 100000);
  // Even after 100 intervals, aged low never delays a control cell.
  assert.equal(q2.dequeue(100000).ref, 'c1');
  const aged = q2.dequeue(100000);
  assert.equal(aged.ref, 'l1');
  assert.equal(aged.effectiveLane, 'high');
});

test('aged item beats fresh same-effective-lane item by sequence', () => {
  const q = on({ agingMs: 1000 });
  q.enqueue('normal', 'n1', 0);
  q.enqueue('high', 'h1', 1500);
  // n1 aged to high at t=1500 and has the earlier sequence.
  assert.equal(q.dequeue(1500).ref, 'n1');
  assert.equal(q.dequeue(1500).ref, 'h1');
});

test('lane-full and queue-full reject without evicting', () => {
  const q = on({ maxPerLane: 2, maxTotal: 3 });
  assert.equal(q.enqueue('control', 'c1', 0).accepted, true);
  assert.equal(q.enqueue('control', 'c2', 0).accepted, true);
  assert.deepEqual(q.enqueue('control', 'c3', 0),
    { accepted: false, reason: 'lane-full' });
  assert.equal(q.enqueue('low', 'l1', 0).accepted, true);
  assert.deepEqual(q.enqueue('low', 'l2', 0),
    { accepted: false, reason: 'queue-full' });
  // Nothing was evicted: both control cells still dequeue first.
  assert.equal(q.dequeue(0).ref, 'c1');
  assert.equal(q.dequeue(0).ref, 'c2');
  assert.equal(q.dequeue(0).ref, 'l1');
  assert.equal(q.snapshot().rejected, 2);
});

test('duplicate ref rejected while queued, freed after dequeue/purge', () => {
  const q = on();
  q.enqueue('normal', 'a', 0);
  assert.deepEqual(q.enqueue('high', 'a', 0),
    { accepted: false, reason: 'duplicate-ref' });
  q.dequeue(0);
  assert.equal(q.enqueue('high', 'a', 0).accepted, true);
  assert.equal(q.purge('high'), 1);
  assert.equal(q.enqueue('low', 'a', 0).accepted, true);
});

test('peek reports candidate without mutating', () => {
  const q = on({ agingMs: 1000 });
  q.enqueue('low', 'l1', 0);
  assert.deepEqual(q.peek(500),
    { ref: 'l1', lane: 'low', effectiveLane: 'low', waitedMs: 500 });
  assert.equal(q.size(), 1);
  assert.equal(q.peek(500).ref, 'l1');
  assert.equal(q.dequeue(500).ref, 'l1');
  assert.equal(q.peek(500), null);
});

test('purge drops only the named lane and counts removals', () => {
  const q = on();
  q.enqueue('low', 'l1', 0);
  q.enqueue('low', 'l2', 0);
  q.enqueue('control', 'c1', 0);
  assert.equal(q.purge('low'), 2);
  assert.equal(q.purge('low'), 0);
  assert.equal(q.dequeue(0).ref, 'c1');
  assert.equal(q.snapshot().purged, 2);
});

test('clock regression throws and mutates nothing', () => {
  const q = on();
  q.enqueue('normal', 'n1', 100);
  assert.throws(() => q.enqueue('normal', 'n2', 99), RangeError);
  assert.throws(() => q.dequeue(50), RangeError);
  assert.throws(() => q.peek(0), RangeError);
  assert.equal(q.size(), 1);
  assert.equal(q.dequeue(100).ref, 'n1');
});

test('invalid options and inputs throw', () => {
  assert.throws(() => new EpochPriorityLanes(null), TypeError);
  assert.throws(() => on({ maxPerLane: 0 }), RangeError);
  assert.throws(() => on({ maxTotal: 1.5 }), RangeError);
  assert.throws(() => on({ agingMs: -1 }), RangeError);
  const q = on();
  assert.throws(() => q.enqueue('urgent', 'x', 0), TypeError);
  assert.throws(() => q.enqueue('low', '', 0), TypeError);
  assert.throws(() => q.enqueue('low', 'x'.repeat(129), 0), TypeError);
  assert.throws(() => q.enqueue('low', 'x', -1), RangeError);
  assert.throws(() => q.purge('urgent'), TypeError);
  assert.equal(q.size(), 0);
});

test('snapshot is counts only, no refs', () => {
  const q = on();
  q.enqueue('control', 'secret-ref-1', 0);
  q.enqueue('low', 'secret-ref-2', 0);
  const snap = q.snapshot();
  assert.deepEqual(snap.depths, { control: 1, high: 0, normal: 0, low: 1 });
  assert.equal(snap.queued, 2);
  assert.equal(snap.enqueued, 2);
  assert.ok(!JSON.stringify(snap).includes('secret-ref'));
});

test('randomized run: caps hold, control never overtaken by aged bulk', () => {
  let seed = 123456789;
  const rand = () => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed / 2147483648;
  };
  const lanes = ['control', 'high', 'normal', 'low'];
  const q = on({ maxPerLane: 8, maxTotal: 20, agingMs: 100 });
  let now = 0;
  let counter = 0;
  for (let i = 0; i < 10000; i++) {
    now += Math.floor(rand() * 50);
    if (rand() < 0.55) {
      q.enqueue(lanes[Math.floor(rand() * 4)], `r${counter++}`, now);
    } else {
      const peeked = q.peek(now);
      const out = q.dequeue(now);
      assert.deepEqual(
        out === null ? null : out.ref,
        peeked === null ? null : peeked.ref);
      if (out !== null && out.lane !== 'control') {
        assert.notEqual(out.effectiveLane, 'control');
      }
    }
    const snap = q.snapshot();
    assert.ok(snap.queued <= 20);
    for (const lane of lanes) assert.ok(snap.depths[lane] <= 8);
    assert.equal(
      snap.depths.control + snap.depths.high +
      snap.depths.normal + snap.depths.low, snap.queued);
  }
  const snap = q.snapshot();
  assert.equal(snap.enqueued, snap.dequeued + snap.queued + snap.purged);
});
