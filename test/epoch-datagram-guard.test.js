
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochDatagramGuard } from '../src/epoch-datagram-guard.js';

const on = (extra = {}) => new EpochDatagramGuard({ enabled: true, ...extra });

test('disabled by default: holds no state, reset throws', () => {
  const g = new EpochDatagramGuard();
  assert.deepEqual(g.setPeerLimit(1200), { status: 'disabled' });
  assert.deepEqual(g.enqueue(10, 0), { status: 'disabled' });
  assert.deepEqual(g.dequeue(0), { status: 'disabled' });
  assert.deepEqual(g.purgeExpired(0), { status: 'disabled' });
  assert.deepEqual(g.receive(10), { status: 'disabled' });
  assert.deepEqual(g.snapshot(), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
});

test('invalid options and inputs throw unmutated', () => {
  assert.throws(() => new EpochDatagramGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochDatagramGuard({ nope: 1 }), TypeError);
  assert.throws(() => on({ maxQueuedDatagrams: 0 }), RangeError);
  assert.throws(() => on({ localMaxDatagramBytes: -1 }), TypeError);
  const g = on({ localMaxDatagramBytes: 100 });
  g.setPeerLimit(100);
  g.enqueue(10, 1000);
  const before = g.snapshot();
  assert.throws(() => g.enqueue(-1, 1000), TypeError);
  assert.throws(() => g.enqueue(1.5, 1000), TypeError);
  assert.throws(() => g.enqueue(1, 999), RangeError); // clock regression
  assert.throws(() => g.receive(-1), TypeError);
  assert.throws(() => g.setPeerLimit(2 ** 27), RangeError);
  assert.deepEqual(g.snapshot(), before);
});

test('peer limit: unknown and unsupported deny, set-once semantics', () => {
  const g = on();
  assert.deepEqual(g.enqueue(10, 0), {
    status: 'denied', reason: 'peer-limit-unknown', expired: 0,
  });
  assert.deepEqual(g.setPeerLimit(0), { status: 'set', peerMaxDatagramBytes: 0 });
  assert.equal(g.enqueue(0, 0).reason, 'unsupported-by-peer');
  assert.deepEqual(g.setPeerLimit(0), { status: 'already-set' });
  assert.deepEqual(g.setPeerLimit(1200), {
    status: 'denied', reason: 'peer-limit-already-set',
  });
  const s = g.snapshot();
  assert.equal(s.peerLimitKnown, true);
  assert.equal(s.peerMaxDatagramBytes, 0);
  assert.equal(s.deniedPeerLimitUnknown, 1);
  assert.equal(s.deniedUnsupportedByPeer, 1);
  assert.equal(s.deniedPeerLimitChange, 1);
  assert.equal(s.queuedDatagrams, 0);
});

test('enqueue bounds: peer max, queue count and bytes, zero-length ok', () => {
  const g = on({ maxQueuedDatagrams: 2, maxQueuedBytes: 100 });
  g.setPeerLimit(60);
  assert.equal(g.enqueue(61, 0).reason, 'exceeds-peer-max');
  assert.equal(g.enqueue(60, 0).status, 'queued');
  assert.equal(g.enqueue(41, 0).reason, 'queue-byte-limit');
  assert.equal(g.enqueue(40, 0).status, 'queued');
  assert.equal(g.enqueue(0, 0).reason, 'queue-count-limit');
  assert.deepEqual(g.dequeue(0), {
    status: 'dequeued', bytes: 60,
    queuedDatagrams: 1, queuedBytes: 40, expired: 0,
  });
  assert.equal(g.enqueue(0, 0).status, 'queued'); // zero-length legal
  assert.equal(g.dequeue(0).bytes, 40);
  assert.equal(g.dequeue(0).bytes, 0);
  assert.deepEqual(g.dequeue(0), { status: 'empty', expired: 0 });
  const s = g.snapshot();
  assert.equal(s.enqueued, 3);
  assert.equal(s.dequeuedBytes, 100);
  assert.equal(s.deniedExceedsPeerMax, 1);
  assert.equal(s.deniedQueueByteLimit, 1);
  assert.equal(s.deniedQueueCountLimit, 1);
});

test('expiry: strictly older than maxQueueAgeMs, head purge frees queue', () => {
  const g = on({ maxQueuedDatagrams: 1, maxQueueAgeMs: 100 });
  g.setPeerLimit(1000);
  g.enqueue(10, 0);
  assert.equal(g.enqueue(10, 100).reason, 'queue-count-limit'); // age == cap: kept
  const r = g.enqueue(20, 101); // head expired first, fresh admitted
  assert.deepEqual([r.status, r.expired, r.queuedBytes], ['queued', 1, 20]);
  assert.deepEqual(g.purgeExpired(201), {
    status: 'purged', expired: 0, queuedDatagrams: 1, queuedBytes: 20,
  });
  assert.deepEqual(g.dequeue(202), { status: 'empty', expired: 1 });
  const s = g.snapshot();
  assert.equal(s.expired, 2);
  assert.equal(s.expiredBytes, 30);
  assert.equal(s.dequeued, 0);
});

test('receive: advertised cap accepted, violations latch failed', () => {
  const g = on({ localMaxDatagramBytes: 100 });
  assert.deepEqual(g.receive(100), { status: 'accepted', received: 1 });
  assert.deepEqual(g.receive(0), { status: 'accepted', received: 2 });
  assert.deepEqual(g.receive(101), {
    status: 'failed', reason: 'exceeds-advertised-max',
  });
  // Later good traffic never clears the latch; only reset does.
  assert.deepEqual(g.receive(1), { status: 'failed' });
  assert.deepEqual(g.enqueue(1, 0), { status: 'failed' });
  assert.deepEqual(g.dequeue(0), { status: 'failed' });
  const s = g.snapshot();
  assert.equal(s.status, 'failed');
  assert.equal(s.receivedBytes, 100);
  assert.equal(s.violations, 1);
  assert.equal(s.rejectedAfterFailure, 3);
  assert.deepEqual(g.reset(), { status: 'reset' });
  assert.equal(g.snapshot().status, 'active');
  assert.equal(g.snapshot().peerLimitKnown, false);
});

test('receive with nothing advertised latches, even zero-length', () => {
  const g = on(); // localMaxDatagramBytes defaults to 0 = unsupported
  assert.deepEqual(g.receive(0), {
    status: 'failed', reason: 'datagram-not-advertised',
  });
  assert.equal(g.snapshot().violations, 1);
});

test('snapshot is counts only', () => {
  const g = on({ localMaxDatagramBytes: 500 });
  g.setPeerLimit(500);
  g.enqueue(10, 5);
  const s = g.snapshot();
  for (const [k, v] of Object.entries(s)) {
    assert.ok(
      typeof v === 'number' || typeof v === 'boolean' || k === 'status',
      `${k} must be a count/flag`,
    );
  }
});

// Deterministic randomized model: independent FIFO-array model of
// the documented semantics, compared exactly at every step.
test('randomized model matches guard exactly', () => {
  let seed = 0x5eed52;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
  const pick = (n) => Math.floor(rnd() * n);

  for (let trial = 0; trial < 200; trial++) {
    const localMax = [0, 50, 120][pick(3)];
    const opts = {
      enabled: true,
      localMaxDatagramBytes: localMax,
      maxQueuedDatagrams: 1 + pick(4),
      maxQueuedBytes: 40 + pick(160),
      maxQueueAgeMs: pick(200),
    };
    const g = new EpochDatagramGuard(opts);
    // Model state.
    const m = {
      failed: false, peer: null, queue: [], queuedBytes: 0, now: 0,
      enqueued: 0, enqueuedBytes: 0, dequeued: 0, dequeuedBytes: 0,
      expired: 0, expiredBytes: 0, received: 0, receivedBytes: 0,
      violations: 0, rejected: 0,
      denied: {
        'peer-limit-unknown': 0, 'unsupported-by-peer': 0,
        'exceeds-peer-max': 0, 'queue-count-limit': 0,
        'queue-byte-limit': 0, 'peer-limit-already-set': 0,
      },
    };
    const mPurge = () => {
      let dropped = 0;
      while (m.queue.length && m.now - m.queue[0].at > opts.maxQueueAgeMs) {
        const e = m.queue.shift();
        m.queuedBytes -= e.bytes;
        m.expired += 1; m.expiredBytes += e.bytes; dropped += 1;
      }
      return dropped;
    };

    for (let step = 0; step < 200; step++) {
      m.now += pick(60);
      const op = pick(6);
      if (op === 0) { // setPeerLimit
        const v = [0, 30, 80, 200][pick(4)];
        const r = g.setPeerLimit(v);
        if (m.failed) { m.rejected += 1; assert.equal(r.status, 'failed'); }
        else if (m.peer !== null && v !== m.peer) {
          m.denied['peer-limit-already-set'] += 1;
          assert.deepEqual(r, { status: 'denied', reason: 'peer-limit-already-set' });
        } else if (m.peer !== null) assert.equal(r.status, 'already-set');
        else { m.peer = v; assert.equal(r.status, 'set'); }
      } else if (op === 1 || op === 2) { // enqueue
        const bytes = pick(220);
        const r = g.enqueue(bytes, m.now);
        if (m.failed) { m.rejected += 1; assert.equal(r.status, 'failed'); }
        else {
          const expired = mPurge();
          let reason = null;
          if (m.peer === null) reason = 'peer-limit-unknown';
          else if (m.peer === 0) reason = 'unsupported-by-peer';
          else if (bytes > m.peer) reason = 'exceeds-peer-max';
          else if (m.queue.length + 1 > opts.maxQueuedDatagrams) reason = 'queue-count-limit';
          else if (m.queuedBytes + bytes > opts.maxQueuedBytes) reason = 'queue-byte-limit';
          if (reason) {
            m.denied[reason] += 1;
            assert.deepEqual(r, { status: 'denied', reason, expired });
          } else {
            m.queue.push({ bytes, at: m.now });
            m.queuedBytes += bytes;
            m.enqueued += 1; m.enqueuedBytes += bytes;
            assert.deepEqual(r, {
              status: 'queued', queuedDatagrams: m.queue.length,
              queuedBytes: m.queuedBytes, expired,
            });
          }
        }
      } else if (op === 3) { // dequeue
        const r = g.dequeue(m.now);
        if (m.failed) { m.rejected += 1; assert.equal(r.status, 'failed'); }
        else {
          const expired = mPurge();
          if (!m.queue.length) assert.deepEqual(r, { status: 'empty', expired });
          else {
            const e = m.queue.shift();
            m.queuedBytes -= e.bytes;
            m.dequeued += 1; m.dequeuedBytes += e.bytes;
            assert.deepEqual(r, {
              status: 'dequeued', bytes: e.bytes,
              queuedDatagrams: m.queue.length,
              queuedBytes: m.queuedBytes, expired,
            });
          }
        }
      } else if (op === 4) { // receive
        const bytes = pick(220);
        const r = g.receive(bytes);
        if (m.failed) { m.rejected += 1; assert.equal(r.status, 'failed'); }
        else if (localMax === 0) {
          m.failed = true; m.violations += 1;
          assert.deepEqual(r, { status: 'failed', reason: 'datagram-not-advertised' });
        } else if (bytes > localMax) {
          m.failed = true; m.violations += 1;
          assert.deepEqual(r, { status: 'failed', reason: 'exceeds-advertised-max' });
        } else {
          m.received += 1; m.receivedBytes += bytes;
          assert.deepEqual(r, { status: 'accepted', received: m.received });
        }
      } else { // purgeExpired, occasionally reset instead
        if (pick(4) === 0) {
          assert.deepEqual(g.reset(), { status: 'reset' });
          m.failed = false; m.peer = null; m.queue = []; m.queuedBytes = 0;
          m.enqueued = 0; m.enqueuedBytes = 0; m.dequeued = 0;
          m.dequeuedBytes = 0; m.expired = 0; m.expiredBytes = 0;
          m.received = 0; m.receivedBytes = 0; m.violations = 0;
          m.rejected = 0;
          for (const k of Object.keys(m.denied)) m.denied[k] = 0;
          // Note: reset also clears the monotonic clock; m.now
          // only grows, so later calls stay valid either way.
        } else {
          const r = g.purgeExpired(m.now);
          if (m.failed) { m.rejected += 1; assert.equal(r.status, 'failed'); }
          else {
            const expired = mPurge();
            assert.deepEqual(r, {
              status: 'purged', expired,
              queuedDatagrams: m.queue.length, queuedBytes: m.queuedBytes,
            });
          }
        }
      }

      const s = g.snapshot();
      assert.equal(s.status, m.failed ? 'failed' : 'active');
      assert.equal(s.queuedDatagrams, m.queue.length);
      assert.equal(s.queuedBytes, m.queuedBytes);
      assert.ok(s.queuedDatagrams <= opts.maxQueuedDatagrams);
      assert.ok(s.queuedBytes <= opts.maxQueuedBytes);
      assert.equal(s.enqueued, m.enqueued);
      assert.equal(s.enqueuedBytes, m.enqueuedBytes);
      assert.equal(s.dequeued, m.dequeued);
      assert.equal(s.dequeuedBytes, m.dequeuedBytes);
      assert.equal(s.expired, m.expired);
      assert.equal(s.expiredBytes, m.expiredBytes);
      assert.equal(s.received, m.received);
      assert.equal(s.receivedBytes, m.receivedBytes);
      assert.equal(s.violations, m.violations);
      assert.equal(s.rejectedAfterFailure, m.rejected);
      assert.equal(s.deniedPeerLimitUnknown, m.denied['peer-limit-unknown']);
      assert.equal(s.deniedUnsupportedByPeer, m.denied['unsupported-by-peer']);
      assert.equal(s.deniedExceedsPeerMax, m.denied['exceeds-peer-max']);
      assert.equal(s.deniedQueueCountLimit, m.denied['queue-count-limit']);
      assert.equal(s.deniedQueueByteLimit, m.denied['queue-byte-limit']);
      assert.equal(s.deniedPeerLimitChange, m.denied['peer-limit-already-set']);
      assert.equal(s.peerLimitKnown, m.peer !== null);
      assert.equal(s.peerMaxDatagramBytes, m.peer === null ? 0 : m.peer);
    }
  }
});
