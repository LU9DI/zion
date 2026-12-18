
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochCryptoBufferGuard } from '../src/epoch-crypto-buffer-guard.js';

const on = (extra = {}) => new EpochCryptoBufferGuard({ enabled: true, ...extra });

test('disabled by default: holds no state, reset throws', () => {
  const g = new EpochCryptoBufferGuard();
  assert.deepEqual(g.offer('initial', 0, 100), { status: 'disabled' });
  assert.deepEqual(g.consume('initial', 1), { status: 'disabled' });
  assert.deepEqual(g.closeLevel('initial'), { status: 'disabled' });
  assert.deepEqual(g.snapshot(), { status: 'disabled' });
  assert.throws(() => g.reset(), /disabled/);
});

test('invalid options and inputs throw unmutated', () => {
  assert.throws(() => new EpochCryptoBufferGuard({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochCryptoBufferGuard({ nope: 1 }), TypeError);
  assert.throws(() => on({ maxBufferedBytesPerLevel: 999999 }), RangeError);
  assert.throws(
    () => on({ maxBufferedBytesPerLevel: 100, maxBufferedBytesTotal: 50 }),
    RangeError,
  );
  const g = on();
  g.offer('initial', 0, 10);
  const before = g.snapshot();
  assert.throws(() => g.offer('bogus', 0, 1), TypeError);
  assert.throws(() => g.offer('initial', -1, 1), TypeError);
  assert.throws(() => g.offer('initial', 0, 1.5), TypeError);
  assert.throws(() => g.consume('initial', -1), TypeError);
  assert.deepEqual(g.snapshot(), before);
});

test('out-of-order fragments merge, duplicates counted, consume frees', () => {
  const g = on();
  assert.deepEqual(g.offer('handshake', 100, 50), {
    status: 'accepted', newBytes: 50, duplicateBytes: 0,
    bufferedBytes: 50, contiguousBytes: 0,
  });
  // Overlaps buffered [100,150) by 25, adds [75,100) and [150,175).
  const r = g.offer('handshake', 75, 100);
  assert.equal(r.newBytes, 50);
  assert.equal(r.duplicateBytes, 50);
  assert.equal(g.snapshot().levels.handshake.fragments, 1);
  assert.equal(g.offer('handshake', 0, 75).contiguousBytes, 175);
  assert.deepEqual(g.consume('handshake', 175), {
    status: 'consumed', deliveredThrough: 175,
    bufferedBytes: 0, contiguousBytes: 0,
  });
  // Retransmission of consumed bytes: all duplicate, no state.
  const dup = g.offer('handshake', 10, 40);
  assert.deepEqual([dup.newBytes, dup.duplicateBytes, dup.bufferedBytes], [0, 40, 0]);
  const s = g.snapshot();
  assert.equal(s.totalNewBytes, 175);
  assert.equal(s.totalConsumedBytes, 175);
  assert.equal(s.totalDuplicateBytes, 90);
});

test('empty offer is an accepted no-op; consume beyond contiguous denied', () => {
  const g = on();
  assert.equal(g.offer('initial', 500, 0).status, 'accepted');
  assert.equal(g.snapshot().emptyOffers, 1);
  assert.equal(g.snapshot().totalBufferedBytes, 0);
  g.offer('initial', 10, 10);
  // Zero consume must not fabricate contiguity over the gap.
  assert.equal(g.consume('initial', 0).contiguousBytes, 0);
  assert.equal(g.snapshot().levels.initial.bufferedBytes, 10);
  const before = g.snapshot();
  assert.deepEqual(g.consume('initial', 1), {
    status: 'denied', reason: 'exceeds-contiguous',
  });
  const after = g.snapshot();
  assert.equal(after.deniedConsume, before.deniedConsume + 1);
  assert.equal(after.levels.initial.bufferedBytes, 10);
});

test('buffer, total, fragment and gap limits deny unmutated', () => {
  const g = on({
    maxStreamBytesPerLevel: 10000,
    maxBufferedBytesPerLevel: 100,
    maxBufferedBytesTotal: 150,
    maxFragmentsPerLevel: 2,
    maxGapBytes: 50,
  });
  assert.deepEqual(g.offer('initial', 1000, 10), {
    status: 'denied', reason: 'gap-limit',
  });
  assert.equal(g.offer('initial', 0, 60).status, 'accepted');
  assert.deepEqual(g.offer('initial', 60, 41), {
    status: 'denied', reason: 'buffer-limit',
  });
  assert.equal(g.offer('handshake', 0, 60).status, 'accepted');
  assert.deepEqual(g.offer('application', 0, 31), {
    status: 'denied', reason: 'total-buffer-limit',
  });
  // Two disjoint fragments fit; a third disjoint one does not,
  // but one bridging them (fusing to one interval) does.
  const h = on({
    maxStreamBytesPerLevel: 10000, maxBufferedBytesPerLevel: 1000,
    maxBufferedBytesTotal: 1000, maxFragmentsPerLevel: 2, maxGapBytes: 10000,
  });
  h.offer('initial', 0, 10);
  h.offer('initial', 100, 10);
  assert.deepEqual(h.offer('initial', 200, 10), {
    status: 'denied', reason: 'fragment-limit',
  });
  assert.equal(h.snapshot().levels.initial.bufferedBytes, 20);
  assert.equal(h.offer('initial', 10, 90).status, 'accepted');
  assert.equal(h.snapshot().levels.initial.fragments, 1);
  const s = g.snapshot();
  assert.deepEqual(
    [s.deniedGapLimit, s.deniedBufferLimit, s.deniedTotalBufferLimit],
    [1, 1, 1],
  );
});

test('exceeds-max-stream and closed-level data latch failed until reset', () => {
  const g = on({ maxStreamBytesPerLevel: 1000, maxBufferedBytesPerLevel: 1000, maxBufferedBytesTotal: 1000 });
  g.offer('initial', 0, 100);
  assert.deepEqual(g.offer('initial', 990, 11), {
    status: 'failed', reason: 'exceeds-max-stream',
  });
  assert.deepEqual(g.offer('initial', 100, 10), { status: 'failed' });
  assert.deepEqual(g.consume('initial', 10), { status: 'failed' });
  const s = g.snapshot();
  assert.equal(s.status, 'failed');
  assert.equal(s.violations, 1);
  assert.equal(s.rejectedAfterFailure, 2);
  assert.equal(s.levels.initial.bufferedBytes, 100);
  g.reset();
  assert.equal(g.snapshot().status, 'active');
  assert.equal(g.snapshot().totalBufferedBytes, 0);

  const h = on();
  h.offer('initial', 0, 50);
  assert.deepEqual(h.closeLevel('initial'), { status: 'closed' });
  assert.deepEqual(h.closeLevel('initial'), { status: 'already-closed' });
  assert.equal(h.snapshot().discardedBytes, 50);
  assert.deepEqual(h.consume('initial', 1), {
    status: 'denied', reason: 'level-closed',
  });
  assert.deepEqual(h.offer('initial', 50, 1), {
    status: 'failed', reason: 'level-closed',
  });
});

test('levels are independent; snapshot carries counts only', () => {
  const g = on();
  g.offer('initial', 0, 10);
  g.offer('application', 0, 20);
  g.closeLevel('initial');
  assert.equal(g.offer('application', 20, 5).status, 'accepted');
  const s = g.snapshot();
  assert.deepEqual(Object.keys(s.levels), ['initial', 'handshake', 'application']);
  assert.equal(s.levels.application.bufferedBytes, 25);
  assert.equal(s.totalBufferedBytes, 25);
  assert.ok(!JSON.stringify(s).match(/peer|id|time/i));
});

// Deterministic randomized model: independent byte-set model.
test('randomized model vs byte-set reference (seeded)', () => {
  let seed = 0x5eed51;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
  const OPTS = {
    maxStreamBytesPerLevel: 512,
    maxBufferedBytesPerLevel: 96,
    maxBufferedBytesTotal: 128,
    maxFragmentsPerLevel: 4,
    maxGapBytes: 64,
  };
  const LEVELS = ['initial', 'handshake', 'application'];

  for (let trial = 0; trial < 200; trial += 1) {
    const g = on(OPTS);
    const model = {
      failed: false, violations: 0, rejected: 0,
      newB: 0, dupB: 0, consumedB: 0, discarded: 0,
      levels: Object.fromEntries(LEVELS.map((l) => [l, {
        delivered: 0, set: new Set(), closed: false,
      }])),
    };
    const contiguous = (e) => {
      let n = 0;
      while (e.set.has(e.delivered + n)) n += 1;
      return n;
    };
    const runs = (set) => {
      let n = 0;
      for (const x of set) if (!set.has(x - 1)) n += 1;
      return n;
    };
    const totalBuffered = () =>
      LEVELS.reduce((a, l) => a + model.levels[l].set.size, 0);

    for (let step = 0; step < 200; step += 1) {
      const level = LEVELS[Math.floor(rnd() * 3)];
      const e = model.levels[level];
      const roll = rnd();
      if (roll < 0.62) {
        const offset = Math.floor(rnd() * 560);
        const length = Math.floor(rnd() * 80);
        const r = g.offer(level, offset, length);
        if (model.failed) {
          assert.equal(r.status, 'failed');
          model.rejected += 1;
        } else if (length === 0) {
          if (e.closed) {
            assert.deepEqual(r, { status: 'failed', reason: 'level-closed' });
            model.failed = true; model.violations += 1;
          } else assert.equal(r.status, 'accepted');
        } else if (offset + length > OPTS.maxStreamBytesPerLevel) {
          assert.deepEqual(r, { status: 'failed', reason: 'exceeds-max-stream' });
          model.failed = true; model.violations += 1;
        } else if (e.closed) {
          assert.deepEqual(r, { status: 'failed', reason: 'level-closed' });
          model.failed = true; model.violations += 1;
        } else {
          const start = Math.max(offset, e.delivered);
          const fresh = [];
          for (let x = start; x < offset + length; x += 1) {
            if (!e.set.has(x)) fresh.push(x);
          }
          const frontier = e.delivered + contiguous(e);
          let reason = null;
          if (fresh.length > 0 && start > frontier &&
              start - frontier > OPTS.maxGapBytes) reason = 'gap-limit';
          else if (e.set.size + fresh.length > OPTS.maxBufferedBytesPerLevel) {
            reason = 'buffer-limit';
          } else if (totalBuffered() + fresh.length > OPTS.maxBufferedBytesTotal) {
            reason = 'total-buffer-limit';
          } else if (runs(new Set([...e.set, ...fresh])) >
                     OPTS.maxFragmentsPerLevel) reason = 'fragment-limit';
          if (reason) {
            assert.deepEqual(r, { status: 'denied', reason });
          } else {
            assert.equal(r.status, 'accepted');
            assert.equal(r.newBytes, fresh.length);
            assert.equal(r.duplicateBytes, length - fresh.length);
            for (const x of fresh) e.set.add(x);
            model.newB += fresh.length;
            model.dupB += length - fresh.length;
          }
        }
      } else if (roll < 0.85) {
        const bytes = Math.floor(rnd() * 100);
        const r = g.consume(level, bytes);
        if (model.failed) {
          assert.equal(r.status, 'failed');
          model.rejected += 1;
        } else if (e.closed) {
          assert.deepEqual(r, { status: 'denied', reason: 'level-closed' });
        } else if (bytes > contiguous(e)) {
          assert.deepEqual(r, { status: 'denied', reason: 'exceeds-contiguous' });
        } else {
          assert.equal(r.status, 'consumed');
          for (let x = e.delivered; x < e.delivered + bytes; x += 1) e.set.delete(x);
          e.delivered += bytes;
          model.consumedB += bytes;
        }
      } else if (roll < 0.95) {
        const r = g.closeLevel(level);
        if (model.failed) {
          assert.equal(r.status, 'failed');
          model.rejected += 1;
        } else if (e.closed) {
          assert.equal(r.status, 'already-closed');
        } else {
          assert.equal(r.status, 'closed');
          model.discarded += e.set.size;
          e.set.clear();
          e.closed = true;
        }
      } else {
        g.reset();
        model.failed = false; model.violations = 0; model.rejected = 0;
        model.newB = 0; model.dupB = 0; model.consumedB = 0; model.discarded = 0;
        for (const l of LEVELS) {
          model.levels[l] = { delivered: 0, set: new Set(), closed: false };
        }
      }
      const s = g.snapshot();
      assert.equal(s.status, model.failed ? 'failed' : 'active');
      assert.equal(s.violations, model.violations);
      assert.equal(s.rejectedAfterFailure, model.rejected);
      assert.equal(s.totalNewBytes, model.newB);
      assert.equal(s.totalDuplicateBytes, model.dupB);
      assert.equal(s.totalConsumedBytes, model.consumedB);
      assert.equal(s.discardedBytes, model.discarded);
      assert.equal(s.totalBufferedBytes, totalBuffered());
      assert.ok(s.totalBufferedBytes <= OPTS.maxBufferedBytesTotal);
      for (const l of LEVELS) {
        const m = model.levels[l];
        assert.equal(s.levels[l].deliveredThrough, m.delivered);
        assert.equal(s.levels[l].bufferedBytes, m.set.size);
        assert.equal(s.levels[l].fragments, runs(m.set));
        assert.equal(s.levels[l].contiguousBytes, contiguous(m));
        assert.equal(s.levels[l].closed, m.closed);
        assert.ok(s.levels[l].bufferedBytes <= OPTS.maxBufferedBytesPerLevel);
        assert.ok(s.levels[l].fragments <= OPTS.maxFragmentsPerLevel);
      }
    }
  }
});
