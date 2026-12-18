
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochRetransmitLedger } from '../src/epoch-retransmit-ledger.js';

function enabled(opts = {}) {
  const l = new EpochRetransmitLedger({ enabled: true, ...opts });
  l.register('peer-a');
  return l;
}

test('disabled by default: not a passthrough', () => {
  const l = new EpochRetransmitLedger();
  assert.equal(l.enabled, false);
  assert.deepEqual(l.track('p', 0, 0, 100), { accepted: false, reason: 'disabled' });
  assert.throws(() => l.register('p'), /disabled/);
  assert.throws(() => l.ack('p', 0), /disabled/);
  assert.throws(() => l.due('p', 0), /disabled/);
  assert.equal(l.unackedCount('p'), 0);
  assert.equal(l.snapshot().rejectedDisabled, 1);
});

test('track + cumulative and selective ack', () => {
  const l = enabled();
  for (let s = 0; s < 5; s++) assert.equal(l.track('peer-a', s, 0, 100).accepted, true);
  assert.deepEqual(l.ack('peer-a', 2, [4, 99]), { acked: 4, remaining: 1 });
  assert.equal(l.snapshot().spuriousSelectiveAcks, 1);
  assert.deepEqual(l.due('peer-a', 1000).retransmit.map((e) => e.seq), [3]);
});

test('duplicate track rejected without resetting attempts', () => {
  const l = enabled();
  l.track('peer-a', 7, 0, 100);
  l.markRetransmitted('peer-a', 7, 100, 100);
  assert.deepEqual(l.track('peer-a', 7, 150, 100), { accepted: false, reason: 'duplicate' });
  assert.equal(l.due('peer-a', 200).retransmit[0].attempts, 2);
});

test('unknown peer creates no state', () => {
  const l = enabled();
  assert.deepEqual(l.track('ghost', 0, 0, 100), { accepted: false, reason: 'unknown-peer' });
  assert.equal(l.snapshot().peers, 1);
  assert.throws(() => l.ack('ghost', 0), /not registered/);
});

test('full ledger rejects and evicts nothing', () => {
  const l = enabled({ maxUnackedPerPeer: 2 });
  l.track('peer-a', 0, 0, 100);
  l.track('peer-a', 1, 0, 100);
  assert.deepEqual(l.track('peer-a', 2, 0, 100), { accepted: false, reason: 'full' });
  assert.deepEqual(l.due('peer-a', 100).retransmit.map((e) => e.seq), [0, 1]);
});

test('cumulative ack beyond highest tracked throws, mutates nothing', () => {
  const l = enabled();
  l.track('peer-a', 3, 0, 100);
  assert.throws(() => l.ack('peer-a', 4), /beyond highest/);
  assert.equal(l.unackedCount('peer-a'), 1);
  assert.throws(() => l.ack('peer-a', null, [3, -1]), RangeError);
  assert.equal(l.unackedCount('peer-a'), 1); // atomic validation
});

test('due splits retransmit vs exhausted; exhausted never dropped', () => {
  const l = enabled({ maxAttempts: 2 });
  l.track('peer-a', 0, 0, 100);
  l.track('peer-a', 1, 0, 100);
  l.markRetransmitted('peer-a', 0, 100, 100);
  const d = l.due('peer-a', 200);
  assert.deepEqual(d.exhausted.map((e) => e.seq), [0]);
  assert.deepEqual(d.retransmit.map((e) => e.seq), [1]);
  assert.throws(() => l.markRetransmitted('peer-a', 0, 200, 100), /maxAttempts/);
  assert.equal(l.unackedCount('peer-a'), 2);
});

test('markRetransmitted on acked/untracked seq throws', () => {
  const l = enabled();
  l.track('peer-a', 0, 0, 100);
  l.ack('peer-a', 0);
  assert.throws(() => l.markRetransmitted('peer-a', 0, 100, 100), /not tracked/);
});

test('unregister refuses unacked; abandon discards counted', () => {
  const l = enabled();
  l.track('peer-a', 0, 0, 100);
  assert.throws(() => l.unregister('peer-a'), /unacked/);
  assert.deepEqual(l.abandon('peer-a'), { discarded: 1 });
  assert.equal(l.snapshot().abandonedCells, 1);
  l.register('peer-b');
  l.unregister('peer-b');
  assert.equal(l.snapshot().peers, 0);
});

test('peer table bounded, no eviction; per-peer isolation', () => {
  const l = enabled({ maxPeers: 2 });
  l.register('peer-b');
  assert.throws(() => l.register('peer-c'), /full/);
  l.track('peer-a', 0, 0, 100);
  l.track('peer-b', 0, 0, 100);
  l.ack('peer-a', 0);
  assert.equal(l.unackedCount('peer-a'), 0);
  assert.equal(l.unackedCount('peer-b'), 1);
});

test('clock regression throws and mutates nothing', () => {
  const l = enabled();
  l.track('peer-a', 0, 100, 100);
  assert.throws(() => l.track('peer-a', 1, 99, 100), /regressed/);
  assert.throws(() => l.due('peer-a', 50), /regressed/);
  assert.equal(l.unackedCount('peer-a'), 1);
});

test('invalid options and inputs throw', () => {
  assert.throws(() => new EpochRetransmitLedger({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochRetransmitLedger({ maxAttempts: 0 }), RangeError);
  const l = enabled();
  assert.throws(() => l.track('peer-a', -1, 0, 100), RangeError);
  assert.throws(() => l.track('peer-a', 0, 0, 0), RangeError);
  assert.throws(() => l.register(''), TypeError);
  assert.throws(() => l.track('peer-a', 0, Number.MAX_SAFE_INTEGER, 100), RangeError);
});

test('snapshot counts only, no IDs or seqs', () => {
  const l = enabled();
  l.track('peer-a', 42, 0, 100);
  const s = l.snapshot();
  assert.equal(s.unacked, 1);
  assert.equal(JSON.stringify(s).includes('peer-a'), false);
  assert.equal(JSON.stringify(s).includes('42'), false);
});

test('randomized run: acked never due, attempts bounded, cap held', () => {
  let seed = 123456789;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  const l = new EpochRetransmitLedger({
    enabled: true, maxUnackedPerPeer: 32, maxAttempts: 3,
  });
  l.register('peer-a');
  let now = 0;
  let nextSeq = 0;
  let highestTracked = -1;
  const ackedSeqs = new Set();
  for (let i = 0; i < 10000; i++) {
    now += Math.floor(rnd() * 50);
    const r = rnd();
    if (r < 0.5) {
      const seq = nextSeq++;
      if (l.track('peer-a', seq, now, 100).accepted) highestTracked = seq;
    } else if (r < 0.75 && highestTracked >= 0) {
      const through = Math.floor(rnd() * (highestTracked + 1));
      l.ack('peer-a', through);
      for (let s = 0; s <= through; s++) ackedSeqs.add(s);
    } else {
      const d = l.due('peer-a', now);
      for (const e of [...d.retransmit, ...d.exhausted]) {
        assert.equal(ackedSeqs.has(e.seq), false);
        assert.ok(e.attempts <= 3);
      }
      for (const e of d.retransmit) {
        if (rnd() < 0.8) l.markRetransmitted('peer-a', e.seq, now, 100);
      }
    }
    assert.ok(l.unackedCount('peer-a') <= 32);
  }
});
