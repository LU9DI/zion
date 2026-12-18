
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochSackBlockBuilder } from '../src/epoch-sack-block-builder.js';

function enabled(opts) {
  return new EpochSackBlockBuilder({ enabled: true, ...(opts || {}) });
}

test('disabled by default: never fabricates SACK, holds no state', () => {
  const b = new EpochSackBlockBuilder();
  assert.equal(b.enabled, false);
  assert.deepEqual(b.noteBuffered('p1', 5),
    { buffered: false, reason: 'disabled', bufferedCells: 0 });
  assert.equal(b.noteBufferedBatch('p1', [5, 6]).reason, 'disabled');
  assert.equal(b.noteCumulative('p1', 4).reason, 'disabled');
  const out = b.build('p1');
  assert.equal(out.sack, false);
  assert.deepEqual(out.blocks, []);
  assert.throws(() => b.register('p1'), /disabled/);
  assert.throws(() => b.unregister('p1'), /disabled/);
  assert.throws(() => b.abandon('p1'), /disabled/);
  assert.equal(b.snapshot().peers, 0);
  assert.equal(b.snapshot().bufferedCells, 0);
  // Invalid input still throws while disabled (no silent swallow).
  assert.throws(() => b.noteBuffered('p1', -1), TypeError);
  assert.throws(() => b.build(''), TypeError);
});

test('adjacent seqs coalesce into sorted inclusive blocks', () => {
  const b = enabled();
  b.register('p1', 9);
  for (const seq of [14, 11, 12, 20, 13, 21]) b.noteBuffered('p1', seq);
  const out = b.build('p1');
  assert.equal(out.sack, true);
  assert.equal(out.cumulativeSeq, 9);
  assert.deepEqual(out.blocks,
    [{ start: 11, end: 14 }, { start: 20, end: 21 }]);
  assert.equal(out.truncated, false);
  assert.equal(out.bufferedCells, 6);
  assert.equal(out.reportedCells, 6);
  // build() is read-only/idempotent: SACK repeats until covered.
  assert.deepEqual(b.build('p1').blocks, out.blocks);
});

test('empty buffer builds sack:false with cumulative point', () => {
  const b = enabled();
  b.register('p1');
  const out = b.build('p1');
  assert.equal(out.sack, false);
  assert.equal(out.reason, 'empty');
  assert.equal(out.cumulativeSeq, -1);
  assert.deepEqual(out.blocks, []);
});

test('duplicate and already-cumulative notes are counted no-ops', () => {
  const b = enabled();
  b.register('p1', 9);
  assert.equal(b.noteBuffered('p1', 9).reason, 'already-cumulative');
  assert.equal(b.noteBuffered('p1', 3).reason, 'already-cumulative');
  assert.equal(b.noteBuffered('p1', 11).buffered, true);
  const dup = b.noteBuffered('p1', 11);
  assert.equal(dup.reason, 'duplicate');
  assert.equal(dup.bufferedCells, 1);
  const snap = b.snapshot();
  assert.equal(snap.notedCells, 1);
  assert.equal(snap.duplicateNotes, 1);
  assert.equal(snap.alreadyCumulativeNotes, 2);
});

test('seq beyond the window above cumulative throws unmutated', () => {
  const b = enabled({ maxWindowCells: 16, maxBufferedPerPeer: 16 });
  b.register('p1', 100);
  b.noteBuffered('p1', 116); // exactly at the window edge: allowed
  assert.throws(() => b.noteBuffered('p1', 117), /maxWindowCells/);
  assert.deepEqual(b.build('p1').blocks, [{ start: 116, end: 116 }]);
  // After the cumulative point advances, the same seq is in-window.
  b.noteCumulative('p1', 101);
  assert.equal(b.noteBuffered('p1', 117).buffered, true);
});

test('full buffer fails closed, evicts nobody, duplicates still no-op', () => {
  const b = enabled({ maxBufferedPerPeer: 3 });
  b.register('p1', 0);
  b.noteBufferedBatch('p1', [2, 4, 6]);
  assert.throws(() => b.noteBuffered('p1', 8), /full/);
  assert.equal(b.noteBuffered('p1', 4).reason, 'duplicate');
  assert.equal(b.noteBuffered('p1', 0).reason, 'already-cumulative');
  assert.deepEqual(b.build('p1').blocks,
    [{ start: 2, end: 2 }, { start: 4, end: 4 }, { start: 6, end: 6 }]);
});

test('batch admission is atomic on window, capacity and bad input', () => {
  const b = enabled({ maxBufferedPerPeer: 4, maxWindowCells: 32 });
  b.register('p1', 0);
  assert.throws(() => b.noteBufferedBatch('p1', [2, 3, 999]), /maxWindowCells/);
  assert.equal(b.build('p1').bufferedCells, 0);
  assert.throws(() => b.noteBufferedBatch('p1', [2, 4, 6, 8, 10]), /full/);
  assert.equal(b.build('p1').bufferedCells, 0);
  assert.throws(() => b.noteBufferedBatch('p1', [2, 'x']), TypeError);
  assert.equal(b.build('p1').bufferedCells, 0);
  const out = b.noteBufferedBatch('p1', [3, 2, 2, 0, 5]);
  assert.equal(out.addedCells, 3);
  assert.equal(out.duplicateCells, 1);
  assert.equal(out.alreadyCumulativeCells, 1);
  assert.deepEqual(b.build('p1').blocks,
    [{ start: 2, end: 3 }, { start: 5, end: 5 }]);
});

test('noteCumulative prunes covered ranges and merges the picture', () => {
  const b = enabled();
  b.register('p1', 9);
  b.noteBufferedBatch('p1', [11, 12, 14, 15, 16]);
  const out = b.noteCumulative('p1', 12);
  assert.equal(out.advanced, true);
  assert.equal(out.prunedCells, 2);
  assert.deepEqual(b.build('p1').blocks, [{ start: 14, end: 16 }]);
  const same = b.noteCumulative('p1', 12);
  assert.equal(same.advanced, false);
  assert.equal(same.prunedCells, 0);
  b.noteCumulative('p1', 16);
  assert.equal(b.build('p1').sack, false);
  assert.equal(b.snapshot().prunedCells, 5);
});

test('cumulative regression and oversized advance throw unmutated', () => {
  const b = enabled({ maxAdvanceCells: 10 });
  b.register('p1', 50);
  b.noteBuffered('p1', 52);
  assert.throws(() => b.noteCumulative('p1', 49), /regression/);
  assert.throws(() => b.noteCumulative('p1', 61), /maxAdvanceCells/);
  const out = b.build('p1');
  assert.equal(out.cumulativeSeq, 50);
  assert.deepEqual(out.blocks, [{ start: 52, end: 52 }]);
});

test('block cap truncates lowest-first and reports omissions exactly', () => {
  const b = enabled({ maxBlocks: 2 });
  b.register('p1', 0);
  b.noteBufferedBatch('p1', [2, 3, 5, 8, 9, 10, 20]);
  const out = b.build('p1');
  assert.deepEqual(out.blocks, [{ start: 2, end: 3 }, { start: 5, end: 5 }]);
  assert.equal(out.truncated, true);
  assert.equal(out.omittedBlocks, 2);
  assert.equal(out.omittedCells, 4);
  assert.equal(out.reportedCells + out.omittedCells, out.bufferedCells);
  assert.equal(b.snapshot().truncatedBuilds, 1);
});

test('unknown peer throws everywhere and creates nothing', () => {
  const b = enabled();
  assert.throws(() => b.noteBuffered('ghost', 1), /unknown peer/);
  assert.throws(() => b.noteBufferedBatch('ghost', [1]), /unknown peer/);
  assert.throws(() => b.noteCumulative('ghost', 1), /unknown peer/);
  assert.throws(() => b.build('ghost'), /unknown peer/);
  assert.throws(() => b.unregister('ghost'), /unknown peer/);
  assert.throws(() => b.abandon('ghost'), /unknown peer/);
  assert.equal(b.snapshot().peers, 0);
});

test('peer table bounded fail-closed; peers are isolated', () => {
  const b = enabled({ maxPeers: 2 });
  b.register('a', 0);
  b.register('b', 100);
  assert.throws(() => b.register('c'), /peer table full/);
  assert.throws(() => b.register('a'), /already registered/);
  b.noteBuffered('a', 2);
  b.noteBuffered('b', 102);
  assert.deepEqual(b.build('a').blocks, [{ start: 2, end: 2 }]);
  assert.deepEqual(b.build('b').blocks, [{ start: 102, end: 102 }]);
  b.noteCumulative('a', 2);
  assert.equal(b.build('b').bufferedCells, 1);
});

test('unregister refuses buffered state; abandon is the counted discard', () => {
  const b = enabled();
  b.register('p1', 0);
  b.noteBufferedBatch('p1', [2, 3]);
  assert.throws(() => b.unregister('p1'), /buffered SACK state/);
  const out = b.abandon('p1');
  assert.equal(out.discardedBufferedCells, 2);
  assert.equal(b.snapshot().abandonedPeers, 1);
  assert.equal(b.snapshot().abandonedBufferedCells, 2);
  b.register('p2', 0);
  assert.equal(b.unregister('p2').unregistered, true);
});

test('invalid options and inputs throw', () => {
  assert.throws(() => new EpochSackBlockBuilder({ enabled: 'yes' }), TypeError);
  assert.throws(() => enabled({ maxPeers: 0 }), TypeError);
  assert.throws(() => enabled({ maxBlocks: 1.5 }), TypeError);
  assert.throws(() => enabled({ maxBufferedPerPeer: 2048 }), TypeError);
  assert.throws(() => new EpochSackBlockBuilder([]), TypeError);
  const b = enabled();
  assert.throws(() => b.register(''), TypeError);
  assert.throws(() => b.register('x'.repeat(129)), TypeError);
  assert.throws(() => b.register('p1', -2), TypeError);
  assert.throws(() => b.register('p1', 4294967296), TypeError);
  b.register('p1', 0);
  assert.throws(() => b.noteBuffered('p1', 4294967296), TypeError);
  assert.throws(() => b.noteBufferedBatch('p1', []), TypeError);
  assert.throws(() => b.noteBufferedBatch('p1', 'nope'), TypeError);
  assert.throws(() => b.noteCumulative('p1', -1), TypeError);
});

test('seq-space edge: max seq buffers, cumulative can reach it', () => {
  const b = enabled({ maxAdvanceCells: 1048576, maxWindowCells: 1048576 });
  b.register('p1', 4294967290);
  b.noteBuffered('p1', 4294967295);
  assert.deepEqual(b.build('p1').blocks,
    [{ start: 4294967295, end: 4294967295 }]);
  b.noteCumulative('p1', 4294967295);
  assert.equal(b.build('p1').sack, false);
  assert.equal(b.noteBuffered('p1', 4294967295).reason, 'already-cumulative');
});

test('snapshot counts only, no peer IDs or seqs', () => {
  const b = enabled();
  b.register('secret-peer-id', 41);
  b.noteBuffered('secret-peer-id', 43);
  const snap = b.snapshot();
  assert.equal(snap.enabled, true);
  assert.equal(snap.peers, 1);
  assert.equal(snap.bufferedPeers, 1);
  assert.equal(snap.bufferedCells, 1);
  const text = JSON.stringify(snap);
  assert.ok(!text.includes('secret-peer-id'));
  assert.ok(!text.includes('43'));
});

test('randomized run: blocks always match the model set exactly', () => {
  const b = enabled({ maxBufferedPerPeer: 64, maxBlocks: 4 });
  b.register('p1', -1);
  let cumulative = -1;
  const model = new Set();
  let seed = 0x2f6e2b1;
  const rand = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };
  for (let step = 0; step < 10000; step++) {
    const roll = rand();
    if (roll < 0.6) {
      const seq = cumulative + 1 + Math.floor(rand() * 80);
      if (!model.has(seq) && model.size >= 64) {
        assert.throws(() => b.noteBuffered('p1', seq), /full/);
      } else {
        b.noteBuffered('p1', seq);
        model.add(seq);
      }
    } else if (roll < 0.85) {
      const next = cumulative + Math.floor(rand() * 6);
      b.noteCumulative('p1', next);
      cumulative = next;
      for (const seq of [...model]) if (seq <= cumulative) model.delete(seq);
    }
    const out = b.build('p1');
    assert.equal(out.cumulativeSeq, cumulative);
    assert.equal(out.bufferedCells, model.size);
    assert.equal(out.reportedCells + out.omittedCells, model.size);
    assert.ok(out.blocks.length <= 4);
    let prevEnd = cumulative;
    const reported = new Set();
    for (const block of out.blocks) {
      assert.ok(block.start > prevEnd + 0, 'sorted, non-overlapping');
      assert.ok(block.start > cumulative, 'above cumulative point');
      assert.ok(block.end >= block.start);
      for (let s = block.start; s <= block.end; s++) {
        assert.ok(model.has(s), 'never claims an unbuffered seq');
        reported.add(s);
      }
      prevEnd = block.end;
    }
    assert.equal(reported.size, out.reportedCells);
    if (!out.truncated) assert.equal(reported.size, model.size);
    // Adjacent blocks would have coalesced: gaps are at least 2.
    for (let i = 1; i < out.blocks.length; i++) {
      assert.ok(out.blocks[i].start > out.blocks[i - 1].end + 1);
    }
  }
});
