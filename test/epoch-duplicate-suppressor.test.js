
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochDuplicateSuppressor } from '../src/epoch-duplicate-suppressor.js';

test('disabled by default: pass-through, records nothing', () => {
  const s = new EpochDuplicateSuppressor();
  assert.deepEqual(s.checkAndMark('peer-a', 7),
    { accepted: true, duplicate: false, reason: 'disabled' });
  assert.deepEqual(s.checkAndMark('peer-a', 7),
    { accepted: true, duplicate: false, reason: 'disabled' });
  assert.deepEqual(s.snapshot(), {
    enabled: false, peers: 0, trackedSeqs: 0, accepted: 0,
    duplicatesSuppressed: 0, staleRejected: 0, tableFullRejections: 0,
  });
});

test('first sighting fresh, repeat duplicate', () => {
  const s = new EpochDuplicateSuppressor({ enabled: true });
  assert.equal(s.checkAndMark('peer-a', 10).reason, 'fresh');
  const dup = s.checkAndMark('peer-a', 10);
  assert.deepEqual(dup, { accepted: false, duplicate: true, reason: 'duplicate' });
  assert.equal(s.snapshot().duplicatesSuppressed, 1);
  assert.equal(s.snapshot().accepted, 1);
});

test('peers are independent namespaces', () => {
  const s = new EpochDuplicateSuppressor({ enabled: true });
  assert.equal(s.checkAndMark('peer-a', 5).accepted, true);
  assert.equal(s.checkAndMark('peer-b', 5).accepted, true);
  assert.equal(s.checkAndMark('peer-b', 5).duplicate, true);
  assert.equal(s.snapshot().peers, 2);
});

test('out-of-order gap inside window is fresh, then duplicate', () => {
  const s = new EpochDuplicateSuppressor({ enabled: true, windowSize: 8 });
  s.checkAndMark('p', 100);
  assert.equal(s.checkAndMark('p', 97).reason, 'fresh');
  assert.equal(s.checkAndMark('p', 97).reason, 'duplicate');
});

test('seq below window floor is stale, fail-closed', () => {
  const s = new EpochDuplicateSuppressor({ enabled: true, windowSize: 4 });
  s.checkAndMark('p', 10); // window [7..10]
  assert.equal(s.checkAndMark('p', 7).reason, 'fresh');
  const stale = s.checkAndMark('p', 6);
  assert.deepEqual(stale,
    { accepted: false, duplicate: true, reason: 'stale-below-window' });
  assert.equal(s.snapshot().staleRejected, 1);
});

test('forward jump advances window and prunes tracked seqs', () => {
  const s = new EpochDuplicateSuppressor({ enabled: true, windowSize: 4 });
  for (const seq of [0, 1, 2, 3]) s.checkAndMark('p', seq);
  assert.equal(s.snapshot().trackedSeqs, 4);
  s.checkAndMark('p', 100); // window [97..100]
  assert.equal(s.snapshot().trackedSeqs, 1);
  // previously-seen seq is now stale, not fresh (no replay reopening)
  assert.equal(s.checkAndMark('p', 3).reason, 'stale-below-window');
});

test('window boundary: floor seq tracked, floor-1 stale after advance', () => {
  const s = new EpochDuplicateSuppressor({ enabled: true, windowSize: 4 });
  s.checkAndMark('p', 10);
  s.checkAndMark('p', 11); // window [8..11]
  assert.equal(s.checkAndMark('p', 8).reason, 'fresh');
  assert.equal(s.checkAndMark('p', 8).reason, 'duplicate');
  assert.equal(s.checkAndMark('p', 7).reason, 'stale-below-window');
});

test('full peer table fails closed, never evicts', () => {
  const s = new EpochDuplicateSuppressor({ enabled: true, maxPeers: 2 });
  s.checkAndMark('a', 1);
  s.checkAndMark('b', 1);
  const rejected = s.checkAndMark('c', 1);
  assert.deepEqual(rejected,
    { accepted: false, duplicate: false, reason: 'table-full' });
  // tracked peers unaffected: their duplicates still suppressed
  assert.equal(s.checkAndMark('a', 1).reason, 'duplicate');
  assert.equal(s.snapshot().tableFullRejections, 1);
  assert.equal(s.snapshot().peers, 2);
});

test('unregister frees a slot and resets that peer window', () => {
  const s = new EpochDuplicateSuppressor({ enabled: true, maxPeers: 1 });
  s.checkAndMark('a', 50);
  assert.equal(s.checkAndMark('b', 1).reason, 'table-full');
  assert.equal(s.unregister('a'), true);
  assert.equal(s.unregister('a'), false);
  assert.equal(s.checkAndMark('b', 1).reason, 'fresh');
});

test('invalid input throws and mutates nothing', () => {
  const s = new EpochDuplicateSuppressor({ enabled: true });
  s.checkAndMark('p', 1);
  const before = s.snapshot();
  for (const [peer, seq] of [['', 1], ['x'.repeat(129), 1], [42, 1],
                             ['p', -1], ['p', 1.5], ['p', NaN],
                             ['p', Number.MAX_SAFE_INTEGER + 1]]) {
    assert.throws(() => s.checkAndMark(peer, seq));
  }
  assert.throws(() => s.unregister(''));
  assert.deepEqual(s.snapshot(), before);
});

test('invalid constructor options throw', () => {
  assert.throws(() => new EpochDuplicateSuppressor({ enabled: 'yes' }), TypeError);
  assert.throws(() => new EpochDuplicateSuppressor({ maxPeers: 0 }), RangeError);
  assert.throws(() => new EpochDuplicateSuppressor({ windowSize: -3 }), RangeError);
  assert.throws(() => new EpochDuplicateSuppressor({ windowSize: 2.5 }), RangeError);
});

test('snapshot exposes counts only, no peer IDs', () => {
  const s = new EpochDuplicateSuppressor({ enabled: true });
  s.checkAndMark('secret-peer-id', 1);
  s.checkAndMark('secret-peer-id', 1);
  const snap = s.snapshot();
  assert.equal(JSON.stringify(snap).includes('secret-peer-id'), false);
  assert.deepEqual(Object.keys(snap).sort(), [
    'accepted', 'duplicatesSuppressed', 'enabled', 'peers',
    'staleRejected', 'tableFullRejections', 'trackedSeqs',
  ]);
});

test('bounded memory: tracked seqs never exceed windowSize per peer', () => {
  const s = new EpochDuplicateSuppressor({ enabled: true, windowSize: 16 });
  for (let seq = 0; seq < 10000; seq += 1) {
    assert.equal(s.checkAndMark('p', seq).accepted, true);
  }
  assert.equal(s.snapshot().trackedSeqs, 16);
  assert.equal(s.snapshot().accepted, 10000);
  assert.equal(s.checkAndMark('p', 9999).reason, 'duplicate');
  assert.equal(s.checkAndMark('p', 0).reason, 'stale-below-window');
});
