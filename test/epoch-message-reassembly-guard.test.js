
import test from 'node:test';
import assert from 'node:assert/strict';
import { EpochMessageReassemblyGuard } from '../src/epoch-message-reassembly-guard.js';

const buf = (s) => Buffer.from(s);

test('disabled by default: pass-through copy, no state, state calls throw', () => {
  const g = new EpochMessageReassemblyGuard();
  assert.equal(g.enabled, false);
  const src = buf('abcd');
  const r = g.offer('peer-a', 'msg-1', 0, 2, src, 1000);
  assert.equal(r.status, 'disabled');
  assert.deepEqual(r.payload, src);
  src[0] = 0x7a; // caller mutation must not reach the returned copy
  assert.equal(r.payload[0], 0x61);
  assert.deepEqual(g.snapshot(), {
    enabled: false, peers: 0, assemblies: 0, bufferedBytes: 0,
    assembliesStarted: 0, fragmentsAccepted: 0, duplicates: 0,
    conflicts: 0, completed: 0, expired: 0, forgotten: 0,
    deniedFull: 0, deniedTooLarge: 0,
  });
  assert.throws(() => g.forget('peer-a', 'msg-1', 1000), /disabled/);
  assert.throws(() => g.prune(1000), /disabled/);
});

test('out-of-order fragments assemble in index order, exactly once, bytes freed', () => {
  const g = new EpochMessageReassemblyGuard({ enabled: true });
  assert.equal(g.offer('p', 'm', 2, 3, buf('ef'), 0).status, 'buffered');
  assert.equal(g.offer('p', 'm', 0, 3, buf('abcd'), 1).status, 'buffered');
  const r = g.offer('p', 'm', 1, 3, buf('wxyz'), 2);
  assert.equal(r.status, 'complete');
  assert.equal(r.payload.toString(), 'abcdwxyz' + 'ef');
  const s = g.snapshot();
  assert.equal(s.assemblies, 0);
  assert.equal(s.bufferedBytes, 0);
  assert.equal(s.completed, 1);
  // Single-fragment message completes immediately.
  const one = g.offer('p', 'solo', 0, 1, buf('hi'), 3);
  assert.equal(one.status, 'complete');
  assert.equal(one.payload.toString(), 'hi');
});

test('duplicate identical fragment is not double-counted; conflicting bytes rejected unmutated', () => {
  const g = new EpochMessageReassemblyGuard({ enabled: true });
  g.offer('p', 'm', 0, 2, buf('aaaa'), 0);
  assert.equal(g.offer('p', 'm', 0, 2, buf('aaaa'), 1).status, 'duplicate');
  assert.equal(g.snapshot().bufferedBytes, 4);
  assert.equal(g.offer('p', 'm', 0, 2, buf('bbbb'), 2).status, 'fragment-conflict');
  assert.equal(g.snapshot().bufferedBytes, 4);
  const r = g.offer('p', 'm', 1, 2, buf('cc'), 3);
  assert.equal(r.payload.toString(), 'aaaacc'); // first copy wins
});

test('fragmentCount change and length-rule breaks are rejected unmutated', () => {
  const g = new EpochMessageReassemblyGuard({ enabled: true });
  g.offer('p', 'm', 0, 3, buf('aaaa'), 0);
  assert.equal(g.offer('p', 'm', 1, 4, buf('bbbb'), 1).status, 'fragment-count-conflict');
  assert.equal(g.offer('p', 'm', 1, 3, buf('bbb'), 2).status, 'fragment-size-mismatch');
  assert.equal(g.offer('p', 'm', 2, 3, buf('ccccc'), 3).status, 'fragment-size-mismatch');
  assert.equal(g.snapshot().bufferedBytes, 4);
  // Final fragment first, then a shorter non-final: also a mismatch.
  const g2 = new EpochMessageReassemblyGuard({ enabled: true });
  g2.offer('p', 'm', 2, 3, buf('cccc'), 0);
  assert.equal(g2.offer('p', 'm', 0, 3, buf('aaa'), 1).status, 'fragment-size-mismatch');
  assert.equal(g2.offer('p', 'm', 0, 3, buf('aaaaa'), 2).status, 'buffered');
});

test('bounds fail closed without eviction: peers, per-peer messages, bytes', () => {
  const g = new EpochMessageReassemblyGuard({
    enabled: true, maxPeers: 1, maxMessagesPerPeer: 1,
    maxFragmentBytes: 4, maxMessageBytes: 8,
    maxBufferedBytesPerPeer: 8, maxBufferedBytesGlobal: 8,
  });
  g.offer('p1', 'm1', 0, 2, buf('aaaa'), 0);
  assert.equal(g.offer('p2', 'm1', 0, 2, buf('aaaa'), 1).status, 'table-full');
  assert.equal(g.offer('p1', 'm2', 0, 2, buf('aaaa'), 2).status, 'peer-message-limit');
  // The live assembly was not evicted by either denial.
  assert.equal(g.offer('p1', 'm1', 1, 2, buf('bb'), 3).status, 'complete');

  const g2 = new EpochMessageReassemblyGuard({
    enabled: true, maxFragmentBytes: 4, maxMessageBytes: 16,
    maxBufferedBytesPerPeer: 16, maxBufferedBytesGlobal: 6,
  });
  g2.offer('p1', 'm1', 0, 3, buf('aaaa'), 0);
  assert.equal(g2.offer('p1', 'm1', 1, 3, buf('bbbb'), 1).status, 'byte-budget-full');
  assert.equal(g2.snapshot().bufferedBytes, 4);
});

test('message that can never fit maxMessageBytes is denied before buffering', () => {
  const g = new EpochMessageReassemblyGuard({
    enabled: true, maxFragmentBytes: 4, maxMessageBytes: 9,
    maxBufferedBytesPerPeer: 64, maxBufferedBytesGlobal: 64,
  });
  // 3 fragments of 4 non-final bytes => minimum total 9? (3-1)*4+1=9 fits.
  assert.equal(g.offer('p', 'ok', 0, 3, buf('aaaa'), 0).status, 'buffered');
  // Final-first: final length 4 forces non-finals >= 4 => total >= 12 > 9.
  assert.equal(g.offer('p', 'big', 2, 3, buf('cccc'), 1).status, 'message-too-large');
  assert.equal(g.snapshot().assemblies, 1); // only 'ok' was created
});

test('absolute expiry: drip cannot extend; offer after expiry restarts; prune counts', () => {
  const g = new EpochMessageReassemblyGuard({ enabled: true, assemblyTtlMs: 1000 });
  g.offer('p', 'm', 0, 3, buf('aaaa'), 0);
  g.offer('p', 'm', 1, 3, buf('bbbb'), 900); // drip near the deadline
  // At t=1000 the assembly is dead despite the recent fragment; this
  // offer drops it and starts fresh holding only fragment 2.
  const r = g.offer('p', 'm', 2, 3, buf('cc'), 1000);
  assert.equal(r.status, 'buffered');
  assert.equal(r.heldFragments, 1);
  assert.equal(g.snapshot().expired, 1);
  assert.equal(g.snapshot().bufferedBytes, 2);
  g.offer('q', 'n', 0, 2, buf('aaaa'), 1000);
  assert.equal(g.prune(1999), 0);
  assert.equal(g.prune(2000), 2);
  assert.equal(g.snapshot().bufferedBytes, 0);
  assert.equal(g.snapshot().peers, 0);
});

test('forget discards explicitly and frees bytes; unknown forget is false', () => {
  const g = new EpochMessageReassemblyGuard({ enabled: true });
  g.offer('p', 'm', 0, 2, buf('aaaa'), 0);
  assert.equal(g.forget('p', 'nope', 1), false);
  assert.equal(g.forget('ghost', 'm', 2), false);
  assert.equal(g.forget('p', 'm', 3), true);
  assert.equal(g.snapshot().bufferedBytes, 0);
  assert.equal(g.snapshot().forgotten, 1);
});

test('invalid inputs and clock regression throw, mutating nothing', () => {
  const g = new EpochMessageReassemblyGuard({ enabled: true });
  g.offer('p', 'm', 0, 2, buf('aaaa'), 100);
  const before = g.snapshot();
  assert.throws(() => g.offer('', 'm', 1, 2, buf('bb'), 101), TypeError);
  assert.throws(() => g.offer('p', 'm', 2, 2, buf('bb'), 101), RangeError);
  assert.throws(() => g.offer('p', 'm', 1, 0, buf('bb'), 101), RangeError);
  assert.throws(() => g.offer('p', 'm', 1, 2, 'bb', 101), TypeError);
  assert.throws(() => g.offer('p', 'm', 1, 2, buf(''), 101), RangeError);
  assert.throws(() => g.offer('p', 'm', 1, 2, buf('bb'), 99), /clock regression/);
  assert.throws(() => new EpochMessageReassemblyGuard({ nope: 1 }), TypeError);
  assert.throws(() => new EpochMessageReassemblyGuard({ maxFragmentBytes: 999999 }), RangeError);
  assert.deepEqual(g.snapshot(), before);
});

test('snapshot carries counts only, never peer or message IDs', () => {
  const g = new EpochMessageReassemblyGuard({ enabled: true });
  g.offer('secret-peer-id', 'secret-message-id', 0, 2, buf('aaaa'), 0);
  const s = JSON.stringify(g.snapshot());
  assert.ok(!s.includes('secret-peer-id'));
  assert.ok(!s.includes('secret-message-id'));
});

test('seeded randomized shuffle: many messages, duplicates, exact payloads', () => {
  // mulberry32, fixed seed => deterministic.
  let seed = 0x9e3779b9;
  const rand = () => {
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const g = new EpochMessageReassemblyGuard({
    enabled: true, maxPeers: 8, maxMessagesPerPeer: 16,
    maxFragmentBytes: 16, maxMessageBytes: 256,
    maxBufferedBytesPerPeer: 4096, maxBufferedBytesGlobal: 16384,
    assemblyTtlMs: 1000000,
  });
  const jobs = [];
  const expected = new Map();
  for (let m = 0; m < 40; m += 1) {
    const peer = `peer-${m % 5}`;
    const msg = `msg-${m}`;
    const count = 1 + Math.floor(rand() * 8);
    const fragLen = 4 + Math.floor(rand() * 12);
    const parts = [];
    for (let i = 0; i < count; i += 1) {
      const len = i === count - 1 ? 1 + Math.floor(rand() * fragLen) : fragLen;
      const p = Buffer.alloc(len);
      for (let b = 0; b < len; b += 1) p[b] = Math.floor(rand() * 256);
      parts.push(p);
      jobs.push([peer, msg, i, count, p]);
      if (rand() < 0.3) jobs.push([peer, msg, i, count, p]); // duplicate
    }
    expected.set(`${peer}/${msg}`, Buffer.concat(parts));
  }
  for (let i = jobs.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rand() * (i + 1));
    [jobs[i], jobs[j]] = [jobs[j], jobs[i]];
  }
  let now = 0;
  const completedKeys = new Set();
  for (const [peer, msg, idx, count, p] of jobs) {
    now += 1;
    const r = g.offer(peer, msg, idx, count, p, now);
    assert.ok(['buffered', 'duplicate', 'complete'].includes(r.status), r.status);
    if (r.status === 'complete') {
      // Every completion, including a re-assembly from post-completion
      // duplicates, must reproduce the exact original payload.
      assert.deepEqual(r.payload, expected.get(`${peer}/${msg}`));
      completedKeys.add(`${peer}/${msg}`);
    }
  }
  // Duplicates arriving after completion start a fresh assembly
  // (documented: replay suppression is upstream), so drain leftovers
  // by expiry and check accounting returns to zero.
  assert.equal(completedKeys.size, 40);
  g.prune(now + 1000000);
  const s = g.snapshot();
  assert.equal(s.bufferedBytes, 0);
  assert.equal(s.assemblies, 0);
  assert.ok(s.completed >= 40);
});
