import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EpochZeroWindowProbeGuard } from '../src/epoch-zero-window-probe-guard.js';

const on = (opts = {}) => new EpochZeroWindowProbeGuard({ enabled: true, ...opts });

test('disabled never withholds and holds no state', () => {
  const g = new EpochZeroWindowProbeGuard();
  assert.equal(g.enabled, false);
  assert.deepEqual(g.noteWindow('p1', 0, true, 0),
    { state: 'disabled', usableCells: 0, bulkSendAllowed: true, nextProbeDueAtMs: null });
  assert.equal(g.admitProbe('p1', 0).allow, true);
  assert.equal(g.admitProbe('p1', 0).reason, 'disabled');
  assert.throws(() => g.forget('p1'), /disabled/);
  assert.throws(() => g.prune(0), /disabled/);
  assert.equal(g.snapshot().peers, 0);
  assert.equal(g.snapshot().probesAdmitted, 0);
});

test('open window allows bulk, denies probes, resets episode', () => {
  const g = on();
  assert.equal(g.noteWindow('p', 64, true, 0).state, 'open');
  assert.equal(g.noteWindow('p', 64, true, 0).bulkSendAllowed, true);
  assert.equal(g.admitProbe('p', 100000).reason, 'window-open');
  g.noteWindow('p', 0, true, 100000);
  assert.equal(g.admitProbe('p', 101000).allow, true);
  const r = g.noteWindow('p', 4, true, 102000); // exactly minUsableCells
  assert.equal(r.state, 'open');
  assert.equal(g.snapshot().windowReopens, 1);
  g.noteWindow('p', 0, true, 103000);
  assert.equal(g.admitProbe('p', 103999).reason, 'probe-not-due');
  assert.equal(g.admitProbe('p', 104000).probesSent, 1); // fresh episode
});

test('zero window: first probe delayed, backoff doubles and caps', () => {
  const g = on({ initialProbeDelayMs: 1000, maxProbeDelayMs: 4000, maxProbes: 10 });
  const r = g.noteWindow('p', 0, true, 0);
  assert.equal(r.state, 'zero-window');
  assert.equal(r.bulkSendAllowed, false);
  assert.equal(r.nextProbeDueAtMs, 1000);
  assert.equal(g.admitProbe('p', 999).reason, 'probe-not-due');
  let due = 1000;
  for (const gap of [2000, 4000, 4000, 4000]) {
    const a = g.admitProbe('p', due);
    assert.equal(a.allow, true);
    assert.equal(a.probeCells, 1);
    assert.equal(a.nextProbeDueAtMs, due + gap);
    due += gap;
  }
});

test('tiny window blocks bulk and never resets probe episode', () => {
  const g = on({ maxProbes: 3 });
  assert.equal(g.noteWindow('p', 1, true, 0).state, 'tiny-window');
  assert.equal(g.noteWindow('p', 3, true, 0).bulkSendAllowed, false);
  assert.equal(g.admitProbe('p', 1000).probesSent, 1);
  // Trickle updates must not mint a fresh budget or reopen bulk.
  for (let i = 0; i < 5; i++) g.noteWindow('p', 1 + (i % 3), true, 1500 + i);
  assert.equal(g.admitProbe('p', 3000).probesSent, 2);
  g.noteWindow('p', 2, true, 3500);
  assert.equal(g.admitProbe('p', 7000).probesSent, 3);
  assert.equal(g.noteWindow('p', 1, true, 7500).state, 'exhausted');
  assert.equal(g.admitProbe('p', 999999).reason, 'probe-budget-exhausted');
  assert.equal(g.snapshot().windowReopens, 0);
});

test('exhaustion ends only on genuine open or pending clearing', () => {
  const g = on({ maxProbes: 1 });
  g.noteWindow('p', 0, true, 0);
  assert.equal(g.admitProbe('p', 1000).allow, true);
  assert.equal(g.snapshot().exhausted, 1);
  assert.equal(g.snapshot().exhaustedEpisodes, 1);
  assert.equal(g.noteWindow('p', 0, false, 2000).state, 'idle');
  g.noteWindow('p', 0, true, 3000);
  assert.equal(g.admitProbe('p', 4000).allow, true);
});

test('idle owes no probes regardless of window', () => {
  const g = on();
  assert.equal(g.noteWindow('p', 0, false, 0).state, 'idle');
  assert.equal(g.admitProbe('p', 999999).reason, 'no-pending-data');
  assert.equal(g.snapshot().episodes, 0);
});

test('flapping open/zero cannot beat min probe spacing', () => {
  const g = on({ initialProbeDelayMs: 1000, minProbeIntervalMs: 5000 });
  g.noteWindow('p', 0, true, 0);
  assert.equal(g.admitProbe('p', 1000).allow, true);
  g.noteWindow('p', 64, true, 1100); // reopen
  const r = g.noteWindow('p', 0, true, 1200); // new episode at once
  assert.equal(r.nextProbeDueAtMs, 6000); // lastProbe 1000 + 5000
  assert.equal(g.admitProbe('p', 2200).reason, 'probe-not-due');
  assert.equal(g.admitProbe('p', 6000).allow, true);
});

test('unknown peer probe denies and creates no state', () => {
  const g = on();
  assert.equal(g.admitProbe('ghost', 0).reason, 'unknown-peer');
  assert.equal(g.snapshot().peers, 0);
  assert.equal(g.snapshot().probesDenied, 1);
});

test('full table fails closed, never evicts a probe budget', () => {
  const g = on({ maxPeers: 2, maxProbes: 1 });
  g.noteWindow('a', 0, true, 0);
  g.noteWindow('b', 0, true, 0);
  assert.equal(g.admitProbe('a', 1000).allow, true); // a exhausted
  const r = g.noteWindow('c', 0, true, 1000);
  assert.equal(r.state, 'tracking-full');
  assert.equal(r.bulkSendAllowed, false);
  assert.equal(g.admitProbe('c', 999999).reason, 'unknown-peer');
  assert.equal(g.admitProbe('a', 999999).reason, 'probe-budget-exhausted');
  assert.equal(g.snapshot().peers, 2);
  assert.equal(g.forget('b'), true);
  assert.equal(g.noteWindow('c', 0, true, 1000000).state, 'zero-window');
});

test('prune expires only open/idle, never blocked pending peers', () => {
  const g = on({ stateTtlMs: 10000 });
  g.noteWindow('open', 64, true, 0);
  g.noteWindow('idle', 0, false, 0);
  g.noteWindow('blocked', 0, true, 0);
  assert.equal(g.prune(9999), 0);
  assert.equal(g.prune(10000), 2);
  assert.equal(g.snapshot().peers, 1);
  assert.equal(g.snapshot().zeroWindow, 1);
  assert.equal(g.prune(10000000), 0); // blocked budget never refills
  assert.equal(g.forget('blocked'), true);
  assert.equal(g.forget('blocked'), false);
  assert.equal(g.snapshot().forgotten, 1);
});

test('clock regression throws mutating nothing', () => {
  const g = on();
  g.noteWindow('p', 0, true, 5000);
  const before = g.snapshot();
  assert.throws(() => g.noteWindow('p', 64, true, 4999), /regression/);
  assert.throws(() => g.admitProbe('p', 0), /regression/);
  assert.throws(() => g.prune(1), /regression/);
  assert.deepEqual(g.snapshot(), before);
  assert.equal(g.admitProbe('p', 6000).allow, true);
});

test('invalid options and inputs create nothing', () => {
  assert.throws(() => new EpochZeroWindowProbeGuard({ bogus: 1 }), /unknown option/);
  assert.throws(() => on({ maxPeers: 0 }), RangeError);
  assert.throws(() => on({ probeCells: 4, minUsableCells: 4 }), RangeError);
  assert.throws(() => on({ initialProbeDelayMs: 5000, maxProbeDelayMs: 1000 }), RangeError);
  assert.throws(() => on({ backoffMultiplier: 0.5 }), RangeError);
  const g = on();
  assert.throws(() => g.noteWindow('', 0, true, 0), TypeError);
  assert.throws(() => g.noteWindow('p', -1, true, 0), RangeError);
  assert.throws(() => g.noteWindow('p', 65537, true, 0), RangeError);
  assert.throws(() => g.noteWindow('p', 0, 'yes', 0), TypeError);
  assert.throws(() => g.admitProbe('p', 1.5), RangeError);
  assert.equal(g.snapshot().peers, 0);
});

test('snapshot is counts only, no peer IDs', () => {
  const g = on();
  g.noteWindow('secret-peer-id', 0, true, 0);
  g.noteWindow('other-peer', 64, true, 0);
  const s = g.snapshot();
  assert.equal(s.peers, 2);
  assert.equal(s.zeroWindow, 1);
  assert.equal(s.open, 1);
  assert.ok(!JSON.stringify(s).includes('secret'));
  assert.ok(!JSON.stringify(s).includes('other'));
});

test('randomized: spacing, per-episode budget, reconciliation', () => {
  let seed = 0x9e3779b9;
  const rnd = () => { // mulberry32
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = seed;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const g = on({ maxPeers: 8, maxProbes: 5, initialProbeDelayMs: 100,
    maxProbeDelayMs: 1600, minProbeIntervalMs: 100 });
  const lastProbeAt = new Map();
  const episodeProbes = new Map();
  let now = 0; let admitted = 0; let denied = 0;
  for (let i = 0; i < 10000; i++) {
    now += Math.floor(rnd() * 300);
    const peer = `peer-${Math.floor(rnd() * 12)}`; // > maxPeers: full path hit
    const roll = rnd();
    if (roll < 0.45) {
      const usable = [0, 1, 2, 3, 4, 64][Math.floor(rnd() * 6)];
      const pending = rnd() < 0.8;
      const r = g.noteWindow(peer, usable, pending, now);
      if (r.state === 'open' || r.state === 'idle') episodeProbes.set(peer, 0);
      if (r.state === 'open') assert.equal(r.bulkSendAllowed, true);
      else assert.equal(r.bulkSendAllowed, false);
      if (r.state === 'tiny-window') assert.ok(usable > 0 && usable < 4);
    } else if (roll < 0.9) {
      const a = g.admitProbe(peer, now);
      if (a.allow) {
        admitted += 1;
        assert.equal(a.probeCells, 1);
        const prev = lastProbeAt.get(peer);
        if (prev !== undefined) assert.ok(now - prev >= 100, 'probe spacing');
        lastProbeAt.set(peer, now);
        const n = (episodeProbes.get(peer) || 0) + 1;
        episodeProbes.set(peer, n);
        assert.ok(n <= 5, 'per-episode probe budget');
        assert.equal(a.probesSent, n);
      } else {
        denied += 1;
        assert.equal(a.probeCells, 0);
      }
    } else if (roll < 0.95) {
      if (g.forget(peer)) { lastProbeAt.delete(peer); episodeProbes.delete(peer); }
    } else {
      g.prune(now);
    }
    assert.ok(g.snapshot().peers <= 8);
  }
  const s = g.snapshot();
  assert.equal(s.probesAdmitted, admitted);
  assert.equal(s.probesDenied, denied);
  assert.ok(admitted > 0 && denied > 0);
  assert.ok(s.trackingFull > 0);
  assert.equal(s.open + s.idle + s.zeroWindow + s.tinyWindow + s.exhausted, s.peers);
});
