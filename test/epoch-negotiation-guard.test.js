
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EpochNegotiationGuard } from '../src/epoch-negotiation-guard.js';

const TH = crypto.createHash('sha256').update('transcript-a').digest('hex');
const TH2 = crypto.createHash('sha256').update('transcript-b').digest('hex');

function guard(extra = {}) {
  return new EpochNegotiationGuard({
    enabled: true,
    localVersions: [1, 2, 3],
    minVersion: 2,
    localCapabilities: ['sack', 'tickets', 'cookie'],
    requiredCapabilities: ['cookie'],
    pinTtlMs: 60000,
    ...extra,
  });
}
const offer = (versions, capabilities, extra = {}) =>
  ({ versions, capabilities, transcriptHash: TH, ...extra });
const FULL = offer([3, 2], ['cookie', 'sack', 'tickets']);

test('disabled by default: pass-through, no state, state calls throw', () => {
  const g = new EpochNegotiationGuard();
  assert.deepEqual(g.negotiate('peer-a', 1, FULL, 1000), { status: 'disabled' });
  assert.equal(g.snapshot().enabled, false);
  assert.equal(g.snapshot().pinnedPeers, 0);
  assert.equal(g.snapshot().negotiated, 0);
  assert.throws(() => g.forgetPeer('peer-a'), /while disabled/);
  assert.throws(() => g.prune(1000), /while disabled/);
});

test('config validation fails closed', () => {
  assert.throws(() => new EpochNegotiationGuard({ nope: 1 }), /unknown option/);
  assert.throws(() => guard({ localVersions: [] }), /localVersions/);
  assert.throws(() => guard({ localVersions: [2, 2] }), /duplicates/);
  assert.throws(() => guard({ localVersions: [0] }), /\[1, 255\]/);
  assert.throws(() => guard({ localVersions: [1], minVersion: 2 }), /minVersion/);
  assert.throws(() => guard({ requiredCapabilities: ['nope'] }), /subset/);
  assert.throws(() => guard({ localCapabilities: ['Bad_Cap'] }), /localCapabilities/);
  assert.throws(() => guard({ maxPinnedPeers: 0 }), /maxPinnedPeers/);
  assert.throws(() => guard({ pinTtlMs: 1000 }), /pinTtlMs/);
});

test('selects highest common version and sorted capability intersection', () => {
  const g = guard();
  const r = g.negotiate('peer-a', 5, FULL, 1000);
  assert.equal(r.status, 'negotiated');
  assert.equal(r.version, 3);
  assert.deepEqual(r.capabilities, ['cookie', 'sack', 'tickets']);
  assert.match(r.binding, /^[0-9a-f]{64}$/);
  assert.equal(r.pinned, 'created');
  const r2 = g.negotiate('peer-b', 5, offer([2], ['cookie', 'unknown-cap']), 1000);
  assert.equal(r2.version, 2);
  assert.deepEqual(r2.capabilities, ['cookie']); // unknown non-critical ignored
});

test('denials: unknown critical, no common, below min, missing required', () => {
  const g = guard();
  assert.equal(g.negotiate('p1', 1,
    offer([3], ['cookie', 'x-cap'], { criticalCapabilities: ['x-cap'] }), 0).status,
    'unknown-critical-capability');
  assert.equal(g.negotiate('p2', 1, offer([9], ['cookie']), 0).status, 'no-common-version');
  assert.equal(g.negotiate('p3', 1, offer([1], ['cookie']), 0).status, 'below-min-version');
  assert.equal(g.negotiate('p4', 1, offer([3], ['sack']), 0).status,
    'missing-required-capability');
  const s = g.snapshot();
  assert.equal(s.denied, 4);
  assert.equal(s.pinnedPeers, 0); // denials pin nothing
});

test('pinning refuses version downgrade and capability stripping', () => {
  const g = guard();
  assert.equal(g.negotiate('peer-a', 5, FULL, 1000).status, 'negotiated');
  assert.equal(g.negotiate('peer-a', 6, offer([2], ['cookie', 'sack', 'tickets']), 2000).status,
    'downgrade-version');
  assert.equal(g.negotiate('peer-a', 6, offer([3], ['cookie', 'sack']), 2000).status,
    'capability-stripped');
  // A different peer is unaffected by peer-a's pin.
  assert.equal(g.negotiate('peer-b', 6, offer([2], ['cookie']), 2000).status, 'negotiated');
  // Equal renegotiation refreshes; denial did not lower the pin.
  const r = g.negotiate('peer-a', 6, FULL, 3000);
  assert.equal(r.status, 'negotiated');
  assert.equal(r.pinned, 'refreshed');
});

test('pin upgrades on better selection, then holds the new floor', () => {
  const g = guard();
  g.negotiate('peer-a', 1, offer([2], ['cookie']), 0);
  const up = g.negotiate('peer-a', 2, FULL, 1000);
  assert.equal(up.pinned, 'upgraded');
  assert.equal(g.snapshot().pinsUpgraded, 1);
  assert.equal(g.negotiate('peer-a', 3, offer([2], ['cookie']), 2000).status,
    'downgrade-version');
});

test('epoch regression against the pin is refused', () => {
  const g = guard();
  g.negotiate('peer-a', 10, FULL, 0);
  assert.equal(g.negotiate('peer-a', 9, FULL, 1000).status, 'epoch-regression');
  assert.equal(g.negotiate('peer-a', 10, FULL, 1000).status, 'negotiated');
});

test('pin expiry and forgetPeer are the only ways back to weaker', () => {
  const g = guard();
  g.negotiate('peer-a', 1, FULL, 0); // expires at 60000
  assert.equal(g.negotiate('peer-a', 2, offer([2], ['cookie']), 59999).status,
    'downgrade-version');
  // Denial must not refresh the pin: at the original expiry it is gone.
  assert.equal(g.negotiate('peer-a', 2, offer([2], ['cookie']), 60000).status, 'negotiated');
  assert.equal(g.snapshot().pinsExpired, 1);

  const g2 = guard();
  g2.negotiate('peer-a', 1, FULL, 0);
  assert.equal(g2.forgetPeer('peer-a'), true);
  assert.equal(g2.forgetPeer('peer-a'), false);
  assert.equal(g2.negotiate('peer-a', 2, offer([2], ['cookie']), 1000).status, 'negotiated');
});

test('pin table full fails closed and never evicts', () => {
  const g = guard({ maxPinnedPeers: 2 });
  g.negotiate('peer-a', 1, FULL, 0);
  g.negotiate('peer-b', 1, FULL, 0);
  assert.equal(g.negotiate('peer-c', 1, FULL, 1000).status, 'pin-table-full');
  // Pinned peers still renegotiate; peer-a's pin was not evicted.
  assert.equal(g.negotiate('peer-a', 2, FULL, 1000).status, 'negotiated');
  assert.equal(g.negotiate('peer-a', 2, offer([2], ['cookie']), 1000).status,
    'downgrade-version');
  // After expiry frees capacity (peer-b only; peer-a refreshed at
  // t=1000, so its pin lives until 61000), the new peer is admitted.
  assert.equal(g.prune(60000), 1);
  assert.equal(g.negotiate('peer-c', 2, FULL, 60000).status, 'negotiated');
});

test('binding is canonical and sensitive to every input', () => {
  const a = guard().negotiate('peer-a', 5, FULL, 0);
  const reordered = guard().negotiate('peer-a', 5,
    offer([2, 3], ['tickets', 'cookie', 'sack']), 9999);
  assert.equal(a.binding, reordered.binding); // order/time do not matter
  const otherTranscript = guard().negotiate('peer-a', 5,
    { ...FULL, transcriptHash: TH2 }, 0);
  assert.notEqual(a.binding, otherTranscript.binding);
  const otherEpoch = guard().negotiate('peer-a', 6, FULL, 0);
  assert.notEqual(a.binding, otherEpoch.binding);
  const otherPeer = guard().negotiate('peer-b', 5, FULL, 0);
  assert.notEqual(a.binding, otherPeer.binding);
  const weaker = guard().negotiate('peer-a', 5, offer([2], ['cookie']), 0);
  assert.notEqual(a.binding, weaker.binding);
});

test('invalid offers and clock regression throw, mutating nothing', () => {
  const g = guard();
  g.negotiate('peer-a', 1, FULL, 5000);
  const before = g.snapshot();
  assert.throws(() => g.negotiate('peer-a', 2, { ...FULL, extra: 1 }, 6000), /unknown offer/);
  assert.throws(() => g.negotiate('peer-a', 2, offer([3, 3], ['cookie']), 6000), /duplicates/);
  assert.throws(() => g.negotiate('peer-a', 2,
    offer([3], ['cookie'], { criticalCapabilities: ['sack'] }), 6000), /subset/);
  assert.throws(() => g.negotiate('peer-a', 2,
    { versions: [3], capabilities: ['cookie'], transcriptHash: 'XYZ' }, 6000), /transcriptHash/);
  assert.throws(() => g.negotiate('', 2, FULL, 6000), /peerId/);
  assert.throws(() => g.negotiate('peer-a', 2, FULL, 4999), /clock regression/);
  assert.deepEqual(g.snapshot(), before);
});

test('caller mutation of profile/offer/result cannot reconfigure the guard', () => {
  const versions = [1, 2, 3];
  const caps = ['sack', 'tickets', 'cookie'];
  const g = guard({ localVersions: versions, localCapabilities: caps });
  versions.push(9);
  caps.push('evil');
  const r = g.negotiate('peer-a', 1, offer([9], ['cookie', 'evil']), 0);
  assert.equal(r.status, 'no-common-version');
  const ok = g.negotiate('peer-a', 1, FULL, 0);
  ok.capabilities.push('evil');
  assert.equal(g.negotiate('peer-a', 2, FULL, 1000).status, 'negotiated');
});

test('snapshot is counts only: no peer IDs or capability names', () => {
  const g = guard();
  g.negotiate('peer-secret-a', 1, FULL, 0);
  g.negotiate('peer-secret-a', 2, offer([2], ['cookie']), 1000);
  const s = JSON.stringify(g.snapshot());
  assert.ok(!s.includes('peer-secret-a'));
  assert.ok(!s.includes('sack'));
  assert.ok(!s.includes('cookie'));
});

// Seeded randomized run against an independent reference model.
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test('randomized model: 10000 steps, tight pin table, advancing clock', () => {
  const rand = mulberry32(0x5eed42);
  const TTL = 60000;
  const g = guard({ maxPinnedPeers: 4 });
  const localV = [1, 2, 3];
  const localC = ['cookie', 'sack', 'tickets'];
  // model: peerId -> {version, caps:Set, epoch, expiresAtMs}
  const pins = new Map();
  let negotiated = 0;
  let denied = 0;
  let now = 0;
  const peers = ['p0', 'p1', 'p2', 'p3', 'p4', 'p5'];
  const pick = (xs) => xs[Math.floor(rand() * xs.length)];

  const modelNegotiate = (peer, epoch, versions, caps, critical) => {
    for (const [id, pin] of pins) if (now >= pin.expiresAtMs) pins.delete(id);
    if (critical.some((c) => !localC.includes(c))) return 'unknown-critical-capability';
    const common = versions.filter((v) => localV.includes(v));
    if (common.length === 0) return 'no-common-version';
    const version = Math.max(...common);
    if (version < 2) return 'below-min-version';
    if (!caps.includes('cookie')) return 'missing-required-capability';
    const selected = localC.filter((c) => caps.includes(c));
    const pin = pins.get(peer);
    if (pin) {
      if (epoch < pin.epoch) return 'epoch-regression';
      if (version < pin.version) return 'downgrade-version';
      if ([...pin.caps].some((c) => !selected.includes(c))) return 'capability-stripped';
    } else if (pins.size >= 4) return 'pin-table-full';
    pins.set(peer, { version, caps: new Set(selected), epoch, expiresAtMs: now + TTL });
    return { status: 'negotiated', version, capabilities: selected };
  };

  for (let step = 0; step < 10000; step++) {
    now += Math.floor(rand() * 20000);
    const roll = rand();
    if (roll < 0.05) {
      const peer = pick(peers);
      assert.equal(g.forgetPeer(peer), pins.delete(peer), `forget step ${step}`);
      continue;
    }
    if (roll < 0.1) {
      let n = 0;
      for (const [id, pin] of pins) if (now >= pin.expiresAtMs) { pins.delete(id); n++; }
      assert.equal(g.prune(now), n, `prune step ${step}`);
      continue;
    }
    const peer = pick(peers);
    const epoch = Math.floor(rand() * 6);
    const versions = [1, 2, 3, 9].filter(() => rand() < 0.6);
    if (versions.length === 0) versions.push(pick([1, 2, 3, 9]));
    const caps = ['cookie', 'sack', 'tickets', 'x-cap'].filter(() => rand() < 0.7);
    const critical = caps.filter(() => rand() < 0.25);
    const expected = modelNegotiate(peer, epoch, versions, caps, critical);
    const got = g.negotiate(peer, epoch,
      { versions, capabilities: caps, criticalCapabilities: critical, transcriptHash: TH }, now);
    if (typeof expected === 'string') {
      denied++;
      assert.equal(got.status, expected, `step ${step}`);
    } else {
      negotiated++;
      assert.equal(got.status, 'negotiated', `step ${step}`);
      assert.equal(got.version, expected.version, `step ${step}`);
      assert.deepEqual(got.capabilities, expected.capabilities, `step ${step}`);
    }
    const s = g.snapshot();
    assert.equal(s.pinnedPeers, pins.size, `pins step ${step}`);
    assert.ok(s.pinnedPeers <= 4);
    assert.equal(s.negotiated, negotiated, `negotiated step ${step}`);
    assert.equal(s.denied, denied, `denied step ${step}`);
  }
  assert.ok(negotiated > 500 && denied > 500, 'model run must exercise both paths');
});
