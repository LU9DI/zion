import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { EpochSessionIdleSweeper }
  from '../src/epoch-session-idle-sweeper.js';

// Local only (in-process, synthetic keys, fake clock): proves idle
// epoch sessions expire and free their slot instead of pinning it
// forever. Not WAN/NAT and not the external canary (Lucas gate:
// hosts/cost/CA/genesis/TTL).
const peerId = () => createNodeIdentity().nodeId;
const clock = (start = 1000000) => {
  let t = start;
  return { now: () => t, advance: ms => { t += ms; },
    set: ms => { t = ms; } };
};
const sweeper = (c, extra = {}) => new EpochSessionIdleSweeper(
  { enabled: true, idleTtlMs: 60000, now: c.now, ...extra });

test('opt-in and fail-closed at construction', () => {
  const off = new EpochSessionIdleSweeper();
  const peer = peerId();
  assert.throws(() => off.track(peer), /disabled/);
  assert.throws(() => off.touch(peer), /disabled/);
  assert.throws(() => off.sweep(), /disabled/);
  assert.equal(off.untrack(peer), false); // teardown never wedges
  assert.equal(off.snapshot().enabled, false);
  assert.throws(() => new EpochSessionIdleSweeper({ enabled: 'yes' }),
    TypeError);
  assert.throws(() => new EpochSessionIdleSweeper({ idleTtlMs: 999 }),
    TypeError);
  assert.throws(() => new EpochSessionIdleSweeper({ maxTracked: 0 }),
    TypeError);
  assert.throws(() => new EpochSessionIdleSweeper({ bogus: true }),
    TypeError);
});

test('idle session expires at TTL; active peer is untouched', () => {
  const c = clock();
  const s = sweeper(c);
  const idle = peerId(); const active = peerId();
  s.track(idle); s.track(active);
  c.advance(30000);
  s.touch(active);
  c.advance(30000); // idle hits exactly 60 s, active at 30 s
  const out = s.sweep();
  assert.deepEqual(out.expired, [idle]);
  assert.deepEqual(out.failed, []);
  assert.equal(s.has(idle), false);
  assert.equal(s.has(active), true);
  assert.equal(s.snapshot().expiredTotal, 1);
  // Re-tracking after expiry is a fresh explicit local decision.
  s.track(idle);
  assert.equal(s.has(idle), true);
});

test('activity cannot create a session; malformed IDs throw', () => {
  const c = clock();
  const s = sweeper(c);
  assert.throws(() => s.touch(peerId()), /unknown peer/);
  for (const bad of [null, undefined, '', 'xyz', 'A'.repeat(64),
    'a'.repeat(63), 42]) {
    assert.throws(() => s.track(bad), TypeError);
    assert.throws(() => s.touch(bad), TypeError);
    assert.throws(() => s.has(bad), TypeError);
  }
  assert.equal(s.snapshot().tracked, 0);
  const peer = peerId();
  s.track(peer);
  assert.throws(() => s.track(peer), /already tracked/);
});

test('full table fails closed, never evicts a live session', () => {
  const c = clock();
  const s = sweeper(c, { maxTracked: 2 });
  const a = peerId(); const b = peerId(); const d = peerId();
  s.track(a); s.track(b);
  assert.throws(() => s.track(d), /maxTracked/);
  assert.equal(s.snapshot().capacityRejections, 1);
  assert.equal(s.has(a), true);
  assert.equal(s.has(b), true);
  // Once both are idle-expired, track() reclaims tracking slots.
  c.advance(60000);
  s.track(d);
  assert.equal(s.has(d), true);
  assert.equal(s.snapshot().tracked, 1);
  assert.equal(s.snapshot().expiredTotal, 2);
});

test('onExpire runs before drop; a throw keeps the entry tracked', () => {
  const c = clock();
  const s = sweeper(c);
  const bad = peerId(); const good = peerId();
  s.track(bad); s.track(good);
  c.advance(60000);
  const seen = [];
  const out = s.sweep(id => {
    seen.push([id, s.has(id)]); // still tracked during callback
    if (id === bad) throw new Error('unregister failed');
  });
  assert.deepEqual(seen.map(([, tracked]) => tracked), [true, true]);
  assert.deepEqual(out.expired, [good]);
  assert.deepEqual(out.failed, [bad]);
  assert.equal(s.has(bad), true); // never forgotten while registered
  assert.equal(s.snapshot().expireFailures, 1);
  // Retry with a working unregister succeeds.
  assert.deepEqual(s.sweep(() => {}).expired, [bad]);
  assert.throws(() => s.sweep('nope'), TypeError);
});

test('clock regression neither expires nor rewinds activity', () => {
  const c = clock();
  const s = sweeper(c);
  const peer = peerId();
  s.track(peer);
  c.advance(50000);
  s.touch(peer);
  c.set(0); // wall clock jumps backwards
  assert.deepEqual(s.sweep().expired, []);
  s.touch(peer); // must not move last activity backwards
  c.set(1000000 + 50000 + 59999);
  assert.deepEqual(s.sweep().expired, []);
  c.advance(1);
  assert.deepEqual(s.sweep().expired, [peer]);
  const broken = new EpochSessionIdleSweeper({ enabled: true,
    now: () => Number.NaN });
  assert.throws(() => broken.track(peerId()), TypeError);
  assert.throws(() => broken.sweep(), TypeError);
});

test('sweep frees a registry slot for an honest peer (composition)',
  () => {
    // Minimal stand-in for the queued registries' interface:
    // register/unregister with a hard peer cap, no idle expiry.
    const registry = { peers: new Set(), maxPeers: 2,
      register(id) {
        if (this.peers.size >= this.maxPeers) {
          throw new Error('maxPeers reached');
        }
        this.peers.add(id);
      },
      unregister(id) { return this.peers.delete(id); } };
    const c = clock();
    const s = sweeper(c, { maxTracked: 2 });
    const dead1 = peerId(); const dead2 = peerId(); const honest = peerId();
    for (const id of [dead1, dead2]) {
      registry.register(id); s.track(id);
    }
    // Without expiry the honest peer is locked out by zombies.
    assert.throws(() => registry.register(honest), /maxPeers/);
    c.advance(60000);
    const out = s.sweep(id => registry.unregister(id));
    assert.equal(out.expired.length, 2);
    registry.register(honest); s.track(honest);
    assert.equal(registry.peers.has(honest), true);
    // Snapshot is counts only: no peer IDs leak.
    assert.ok(!JSON.stringify(s.snapshot()).includes(honest));
  });
