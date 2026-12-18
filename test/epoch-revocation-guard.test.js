import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { EpochCellWire } from '../src/epoch-cell-wire.js';
import { EpochRevocationGuard } from '../src/epoch-revocation-guard.js';

// Local only (in-process, synthetic keys): proves a revoked peer
// stays out of the epoch plane for the tombstone window instead of
// rejoining on reconnect. Not WAN/NAT and not the external canary
// (Lucas gate: hosts/cost/CA/genesis/TTL).
const peerId = () => createNodeIdentity().nodeId;
const clock = (start = 1000000) => {
  let t = start;
  return { now: () => t, advance: ms => { t += ms; } };
};

test('guard is opt-in and fail-closed at construction', () => {
  const off = new EpochRevocationGuard();
  const peer = peerId();
  assert.throws(() => off.revoke(peer), /disabled/);
  assert.throws(() => off.assertAllowed(peer), /disabled/);
  assert.throws(() => off.isRevoked(peer), /disabled/);
  assert.throws(() => off.prune(), /disabled/);
  assert.equal(off.snapshot().enabled, false);
  assert.throws(() => new EpochRevocationGuard({ enabled: 'yes' }),
    TypeError);
  assert.throws(() => new EpochRevocationGuard(
    { maxTombstones: 0 }), TypeError);
  assert.throws(() => new EpochRevocationGuard({ ttlMs: 1000 }),
    TypeError);
  assert.throws(() => new EpochRevocationGuard({ bogus: true }),
    TypeError);
});

test('revoked peer is denied; other peers are unaffected', () => {
  const guard = new EpochRevocationGuard({ enabled: true });
  const bad = peerId(); const good = peerId();
  assert.equal(guard.assertAllowed(bad), true);
  const out = guard.revoke(bad, { reason: 'compromised' });
  assert.equal(out.alreadyRevoked, false);
  assert.equal(guard.isRevoked(bad), true);
  assert.throws(() => guard.assertAllowed(bad), /revoked/);
  assert.equal(guard.assertAllowed(good), true);
  assert.equal(guard.snapshot().deniedChecks, 1);
  assert.throws(() => guard.revoke(good, { reason: 'whatever' }),
    TypeError);
});

test('malformed peer IDs throw everywhere, never read as allowed', () => {
  const guard = new EpochRevocationGuard({ enabled: true });
  for (const bad of [null, undefined, '', 'xyz', 'A'.repeat(64),
    'a'.repeat(63), 42]) {
    assert.throws(() => guard.revoke(bad), TypeError);
    assert.throws(() => guard.isRevoked(bad), TypeError);
    assert.throws(() => guard.assertAllowed(bad), TypeError);
  }
  assert.equal(guard.snapshot().tombstones, 0);
});

test('re-revoke extends but never shortens; no early release', () => {
  const c = clock();
  const guard = new EpochRevocationGuard({ enabled: true,
    ttlMs: 60000, now: c.now });
  const peer = peerId();
  const first = guard.revoke(peer);
  c.advance(30000);
  const second = guard.revoke(peer);
  assert.equal(second.alreadyRevoked, true);
  assert.ok(second.expiresAt > first.expiresAt);
  assert.equal(guard.snapshot().revokedTotal, 1);
  assert.equal(typeof guard.unrevoke, 'undefined');
  // Past the first expiry, still tombstoned by the extension.
  c.advance(30001);
  assert.equal(guard.isRevoked(peer), true);
});

test('tombstone expires by TTL and prune only drops expired', () => {
  const c = clock();
  const guard = new EpochRevocationGuard({ enabled: true,
    ttlMs: 60000, now: c.now });
  const a = peerId(); const b = peerId();
  guard.revoke(a);
  c.advance(30000);
  guard.revoke(b);
  assert.equal(guard.prune(), 0);
  c.advance(30001);
  assert.equal(guard.prune(), 1);
  assert.equal(guard.assertAllowed(a), true);
  assert.throws(() => guard.assertAllowed(b), /revoked/);
  assert.equal(guard.snapshot().expiredTotal, 1);
});

test('full table fails closed instead of evicting a live tombstone', () => {
  const c = clock();
  const guard = new EpochRevocationGuard({ enabled: true,
    maxTombstones: 2, ttlMs: 60000, now: c.now });
  const [a, b, d] = [peerId(), peerId(), peerId()];
  guard.revoke(a); guard.revoke(b);
  assert.throws(() => guard.revoke(d), /full/);
  // Neither live tombstone was evicted to make room.
  assert.equal(guard.isRevoked(a), true);
  assert.equal(guard.isRevoked(b), true);
  // After expiry, room is reclaimed and revoke succeeds.
  c.advance(60001);
  assert.equal(guard.revoke(d).alreadyRevoked, false);
  assert.equal(guard.snapshot().tombstones, 1);
});

test('snapshot carries counts only, never peer IDs', () => {
  const guard = new EpochRevocationGuard({ enabled: true });
  const peer = peerId();
  guard.revoke(peer, { reason: 'compromised' });
  const snap = guard.snapshot();
  assert.ok(!JSON.stringify(snap).includes(peer));
  assert.equal(snap.tombstones, 1);
  assert.equal(snap.revokedTotal, 1);
  assert.ok(Object.isFrozen(snap));
});

test('guard in front of a real epoch wire blocks reconnect rejoin', () => {
  // Composition a future registry wiring would use: check the guard
  // before handing a frame to the peer's EpochCellWire. The revoked
  // peer's frame never reaches the wire; an allowed peer's does
  // (and is then rejected by the wire itself as wrong-peer, proving
  // it got through the guard).
  const guard = new EpochRevocationGuard({ enabled: true });
  const revoked = peerId(); const other = peerId();
  const wire = new EpochCellWire({
    transport: { allowEpochCells: true, send: () => true },
    expectedPeerNodeId: revoked, enabled: true });
  guard.revoke(revoked, { reason: 'compromised' });
  const route = (payload, fromNodeId) => {
    guard.assertAllowed(fromNodeId);
    return wire.handleFrame(payload, { fromNodeId });
  };
  assert.throws(() => route(Buffer.alloc(0), revoked), /revoked/);
  assert.equal(wire.snapshot().rejected, 0);
  route(Buffer.alloc(0), other);
  assert.equal(wire.snapshot().rejected, 1);
});
