import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapManifest, verifyBootstrapManifest }
  from '../src/bootstrap-manifest.js';
import { verifyBootstrapManifestWithLifecycle }
  from '../src/bootstrap-key-lifecycle.js';

const NETWORK = 'c'.repeat(64);
const ann = (identity, host, port) =>
  createPeerAnnouncement({ identity, host, port });

function fixture() {
  const operator = createNodeIdentity();
  const s1 = createNodeIdentity(); const s2 = createNodeIdentity();
  const manifest = createBootstrapManifest({ operatorIdentity: operator,
    networkId: NETWORK, allowPrivateAddresses: true,
    announcements: [ann(s1, '203.0.113.10', 7001), ann(s2, '198.51.100.20', 7002)] });
  const pin = { pinnedOperatorNodeId: operator.nodeId, networkId: NETWORK,
    allowPrivateAddresses: true };
  return { operator, s1, s2, manifest, pin };
}

test('revoked seed dropped, revoked operator wins over pin, all-revoked fails closed', () => {
  const { operator, s1, s2, manifest, pin } = fixture();
  // Absent seed = previous behavior exactly.
  assert.equal(verifyBootstrapManifest(manifest, pin).announcements.length, 2);
  const one = verifyBootstrapManifest(manifest,
    { ...pin, revokedNodeIds: [s1.nodeId] });
  assert.equal(one.ok, true);
  assert.deepEqual(one.announcements.map(a => a.nodeId), [s2.nodeId]);
  assert.equal(one.subnetCount, 1);
  // Diversity is judged on the presented set: dropping to one subnet
  // must not silently satisfy requireSubnetDiversity.
  assert.equal(verifyBootstrapManifest(manifest,
    { ...pin, revokedNodeIds: [s1.nodeId], requireSubnetDiversity: true }).reason,
    'single-subnet-bootstrap');
  assert.equal(verifyBootstrapManifest(manifest,
    { ...pin, revokedNodeIds: [operator.nodeId] }).reason, 'operator-revoked');
  assert.equal(verifyBootstrapManifest(manifest,
    { ...pin, revokedNodeIds: [s1.nodeId, s2.nodeId] }).reason,
    'all-bootstrap-revoked');
});

test('live Set re-read per call; malformed seed fails closed; lifecycle forwards seed', () => {
  const { s1, manifest, pin } = fixture();
  const live = new Set();
  assert.equal(verifyBootstrapManifest(manifest,
    { ...pin, revokedNodeIds: live }).announcements.length, 2);
  live.add(s1.nodeId);
  assert.equal(verifyBootstrapManifest(manifest,
    { ...pin, revokedNodeIds: live }).announcements.length, 1);
  for (const bad of ['x', [42], ['zz'], new Set(['nope']),
    Array(4097).fill('a'.repeat(64))]) {
    assert.equal(verifyBootstrapManifest(manifest,
      { ...pin, revokedNodeIds: bad }).reason, 'invalid-revocation-seed');
  }
  const viaLifecycle = verifyBootstrapManifestWithLifecycle(manifest,
    { ...pin, revokedNodeIds: [s1.nodeId] });
  assert.equal(viaLifecycle.ok, true);
  assert.equal(viaLifecycle.announcements.length, 1);
});

test('creation refuses revoked operator/seed and malformed seed', () => {
  const operator = createNodeIdentity(); const s1 = createNodeIdentity();
  const base = { operatorIdentity: operator, networkId: NETWORK,
    allowPrivateAddresses: true,
    announcements: [ann(s1, '203.0.113.10', 7001)] };
  assert.throws(() => createBootstrapManifest(
    { ...base, revokedNodeIds: [operator.nodeId] }), /Operator is revoked/);
  assert.throws(() => createBootstrapManifest(
    { ...base, revokedNodeIds: [s1.nodeId] }), /seed is revoked/);
  assert.throws(() => createBootstrapManifest(
    { ...base, revokedNodeIds: 'x' }), /Invalid revokedNodeIds/);
});
