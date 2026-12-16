import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapManifest, verifyBootstrapManifest }
  from '../src/bootstrap-manifest.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';

const NETWORK = 'c'.repeat(64);
const ann = (identity, host, port) =>
  createPeerAnnouncement({ identity, host, port });

test('manifest verifies against pinned operator; tamper/expiry/wrong pin/network fail closed', () => {
  const operator = createNodeIdentity();
  const seed1 = createNodeIdentity(); const seed2 = createNodeIdentity();
  const manifest = createBootstrapManifest({ operatorIdentity: operator,
    networkId: NETWORK,
    announcements: [ann(seed1, '203.0.113.10', 7001), ann(seed2, '198.51.100.20', 7002)],
    allowPrivateAddresses: true });
  const pin = { pinnedOperatorNodeId: operator.nodeId, networkId: NETWORK,
    allowPrivateAddresses: true };
  const ok = verifyBootstrapManifest(manifest, pin);
  assert.equal(ok.ok, true);
  assert.equal(ok.announcements.length, 2);
  assert.equal(ok.subnetCount, 2);

  // Substituted seed endpoint breaks the operator signature.
  const tampered = { ...manifest, announcements: manifest.announcements.map(
    (a, i) => i === 0 ? { ...a, port: 9999 } : a) };
  assert.equal(verifyBootstrapManifest(tampered, pin).ok, false);
  assert.equal(verifyBootstrapManifest(manifest,
    { ...pin, pinnedOperatorNodeId: seed1.nodeId }).reason, 'operator-not-pinned');
  assert.equal(verifyBootstrapManifest(manifest,
    { ...pin, networkId: 'd'.repeat(64) }).reason, 'wrong-network');
  assert.equal(verifyBootstrapManifest(manifest,
    { ...pin, now: manifest.expiresAt + 1 }).reason, 'expired-or-time-invalid');
  // Extra presented fields are refused, not ignored.
  assert.equal(verifyBootstrapManifest({ ...manifest, extra: 1 }, pin).ok, false);
});

test('single-subnet seed set is reported and rejectable; duplicates refused at creation', () => {
  const operator = createNodeIdentity();
  const s1 = createNodeIdentity(); const s2 = createNodeIdentity();
  const manifest = createBootstrapManifest({ operatorIdentity: operator,
    networkId: NETWORK, allowPrivateAddresses: true,
    announcements: [ann(s1, '203.0.113.10', 7001), ann(s2, '203.0.113.11', 7002)] });
  const pin = { pinnedOperatorNodeId: operator.nodeId, networkId: NETWORK,
    allowPrivateAddresses: true };
  assert.equal(verifyBootstrapManifest(manifest, pin).subnetCount, 1);
  assert.equal(verifyBootstrapManifest(manifest,
    { ...pin, requireSubnetDiversity: true }).reason, 'single-subnet-bootstrap');
  assert.throws(() => createBootstrapManifest({ operatorIdentity: operator,
    networkId: NETWORK, allowPrivateAddresses: true,
    announcements: [ann(s1, '203.0.113.10', 7001), ann(s1, '203.0.113.12', 7003)] }),
    /Duplicate/);
});

test('joinFromManifest E2E loopback: valid manifest joins, expired manifest dials nothing', async t => {
  const operator = createNodeIdentity();
  const idB = createNodeIdentity(); const idC = createNodeIdentity();
  const idA = createNodeIdentity();
  const node = identity => createBootstrapNode({ identity,
    bookOptions: { allowPrivateAddresses: true } });
  const nodeC = node(idC); const addrC = await nodeC.listen();
  t.after(() => nodeC.close());
  const nodeB = node(idB);
  nodeB.book.add(ann(idC, '127.0.0.1', addrC.port), { source: 'bootstrap' });
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());

  const manifest = createBootstrapManifest({ operatorIdentity: operator,
    networkId: NETWORK, allowPrivateAddresses: true,
    announcements: [ann(idB, '127.0.0.1', addrB.port)] });
  const nodeA = node(idA); t.after(() => nodeA.close());
  const joined = await nodeA.joinFromManifest(manifest,
    { pinnedOperatorNodeId: operator.nodeId, networkId: NETWORK, timeoutMs: 2000 });
  assert.equal(joined.ok, true);
  assert.equal(joined.learned, 1);
  assert.equal(nodeA.book.get(idC.nodeId).port, addrC.port);

  const stale = createBootstrapManifest({ operatorIdentity: operator,
    networkId: NETWORK, allowPrivateAddresses: true,
    issuedAt: Date.now() - 2 * 3_600_000, ttlMs: 3_600_000,
    announcements: [createPeerAnnouncement({ identity: idB, host: '127.0.0.1',
      port: addrB.port, issuedAt: Date.now() - 2 * 3_600_000 })] });
  const nodeD = node(createNodeIdentity()); t.after(() => nodeD.close());
  const refused = await nodeD.joinFromManifest(stale,
    { pinnedOperatorNodeId: operator.nodeId, networkId: NETWORK, timeoutMs: 500 });
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, 'expired-or-time-invalid');
  assert.equal(nodeD.book.size, 0, 'expired manifest must not seed or dial');
});

test('signed sequence: anti-rollback pin refuses older/unsequenced manifests', () => {
  const operator = createNodeIdentity();
  const seed = createNodeIdentity();
  const networkId = 'a'.repeat(64);
  const mk = sequence => createBootstrapManifest({
    operatorIdentity: operator, networkId, sequence,
    announcements: [createPeerAnnouncement(
      { identity: seed, host: '8.8.8.8', port: 4747 })] });
  const pin = { pinnedOperatorNodeId: operator.nodeId, networkId };
  const v2 = mk(2); const v1 = mk(1); const unsequenced = mk(null);
  assert.equal(verifyBootstrapManifest(v2, pin).sequence, 2);
  assert.equal(verifyBootstrapManifest(unsequenced, pin).sequence, null);
  // Still-valid older manifest against the accepted pin = rollback.
  assert.equal(verifyBootstrapManifest(v1,
    { ...pin, minSequence: 2 }).reason, 'manifest-rollback');
  assert.equal(verifyBootstrapManifest(unsequenced,
    { ...pin, minSequence: 0 }).reason, 'manifest-rollback');
  assert.equal(verifyBootstrapManifest(v2,
    { ...pin, minSequence: 2 }).ok, true);
  // Sequence is inside the signature: inflating it forges nothing.
  assert.equal(verifyBootstrapManifest({ ...v1, sequence: 99 },
    { ...pin, minSequence: 2 }).reason, 'invalid-signature');
  assert.equal(verifyBootstrapManifest(v2,
    { ...pin, minSequence: -1 }).reason, 'invalid-min-sequence');
  assert.throws(() => mk(-1), /sequence/);
  assert.throws(() => mk(1.5), /sequence/);
});
