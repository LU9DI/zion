// Signed trust manifest: allowlist/relay/revocation governance must
// fail closed on tamper, rollback, expiry, wrong operator/network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createTrustManifest, verifyTrustManifest }
  from '../src/trust-manifest.js';

const networkId = 'a'.repeat(64);
function fixture(overrides = {}) {
  const operator = createNodeIdentity();
  const seed = createNodeIdentity();
  const stranger = createNodeIdentity();
  const manifest = createTrustManifest({ operatorIdentity: operator,
    networkId, sequence: 3, trustedPeerIds: [seed.nodeId],
    relayNodeIds: [seed.nodeId], revokedNodeIds: [stranger.nodeId],
    tlsRevokedFingerprints: ['ab'.repeat(32)], ...overrides });
  const pin = { pinnedOperatorNodeId: operator.nodeId, networkId,
    minSequence: 3 };
  return { operator, seed, stranger, manifest, pin };
}

test('valid manifest verifies with normalized lists', () => {
  const { manifest, pin, seed, stranger } = fixture();
  const v = verifyTrustManifest(manifest, pin);
  assert.equal(v.ok, true);
  assert.deepEqual(v.trustedPeerIds, [seed.nodeId]);
  assert.deepEqual(v.relayNodeIds, [seed.nodeId]);
  assert.deepEqual(v.revokedNodeIds, [stranger.nodeId]);
  assert.deepEqual(v.tlsRevokedFingerprints, ['AB'.repeat(32)]);
  assert.equal(v.sequence, 3);
});

test('tamper, rollback, expiry, wrong pin/network fail closed', () => {
  const { manifest, pin, operator, stranger } = fixture();
  // Re-admitting a revoked peer / dropping revocation breaks signature.
  assert.equal(verifyTrustManifest(
    { ...manifest, revokedNodeIds: [] }, pin).reason, 'invalid-signature');
  const intruder = createNodeIdentity().nodeId;
  assert.equal(verifyTrustManifest(
    { ...manifest, trustedPeerIds: [intruder],
      relayNodeIds: [intruder] }, pin).reason, 'invalid-signature');
  assert.equal(verifyTrustManifest(manifest,
    { ...pin, minSequence: 4 }).reason, 'manifest-rollback');
  assert.equal(verifyTrustManifest(manifest,
    { ...pin, pinnedOperatorNodeId: stranger.nodeId }).reason,
    'operator-not-pinned');
  assert.equal(verifyTrustManifest(manifest,
    { ...pin, networkId: 'b'.repeat(64) }).reason, 'wrong-network');
  const expired = fixture({ issuedAt: Date.now() - 2 * 3_600_000,
    ttlMs: 3_600_000 });
  assert.equal(verifyTrustManifest(expired.manifest, expired.pin).reason,
    'expired-or-time-invalid');
  assert.equal(operator.nodeId.length, 64);
});

test('create refuses ungoverned lists and unbounded lifetime', () => {
  const operator = createNodeIdentity();
  const seed = createNodeIdentity();
  const base = { operatorIdentity: operator, networkId, sequence: 1,
    trustedPeerIds: [seed.nodeId] };
  assert.throws(() => createTrustManifest({ ...base, sequence: undefined }),
    /sequence .* is required/);
  assert.throws(() => createTrustManifest(
    { ...base, ttlMs: 8 * 24 * 3_600_000 }), /TTL at most 7 days/);
  assert.throws(() => createTrustManifest({ ...base, trustedPeerIds: [] }),
    /trustedPeerIds must be a non-empty/);
  assert.throws(() => createTrustManifest(
    { ...base, relayNodeIds: [createNodeIdentity().nodeId] }),
    /relay-not-trusted/);
  assert.throws(() => createTrustManifest(
    { ...base, relayNodeIds: [seed.nodeId],
      revokedNodeIds: [seed.nodeId] }), /relay-revoked/);
  assert.throws(() => createTrustManifest(
    { ...base, revokedNodeIds: [operator.nodeId] }), /operator-revoked/);
  assert.throws(() => createTrustManifest(
    { ...base, tlsRevokedFingerprints: ['ab'.repeat(32), 'AB'.repeat(32)] }),
    /unique SHA-256 fingerprints/);
});
