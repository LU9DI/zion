// Hot-apply of the signed trust manifest on a live public node: valid
// successor swaps allowlist/relay/revocations without restart and drops
// revoked/removed sessions; invalid/rollback/expired candidates keep
// the previous manifest governing; expiry with no successor fails
// closed until a valid successor recovers admission.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createNodeIdentity, createDualNodeIdentity } from '../src/peer-security.js';
import { skipWithoutPq } from './helpers/pq-support.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapManifest } from '../src/bootstrap-manifest.js';
import { createTrustManifest } from '../src/trust-manifest.js';
import { calculateNetworkId } from '../src/protocol-genesis.js';
import { createPublicNetworkNode } from '../src/public-network-profile.js';

let openssl = false;
try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); openssl = true; } catch {}

const genesis = () => ({
  schemaVersion: 1, networkName: 'Zion hot-apply test', protocolMajor: 1,
  genesisTime: 1800000000, serialization: 'canonical-json-v1',
  crypto: { identity: 'Ed25519', signature: 'Ed25519', hash: 'SHA-256', aead: 'AES-256-GCM' },
  contentAddress: { algorithm: 'SHA-256', encoding: 'lowercase-hex' },
  erasureCoding: { algorithm: 'Reed-Solomon', dataShards: 10, parityShards: 20 },
  limits: { maxFrameBytes: 262144, maxMessageBytes: 262144, maxTtlMs: 600000, maxHops: 16 },
  replay: { maxClockSkewMs: 120000, nonceBytes: 32, retentionMs: 120000 },
  rules: { gossipIsDiscoveryOnly: true, localResourceLimitsAreAuthoritative: true, breakingChangesRequireNewNetwork: true },
});

function material(dir, nodeId) {
  const run = a => execFileSync('openssl', a, { cwd: dir, stdio: 'ignore' });
  run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key',
    '-out', 'ca.crt', '-subj', '/CN=Zion Hot Apply CA', '-days', '30',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
  run(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key',
    '-out', 'leaf.csr', '-subj', '/CN=leaf']);
  writeFileSync(join(dir, 'leaf.ext'),
    `basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost,URI:zion:node:${nodeId}\n`);
  run(['x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
    '-CAcreateserial', '-out', 'leaf.crt', '-days', '30', '-sha256',
    '-extfile', 'leaf.ext']);
  const read = f => readFileSync(join(dir, f));
  return { key: read('leaf.key'), cert: read('leaf.crt'), ca: read('ca.crt') };
}

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'zion-hotapply-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  // Official/public profile is post-quantum only (issue #262).
  const identity = createDualNodeIdentity();
  const operator = createNodeIdentity();
  const seed = createNodeIdentity();
  const peerB = createNodeIdentity();
  const peerC = createNodeIdentity();
  const g = genesis();
  const networkId = calculateNetworkId(g).slice('zion:'.length);
  let nowMs;
  const trustFor = (overrides = {}) => createTrustManifest({
    operatorIdentity: operator, networkId, sequence: 1,
    issuedAt: nowMs, ttlMs: 3_600_000,
    trustedPeerIds: [seed.nodeId, peerB.nodeId],
    relayNodeIds: [seed.nodeId], ...overrides });
  const tlsOptions = material(dir, identity.nodeId);
  nowMs = Date.now(); // after cert issuance, so the leaf is valid at now()
  const base = { identity, host: '8.8.4.4', port: 4747,
    protocolGenesis: g,
    integrityGuard: { async checkHealthy() {}, assertHealthy() {} },
    tlsOptions,
    trustManifest: trustFor(), trustMinSequence: 1, allowRelay: true,
    bootstrapManifest: createBootstrapManifest({
      operatorIdentity: operator, networkId, sequence: 1,
      announcements: [createPeerAnnouncement(
        { identity: seed, host: '8.8.8.8', port: 4747 })] }),
    pinnedOperatorNodeId: operator.nodeId, bootstrapMinSequence: 1,
    now: () => nowMs };
  return { base, identity, operator, seed, peerB, peerC, trustFor,
    advance: ms => { nowMs += ms; } };
}

// Live-session stand-in: revoke/update paths only read boundNodeId,
// tlsFingerprint and destroyed, and call destroy().
function fakeSession(transport, nodeId, tlsFingerprint = null) {
  const socket = { destroyed: false,
    __zionSession: { boundNodeId: nodeId, tlsFingerprint },
    destroy() { this.destroyed = true; } };
  transport.connections.add(socket);
  return socket;
}

test('valid successor hot-applies: revocation drops session, allowlist/relay swap', { skip: !openssl || skipWithoutPq.skip }, t => {
  const { base, seed, peerB, peerC, trustFor } = fixture(t);
  const node = createPublicNetworkNode(base);
  const seedSocket = fakeSession(node.transport, seed.nodeId);
  const bSocket = fakeSession(node.transport, peerB.nodeId, 'AB'.repeat(32));
  assert.equal(node.relayAuthorizeRegistration(seed.nodeId), true);
  const applied = node.applyTrustManifest(trustFor({ sequence: 2,
    trustedPeerIds: [seed.nodeId, peerC.nodeId],
    relayNodeIds: [peerC.nodeId], revokedNodeIds: [peerB.nodeId],
    tlsRevokedFingerprints: ['ab'.repeat(32)] }));
  assert.equal(applied.ok, true);
  assert.equal(applied.sequence, 2);
  assert.ok(applied.destroyedSessions >= 1);
  assert.equal(bSocket.destroyed, true); // revoked: session dropped
  assert.equal(seedSocket.destroyed, false); // still trusted: untouched
  assert.equal(node.transport.trustedPeerIds.has(peerC.nodeId), true);
  assert.equal(node.transport.trustedPeerIds.has(peerB.nodeId), false);
  assert.equal(node.transport.revokedNodeIds.has(peerB.nodeId), true);
  assert.equal(node.relayAuthorizeRegistration(seed.nodeId), false);
  assert.equal(node.relayAuthorizeRegistration(peerC.nodeId), true);
  // Removal without revocation also drops the session; empty relay is
  // fail-closed; dropping peerB's revocation does not re-admit it.
  const cSocket = fakeSession(node.transport, peerC.nodeId);
  const applied3 = node.applyTrustManifest(trustFor({ sequence: 3,
    trustedPeerIds: [seed.nodeId], relayNodeIds: [] }));
  assert.equal(applied3.ok, true);
  assert.equal(cSocket.destroyed, true);
  assert.equal(seedSocket.destroyed, false);
  assert.equal(node.relayAuthorizeRegistration(peerC.nodeId), false);
  assert.equal(node.transport.revokedNodeIds.has(peerB.nodeId), true);
  assert.equal(node.trustManifestState().sequence, 3);
});

test('invalid, replay, rollback and expired candidates keep previous manifest', { skip: !openssl || skipWithoutPq.skip }, t => {
  const { base, identity, operator, seed, peerB, trustFor } = fixture(t);
  const node = createPublicNetworkNode(base);
  const before = node.trustManifestState();
  const intruder = createNodeIdentity();
  const candidates = [
    // Replay of the applied sequence and rollback below it.
    [trustFor({ sequence: 1 }), 'manifest-rollback'],
    // Tampered successor (re-admits via unsigned edit).
    [{ ...trustFor({ sequence: 2 }), trustedPeerIds: [intruder.nodeId],
      relayNodeIds: [intruder.nodeId] },
      'invalid-signature'],
    // Expired successor.
    [trustFor({ sequence: 2, issuedAt: Date.now() - 7_200_000 }),
      'expired-or-time-invalid'],
    // Wrong operator.
    [createTrustManifest({ operatorIdentity: intruder,
      networkId: base.trustManifest.networkId, sequence: 2,
      trustedPeerIds: [seed.nodeId] }), 'operator-not-pinned'],
    // Own node revoked / trusted, own certificate revoked.
    [trustFor({ sequence: 2, revokedNodeIds: [identity.nodeId] }),
      'own-node-revoked'],
    [trustFor({ sequence: 2,
      trustedPeerIds: [seed.nodeId, identity.nodeId] }), 'own-node-trusted'],
    [trustFor({ sequence: 2, tlsRevokedFingerprints: [
      node.profile.tlsFingerprint256] }), 'own-certificate-revoked'],
    [null, 'invalid-manifest'],
  ];
  for (const [manifest, reason] of candidates) {
    const result = node.applyTrustManifest(manifest);
    assert.equal(result.ok, false, reason);
    assert.equal(result.reason, reason);
    assert.equal(result.sequence, 1);
    assert.deepEqual(node.trustManifestState(), before);
  }
  assert.equal(node.transport.trustedPeerIds.has(peerB.nodeId), true);
  assert.equal(node.relayAuthorizeRegistration(seed.nodeId), true);
  assert.equal(operator.nodeId.length, 64);
});

test('relay ids refused whole when relay disabled; expiry fences, successor recovers', { skip: !openssl || skipWithoutPq.skip }, t => {
  const { base, seed, peerB, trustFor, advance } = fixture(t);
  const noRelay = createPublicNetworkNode({ ...base, allowRelay: false,
    trustManifest: trustFor({ relayNodeIds: [] }) });
  const refused = noRelay.applyTrustManifest(trustFor({ sequence: 2,
    relayNodeIds: [seed.nodeId] }));
  assert.deepEqual([refused.ok, refused.reason], [false, 'relay-not-enabled']);
  assert.equal(noRelay.trustManifestState().sequence, 1);

  const node = createPublicNetworkNode(base);
  assert.equal(node.transport.authorizePeer(peerB.nodeId), true);
  advance(3_600_001); // applied manifest (TTL 1h) now expired
  assert.equal(node.trustManifestState().expired, true);
  assert.equal(node.transport.authorizePeer(peerB.nodeId), false);
  assert.equal(node.relayAuthorizeRegistration(seed.nodeId), false);
  // A valid higher-sequence successor recovers admission, no restart.
  const applied = node.applyTrustManifest(trustFor({ sequence: 2 }));
  assert.equal(applied.ok, true);
  assert.equal(applied.expired, false);
  assert.equal(node.transport.authorizePeer(peerB.nodeId), true);
  assert.equal(node.relayAuthorizeRegistration(seed.nodeId), true);
});
