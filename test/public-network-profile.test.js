import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PeerTransport } from '../src/peer-transport.js';
import { createNodeIdentity, createDualNodeIdentity } from '../src/peer-security.js';
import { skipWithoutPq } from './helpers/pq-support.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapManifest } from '../src/bootstrap-manifest.js';
import { createTrustManifest } from '../src/trust-manifest.js';
import { calculateNetworkId } from '../src/protocol-genesis.js';
import { validatePublicNetworkProfile, createPublicNetworkNode,
  createPublicNetworkRelayEndpoint }
  from '../src/public-network-profile.js';

let openssl = false;
try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); openssl = true; } catch {}

const genesis = () => ({
  schemaVersion: 1, networkName: 'Zion public test', protocolMajor: 1,
  genesisTime: 1800000000, serialization: 'canonical-json-v1',
  crypto: { identity: 'Ed25519', signature: 'Ed25519', hash: 'SHA-256', aead: 'AES-256-GCM' },
  contentAddress: { algorithm: 'SHA-256', encoding: 'lowercase-hex' },
  erasureCoding: { algorithm: 'Reed-Solomon', dataShards: 10, parityShards: 20 },
  limits: { maxFrameBytes: 262144, maxMessageBytes: 262144, maxTtlMs: 600000, maxHops: 16 },
  replay: { maxClockSkewMs: 120000, nonceBytes: 32, retentionMs: 120000 },
  rules: { gossipIsDiscoveryOnly: true, localResourceLimitsAreAuthoritative: true, breakingChangesRequireNewNetwork: true },
});
const guard = () => ({ async checkHealthy() {}, assertHealthy() {} });

/** CA + leaf bound to nodeId (or unbound when nodeId is null). */
function material(dir, nodeId) {
  const run = a => execFileSync('openssl', a, { cwd: dir, stdio: 'ignore' });
  run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key',
    '-out', 'ca.crt', '-subj', '/CN=Zion Public Test CA', '-days', '30',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
  run(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key',
    '-out', 'leaf.csr', '-subj', '/CN=leaf']);
  const san = ['DNS:localhost', ...(nodeId ? [`URI:zion:node:${nodeId}`] : [])].join(',');
  writeFileSync(join(dir, 'leaf.ext'),
    `basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=${san}\n`);
  run(['x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
    '-CAcreateserial', '-out', 'leaf.crt', '-days', '30', '-sha256',
    '-extfile', 'leaf.ext']);
  const read = f => readFileSync(join(dir, f));
  return { key: read('leaf.key'), cert: read('leaf.crt'), ca: read('ca.crt') };
}

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'zion-pubnet-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  // Official/public profile is post-quantum only (issue #262).
  const identity = createDualNodeIdentity();
  const operator = createNodeIdentity();
  const seed = createNodeIdentity();
  const g = genesis();
  const manifest = createBootstrapManifest({ operatorIdentity: operator,
    networkId: calculateNetworkId(g).slice('zion:'.length),
    sequence: 1,
    announcements: [createPeerAnnouncement(
      { identity: seed, host: '8.8.8.8', port: 4747 })] });
  const trustManifestFor = (overrides = {}) => createTrustManifest({
    operatorIdentity: operator, sequence: 1,
    networkId: calculateNetworkId(g).slice('zion:'.length),
    trustedPeerIds: [seed.nodeId], ...overrides });
  const base = { identity, host: '8.8.4.4', port: 4747,
    protocolGenesis: g, integrityGuard: guard(),
    tlsOptions: material(dir, identity.nodeId),
    trustManifest: trustManifestFor(), trustMinSequence: 1,
    bootstrapManifest: manifest,
    pinnedOperatorNodeId: operator.nodeId, bootstrapMinSequence: 1 };
  return { base, identity, operator, seed, dir, trustManifestFor };
}

test('valid profile forces official+mTLS binding and constructs without listening', { skip: !openssl || skipWithoutPq.skip }, t => {
  const { base, seed } = fixture(t);
  const profile = validatePublicNetworkProfile(base);
  assert.equal(profile.networkMode, 'official');
  assert.equal(profile.requireTlsIdentityBinding, true);
  assert.equal(profile.requirePostQuantum, true);
  assert.equal(profile.bootstrapAnnouncements[0].nodeId, seed.nodeId);
  assert.equal('key' in profile, false);
  const { transport, relayAuthorizeRegistration } =
    createPublicNetworkNode(base);
  assert.equal(transport.networkMode, 'official');
  assert.equal(transport.requireTlsIdentityBinding, true);
  assert.equal(transport.requirePostQuantum, true);
  assert.equal(transport.allowRelay, false);
  assert.equal(transport.server, null); // constructed, not listening
  assert.equal(relayAuthorizeRegistration, null);
});

test('every downgrade is refused at construction', { skip: !openssl || skipWithoutPq.skip }, t => {
  const { base, identity, seed, operator, trustManifestFor } = fixture(t);
  const bad = [
    [{ networkMode: 'legacy' }, /networkMode downgrade/],
    [{ requireTlsIdentityBinding: false }, /requireTlsIdentityBinding downgrade/],
    [{ requirePostQuantum: false }, /requirePostQuantum downgrade/],
    [{ identity: createNodeIdentity() }, /classical-only identity refused/],
    [{ protocolGenesis: null }, /protocolGenesis is required/],
    [{ protocolGenesis: { schemaVersion: 1 } }, /invalid protocolGenesis/],
    [{ integrityGuard: null }, /integrityGuard is required/],
    [{ tlsOptions: null }, /tlsOptions .* is required/],
    [{ tlsOptions: { ...base.tlsOptions, ca: undefined } }, /tlsOptions\.ca/],
    [{ tlsOptions: { ...base.tlsOptions, rejectUnauthorized: false } }, /may only carry/],
    [{ tlsOptions: { ...base.tlsOptions, checkServerIdentity: () => undefined } }, /may only carry/],
    [{ trustedPeerIds: [seed.nodeId] }, /unknown option/],
    [{ relayNodeIds: [seed.nodeId] }, /unknown option/],
    [{ revokedNodeIds: [] }, /unknown option/],
    [{ trustManifest: null }, /trustManifest is required/],
    [{ trustMinSequence: undefined }, /trustMinSequence/],
    [{ trustMinSequence: 2 }, /trust manifest refused: manifest-rollback/],
    [{ trustManifest: { ...base.trustManifest,
        trustedPeerIds: [operator.nodeId] } }, /invalid-signature/],
    [{ trustManifest: trustManifestFor(
        { trustedPeerIds: [identity.nodeId, seed.nodeId] }) }, /own nodeId/],
    [{ trustManifest: trustManifestFor(
        { issuedAt: Date.now() - 2 * 3_600_000, ttlMs: 3_600_000 }) },
      /trust manifest refused: expired-or-time-invalid/],
    [{ host: '127.0.0.1' }, /public address/],
    [{ host: '192.168.1.10' }, /public address/],
    [{ host: '0.0.0.0' }, /public address/],
    [{ host: 'node.example.com' }, /public IP literal/],
    [{ port: 0 }, /explicit public port/],
    [{ pinnedOperatorNodeId: undefined }, /pinnedOperatorNodeId/],
    [{ pinnedOperatorNodeId: seed.nodeId }, /operator-not-pinned/],
    [{ bootstrapManifest: null }, /bootstrapManifest is required/],
    [{ bootstrapMinSequence: undefined }, /bootstrapMinSequence/],
    [{ bootstrapMinSequence: 2 }, /manifest-rollback/],
    [{ allowGossip: true }, /unknown option/],
    [{ allowRelay: true }, /relayNodeIds must be non-empty/],
    [{ trustManifest: trustManifestFor({ relayNodeIds: [seed.nodeId] }) },
      /allowRelay is false/],
  ];
  for (const [patch, pattern] of bad) {
    assert.throws(() => validatePublicNetworkProfile({ ...base, ...patch }),
      pattern, JSON.stringify(Object.keys(patch)));
  }
});

test('unbound cert, wrong-network manifest, untrusted seed fail closed', { skip: !openssl || skipWithoutPq.skip }, t => {
  const { base, identity, operator, seed, dir } = fixture(t);
  assert.throws(() => validatePublicNetworkProfile(
    { ...base, tlsOptions: material(dir, null) }), /node-binding-mismatch/);
  const otherGenesis = { ...genesis(), networkName: 'Other network' };
  assert.throws(() => validatePublicNetworkProfile(
    { ...base, protocolGenesis: otherGenesis }), /wrong-network/);
  const stranger = createNodeIdentity();
  const manifest = createBootstrapManifest({ operatorIdentity: operator,
    networkId: calculateNetworkId(base.protocolGenesis).slice(5),
    sequence: 1,
    announcements: [createPeerAnnouncement(
      { identity: stranger, host: '8.8.8.8', port: 4747 })] });
  assert.throws(() => validatePublicNetworkProfile(
    { ...base, bootstrapManifest: manifest }), /not in trustedPeerIds/);
  assert.equal(identity.nodeId.length, 64);
  assert.equal(seed.nodeId.length, 64);
});

test('relay only for allowlisted nodeIds, E2E forced, overrides refused', { skip: !openssl || skipWithoutPq.skip }, t => {
  const { base, seed, operator, trustManifestFor } = fixture(t);
  const opts = { ...base, allowRelay: true,
    trustManifest: trustManifestFor({ relayNodeIds: [seed.nodeId] }) };
  const { transport, relayAuthorizeRegistration } =
    createPublicNetworkNode(opts);
  assert.equal(transport.allowRelay, true);
  assert.equal(relayAuthorizeRegistration(seed.nodeId), true);
  assert.equal(relayAuthorizeRegistration(operator.nodeId), false);
  const endpoint = createPublicNetworkRelayEndpoint(opts,
    { sendFrame: async () => {}, serve: true });
  assert.equal(typeof endpoint.handle, 'function');
  assert.throws(() => createPublicNetworkRelayEndpoint(opts,
    { sendFrame: async () => {}, requireE2E: false }), /requireE2E downgrade/);
  assert.throws(() => createPublicNetworkRelayEndpoint(opts,
    { sendFrame: async () => {}, authorizeRegistration: () => true }),
    /override refused/);
  assert.throws(() => createPublicNetworkRelayEndpoint(base,
    { sendFrame: async () => {} }), /requires allowRelay/);
});

test('default loopback/dev transport is unchanged', () => {
  const transport = new PeerTransport({ identity: createNodeIdentity() });
  assert.equal(transport.host, '127.0.0.1');
  assert.equal(transport.networkMode, 'legacy');
  assert.equal(transport.requireTlsIdentityBinding, false);
  assert.equal(transport.requirePostQuantum, false);
  assert.equal(transport.tlsOptions, null);
});

test('revocation seeds + subnet tier are construction-time, not post-listen', { skip: !openssl || skipWithoutPq.skip }, t => {
  const { base, identity, operator, seed, trustManifestFor } = fixture(t);
  const stranger = createNodeIdentity();
  // Forced subnet tier by default; disabling it is a downgrade.
  const { transport, profile } = createPublicNetworkNode(
    { ...base, trustManifest: trustManifestFor(
      { revokedNodeIds: [stranger.nodeId],
        tlsRevokedFingerprints: ['AB'.repeat(32)] }) });
  assert.equal(profile.subnetRateLimit, 'forced-default');
  // Forced per-peer replay cap: above the authenticated rate budget over
  // the replay TTL, far below the 100k global cache one peer could fill.
  assert.equal(profile.replayMaxEntriesPerPeer, 16_384);
  assert.equal(transport.replayMaxEntriesPerPeer, 16_384);
  assert.equal(transport.replayGuard.maxEntriesPerPeer, 16_384);
  assert.deepEqual(profile.revokedNodeIds, [stranger.nodeId]);
  assert.equal(typeof transport.subnetRateLimiter.allow, 'function');
  assert.equal(transport.revokedNodeIds.has(stranger.nodeId), true);
  assert.equal(transport.tlsRevokedFingerprints.size, 1);
  for (const [patch, pattern] of [
    [{ subnetRateLimiter: null }, /subnetRateLimiter downgrade/],
    [{ subnetRateLimiter: false }, /subnetRateLimiter downgrade/],
    [{ replayMaxEntriesPerPeer: null }, /replayMaxEntriesPerPeer downgrade/],
    [{ replayMaxEntriesPerPeer: 0 }, /replayMaxEntriesPerPeer downgrade/],
    [{ replayMaxEntriesPerPeer: 100_001 }, /replayMaxEntriesPerPeer downgrade/],
    [{ trustManifest: trustManifestFor(
        { revokedNodeIds: [identity.nodeId] }) }, /own nodeId/],
    [{ trustManifest: trustManifestFor(
        { revokedNodeIds: [seed.nodeId] }) }, /bootstrap seed is revoked/],
  ]) {
    assert.throws(() => validatePublicNetworkProfile({ ...base, ...patch }),
      pattern, JSON.stringify(Object.keys(patch)));
  }
  // Operator-supplied subnet limiter replaces the default budget.
  const custom = { allow: () => true };
  const supplied = createPublicNetworkNode(
    { ...base, subnetRateLimiter: custom });
  assert.equal(supplied.profile.subnetRateLimit, 'operator-supplied');
  assert.equal(supplied.transport.subnetRateLimiter, custom);
  // Operator may tighten (or raise within the global cap) the replay cap.
  const tightened = createPublicNetworkNode(
    { ...base, replayMaxEntriesPerPeer: 1024 });
  assert.equal(tightened.profile.replayMaxEntriesPerPeer, 1024);
  assert.equal(tightened.transport.replayGuard.maxEntriesPerPeer, 1024);
});

test('eclipse guard: multi-seed single-subnet manifest refused, diverse reported', { skip: !openssl || skipWithoutPq.skip }, t => {
  const { base, operator, seed, trustManifestFor } = fixture(t);
  const seed2 = createNodeIdentity();
  const mkManifest = host2 => createBootstrapManifest({
    operatorIdentity: operator, sequence: 1,
    networkId: calculateNetworkId(base.protocolGenesis).slice(5),
    announcements: [
      createPeerAnnouncement({ identity: seed, host: '8.8.8.8', port: 4747 }),
      createPeerAnnouncement({ identity: seed2, host: host2, port: 4747 }),
    ] });
  const opts = host2 => ({ ...base,
    trustManifest: trustManifestFor(
      { trustedPeerIds: [seed.nodeId, seed2.nodeId] }),
    bootstrapManifest: mkManifest(host2) });
  assert.throws(() => validatePublicNetworkProfile(opts('8.8.8.9')),
    /single-subnet-bootstrap/);
  const profile = validatePublicNetworkProfile(opts('9.9.9.9'));
  assert.equal(profile.bootstrapSubnetCount, 2);
  assert.equal(profile.bootstrapSequence, 1);
});
