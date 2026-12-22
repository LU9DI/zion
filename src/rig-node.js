// Rig node: the deployable per-host entrypoint for a 3-host testnet
// (docs/rig-3-hosts.md). One JSON config per host carries only public
// pins and file paths -- never key material. Loading is fail-closed:
// closed config schema, bounded non-symlink files, private keys must
// be owner-only (0600) on POSIX, the public-network profile validates
// every safeguard before any socket opens, and the integrity guard
// must verify the signed release manifest before listen.
//
// Construction mirrors scripts/testnet3-node.mjs: the profile
// descriptor (trusted/revoked/relay lists from the signed trust
// manifest, bootstrap seeds from the signed bootstrap manifest) is
// the single source the bootstrap node is derived from, so join and
// relay serving run with exactly the validated lists. Health and
// metrics bind 127.0.0.1 only and expose no key material.
import { createServer } from 'node:http';
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { validatePublicNetworkProfile } from './public-network-profile.js';
import { createBootstrapNode } from './bootstrap-join.js';
import { createPeerAnnouncement } from './peer-discovery.js';
import { IntegrityGuard } from './integrity-guard.js';
import { PeerRateLimiter, hybridIdentityFromPrivateKeyPems } from './peer-security.js';
import { verifyTrustManifest } from './trust-manifest.js';
import { normalizeTlsFingerprint } from './tls-identity.js';

const ID = /^[a-f0-9]{64}$/;
const FILE_KEYS = ['identityKey', 'mlDsaIdentityKey', 'mlKemIdentityKey',
  'tlsKey', 'tlsCert', 'tlsCa', 'genesis',
  'trustManifest', 'bootstrapManifest', 'integrityManifest',
  'integrityPublicKey'];
const KEYS = ['schemaVersion', 'name', 'host', 'port', 'healthPort',
  'pinnedOperatorNodeId', 'trustMinSequence', 'bootstrapMinSequence',
  'releaseVersion', 'requiredPaths', 'files'];
const fail = msg => { throw new TypeError(`rig config: ${msg}`); };
const exact = (obj, keys) => obj && typeof obj === 'object' &&
  !Array.isArray(obj) &&
  Reflect.ownKeys(obj).length === keys.length &&
  keys.every(k => Object.hasOwn(obj, k));

export function validateRigConfig(config) {
  if (!exact(config, KEYS)) fail(`exactly these fields: ${KEYS.join(', ')}`);
  if (config.schemaVersion !== 1) fail('schemaVersion must be 1');
  if (typeof config.name !== 'string' ||
      !/^[a-z0-9][a-z0-9-]{0,63}$/.test(config.name)) {
    fail('name must be a lowercase slug');
  }
  if (typeof config.host !== 'string' || !config.host) {
    fail('host (public IP literal) is required');
  }
  for (const k of ['port', 'healthPort']) {
    if (!Number.isSafeInteger(config[k]) || config[k] < 1 ||
        config[k] > 65535) fail(`${k} must be an explicit port 1..65535`);
  }
  if (config.port === config.healthPort) fail('port and healthPort differ');
  if (!ID.test(config.pinnedOperatorNodeId ?? '')) {
    fail('pinnedOperatorNodeId must be a SHA-256 node id');
  }
  for (const k of ['trustMinSequence', 'bootstrapMinSequence']) {
    if (!Number.isSafeInteger(config[k]) || config[k] < 0) {
      fail(`${k} (anti-rollback pin) is required`);
    }
  }
  if (typeof config.releaseVersion !== 'string' ||
      !config.releaseVersion || config.releaseVersion.length > 128) {
    fail('releaseVersion is required');
  }
  if (!Array.isArray(config.requiredPaths) ||
      config.requiredPaths.length < 1 ||
      config.requiredPaths.some(p => typeof p !== 'string' || !p)) {
    fail('requiredPaths must be a non-empty string array');
  }
  if (!exact(config.files, FILE_KEYS)) {
    fail(`files must carry exactly: ${FILE_KEYS.join(', ')}`);
  }
  for (const k of FILE_KEYS) {
    const p = config.files[k];
    if (typeof p !== 'string' || !p || p.length > 1024) {
      fail(`files.${k} must be a path (key material is never inline)`);
    }
  }
  return Object.freeze({ ...config, files: Object.freeze({ ...config.files }),
    requiredPaths: Object.freeze([...config.requiredPaths]) });
}

function readBounded(baseDir, rel, { secret = false, maxBytes = 1 << 20 } = {}) {
  const path = isAbsolute(rel) ? rel : join(baseDir, rel);
  const st = lstatSync(path);
  if (!st.isFile() || st.isSymbolicLink()) {
    fail(`${rel} must be a regular non-symlink file`);
  }
  if (st.size > maxBytes) fail(`${rel} exceeds ${maxBytes} bytes`);
  if (secret && process.platform !== 'win32' && (st.mode & 0o077) !== 0) {
    fail(`${rel} must be owner-only (chmod 600)`);
  }
  return readFileSync(path, 'utf8');
}

export function identityFromPrivateKeyPem(pem) {
  const privateKey = createPrivateKey(pem);
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    fail('identityKey must be an Ed25519 private key');
  }
  const publicKey = createPublicKey(privateKey);
  const nodeId = createHash('sha256')
    .update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  return Object.freeze({ nodeId, privateKey,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString() });
}

/**
 * Load and validate a rig node without opening any socket.
 * `root` is the release tree the integrity manifest covers.
 * Returns { config, identity, profile, guard, metrics, start, close }.
 */
export function loadRigNode(config, { baseDir = process.cwd(),
  root = process.cwd() } = {}) {
  const cfg = validateRigConfig(config);
  const read = (k, opts) => readBounded(baseDir, cfg.files[k], opts);
  // Official profile is post-quantum only (issue #262): the rig
  // identity is the complete hybrid, loaded from three owner-only
  // private-key files. A classical-only rig config fails closed here.
  const identity = hybridIdentityFromPrivateKeyPems({
    privateKeyPem: read('identityKey', { secret: true }),
    mlDsaPrivateKeyPem: read('mlDsaIdentityKey', { secret: true }),
    mlKemPrivateKeyPem: read('mlKemIdentityKey', { secret: true }) });
  const genesis = JSON.parse(read('genesis'));
  const trustManifest = JSON.parse(read('trustManifest'));
  const bootstrapManifest = JSON.parse(read('bootstrapManifest'));
  const guard = new IntegrityGuard({
    root: resolve(root),
    manifest: JSON.parse(read('integrityManifest')),
    trustedPublicKey: read('integrityPublicKey'),
    expectedReleaseVersion: cfg.releaseVersion,
    requiredPaths: [...cfg.requiredPaths] });
  const profile = validatePublicNetworkProfile({
    identity, host: cfg.host, port: cfg.port, protocolGenesis: genesis,
    integrityGuard: guard,
    tlsOptions: { key: read('tlsKey', { secret: true }),
      cert: read('tlsCert'), ca: read('tlsCa') },
    trustManifest, trustMinSequence: cfg.trustMinSequence,
    bootstrapManifest, bootstrapMinSequence: cfg.bootstrapMinSequence,
    pinnedOperatorNodeId: cfg.pinnedOperatorNodeId, allowRelay: true });
  const metrics = { startedAt: null, joinOk: null, joinMs: null,
    messagesReceived: 0, relayMessagesReceived: 0, healthChecks: 0 };
  // Governing trust state, hot-swappable via applyTrustManifest
  // (renewal / revocation / kill-switch without restart). Closures
  // below read this state, never the frozen construction profile.
  const trustState = { sequence: profile.trustSequence,
    expiresAt: profile.trustExpiresAt,
    trusted: new Set(profile.trustedPeerIds),
    relay: new Set(profile.relayNodeIds) };
  const node = createBootstrapNode({
    identity,
    selfAnnouncement: createPeerAnnouncement(
      { identity, host: cfg.host, port: cfg.port, ttlMs: 3_600_000 }),
    bookOptions: { authorizePeer: id => trustState.trusted.has(id),
      revokedNodeIds: [...profile.revokedNodeIds] },
    transportOptions: {
      host: cfg.host, port: cfg.port, protocolGenesis: genesis,
      networkMode: 'official', integrityGuard: guard,
      tlsOptions: { key: read('tlsKey', { secret: true }),
        cert: read('tlsCert'), ca: read('tlsCa') },
      requireTlsIdentityBinding: true, requirePostQuantum: true,
      trustedPeerIds: [...profile.trustedPeerIds],
      revokedNodeIds: [...profile.revokedNodeIds],
      tlsRevokedFingerprints: [...profile.tlsRevokedFingerprints],
      authorizePeer: () => Date.now() < trustState.expiresAt,
      subnetRateLimiter: new PeerRateLimiter(
        { capacity: 512, refillPerSecond: 250 }),
      maxUnauthenticatedPerSubnet: profile.maxUnauthenticatedPerSubnet,
      allowRelay: true },
    relayOptions: { serve: true, requireE2E: true,
      authorizeRegistration: id =>
        Date.now() < trustState.expiresAt && trustState.relay.has(id),
      revokedNodeIds: [...profile.revokedNodeIds] },
    onMessage: async () => { metrics.messagesReceived++; },
    onRelayMessage: async () => { metrics.relayMessagesReceived++; },
  });
  let health = null;
  const snapshot = () => ({
    name: cfg.name, nodeId: identity.nodeId, host: cfg.host,
    port: cfg.port, uptimeMs: metrics.startedAt
      ? Date.now() - metrics.startedAt : 0,
    integrity: guard.status,
    trustSequence: trustState.sequence,
    trustExpiresAt: trustState.expiresAt,
    bootstrapSequence: profile.bootstrapSequence,
    bootstrapSubnets: profile.bootstrapSubnetCount,
    joinOk: metrics.joinOk, joinMs: metrics.joinMs,
    bookSize: node.book.size,
    connections: node.transport.connections.size,
    messagesReceived: metrics.messagesReceived,
    relayMessagesReceived: metrics.relayMessagesReceived,
    relay: node.relayStats() });
  const trustStateSnapshot = () => Object.freeze({
    sequence: trustState.sequence, expiresAt: trustState.expiresAt,
    expired: !(Date.now() < trustState.expiresAt),
    trustedPeerIds: Object.freeze([...trustState.trusted].sort()),
    relayNodeIds: Object.freeze([...trustState.relay].sort()),
    revokedNodeIds: Object.freeze(
      [...node.transport.revokedNodeIds].sort()) });
  /**
   * Hot-apply a successor trust manifest without restart: renewal,
   * revocation and kill-switch (trusted=[operator], relay=[],
   * revoked=[every peer]) all take this path. Candidate is fully
   * verified first (pinned operator, this network, unexpired,
   * sequence strictly greater); any refusal keeps the previous
   * manifest governing. On success, synchronously: revocations
   * tombstone transport/book/relay and destroy live sessions, the
   * trusted and relay allowlists are replaced (removed relay
   * registrations dropped). Revocations are one-way in-process.
   * Persist trustState().sequence as the next config pin, or a
   * restart could roll back to the construction-time manifest.
   */
  function applyTrustManifest(manifest) {
    const refuse = reason => Object.freeze(
      { ok: false, reason, sequence: trustState.sequence });
    if (trustState.sequence >= Number.MAX_SAFE_INTEGER) {
      return refuse('sequence-exhausted');
    }
    const verified = verifyTrustManifest(manifest, {
      pinnedOperatorNodeId: profile.pinnedOperatorNodeId,
      networkId: profile.networkId.slice('zion:'.length),
      now: Date.now(), minSequence: trustState.sequence + 1 });
    if (!verified.ok) return refuse(verified.reason);
    if (verified.trustedPeerIds.includes(identity.nodeId)) {
      return refuse('own-node-trusted');
    }
    if (verified.revokedNodeIds.includes(identity.nodeId)) {
      return refuse('own-node-revoked');
    }
    if (verified.tlsRevokedFingerprints.includes(
        normalizeTlsFingerprint(profile.tlsFingerprint256))) {
      return refuse('own-certificate-revoked');
    }
    let destroyedSessions = 0;
    for (const nodeId of verified.revokedNodeIds) {
      if (!node.transport.revokedNodeIds.has(nodeId)) {
        destroyedSessions += node.transport.revokePeer(nodeId).destroyed;
      }
      node.book.revokePeer(nodeId);
      node.revokeRelayRegistration(nodeId);
    }
    for (const fingerprint of verified.tlsRevokedFingerprints) {
      if (!node.transport.tlsRevokedFingerprints.has(fingerprint)) {
        destroyedSessions +=
          node.transport.revokeTlsCertificate(fingerprint).destroyed;
      }
    }
    for (const nodeId of trustState.relay) {
      if (!verified.relayNodeIds.includes(nodeId)) {
        node.revokeRelayRegistration(nodeId);
      }
    }
    node.transport.updateTrustedPeerIds([...verified.trustedPeerIds]);
    trustState.trusted = new Set(verified.trustedPeerIds);
    trustState.relay = new Set(verified.relayNodeIds);
    trustState.sequence = verified.sequence;
    trustState.expiresAt = verified.expiresAt;
    return Object.freeze({ ok: true, destroyedSessions,
      ...trustStateSnapshot() });
  }
  async function start() {
    const verified = await guard.verify();
    if (!verified.ok) throw new Error(
      `integrity verification failed: ${verified.reason}`);
    const address = await node.listen();
    metrics.startedAt = Date.now();
    health = createHealthServer({ snapshot,
      onCheck: () => { metrics.healthChecks++; } });
    await listenHealthServer(health, cfg.healthPort);
    const t0 = performance.now();
    const joined = await node.join([...profile.bootstrapAnnouncements],
      { timeoutMs: 10_000 });
    metrics.joinMs = Math.round((performance.now() - t0) * 100) / 100;
    metrics.joinOk = joined.ok;
    return Object.freeze({ address, joined, metrics: snapshot() });
  }
  async function close() {
    if (health) await new Promise(res => health.close(res));
    health = null;
    node.close();
  }
  return Object.freeze({ config: cfg, identity, profile, guard,
    node, metrics, snapshot, start, close,
    applyTrustManifest, trustState: trustStateSnapshot });
}

/**
 * Bind the health server to loopback only -- the single bind path,
 * used by start() and asserted by tests. There is no config surface
 * for another address: health/metrics have no auth by design.
 */
export function listenHealthServer(server, port) {
  return new Promise((res, rej) => {
    server.once('error', rej);
    server.listen(port, '127.0.0.1', () => res(server.address()));
  });
}

/** Loopback-only health/metrics HTTP. No auth: never expose it. */
export function createHealthServer({ snapshot, onCheck = () => {} }) {
  return createServer((req, res) => {
    const send = (code, body) => {
      res.writeHead(code, { 'content-type': 'application/json',
        'cache-control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    if (req.method !== 'GET') return send(405, { ok: false });
    if (req.url === '/healthz') {
      onCheck();
      const s = snapshot();
      const ok = s.integrity.verified && !s.integrity.quarantined &&
        Date.now() < s.trustExpiresAt;
      return send(ok ? 200 : 503, { ok, name: s.name,
        trustExpiresAt: s.trustExpiresAt, joinOk: s.joinOk });
    }
    if (req.url === '/metrics') return send(200, snapshot());
    return send(404, { ok: false });
  });
}
