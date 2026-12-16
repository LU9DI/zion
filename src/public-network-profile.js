// Public-network profile (opt-in, fail-closed; docs/public-network-profile.md).
//
// Gap closed here: every public-network safeguard existed as a separate
// opt-in (official genesis mode, mTLS, TLS identity binding, trusted-peer
// allowlist, pinned bootstrap manifest, relay admission), so a public
// deployment could silently omit one and still start. This profile is the
// single construction path that forces all of them together and refuses
// every downgrade at construction time, before any socket is opened.
//
// It changes no default: PeerTransport constructed directly keeps its
// loopback/legacy defaults exactly. Using this profile is the explicit,
// reversible operator decision to run a public node; not using it is the
// previous behavior. It defines no CA, host, domain, or operator: those
// remain operator choices supplied as material/pins here.
import { PeerTransport } from './peer-transport.js';
import { createRelayEndpoint } from './peer-relay.js';
import { verifyBootstrapManifest } from './bootstrap-manifest.js';
import { classifyHost } from './peer-discovery.js';
import { calculateNetworkId, validateGenesisDocument }
  from './protocol-genesis.js';
import { assessTlsMaterial, inspectCertificate, normalizeTlsFingerprint } from './tls-identity.js';
import { PeerRateLimiter } from './peer-security.js';

const ID = /^[a-f0-9]{64}$/;
const KNOWN = ['identity', 'host', 'port', 'protocolGenesis',
  'integrityGuard', 'tlsOptions', 'trustedPeerIds', 'bootstrapManifest',
  'pinnedOperatorNodeId', 'allowRelay', 'relayNodeIds',
  'allowPeerDiscovery', 'networkMode', 'requireTlsIdentityBinding',
  'onMessage', 'maxConnections', 'now', 'revokedNodeIds',
  'tlsRevokedFingerprints', 'subnetRateLimiter', 'bootstrapMinSequence'];
const fail = msg => { throw new TypeError(`public-network profile: ${msg}`); };

function idList(value, label, { required = true } = {}) {
  if (value === undefined && !required) return Object.freeze([]);
  if (value === undefined) fail(`${label} must be non-empty`);
  if (!Array.isArray(value) || value.length > 4096 ||
      value.some(id => typeof id !== 'string' || !ID.test(id))) {
    fail(`${label} must be an array of at most 4096 SHA-256 node ids`);
  }
  if (required && value.length === 0) fail(`${label} must be non-empty`);
  if (new Set(value).size !== value.length) fail(`${label} has duplicates`);
  return Object.freeze([...value]);
}

function tlsMaterial(tlsOptions, identity, nowMs) {
  if (!tlsOptions || typeof tlsOptions !== 'object' ||
      Array.isArray(tlsOptions)) fail('tlsOptions (mTLS material) is required');
  // Whitelist only: smuggled rejectUnauthorized/checkServerIdentity/
  // minVersion overrides are downgrades, refused rather than ignored.
  const extra = Reflect.ownKeys(tlsOptions)
    .filter(k => !['key', 'cert', 'ca'].includes(k));
  if (extra.length) fail(`tlsOptions may only carry key/cert/ca, not ${extra.join(', ')}`);
  const present = v => (typeof v === 'string' && v.trim().length > 0) ||
    (Buffer.isBuffer(v) && v.length > 0);
  if (!present(tlsOptions.key) || !present(tlsOptions.cert)) {
    fail('tlsOptions.key and tlsOptions.cert material are required');
  }
  const cas = Array.isArray(tlsOptions.ca) ? tlsOptions.ca : [tlsOptions.ca];
  if (cas.length === 0 || cas.some(ca => !present(ca))) {
    fail('tlsOptions.ca material is required');
  }
  for (const ca of cas) {
    if (!inspectCertificate(ca, { now: nowMs }).ok) {
      fail('tlsOptions.ca is unparseable or outside its validity window');
    }
  }
  const assessed = assessTlsMaterial(tlsOptions,
    { expectedNodeId: identity.nodeId, now: nowMs });
  if (assessed.action === 'rotate-now') {
    fail(`TLS material unusable for identity binding: ${assessed.problems.join(', ')}`);
  }
  return assessed;
}

/**
 * Validate a public-network configuration without opening any socket.
 * Returns a frozen descriptor carrying no key material. Throws on every
 * missing safeguard or explicit downgrade.
 */
export function validatePublicNetworkProfile(options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
    fail('unknown option (downgrade surface is not accepted)');
  }
  const { identity, host, port, protocolGenesis, integrityGuard,
    tlsOptions, trustedPeerIds, bootstrapManifest, pinnedOperatorNodeId,
    allowRelay = false, relayNodeIds, allowPeerDiscovery = false,
    networkMode, requireTlsIdentityBinding, now, revokedNodeIds,
    tlsRevokedFingerprints, subnetRateLimiter, bootstrapMinSequence } = options;
  if (networkMode !== undefined && networkMode !== 'official') {
    fail('networkMode downgrade refused: public network is official-only');
  }
  if (requireTlsIdentityBinding !== undefined &&
      requireTlsIdentityBinding !== true) {
    fail('requireTlsIdentityBinding downgrade refused: binding is mandatory');
  }
  if (typeof allowRelay !== 'boolean' ||
      typeof allowPeerDiscovery !== 'boolean') {
    fail('allowRelay/allowPeerDiscovery must be boolean');
  }
  if (!identity?.privateKey || !ID.test(identity.nodeId ?? '')) {
    fail('a node identity with a SHA-256 nodeId is required');
  }
  if (now !== undefined && typeof now !== 'function') fail('now must be a function');
  const nowMs = now ? now() : Date.now();
  if (!Number.isSafeInteger(nowMs)) fail('now() must return epoch milliseconds');
  // Public bind only: IP literal, not loopback/private/reserved/wildcard,
  // never a hostname (resolver rebinding). NAT-fronted binds are a
  // deployment decision this profile deliberately does not bless.
  const addr = classifyHost(host);
  if (!addr) fail('host must be a public IP literal, not a hostname');
  if (addr.private) fail('host must be a public address, not loopback/private/reserved/wildcard');
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    fail('port must be an explicit public port (1..65535)');
  }
  if (!protocolGenesis) fail('protocolGenesis is required (official network)');
  let genesis;
  try { genesis = validateGenesisDocument(protocolGenesis); }
  catch (e) { fail(`invalid protocolGenesis: ${e.message}`); }
  if (!integrityGuard || typeof integrityGuard.checkHealthy !== 'function' ||
      typeof integrityGuard.assertHealthy !== 'function') {
    fail('a verified integrityGuard is required (official network)');
  }
  const trusted = idList(trustedPeerIds, 'trustedPeerIds');
  if (trusted.includes(identity.nodeId)) {
    fail('trustedPeerIds must not contain the own nodeId');
  }
  // Revocation seeds are construction-time, not a post-listen step: a
  // revoked identity/certificate must never get a window where the node
  // is already listening but revokePeer/revokeTlsCertificate was not yet
  // called. Tombstones win over the allowlist (transport semantics).
  const revoked = idList(revokedNodeIds, 'revokedNodeIds', { required: false });
  if (revoked.includes(identity.nodeId)) {
    fail('revokedNodeIds must not contain the own nodeId');
  }
  let revokedFingerprints = Object.freeze([]);
  if (tlsRevokedFingerprints !== undefined) {
    if (!Array.isArray(tlsRevokedFingerprints) ||
        tlsRevokedFingerprints.length > 1024) {
      fail('tlsRevokedFingerprints must be an array of at most 1024 fingerprints');
    }
    const normalized = tlsRevokedFingerprints.map(normalizeTlsFingerprint);
    if (normalized.some(fp => !fp)) {
      fail('tlsRevokedFingerprints entries must be SHA-256 fingerprints');
    }
    if (new Set(normalized).size !== normalized.length) {
      fail('tlsRevokedFingerprints has duplicates');
    }
    revokedFingerprints = Object.freeze(normalized);
  }
  // Subnet rate tier is forced on a public node: per-peer budgets reset
  // under identity rotation from one /24 or /64. An operator limiter may
  // replace the default budget; disabling it is a downgrade.
  if (subnetRateLimiter !== undefined &&
      typeof subnetRateLimiter?.allow !== 'function') {
    fail('subnetRateLimiter downgrade refused: subnet rate limit is mandatory');
  }
  const assessed = tlsMaterial(tlsOptions, identity, nowMs);
  // Bootstrap: manifest pinned to the operator and bound to this genesis
  // (manifest networkId is the bare hex of the genesis network id), every
  // seed public-addressed and already in the trusted allowlist, so a seed
  // the transport would refuse can never be dialed first.
  if (!ID.test(pinnedOperatorNodeId ?? '')) {
    fail('pinnedOperatorNodeId (bootstrap manifest pin) is required');
  }
  if (!bootstrapManifest) fail('bootstrapManifest is required');
  // Anti-rollback pin is mandatory on a public node: without it an older
  // still-unexpired signed manifest could reintroduce a removed seed.
  if (!Number.isSafeInteger(bootstrapMinSequence) ||
      bootstrapMinSequence < 0) {
    fail('bootstrapMinSequence (anti-rollback pin) is required');
  }
  const networkId = calculateNetworkId(genesis);
  const verified = verifyBootstrapManifest(bootstrapManifest, {
    pinnedOperatorNodeId, networkId: networkId.slice('zion:'.length),
    now: nowMs, allowPrivateAddresses: false,
    // Eclipse guard: a multi-seed list confined to one subnet is refused;
    // a single seed stays allowed but is reported via subnetCount.
    requireSubnetDiversity: true, minSequence: bootstrapMinSequence });
  if (!verified.ok) fail(`bootstrap manifest refused: ${verified.reason}`);
  if (revoked.includes(pinnedOperatorNodeId)) {
    fail('pinnedOperatorNodeId is revoked');
  }
  for (const ann of verified.announcements) {
    if (ann.nodeId === identity.nodeId) fail('bootstrap seed is the own node');
    if (revoked.includes(ann.nodeId)) fail('bootstrap seed is revoked');
    if (!trusted.includes(ann.nodeId)) {
      fail('bootstrap seed nodeId is not in trustedPeerIds');
    }
  }
  // Relay stays a separate opt-in; when on, only allowlisted nodeIds may
  // register (enforced by the authorizer/endpoint factories below).
  const relayIds = idList(relayNodeIds, 'relayNodeIds',
    { required: allowRelay });
  if (!allowRelay && relayIds.length > 0) {
    fail('relayNodeIds given while allowRelay is false');
  }
  if (relayIds.some(id => !trusted.includes(id))) {
    fail('relayNodeIds must be a subset of trustedPeerIds');
  }
  return Object.freeze({
    profile: 'public-network', networkMode: 'official',
    requireTlsIdentityBinding: true, host, port, networkId,
    nodeId: identity.nodeId, pinnedOperatorNodeId,
    trustedPeerIds: trusted, relayNodeIds: relayIds,
    allowRelay, allowPeerDiscovery,
    bootstrapAnnouncements: verified.announcements,
    bootstrapExpiresAt: verified.expiresAt,
    bootstrapSequence: verified.sequence,
    bootstrapSubnetCount: verified.subnetCount,
    revokedNodeIds: revoked, tlsRevokedFingerprints: revokedFingerprints,
    subnetRateLimit: subnetRateLimiter ? 'operator-supplied' : 'forced-default',
    tlsFingerprint256: assessed.fingerprint256,
    tlsStatus: assessed.status,
  });
}

/**
 * Construct (but do not listen) a PeerTransport with every public-network
 * safeguard forced. Returns { transport, profile, relayAuthorizeRegistration }.
 * Listening, dialing the bootstrap seeds, and serving relay remain explicit
 * caller steps; nothing here opens a socket.
 */
export function createPublicNetworkNode(options = {}) {
  const profile = validatePublicNetworkProfile(options);
  const transport = new PeerTransport({
    identity: options.identity, host: profile.host, port: profile.port,
    protocolGenesis: options.protocolGenesis, networkMode: 'official',
    integrityGuard: options.integrityGuard,
    tlsOptions: { key: options.tlsOptions.key,
      cert: options.tlsOptions.cert, ca: options.tlsOptions.ca },
    requireTlsIdentityBinding: true,
    trustedPeerIds: [...profile.trustedPeerIds],
    revokedNodeIds: [...profile.revokedNodeIds],
    tlsRevokedFingerprints: [...profile.tlsRevokedFingerprints],
    subnetRateLimiter: options.subnetRateLimiter ??
      new PeerRateLimiter({ capacity: 512, refillPerSecond: 250 }),
    allowRelay: profile.allowRelay,
    allowPeerDiscovery: profile.allowPeerDiscovery,
    ...(options.onMessage ? { onMessage: options.onMessage } : {}),
    ...(options.maxConnections !== undefined
      ? { maxConnections: options.maxConnections } : {}),
    ...(options.now ? { now: options.now } : {}),
  });
  const relaySet = new Set(profile.relayNodeIds);
  const relayAuthorizeRegistration = profile.allowRelay
    ? nodeId => relaySet.has(nodeId) : null;
  return Object.freeze({ transport, profile, relayAuthorizeRegistration });
}

/**
 * Relay endpoint under the public profile: registration only for the
 * profile's relay allowlist, E2E required. Caller-supplied authorizer or
 * requireE2E=false are downgrades and are refused.
 */
export function createPublicNetworkRelayEndpoint(options = {},
  relayOptions = {}) {
  const profile = validatePublicNetworkProfile(options);
  if (!profile.allowRelay) fail('relay endpoint requires allowRelay: true');
  if (!relayOptions || typeof relayOptions !== 'object' ||
      Array.isArray(relayOptions)) fail('relay options must be an object');
  if ('authorizeRegistration' in relayOptions) {
    fail('authorizeRegistration override refused: relay allowlist is forced');
  }
  if ('requireE2E' in relayOptions && relayOptions.requireE2E !== true) {
    fail('requireE2E downgrade refused');
  }
  const relaySet = new Set(profile.relayNodeIds);
  return createRelayEndpoint({ ...relayOptions,
    identity: options.identity, requireE2E: true,
    authorizeRegistration: nodeId => relaySet.has(nodeId) });
}
