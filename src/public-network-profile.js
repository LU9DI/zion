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
import { verifyTrustManifest } from './trust-manifest.js';
import { classifyHost } from './peer-discovery.js';
import { calculateNetworkId, validateGenesisDocument }
  from './protocol-genesis.js';
import { assessTlsMaterial, inspectCertificate, normalizeTlsFingerprint } from './tls-identity.js';
import { PeerRateLimiter, isHybridNodeIdentity } from './peer-security.js';

const ID = /^[a-f0-9]{64}$/;
// Raw trustedPeerIds/relayNodeIds/revokedNodeIds/tlsRevokedFingerprints
// options are deliberately absent: those lists only arrive inside the
// signed, expiring, sequence-pinned trust manifest, so passing them
// raw is an unknown-option downgrade.
const KNOWN = ['identity', 'host', 'port', 'protocolGenesis',
  'integrityGuard', 'tlsOptions', 'trustManifest', 'trustMinSequence',
  'bootstrapManifest', 'pinnedOperatorNodeId', 'allowRelay',
  'allowPeerDiscovery', 'networkMode', 'requireTlsIdentityBinding',
  'requirePostQuantum',
  'onMessage', 'maxConnections', 'now', 'subnetRateLimiter',
  'maxUnauthenticatedPerSubnet', 'replayMaxEntriesPerPeer',
  'bootstrapMinSequence'];
const fail = msg => { throw new TypeError(`public-network profile: ${msg}`); };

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
    tlsOptions, trustManifest, trustMinSequence, bootstrapManifest,
    pinnedOperatorNodeId, allowRelay = false, allowPeerDiscovery = false,
    networkMode, requireTlsIdentityBinding, requirePostQuantum,
    now, subnetRateLimiter,
    maxUnauthenticatedPerSubnet = 8,
    // Forced per-peer replay cap: 16384 > authenticated rate budget over
    // the 120s replay TTL (100/s refill + 128 burst = 12128), so it never
    // binds a peer inside its rate budget, yet one identity can hold at
    // most ~16% of the 100k global cache instead of all of it.
    replayMaxEntriesPerPeer = 16_384,
    bootstrapMinSequence } = options;
  if (networkMode !== undefined && networkMode !== 'official') {
    fail('networkMode downgrade refused: public network is official-only');
  }
  if (requireTlsIdentityBinding !== undefined &&
      requireTlsIdentityBinding !== true) {
    fail('requireTlsIdentityBinding downgrade refused: binding is mandatory');
  }
  // Official/public profile is post-quantum only (issue #262): the
  // hybrid Ed25519+ML-DSA-65+ML-KEM-768 envelope plus ML-KEM-768
  // handshake encapsulation are forced, and an explicit classical
  // downgrade is refused at construction, before any socket opens.
  if (requirePostQuantum !== undefined && requirePostQuantum !== true) {
    fail('requirePostQuantum downgrade refused: official profile is post-quantum only');
  }
  if (typeof allowRelay !== 'boolean' ||
      typeof allowPeerDiscovery !== 'boolean') {
    fail('allowRelay/allowPeerDiscovery must be boolean');
  }
  if (!identity?.privateKey || !ID.test(identity.nodeId ?? '')) {
    fail('a node identity with a SHA-256 nodeId is required');
  }
  if (!isHybridNodeIdentity(identity)) {
    fail('a complete hybrid Ed25519+ML-DSA-65+ML-KEM-768 identity is required; classical-only identity refused');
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
  // Trust governance: allowlist, relay list and revocations arrive
  // only inside the operator-signed trust manifest (pinned operator,
  // bound to this genesis, TTL-bounded, sequence anti-rollback pin
  // mandatory), never as raw unsigned options. Revocation seeds are
  // thus construction-time, not a post-listen step.
  if (!ID.test(pinnedOperatorNodeId ?? '')) {
    fail('pinnedOperatorNodeId (operator pin) is required');
  }
  if (!trustManifest) fail('trustManifest is required');
  if (!Number.isSafeInteger(trustMinSequence) || trustMinSequence < 0) {
    fail('trustMinSequence (anti-rollback pin) is required');
  }
  const networkId = calculateNetworkId(genesis);
  const trust = verifyTrustManifest(trustManifest, {
    pinnedOperatorNodeId, networkId: networkId.slice('zion:'.length),
    now: nowMs, minSequence: trustMinSequence });
  if (!trust.ok) fail(`trust manifest refused: ${trust.reason}`);
  const trusted = trust.trustedPeerIds;
  const revoked = trust.revokedNodeIds;
  const revokedFingerprints = trust.tlsRevokedFingerprints;
  if (trusted.includes(identity.nodeId)) {
    fail('trustedPeerIds must not contain the own nodeId');
  }
  if (revoked.includes(identity.nodeId)) {
    fail('revokedNodeIds must not contain the own nodeId');
  }
  // Subnet rate tier is forced on a public node: per-peer budgets reset
  // under identity rotation from one /24 or /64. An operator limiter may
  // replace the default budget; disabling it is a downgrade.
  if (subnetRateLimiter !== undefined &&
      typeof subnetRateLimiter?.allow !== 'function') {
    fail('subnetRateLimiter downgrade refused: subnet rate limit is mandatory');
  }
  // Pre-handshake cap is forced too: the frame-tier limiter cannot
  // stop stalled TLS handshakes from one subnet filling every
  // connection slot before any frame arrives.
  if (!Number.isSafeInteger(maxUnauthenticatedPerSubnet) ||
      maxUnauthenticatedPerSubnet < 1 ||
      maxUnauthenticatedPerSubnet > 1024) {
    fail('maxUnauthenticatedPerSubnet downgrade refused: ' +
      'pre-handshake subnet cap is mandatory (1..1024)');
  }
  if (!Number.isSafeInteger(replayMaxEntriesPerPeer) ||
      replayMaxEntriesPerPeer < 1 || replayMaxEntriesPerPeer > 100_000) {
    fail('replayMaxEntriesPerPeer downgrade refused: ' +
      'per-peer replay cap is mandatory (1..100000)');
  }
  const assessed = tlsMaterial(tlsOptions, identity, nowMs);
  if (revokedFingerprints.includes(normalizeTlsFingerprint(assessed.fingerprint256))) {
    fail('own TLS certificate is revoked in the trust manifest');
  }
  // Bootstrap: manifest pinned to the operator and bound to this genesis
  // (manifest networkId is the bare hex of the genesis network id), every
  // seed public-addressed and already in the trusted allowlist, so a seed
  // the transport would refuse can never be dialed first.
  if (!bootstrapManifest) fail('bootstrapManifest is required');
  // Anti-rollback pin is mandatory on a public node: without it an older
  // still-unexpired signed manifest could reintroduce a removed seed.
  if (!Number.isSafeInteger(bootstrapMinSequence) ||
      bootstrapMinSequence < 0) {
    fail('bootstrapMinSequence (anti-rollback pin) is required');
  }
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
  const relayIds = trust.relayNodeIds;
  if (allowRelay && relayIds.length === 0) {
    fail('relayNodeIds must be non-empty in the trust manifest when allowRelay is true');
  }
  if (!allowRelay && relayIds.length > 0) {
    fail('relayNodeIds given in trust manifest while allowRelay is false');
  }
  return Object.freeze({
    profile: 'public-network', networkMode: 'official',
    requireTlsIdentityBinding: true, requirePostQuantum: true,
    host, port, networkId,
    nodeId: identity.nodeId, pinnedOperatorNodeId,
    trustedPeerIds: trusted, relayNodeIds: relayIds,
    allowRelay, allowPeerDiscovery,
    bootstrapAnnouncements: verified.announcements,
    bootstrapExpiresAt: verified.expiresAt,
    bootstrapSequence: verified.sequence,
    bootstrapSubnetCount: verified.subnetCount,
    revokedNodeIds: revoked, tlsRevokedFingerprints: revokedFingerprints,
    trustSequence: trust.sequence, trustExpiresAt: trust.expiresAt,
    subnetRateLimit: subnetRateLimiter ? 'operator-supplied' : 'forced-default',
    maxUnauthenticatedPerSubnet, replayMaxEntriesPerPeer,
    tlsFingerprint256: assessed.fingerprint256,
    tlsStatus: assessed.status,
  });
}

/**
 * Construct (but do not listen) a PeerTransport with every public-network
 * safeguard forced. Returns { transport, profile, relayAuthorizeRegistration,
 * applyTrustManifest, trustManifestState }.
 * Listening, dialing the bootstrap seeds, and serving relay remain explicit
 * caller steps; nothing here opens a socket.
 *
 * Hot-apply: applyTrustManifest(manifest) swaps the governing trust
 * manifest on the live transport, no restart. The candidate is fully
 * verified first (pinned operator, this network, unexpired, sequence
 * strictly greater than the currently applied one -- an equal sequence
 * is a replay, an older one a rollback); any refusal returns
 * { ok: false, reason, sequence } and leaves the previous manifest
 * governing untouched. On success, synchronously and with no await
 * between steps: new revocations tombstone peers/certificates and
 * destroy their live sessions, the trusted allowlist is replaced
 * (removed peers' sessions are torn down, added peers may handshake
 * at once), and the relay allowlist is replaced. Revocations are
 * one-way in-process: a later manifest dropping a revocation does not
 * re-admit that peer/certificate (lifting one is a restart with the
 * newer manifest, still sequence-pinned). A manifest trusting or
 * revoking the own nodeId, revoking the own certificate, or carrying
 * relay ids while relay is disabled is refused whole, previous
 * manifest kept. Bootstrap seeds are not re-checked: revoking or
 * untrusting a seed applies like any peer (refusing would keep a
 * revoked seed admitted). When the applied manifest expires with no
 * successor, admission fails closed: handshakes, frames, sends and
 * relay registration are refused (a quiet socket is fenced on its
 * next frame/send, not proactively destroyed); applying a valid
 * higher-sequence manifest then recovers without restart. Persist
 * trustManifestState().sequence across restarts as trustMinSequence,
 * or a restart could roll back to the construction-time pin.
 */
export function createPublicNetworkNode(options = {}) {
  const profile = validatePublicNetworkProfile(options);
  const nowFn = options.now ?? (() => Date.now());
  const state = { sequence: profile.trustSequence,
    expiresAt: profile.trustExpiresAt,
    relaySet: new Set(profile.relayNodeIds) };
  const transport = new PeerTransport({
    identity: options.identity, host: profile.host, port: profile.port,
    protocolGenesis: options.protocolGenesis, networkMode: 'official',
    integrityGuard: options.integrityGuard,
    tlsOptions: { key: options.tlsOptions.key,
      cert: options.tlsOptions.cert, ca: options.tlsOptions.ca },
    requireTlsIdentityBinding: true, requirePostQuantum: true,
    trustedPeerIds: [...profile.trustedPeerIds],
    // Expiry fence: once the applied manifest expires, no peer is
    // admitted (handshake/frame/send) until a successor is applied.
    authorizePeer: () => nowFn() < state.expiresAt,
    revokedNodeIds: [...profile.revokedNodeIds],
    tlsRevokedFingerprints: [...profile.tlsRevokedFingerprints],
    subnetRateLimiter: options.subnetRateLimiter ??
      new PeerRateLimiter({ capacity: 512, refillPerSecond: 250 }),
    maxUnauthenticatedPerSubnet: Math.min(
      profile.maxUnauthenticatedPerSubnet, options.maxConnections ?? 64),
    replayMaxEntriesPerPeer: profile.replayMaxEntriesPerPeer,
    allowRelay: profile.allowRelay,
    allowPeerDiscovery: profile.allowPeerDiscovery,
    ...(options.onMessage ? { onMessage: options.onMessage } : {}),
    ...(options.maxConnections !== undefined
      ? { maxConnections: options.maxConnections } : {}),
    ...(options.now ? { now: options.now } : {}),
  });
  const relayAuthorizeRegistration = profile.allowRelay
    ? nodeId => nowFn() < state.expiresAt && state.relaySet.has(nodeId)
    : null;
  const trustManifestState = () => Object.freeze({
    sequence: state.sequence, expiresAt: state.expiresAt,
    expired: !(nowFn() < state.expiresAt),
    trustedPeerIds: Object.freeze([...transport.trustedPeerIds].sort()),
    relayNodeIds: Object.freeze([...state.relaySet].sort()),
    revokedNodeIds: Object.freeze([...transport.revokedNodeIds].sort()),
    tlsRevokedFingerprints: Object.freeze(
      [...transport.tlsRevokedFingerprints].sort()) });
  const applyTrustManifest = manifest => {
    const refuse = reason => Object.freeze(
      { ok: false, reason, sequence: state.sequence });
    if (state.sequence >= Number.MAX_SAFE_INTEGER) {
      return refuse('sequence-exhausted');
    }
    const verified = verifyTrustManifest(manifest, {
      pinnedOperatorNodeId: profile.pinnedOperatorNodeId,
      networkId: profile.networkId.slice('zion:'.length),
      now: nowFn(), minSequence: state.sequence + 1 });
    if (!verified.ok) return refuse(verified.reason);
    if (verified.trustedPeerIds.includes(profile.nodeId)) {
      return refuse('own-node-trusted');
    }
    if (verified.revokedNodeIds.includes(profile.nodeId)) {
      return refuse('own-node-revoked');
    }
    if (verified.tlsRevokedFingerprints.includes(
        normalizeTlsFingerprint(profile.tlsFingerprint256))) {
      return refuse('own-certificate-revoked');
    }
    if (!profile.allowRelay && verified.relayNodeIds.length > 0) {
      return refuse('relay-not-enabled');
    }
    // Everything the transport could refuse is pre-validated above
    // (non-empty allowlist, verified ids/fingerprints), so the swap
    // below cannot half-apply. Revocations first: a peer both revoked
    // and untrusted is tombstoned, not merely delisted.
    let destroyedSessions = 0;
    for (const nodeId of verified.revokedNodeIds) {
      if (!transport.revokedNodeIds.has(nodeId)) {
        destroyedSessions += transport.revokePeer(nodeId).destroyed;
      }
    }
    for (const fingerprint of verified.tlsRevokedFingerprints) {
      if (!transport.tlsRevokedFingerprints.has(fingerprint)) {
        destroyedSessions +=
          transport.revokeTlsCertificate(fingerprint).destroyed;
      }
    }
    transport.updateTrustedPeerIds([...verified.trustedPeerIds]);
    state.relaySet = new Set(verified.relayNodeIds);
    state.sequence = verified.sequence;
    state.expiresAt = verified.expiresAt;
    return Object.freeze({ ok: true, destroyedSessions,
      ...trustManifestState() });
  };
  return Object.freeze({ transport, profile, relayAuthorizeRegistration,
    applyTrustManifest, trustManifestState });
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
