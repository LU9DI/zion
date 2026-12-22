import { createServer as createTcpServer, createConnection } from 'node:net';
import { createServer as createTlsServer, connect as createTlsConnection } from 'node:tls';
import { isIP as netIsIpAddress } from 'node:net';
import { randomBytes, createHash } from 'node:crypto';
import { signPeerFrame, signPeerFrameDual, verifyPeerMessage, isHybridNodeIdentity, requireMlDsaSupport, requireMlKemSupport, encapsulateMlKemHandshake, decapsulateMlKemHandshake, PeerFrameAeadChannel, PEER_FRAME_AEAD_CAPABILITY, PEER_FRAME_AEAD_PREFIX, ReplayGuard, PeerRateLimiter } from './peer-security.js';
import { calculateNetworkId, validateGenesisDocument } from './protocol-genesis.js';
import { validateProtocolOperation } from './protocol-operation-validator.js';
import { assessTlsMaterial, normalizeTlsFingerprint, peerCertificateFingerprint, peerCertificateNodeId } from './tls-identity.js';
import { createHandshakeRedemptionProof, createLeaseReceipt, validateLeaseReceipt } from './voucher-store-admission.js';
import { classifyHost } from './peer-discovery.js';

const MAX_FRAME_BYTES = 256 * 1024;
const isLoopbackAddress = host => {
  if (typeof host !== 'string') return false;
  const normalized = host.toLowerCase();
  if (normalized === '::1') return true;
  if (normalized.startsWith('::ffff:')) return isLoopbackAddress(normalized.slice('::ffff:'.length));
  // Do not trust a loose regex: values such as 127.999.1.1 are not IP literals.
  return netIsIpAddress(normalized) === 4 && normalized.split('.')[0] === '127';
};
// Treat only validated IP literals as loopback. Hostnames can be redirected by local resolver configuration.
const isLoopbackHost = host => isLoopbackAddress(host);
const MAX_QUEUED_FRAMES_PER_SOCKET = 64;
const MAX_QUEUED_FRAME_BYTES_PER_SOCKET = 4; // multiplier of the configured maximum frame size
const MAX_THROTTLE_MS = 5_000;
const MAX_THROTTLE_WAITS = 8;
// Authenticated sessions kept per peer and direction; older ones are
// evicted as zombies on reconnect (see the handshake ACK branch).
export const MAX_SESSIONS_PER_PEER_DIRECTION = 4;
const DEFAULT_TYPES = new Set(['PING', 'PONG', 'STORE_CHUNK', 'GET_CHUNK', 'CHUNK_DATA', 'MANIFEST', 'STORE_REQUEST', 'STORE_RECEIPT', 'STORE_REJECTED']);
// Opt-in wire types: have/want reveals the probed chunk hash to the peer,
// and content revocations must only reach nodes whose operator opted in
// to receiving them (trust is still decided locally, see content-safety).
const HAVE_WANT_TYPES = ['HAVE_CHUNK', 'HAVE_CHUNK_RESULT'];
const CONTENT_REVOCATION_TYPES = ['CONTENT_REVOCATION'];
// Peer discovery reveals endpoints the node knows; opt-in both ends.
const PEER_DISCOVERY_TYPES = ['PEER_ANNOUNCE', 'PEER_EXCHANGE_REQUEST', 'PEER_EXCHANGE_RESPONSE',
  'RELAY_DISCOVERY_ANNOUNCE', 'RELAY_DISCOVERY_REQUEST', 'RELAY_DISCOVERY_RESPONSE',
  'NAT_PROBE_REQUEST', 'NAT_PROBE_RESPONSE'];
// Relay frames let outbound-only nodes reach each other via a reachable
// relay; opt-in both ends, see peer-relay.js for the trust limits.
const RELAY_TYPES = ['RELAY_REGISTER', 'RELAY_REGISTERED', 'RELAY_SEND', 'RELAY_DELIVER', 'RELAY_RESULT', 'RELAY_KEY_QUERY', 'RELAY_KEY'];
// Origin-signed gossip hints (peer/chunk transitions); opt-in both ends,
// see gossip-mesh.js. Reveals chunk/peer hashes to connected peers.
const GOSSIP_TYPES = ['GOSSIP_EVENT'];
// Epoch-end announcement + epoch-nack return (endSeq for
// nackThrough tail-loss recovery and the missing-seqs answer,
// src/epoch-end-wire.js + src/epoch-nack-wire.js); opt-in both ends
// behind the same allowEpochEnd flag and genesis-only, because the
// contract is an authenticated, identity-bound session -- legacy
// mode has no session binding, so any self-signed identity could
// announce or nack. Default off: neither type is sent nor
// dispatched, and the legacy/default wire is byte-identical.
const EPOCH_END_TYPES = ['EPOCH_END', 'EPOCH_NACK'];
// Epoch cell data plane (fixed 4096 B shaped cells from
// src/traffic-shaping-experiment.js, carried base64 in one signed
// frame each, src/epoch-cell-wire.js); opt-in both ends behind
// allowEpochCells and genesis-only for the same reason as
// EPOCH_END: only a handshake-authenticated, identity-bound session
// may inject cells into a reorder receiver. Default off: the type
// is neither sent nor dispatched and the legacy/default wire is
// byte-identical. Shape here is size/magic/version only; CRC, seq
// window and stream parsing stay in the reorder receiver.
const EPOCH_CELL_TYPES = ['EPOCH_CELL'];
const validEpochCell = cell => {
  if (typeof cell !== 'string' || cell.length !== 5464) return false;
  const bytes = Buffer.from(cell, 'base64');
  return bytes.length === 4096 && bytes.toString('base64') === cell &&
    bytes[0] === 0x5a && bytes[1] === 0x43 && bytes[2] === 1;
};
// Exact EPOCH_NACK shape: seqs strictly increasing uint32, cap 64
// (the nackThrough/sender nack cap), no duplicates.
const validEpochNackSeqs = seqs => Array.isArray(seqs) &&
  seqs.length <= 64 && seqs.every((seq, i) => Number.isInteger(seq) &&
    seq >= 0 && seq <= 0xffffffff && (i === 0 || seq > seqs[i - 1]));
// Signed handshake capability list (issue #262 frame AEAD): bounded,
// string-only, and the AEAD capability must be present. The list rides
// inside the dual-signed handshake payload, so a third party cannot
// strip it to force cleartext; a peer that does not advertise it is a
// pre-AEAD build and is refused in AEAD-required mode, not downgraded.
const advertisesFrameAead = payload => Array.isArray(payload?.capabilities) &&
  payload.capabilities.length >= 1 && payload.capabilities.length <= 8 &&
  payload.capabilities.every(c => typeof c === 'string' && c.length <= 32) &&
  payload.capabilities.includes(PEER_FRAME_AEAD_CAPABILITY);

/** Rate-limit bucket key for a peer address: IPv4 /24, IPv6 /64
 * (IPv4-mapped IPv6 collapses to its IPv4 /24). Null for anything that
 * is not an IP literal, so callers can fail closed. */
export function subnetRateLimitKey(address) {
  return classifyHost(address)?.subnet ?? null;
}

/**
 * Minimal authenticated newline-framed TCP transport.
 * Defaults to loopback; remote binding must be an explicit operator decision.
 * Payload handlers must validate every operation and enforce local storage/resource policy.
 */
function exactOptions(options, known, label) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) {
    throw new TypeError(`Unknown ${label} option`);
  }
  return options;
}

export class PeerTransport {
  constructor(options = {}) {
    const { identity, host = '127.0.0.1', port = 0, maxConnections = 64,
    maxFrameBytes = MAX_FRAME_BYTES, allowedTypes = DEFAULT_TYPES, trustedPeerIds = null,
    onMessage = async () => {}, replayGuard = null,
    // Per-peer replay cap (opt-in, default off = legacy global cap only):
    // bounds unexpired replay entries per identity so one flooding peer
    // cannot fill the cache and fail-close every other peer (see
    // docs/replay-per-peer-cap.md). The public-network profile forces it.
    replayMaxEntriesPerPeer = null,
    rateLimiter = new PeerRateLimiter({ capacity: 128, refillPerSecond: 100 }),
    // Tier 1: strict budget for peers that have not completed the handshake (keyed by nodeId).
    unauthenticatedRateLimiter = new PeerRateLimiter({ capacity: 16, refillPerSecond: 5 }),
    // Tier 0: cheap per-socket budget checked BEFORE signature verification, so unsigned/forged floods cannot burn CPU.
    socketRateLimiter = new PeerRateLimiter({ capacity: 256, refillPerSecond: 200 }),
    // Global pre-verification budget caps CPU across rapid reconnects that obtain fresh socket IDs.
    globalRateLimiter = new PeerRateLimiter({ capacity: 4096, refillPerSecond: 2000, maxPeers: 1 }),
    // Tier 0b (opt-in, default off): aggregate pre-verification budget per
    // source subnet (/24 v4, /64 v6). Per-peer/per-socket tiers reset when
    // an attacker rotates identities or sockets from one subnet; this tier
    // does not. The public-network profile forces it on.
    subnetRateLimiter = null,
    // Pre-handshake subnet cap (opt-in, default off): max inbound
    // sockets per /24|/64 that have not yet authenticated (pending TLS
    // handshake or no verified frame/handshake ACK). The frame-tier
    // subnet limiter only runs after TLS+frame arrival, so without
    // this one subnet can fill maxConnections with stalled handshakes
    // and starve honest peers (eclipse/DoS). Public profile forces it.
    maxUnauthenticatedPerSubnet = null, transferScheduler = null,
    protocolGenesis = null, networkMode = 'legacy', integrityGuard = null, admissionController = null, admissionVouchers = [], tlsOptions = null, tlsHandshakeTimeoutMs = 10_000, frameAssemblyTimeoutMs = 15_000, admissionRecheckIntervalMs = 60_000, now = () => Date.now(), allowHaveWant = false, allowContentRevocation = false, allowPeerDiscovery = false, allowRelay = false, allowGossip = false, allowEpochEnd = false, allowEpochCells = false, requireTlsIdentityBinding = false, requirePostQuantum = undefined, tlsRevokedFingerprints = [], storeVoucherAdmission = null, storeVoucherRedemption = null, onStoreLeaseReceipt = null, authorizePeer = null, revokedNodeIds = null } = exactOptions(options, ['identity', 'host', 'port', 'maxConnections', 'maxFrameBytes', 'allowedTypes', 'trustedPeerIds', 'onMessage', 'replayGuard', 'replayMaxEntriesPerPeer', 'rateLimiter', 'unauthenticatedRateLimiter', 'socketRateLimiter', 'globalRateLimiter', 'subnetRateLimiter', 'maxUnauthenticatedPerSubnet', 'transferScheduler', 'protocolGenesis', 'networkMode', 'integrityGuard', 'admissionController', 'admissionVouchers', 'tlsOptions', 'tlsHandshakeTimeoutMs', 'frameAssemblyTimeoutMs', 'admissionRecheckIntervalMs', 'now', 'allowHaveWant', 'allowContentRevocation', 'allowPeerDiscovery', 'allowRelay', 'allowGossip', 'allowEpochEnd', 'allowEpochCells', 'requireTlsIdentityBinding', 'requirePostQuantum', 'tlsRevokedFingerprints', 'storeVoucherAdmission', 'storeVoucherRedemption', 'onStoreLeaseReceipt', 'authorizePeer', 'revokedNodeIds'], 'peer transport');
    if (!identity?.privateKey || typeof identity.nodeId !== 'string') throw new TypeError('A node identity is required');
    if (typeof host !== 'string' || !host || !Number.isInteger(port) || port < 0 || port > 65535) throw new RangeError('Invalid bind address');
    if (!Number.isSafeInteger(maxConnections) || maxConnections < 1 || !Number.isSafeInteger(maxFrameBytes) || maxFrameBytes < 256) throw new RangeError('Invalid transport limits');
    if (!Number.isSafeInteger(tlsHandshakeTimeoutMs) || tlsHandshakeTimeoutMs < 100 || tlsHandshakeTimeoutMs > 60_000) throw new RangeError('Invalid TLS handshake timeout');
    if (!Number.isSafeInteger(frameAssemblyTimeoutMs) || frameAssemblyTimeoutMs < 100 || frameAssemblyTimeoutMs > 60_000) throw new RangeError('Invalid frame assembly timeout');
    if (!Number.isSafeInteger(admissionRecheckIntervalMs) || admissionRecheckIntervalMs < 0 || admissionRecheckIntervalMs > 3_600_000) throw new RangeError('Invalid admission recheck interval');
    if (typeof onMessage !== 'function') throw new TypeError('onMessage must be a function');
    if (subnetRateLimiter !== null && typeof subnetRateLimiter?.allow !== 'function') {
      throw new TypeError('subnetRateLimiter must be null or a rate limiter with allow()');
    }
    if (maxUnauthenticatedPerSubnet !== null &&
        (!Number.isSafeInteger(maxUnauthenticatedPerSubnet) ||
         maxUnauthenticatedPerSubnet < 1 ||
         maxUnauthenticatedPerSubnet > maxConnections)) {
      throw new RangeError('maxUnauthenticatedPerSubnet must be null or an integer in [1, maxConnections]');
    }
    if (replayMaxEntriesPerPeer !== null &&
        (!Number.isSafeInteger(replayMaxEntriesPerPeer) ||
         replayMaxEntriesPerPeer < 1 || replayMaxEntriesPerPeer > 100_000)) {
      throw new RangeError('replayMaxEntriesPerPeer must be null or an integer in [1, 100000]');
    }
    if (replayGuard !== null && replayMaxEntriesPerPeer !== null) {
      // Ambiguous: silently ignoring either the injected guard or the cap
      // would misstate the replay policy actually enforced.
      throw new TypeError('replayGuard and replayMaxEntriesPerPeer are mutually exclusive');
    }
    if (replayGuard !== null && typeof replayGuard?.accept !== 'function') {
      throw new TypeError('replayGuard must be null or a guard with accept()');
    }
    this.replayMaxEntriesPerPeer = replayMaxEntriesPerPeer;
    this.maxUnauthenticatedPerSubnet = maxUnauthenticatedPerSubnet;
    // Opt-in peer authorizer + tombstones (default off; docs/peer-transport-authorizer.md):
    // authorizePeer(nodeId) synchronous exact-true fail-closed; revokedNodeIds
    // (array snapshot or live Set) wins over authorizer/allowlist/controller.
    if (authorizePeer !== null && typeof authorizePeer !== 'function') throw new TypeError('authorizePeer must be a function or null');
    if (revokedNodeIds !== null) {
      const ids = revokedNodeIds instanceof Set ? [...revokedNodeIds] : revokedNodeIds;
      if (!Array.isArray(ids) || ids.length > 4096 ||
          ids.some(id => typeof id !== 'string' || !/^[a-f0-9]{64}$/.test(id))) {
        throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 SHA-256 node IDs');
      }
      if (ids.includes(identity.nodeId)) throw new Error('Own node identity is revoked');
    }
    this.authorizePeer = authorizePeer;
    this.revokedNodeIds = revokedNodeIds instanceof Set ? revokedNodeIds
      : revokedNodeIds === null ? new Set() : new Set(revokedNodeIds);
    if (requirePostQuantum !== undefined && typeof requirePostQuantum !== 'boolean') throw new TypeError('requirePostQuantum must be boolean');
    if (typeof allowHaveWant !== 'boolean' || typeof allowContentRevocation !== 'boolean' || typeof allowPeerDiscovery !== 'boolean' || typeof allowRelay !== 'boolean' || typeof allowGossip !== 'boolean' || typeof allowEpochEnd !== 'boolean' || typeof allowEpochCells !== 'boolean' || typeof requireTlsIdentityBinding !== 'boolean') throw new TypeError('allowHaveWant/allowContentRevocation/allowPeerDiscovery/allowRelay/allowGossip/allowEpochEnd/allowEpochCells/requireTlsIdentityBinding must be boolean');
    if (!['legacy', 'official'].includes(networkMode)) throw new TypeError('networkMode must be legacy or official');
    // PQ fail-closed (gate D, issue #262 follow-up): official mode is
    // post-quantum by construction, including direct PeerTransport
    // construction outside the public-network profile. Omitting
    // requirePostQuantum in official mode turns it on; an explicit
    // false is a downgrade attempt and is refused. Legacy mode keeps
    // the previous default (off unless explicitly requested).
    if (networkMode === 'official' && requirePostQuantum === false) {
      throw new Error('requirePostQuantum downgrade refused: official network mode is post-quantum only');
    }
    const effectiveRequirePostQuantum = networkMode === 'official'
      ? true : requirePostQuantum === true;
    if (networkMode === 'official' && protocolGenesis === null) throw new Error('Official Zion network mode requires a reviewed protocol genesis');
    // requirePostQuantum transports only speak the complete hybrid
    // Ed25519+ML-DSA-65+ML-KEM-768 envelope. A classical-only local
    // identity is refused at construction and classical-only peer
    // frames are rejected as downgrade (see verifyPeerMessage); there
    // is no silent fallback in either direction. A runtime without
    // native PQ primitives also fails closed here (coded error from
    // requireMlDsaSupport/requireMlKemSupport), never degrades.
    if (effectiveRequirePostQuantum) {
      requireMlDsaSupport();
      requireMlKemSupport();
      if (!isHybridNodeIdentity(identity)) {
        throw new Error('requirePostQuantum requires a complete hybrid Ed25519+ML-DSA-65+ML-KEM-768 node identity; classical-only identity refused');
      }
    }
    this.requirePostQuantum = effectiveRequirePostQuantum;
    if (allowEpochEnd && protocolGenesis === null) throw new Error('allowEpochEnd requires a protocol genesis (authenticated, identity-bound sessions only)');
    if (allowEpochCells && protocolGenesis === null) throw new Error('allowEpochCells requires a protocol genesis (authenticated, identity-bound sessions only)');
    if (trustedPeerIds !== null && (!Array.isArray(trustedPeerIds) || trustedPeerIds.some(id => typeof id !== 'string' || !/^[a-f0-9]{64}$/.test(id)))) throw new TypeError('trustedPeerIds must be null or an array of SHA-256 node IDs');
    if (!isLoopbackHost(host) && (!trustedPeerIds || trustedPeerIds.length === 0)) throw new Error('Non-loopback binding requires an explicit trustedPeerIds allowlist');
    const hasMaterial = value => Buffer.isBuffer(value) ? value.length > 0
      : typeof value === 'string' ? value.trim().length > 0
        : Array.isArray(value) ? value.length > 0 && value.every(item => hasMaterial(item)) : false;
    const tlsReady = Boolean(tlsOptions && hasMaterial(tlsOptions.key) &&
      hasMaterial(tlsOptions.cert) && hasMaterial(tlsOptions.ca));
    if (!isLoopbackHost(host) && !tlsReady) throw new Error('Non-loopback binding requires mutual TLS options (key, cert, ca); signed messages alone do not encrypt transport');
    if (tlsOptions !== null && !tlsReady) throw new TypeError('tlsOptions must provide key, cert, and CA material for mutual TLS');
    this.tlsOptions = tlsReady ? tlsOptions : null;
    this.requireTlsIdentityBinding = requireTlsIdentityBinding;
    if (requireTlsIdentityBinding) {
      if (!this.tlsOptions) throw new Error('requireTlsIdentityBinding requires mutual TLS options');
      // Fail at startup, not at first peer handshake: own certificate must
      // be in its validity window, match its key, and be bound to this
      // nodeId (URI SAN zion:node:<nodeId> or CN=nodeId; see tls-identity.js).
      const assessed = assessTlsMaterial(this.tlsOptions,
        { expectedNodeId: identity.nodeId, now: now() });
      if (assessed.action === 'rotate-now') {
        throw new Error(`TLS material unusable for identity binding: ${assessed.problems.join(', ')}`);
      }
      this.tlsLifecycle = assessed;
    }
    // Opt-in certificate revocation (default empty = previous behavior):
    // operator-supplied SHA-256 fingerprints of CA-issued certs that must
    // no longer speak, even though the CA chain still validates. This is
    // a local denylist, not CRL/OCSP distribution.
    if (!Array.isArray(tlsRevokedFingerprints) || tlsRevokedFingerprints.length > 1024) {
      throw new TypeError('tlsRevokedFingerprints must be an array of at most 1024 fingerprints');
    }
    this.tlsRevokedFingerprints = new Set(tlsRevokedFingerprints.map(fp => {
      const normalized = normalizeTlsFingerprint(fp);
      if (!normalized) throw new TypeError('tlsRevokedFingerprints entries must be SHA-256 fingerprints');
      return normalized;
    }));
    if (this.tlsRevokedFingerprints.size && !this.tlsOptions) {
      throw new Error('tlsRevokedFingerprints requires mutual TLS options');
    }
    if (this.tlsRevokedFingerprints.size) {
      const own = normalizeTlsFingerprint(
        assessTlsMaterial(this.tlsOptions, { now: now() }).fingerprint256);
      if (own && this.tlsRevokedFingerprints.has(own)) {
        throw new Error('Own TLS certificate is revoked');
      }
    }
    this.tlsHandshakeTimeoutMs = tlsHandshakeTimeoutMs;
    this.frameAssemblyTimeoutMs = frameAssemblyTimeoutMs;
    this.admissionRecheckIntervalMs = admissionRecheckIntervalMs;
    this.identity = identity; this.host = host; this.port = port; this.maxConnections = maxConnections;
    this.networkMode = networkMode;
    this.genesis = protocolGenesis === null ? null : validateGenesisDocument(protocolGenesis);
    if (this.genesis && maxFrameBytes > this.genesis.limits.maxFrameBytes) throw new RangeError('Transport frame limit exceeds protocol genesis');
    if (networkMode === 'official' && (!integrityGuard || typeof integrityGuard.checkHealthy !== 'function' || typeof integrityGuard.assertHealthy !== 'function')) throw new Error('Official Zion mode requires a verified IntegrityGuard');
    if (admissionController !== null && (networkMode !== 'official' || !protocolGenesis || !trustedPeerIds || trustedPeerIds.length === 0 || typeof admissionController.admit !== 'function' || typeof admissionController.isAdmitted !== 'function')) throw new Error('Invite admission requires an official network, genesis, bootstrap allowlist, and compatible admission controller');
    if (!Array.isArray(admissionVouchers) || admissionVouchers.length > 16) throw new TypeError('admissionVouchers must be an array of at most 16 vouchers');
    if (admissionVouchers.length && (networkMode !== 'official' || !protocolGenesis)) throw new Error('Admission vouchers require an official network with a protocol genesis');
    // Opt-in store-voucher wire binding (default off both ends): the ACK
    // presenter proves voucher possession bound to this handshake; the
    // verifier redeems it into a lease. Requires the genesis handshake;
    // mTLS defaults are unchanged.
    if (storeVoucherAdmission !== null &&
        (typeof storeVoucherAdmission?.redeemFromHandshake !== 'function' ||
         typeof storeVoucherAdmission?.isAdmitted !== 'function' ||
         typeof storeVoucherAdmission?.leaseOf !== 'function' || !protocolGenesis)) {
      throw new Error('Store voucher admission requires a genesis handshake and a compatible admission instance');
    }
    if (storeVoucherRedemption !== null &&
        (!protocolGenesis || !storeVoucherRedemption?.voucher ||
         storeVoucherRedemption.voucher.subjectNodeId !== identity.nodeId ||
         Reflect.ownKeys(storeVoucherRedemption).some(k => !['voucher', 'requestedBytes', 'failureDomain', 'requestLeaseReceipt', 'renewLease'].includes(k)) ||
         (storeVoucherRedemption.requestLeaseReceipt !== undefined &&
          typeof storeVoucherRedemption.requestLeaseReceipt !== 'boolean') ||
        (storeVoucherRedemption.renewLease !== undefined &&
          typeof storeVoucherRedemption.renewLease !== 'boolean'))) {
      throw new Error('Store voucher redemption requires a genesis handshake and a voucher for this node identity');
    }
    // Lease receipt is opt-in on both ends: the presenter requests it in
    // the ACK and must supply the callback that receives it; a presenter
    // that does not request one is sent none (previous wire behavior).
    if ((onStoreLeaseReceipt !== null && typeof onStoreLeaseReceipt !== 'function') ||
        (onStoreLeaseReceipt !== null && storeVoucherRedemption === null) ||
        (storeVoucherRedemption?.requestLeaseReceipt && onStoreLeaseReceipt === null)) {
      throw new Error('Store lease receipt requires store voucher redemption and an onStoreLeaseReceipt callback');
    }
    this.onStoreLeaseReceipt = onStoreLeaseReceipt;
    this.storeVoucherAdmission = storeVoucherAdmission;
    this.storeVoucherRedemption = storeVoucherRedemption === null ? null
      : Object.freeze({ ...storeVoucherRedemption });
    this.integrityGuard = integrityGuard;
    this.admissionController = admissionController;
    this.admissionVouchers = Object.freeze([...admissionVouchers]);
    this.admittedPeerIds = new Set();
    this.maxFrameBytes = maxFrameBytes; this.maxMessageBytes = this.genesis?.limits.maxMessageBytes ?? maxFrameBytes; this.allowedTypes = new Set(allowedTypes);
    if (allowHaveWant) for (const type of HAVE_WANT_TYPES) this.allowedTypes.add(type);
    if (allowContentRevocation) for (const type of CONTENT_REVOCATION_TYPES) this.allowedTypes.add(type);
    if (allowPeerDiscovery) for (const type of PEER_DISCOVERY_TYPES) this.allowedTypes.add(type);
    if (allowRelay) for (const type of RELAY_TYPES) this.allowedTypes.add(type);
    if (allowGossip) for (const type of GOSSIP_TYPES) this.allowedTypes.add(type);
    if (allowEpochEnd) for (const type of EPOCH_END_TYPES) this.allowedTypes.add(type);
    if (allowEpochCells) for (const type of EPOCH_CELL_TYPES) this.allowedTypes.add(type);
    this.allowHaveWant = allowHaveWant; this.allowContentRevocation = allowContentRevocation; this.allowPeerDiscovery = allowPeerDiscovery; this.allowRelay = allowRelay; this.allowGossip = allowGossip; this.allowEpochEnd = allowEpochEnd; this.allowEpochCells = allowEpochCells; this.trustedPeerIds = trustedPeerIds === null ? null : new Set(trustedPeerIds); this.onMessage = onMessage;
    this.replayGuard = replayGuard ?? new ReplayGuard({ maxEntriesPerPeer: replayMaxEntriesPerPeer }); this.rateLimiter = rateLimiter; this.unauthenticatedRateLimiter = unauthenticatedRateLimiter; this.socketRateLimiter = socketRateLimiter; this.globalRateLimiter = globalRateLimiter; this.subnetRateLimiter = subnetRateLimiter; this.transferScheduler = transferScheduler; this.now = now;
    this.networkId = this.genesis ? calculateNetworkId(this.genesis) : null;
    this.connections = new Set(); this.inFlightMessages = new Set(); this.pendingConnections = 0; this.pendingOutboundSockets = new Set(); this.pendingOutboundSettlements = new Set(); this.serverSockets = new Set(); this.pendingInboundTlsSockets = new Set(); this.server = null; this.started = false; this.starting = false; this.closing = false; this.quarantined = false; this.closeOperations = 0; this.closeCompletion = null;
    this.removeQuarantineListener = this.networkMode === 'official' && typeof integrityGuard.addQuarantineListener === 'function'
      ? integrityGuard.addQuarantineListener(report => this.#isolateForIntegrityFailure(report?.reason ?? 'integrity-quarantine'))
      : null;
    if (this.networkMode === 'official' && integrityGuard.status?.quarantined) {
      this.#isolateForIntegrityFailure(integrityGuard.status.reason ?? 'integrity-quarantine');
    }
  }

  async listen() {
    if (this.quarantined) throw new Error('Transport is quarantined');
    if (this.closeOperations > 0) throw new Error('Transport is closing');
    if (this.started || this.starting) throw new Error('Transport already started or starting');
    this.starting = true;
    this.closing = false;
    this.closeCompletion = null;
    // close() unsubscribes from quarantine notifications; restore the listener if
    // this transport instance is explicitly started again.
    if (this.networkMode === 'official' && !this.removeQuarantineListener &&
        typeof this.integrityGuard.addQuarantineListener === 'function') {
      this.removeQuarantineListener = this.integrityGuard.addQuarantineListener(report =>
        this.#isolateForIntegrityFailure(report?.reason ?? 'integrity-quarantine'));
    }
    let settleListen;
    this.listenCompletion = new Promise(resolve => { settleListen = resolve; });
    try {
      if (this.networkMode === 'official') await this.integrityGuard.checkHealthy();
      // Health checks may be asynchronous. If close() ran while one was pending,
      // do not create a server after shutdown has already been requested.
      if (this.closing || this.quarantined) throw new Error(this.quarantined ? 'Transport quarantined before listen completed' : 'Transport closed before listen completed');
      this.server = this.tlsOptions
        ? createTlsServer({ ...this.tlsOptions, requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.2', handshakeTimeout: this.tlsHandshakeTimeoutMs }, socket => this.#accept(socket))
        : createTcpServer(socket => this.#accept(socket));
      this.server.maxConnections = this.maxConnections;
      const server = this.server;
      // Node's TLS server emits 'connection' before the TLS handshake completes,
      // while the secure callback used by #accept runs only after negotiation. Track
      // raw inbound sockets as well so close() can abort stalled inbound handshakes.
      server.on('connection', socket => {
        this.serverSockets.add(socket);
        socket.once('close', () => {
          this.serverSockets.delete(socket);
          this.pendingInboundTlsSockets.delete(socket);
        });
        if (this.closing || this.quarantined) { socket.destroy(); return; }
        // TLS emits 'connection' before negotiation. Count those raw sockets against
        // outbound reservations too, or maxConnections outbound handshakes plus
        // maxConnections stalled inbound TLS handshakes can coexist.
        if (this.tlsOptions) {
          if (this.connections.size + this.pendingConnections + this.pendingInboundTlsSockets.size >= this.maxConnections) {
            socket.destroy();
            return;
          }
          if (!this.#preAuthSubnetAdmit(socket)) { socket.destroy(); return; }
          this.pendingInboundTlsSockets.add(socket);
        }
      });
      if (this.tlsOptions) {
        // The raw 'connection' socket and the TLSSocket emitted by
        // 'secureConnection' are not guaranteed to be the same object. Match the
        // established TLS socket to its raw TCP socket by the connection endpoint.
        server.on('secureConnection', socket => {
          for (const pendingSocket of this.pendingInboundTlsSockets) {
            if (pendingSocket.remoteAddress === socket.remoteAddress &&
                pendingSocket.remotePort === socket.remotePort) {
              this.pendingInboundTlsSockets.delete(pendingSocket);
              break;
            }
          }
        });
      }
      await new Promise((resolve, reject) => {
        const onError = error => { server.off('listening', onListening); reject(error); };
        const onListening = () => {
          server.off('error', onError);
          if (this.closing || this.quarantined) {
            // Shutdown or integrity quarantine can race with server.listen() before Node reports listening.
            // Finish closing here so a late listening event cannot resurrect the transport.
            server.close(error => {
              reject(error ?? new Error(this.quarantined ? 'Transport quarantined before listen completed' : 'Transport closed before listen completed'));
            });
            return;
          }
          resolve();
        };
        server.once('error', onError); server.once('listening', onListening);
        server.listen({ host: this.host, port: this.port, backlog: this.maxConnections });
      });
      if (this.closing || this.quarantined) {
        if (server.listening) await new Promise(resolve => server.close(() => resolve()));
        throw new Error(this.quarantined ? 'Transport quarantined before listen completed' : 'Transport closed before listen completed');
      }
      this.started = true;
      const address = server.address();
      return Object.freeze({ host: address.address, port: address.port });
    } catch (error) {
      if (!this.started && this.server && !this.server.listening) this.server = null;
      throw error;
    } finally {
      this.starting = false;
      this.listenCompletion = null;
      settleListen();
    }
  }

  // Tombstone wins, then exact-true authorizer; neither configured = admitted.
  #peerAdmitted(nodeId) {
    if (this.revokedNodeIds.has(nodeId)) return false;
    if (!this.authorizePeer) return true;
    try { return this.authorizePeer(nodeId) === true; } catch { return false; }
  }

  /** Tombstone a peer now: live sessions destroyed, future frames/send refused. */
  revokePeer(nodeId) {
    if (!/^[a-f0-9]{64}$/.test(nodeId ?? '')) throw new TypeError('Invalid nodeId');
    this.revokedNodeIds.add(nodeId);
    this.admittedPeerIds.delete(nodeId);
    let destroyed = 0;
    for (const socket of [...this.connections]) {
      const session = socket.__zionSession;
      const peerNodeId = session?.boundNodeId ?? (this.genesis ? null : session?.peerNodeId);
      if (peerNodeId === nodeId && !socket.destroyed) { socket.destroy(); destroyed++; }
    }
    return Object.freeze({ nodeId, destroyed });
  }

  /**
   * Replace the bootstrap allowlist live, without reconfiguring or
   * restarting the transport. Removing an identity revokes it immediately:
   * new handshakes/frames from it are rejected, its quiet established
   * sessions are torn down, and outbound sends to it refuse. A removed
   * peer that the admission controller still admits is not disconnected;
   * it moves under the same periodic admission re-check as
   * controller-admitted peers (fenced until the first re-check resolves),
   * and is disconnected if the controller does not admit it. Adding an
   * identity takes effect for new handshakes at once and exempts its
   * established session from controller re-checks again.
   * The same invariants as construction apply: an explicit array of
   * SHA-256 node IDs, non-empty for non-loopback binding or when an
   * admission controller is configured. A rejected update leaves the
   * previous allowlist untouched. Returns the new allowlist, frozen.
   */
  updateTrustedPeerIds(trustedPeerIds) {
    if (!Array.isArray(trustedPeerIds) || trustedPeerIds.some(id => typeof id !== 'string' || !/^[a-f0-9]{64}$/.test(id))) {
      throw new TypeError('trustedPeerIds must be an array of SHA-256 node IDs');
    }
    if (trustedPeerIds.length === 0 && !isLoopbackHost(this.host)) {
      throw new Error('Non-loopback binding requires an explicit trustedPeerIds allowlist');
    }
    if (trustedPeerIds.length === 0 && this.admissionController) {
      throw new Error('Invite admission requires a non-empty bootstrap trustedPeerIds allowlist');
    }
    this.trustedPeerIds = new Set(trustedPeerIds);
    for (const socket of [...this.connections]) {
      const session = socket.__zionSession;
      const peerNodeId = session?.boundNodeId ?? (this.genesis ? null : session?.peerNodeId);
      if (!peerNodeId || socket.destroyed) continue;
      if (this.trustedPeerIds.has(peerNodeId)) {
        // Bootstrap trust is independent of controller admission: an
        // allowlisted session is exempt from periodic re-checks. An
        // in-flight re-check re-reads the allowlist before destroying.
        if (session.admittedViaController) {
          session.admittedViaController = false;
          session.lastAdmissionCheckAt = this.now();
        }
        continue;
      }
      if (session.admittedViaController) continue;
      if (this.admissionController && this.genesis && session.boundNodeId) {
        // The peer may still be controller-admitted. Fence the session
        // (inbound dispatch and outbound send wait for the re-check)
        // and let the re-check decide: survive under periodic
        // re-checks, or disconnect fail-closed.
        session.admittedViaController = true;
        session.lastAdmissionCheckAt = 0;
        this.#ensureAdmissionRecheckTimer();
        void this.#recheckAdmission(socket, session);
      } else {
        socket.destroy();
      }
    }
    return Object.freeze([...this.trustedPeerIds]);
  }

  // Fail closed only when the operator opted into a denylist: with a
  // non-empty list an unidentifiable peer certificate is refused too.
  #tlsPeerRevoked(socket) {
    if (!this.tlsRevokedFingerprints.size) return false;
    const fp = peerCertificateFingerprint(socket);
    return !fp || this.tlsRevokedFingerprints.has(fp);
  }

  /**
   * Revoke one peer certificate by SHA-256 fingerprint at runtime
   * (opt-in lifecycle; docs/mtls-lifecycle.md). Live sessions presenting
   * it are destroyed immediately; future inbound/outbound handshakes
   * with it are refused. Other certificates for the same nodeId (e.g.
   * after rotation) are unaffected. Idempotent.
   */
  revokeTlsCertificate(fingerprint) {
    if (!this.tlsOptions) throw new Error('Certificate revocation requires mutual TLS options');
    const normalized = normalizeTlsFingerprint(fingerprint);
    if (!normalized) throw new TypeError('fingerprint must be a SHA-256 fingerprint');
    this.tlsRevokedFingerprints.add(normalized);
    let destroyed = 0;
    for (const socket of [...this.connections]) {
      const fp = socket.__zionSession?.tlsFingerprint
        ?? peerCertificateFingerprint(socket);
      if (fp === normalized) { socket.destroy(); destroyed++; }
    }
    return Object.freeze({ fingerprint: normalized, destroyed });
  }

  /**
   * Rotate own mTLS material without restart (opt-in lifecycle).
   * New material is assessed first (validity window, key match, and
   * nodeId binding when required; revoked fingerprints refused); on
   * any problem this throws and the previous material stays in use.
   * Applies to new inbound handshakes (server secure context) and new
   * outbound dials; established sessions are not torn down -- revoke
   * the old fingerprint explicitly if it must stop speaking at once.
   */
  rotateTlsMaterial(tlsOptions) {
    if (!this.tlsOptions) throw new Error('TLS rotation requires mutual TLS options');
    const hasMaterial = value => Buffer.isBuffer(value) ? value.length > 0
      : typeof value === 'string' ? value.trim().length > 0
        : Array.isArray(value) ? value.length > 0 && value.every(item => hasMaterial(item)) : false;
    if (!tlsOptions || !hasMaterial(tlsOptions.key) ||
        !hasMaterial(tlsOptions.cert) || !hasMaterial(tlsOptions.ca)) {
      throw new TypeError('tlsOptions must provide key, cert, and CA material for mutual TLS');
    }
    const assessed = assessTlsMaterial(tlsOptions, {
      expectedNodeId: this.requireTlsIdentityBinding ? this.identity.nodeId : null,
      now: this.now() });
    if (assessed.action === 'rotate-now') {
      throw new Error(`TLS material unusable for rotation: ${assessed.problems.join(', ')}`);
    }
    const fp = normalizeTlsFingerprint(assessed.fingerprint256);
    if (fp && this.tlsRevokedFingerprints.has(fp)) {
      throw new Error('TLS material unusable for rotation: own-certificate-revoked');
    }
    if (this.server && typeof this.server.setSecureContext === 'function') {
      this.server.setSecureContext({ ...tlsOptions, requestCert: true,
        rejectUnauthorized: true, minVersion: 'TLSv1.2' });
    }
    this.tlsOptions = tlsOptions;
    this.tlsLifecycle = assessed;
    return assessed;
  }

  #accept(socket) {
    // A connection event can race with shutdown; never register a new inbound
    // socket once close() has begun, even if the server accepted it just before close.
    if (this.closing || this.quarantined) { socket.destroy(); return; }
    // Outbound dials reserve slots while TCP/TLS handshakes are pending. Inbound
    // accepts must honor those reservations too, or mixed inbound/outbound traffic
    // can temporarily exceed the configured total connection budget.
    if (this.connections.size + this.pendingConnections >= this.maxConnections) { socket.destroy(); return; }
    if (this.#tlsPeerRevoked(socket)) { socket.destroy(); return; }
    // Re-check at accept: the pending-TLS slot was released on
    // secureConnection, so counting only there would leave a gap.
    if (!this.#preAuthSubnetAdmit(socket)) { socket.destroy(); return; }
    this.#attach(socket, true);
  }

  // Count inbound sockets from this subnet that have not yet
  // authenticated: pending TLS handshakes plus attached sessions with
  // no verified identity (legacy) / no handshake ACK (genesis).
  // Outbound dials we initiated never count. Unidentifiable source
  // fails closed when the cap is on.
  #preAuthSubnetAdmit(socket) {
    if (this.maxUnauthenticatedPerSubnet === null) return true;
    const key = subnetRateLimitKey(socket.remoteAddress);
    if (!key) return false;
    let count = 0;
    for (const pending of this.pendingInboundTlsSockets) {
      // Exclude this connection's own raw socket (matched by endpoint;
      // the TLS socket object may differ) or cap=1 would self-reject.
      if (pending !== socket &&
          !(pending.remoteAddress === socket.remoteAddress &&
            pending.remotePort === socket.remotePort) &&
          subnetRateLimitKey(pending.remoteAddress) === key) count++;
    }
    for (const conn of this.connections) {
      const session = conn.__zionSession;
      const preAuth = session?.inbound &&
        !(this.genesis ? session.authenticated : session.peerNodeId);
      if (preAuth && subnetRateLimitKey(conn.remoteAddress) === key) {
        count++;
      }
    }
    return count < this.maxUnauthenticatedPerSubnet;
  }

  #attach(socket, inbound = false) {
    this.connections.add(socket);
    const session = { id: randomBytes(16).toString('hex'), localNonce: randomBytes(32).toString('hex'), remoteNonce: null, authenticated: !this.genesis, authWaiters: [], inbound };
    if (this.tlsOptions) session.tlsFingerprint = peerCertificateFingerprint(socket);
    socket.__zionSession = session;
    socket.setTimeout(15_000, () => socket.destroy());
    socket.setNoDelay(true);
    let pendingSegments = [];
    let pendingBytes = 0;
    // Absolute deadline for one incomplete frame. The socket idle timeout resets on
    // every received byte, so trickling one byte at a time would otherwise hold a
    // connection slot (and its buffers) indefinitely: a classic Slowloris.
    let assemblyTimer = null;
    const armAssemblyDeadline = () => {
      if (assemblyTimer) return;
      assemblyTimer = setTimeout(() => socket.destroy(), this.frameAssemblyTimeoutMs);
      assemblyTimer.unref?.();
    };
    const clearAssemblyDeadline = () => {
      if (assemblyTimer) { clearTimeout(assemblyTimer); assemblyTimer = null; }
    };
    socket.once('close', clearAssemblyDeadline);
    let queuedFrames = 0;
    let queuedFrameBytes = 0;
    let processing = Promise.resolve();
    socket.on('data', chunk => {
      if (socket.destroyed) return;
      // Assemble frames from a segment list instead of one growing buffer. Rewriting the
      // accumulated buffer on every chunk made a trickled frame cost O(pending) per event,
      // so an attacker could spend a few kilobytes of traffic to force gigabytes of copying.
      let remaining = chunk;
      while (remaining.length) {
        const newline = remaining.indexOf(0x0a);
        if (newline === -1) {
          pendingSegments.push(remaining);
          pendingBytes += remaining.length;
          armAssemblyDeadline();
          if (pendingBytes > this.maxFrameBytes) socket.destroy();
          return;
        }
        clearAssemblyDeadline();
        const frameLength = pendingBytes + newline;
        let frame;
        if (pendingSegments.length === 0) frame = remaining.subarray(0, newline);
        else {
          pendingSegments.push(remaining.subarray(0, newline));
          frame = Buffer.concat(pendingSegments, frameLength);
          pendingSegments = [];
        }
        pendingBytes = 0;
        remaining = remaining.subarray(newline + 1);
        if (!frame.length || frameLength > this.maxFrameBytes) { socket.destroy(); return; }
        // Bound both queued frame count and queued bytes. A count-only limit lets a
        // peer retain up to 64 maximum-sized frames per socket before any rate check.
        if (queuedFrames >= MAX_QUEUED_FRAMES_PER_SOCKET ||
            queuedFrameBytes + frame.length > this.maxFrameBytes * MAX_QUEUED_FRAME_BYTES_PER_SOCKET) {
          socket.destroy(); return;
        }
        queuedFrames++;
        queuedFrameBytes += frame.length;
        // Serialize handler execution and cap queued work per socket. Without this, a
        // fast peer can create an unbounded number of concurrent async handler calls.
        processing = processing
          .then(() => socket.destroyed ? undefined : this.#processFrame(socket, frame))
          .catch(() => socket.destroy())
          .finally(() => { queuedFrames--; queuedFrameBytes -= frame.length; });
        if (socket.destroyed) return;
      }
    });
    socket.on('error', () => {});
    socket.on('close', () => {
      // Zeroize ML-KEM session keys and derived AEAD channels with the
      // session; key material must not outlive the socket.
      session.aeadOut?.zeroize();
      session.aeadIn?.zeroize();
      if (session.pqSessionKeys) {
        for (const key of session.pqSessionKeys.values()) key.fill(0);
        session.pqSessionKeys.clear();
      }
      this.connections.delete(socket);
      // Socket IDs are unique per connection; release their bucket immediately instead of
      // retaining churned connections until the limiter's idle TTL expires.
      this.socketRateLimiter.forget?.(session.id);
      // Admission cache entries exist only while at least one session for that peer is active.
      // Otherwise repeated peer churn could grow this Set without bound over the process lifetime.
      if (session.peerNodeId && ![...this.connections].some(peer => peer.__zionSession?.peerNodeId === session.peerNodeId)) {
        this.admittedPeerIds.delete(session.peerNodeId);
      }
    });
    if (this.genesis) this.#sendHandshake(socket, { type: 'ZION_HANDSHAKE', networkId: this.networkId, protocolMajor: this.genesis.protocolMajor, nonce: session.localNonce });
  }

  /** Open an authenticated-message TCP connection and attach the inbound frame parser. */
  async connect(host, port) {
    if (typeof host !== 'string' || !host || !Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError('Invalid peer address');
    if (!isLoopbackAddress(host) && !this.tlsOptions) throw new Error('Remote peer connections require mutual TLS; plaintext TCP is restricted to loopback IP literals');
    // Reserve capacity before opening the socket: TLS handshakes can remain pending for
    // seconds, and checking only established connections allows concurrent callers to
    // create an unbounded number of outbound sockets while each waits for authentication.
    if (this.quarantined) throw new Error('Transport is quarantined');
    if (this.closing) throw new Error('Transport is closing');
    if (this.connections.size + this.pendingConnections + this.pendingInboundTlsSockets.size >= this.maxConnections) throw new Error('Connection capacity reached');
    this.pendingConnections++;
    const useTls = Boolean(this.tlsOptions);
    let socket;
    try {
      socket = useTls
        ? createTlsConnection({ ...this.tlsOptions, host, port, servername: netIsIpAddress(host) ? undefined : (this.tlsOptions.servername ?? host), rejectUnauthorized: true, minVersion: 'TLSv1.2' })
        : createConnection({ host, port });
    } catch (error) {
      this.pendingConnections--;
      throw error;
    }
    this.pendingOutboundSockets.add(socket);
    let settlePending;
    const pendingSettlement = new Promise(resolve => { settlePending = resolve; });
    this.pendingOutboundSettlements.add(pendingSettlement);
    try {
      await new Promise((resolve, reject) => {
      // A TCP 'connect' event does not mean the TLS peer has been authenticated.
      // Bound the outbound connection/handshake too: server-side TLS timeouts do
      // not protect clients connecting to an unresponsive or malicious endpoint.
      const readyEvent = useTls ? 'secureConnect' : 'connect';
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        socket.off('error', onError);
        socket.off('close', onClose);
        socket.off(readyEvent, onReady);
        socket.destroy();
        reject(new Error(useTls ? 'TLS handshake timed out' : 'Peer connection timed out'));
      }, this.tlsHandshakeTimeoutMs);
      const onError = error => {
        if (settled) return;
        settled = true; clearTimeout(timer);
        socket.off('close', onClose); socket.off(readyEvent, onReady); reject(error);
      };
      const onClose = () => {
        if (settled) return;
        settled = true; clearTimeout(timer);
        socket.off('error', onError); socket.off(readyEvent, onReady);
        reject(new Error('Peer socket closed before connection completed'));
      };
      const onReady = () => {
        if (settled) return;
        settled = true; clearTimeout(timer);
        socket.off('error', onError); socket.off('close', onClose); resolve();
      };
      socket.once('error', onError); socket.once('close', onClose); socket.once(readyEvent, onReady);
      });
      if (this.quarantined) throw new Error('Transport quarantined before peer connection completed');
      if (this.closing || socket.destroyed) throw new Error('Transport closed before peer connection completed');
      if (this.connections.size + this.pendingInboundTlsSockets.size >= this.maxConnections) { socket.destroy(); throw new Error('Connection capacity reached'); }
      if (this.#tlsPeerRevoked(socket)) { socket.destroy(); throw new Error('Peer TLS certificate revoked'); }
      this.#attach(socket);
      return socket;
    } catch (error) {
      socket.destroy();
      throw error;
    } finally {
      this.pendingOutboundSockets.delete(socket);
      this.pendingConnections--;
      this.pendingOutboundSettlements.delete(pendingSettlement);
      settlePending();
    }
  }

  /**
   * Resolve true once this socket's genesis handshake has authenticated
   * (immediately in legacy mode), false on close/timeout. connect()
   * resolves at TLS/TCP ready, before the handshake ACK, and send()
   * refuses pre-auth frames -- dialers (bootstrap join/dial/relay) must
   * await this before their first application frame.
   */
  waitAuthenticated(socket, { timeoutMs = this.tlsHandshakeTimeoutMs } = {}) {
    const session = socket?.__zionSession;
    if (!session || socket.destroyed) return Promise.resolve(false);
    if (session.authenticated) return Promise.resolve(true);
    return new Promise(resolve => {
      const timer = setTimeout(() => { cleanup(); resolve(false); }, timeoutMs);
      timer.unref?.();
      const wake = ok => { cleanup(); resolve(ok); };
      const onClose = () => wake(false);
      const cleanup = () => {
        clearTimeout(timer);
        socket.off('close', onClose);
        const i = session.authWaiters.indexOf(wake);
        if (i >= 0) session.authWaiters.splice(i, 1);
      };
      session.authWaiters.push(wake);
      socket.once('close', onClose);
    });
  }

  /**
   * SHA-256 fingerprint of the ML-KEM-768 session keys established by
   * this socket's genesis handshake (both encapsulation directions,
   * ordered by sender nodeId), or null until both directions complete.
   * Lets operators/tests confirm both sides derived the same secret
   * without exposing key material. Null in legacy/classical mode.
   */
  pqSessionFingerprint(socket) {
    const session = socket?.__zionSession;
    if (!session?.pqSessionKeys || session.pqSessionKeys.size !== 2) return null;
    const hash = createHash('sha256').update(`zion-mlkem768-session-fingerprint:${this.networkId}:`);
    for (const sender of [...session.pqSessionKeys.keys()].sort()) {
      hash.update(sender).update(session.pqSessionKeys.get(sender));
    }
    return hash.digest('hex');
  }

  #channelBinding(socket) {
    // TLS exporter material is unique to this TLS session and matches at both endpoints.
    // Binding it into the signed challenge-response prevents replaying a valid handshake
    // through a different TLS connection, even when both certificates are CA-valid.
    if (typeof socket?.exportKeyingMaterial !== 'function') return null;
    try {
      return socket.exportKeyingMaterial(32, 'EXPORTER-Zion-Peer-Channel-Binding', Buffer.from(this.networkId, 'utf8')).toString('hex');
    } catch { throw new Error('Unable to derive TLS channel binding'); }
  }

  #signFrame(payload, options = {}) {
    return this.requirePostQuantum
      ? signPeerFrameDual(this.identity, payload, options)
      : signPeerFrame(this.identity, payload, options);
  }

  // Frame AEAD (issue #262) applies exactly where an ML-KEM session
  // secret exists: a genesis handshake under requirePostQuantum
  // (official mode always qualifies). Legacy and genesis-classical
  // wire stays byte-identical; a PQ transport without genesis has no
  // handshake secret and keeps the hybrid envelope only.
  #frameAeadRequired() {
    return Boolean(this.genesis && this.requirePostQuantum);
  }

  // Seal a signed frame for an authenticated AEAD session. Returns
  // null when sealing is impossible or the sealed frame would exceed
  // the frame limit; callers fail closed, never write cleartext.
  #sealFrame(socket, frame) {
    const channel = socket.__zionSession?.aeadOut;
    if (!channel) return null;
    const plaintext = frame.subarray(0, frame.length - 1);
    if (channel.sealedLength(plaintext.length) > this.maxFrameBytes) {
      return null;
    }
    try { return channel.seal(plaintext); } catch { return null; }
  }

  #sendHandshake(socket, payload) {
    const boundPayload = payload?.type === 'ZION_HANDSHAKE' || payload?.type === 'ZION_HANDSHAKE_ACK'
      ? { ...payload, channelBinding: this.#channelBinding(socket),
          ...(this.#frameAeadRequired()
            ? { capabilities: [PEER_FRAME_AEAD_CAPABILITY] } : {}) }
      : payload;
    let handshakePayload = boundPayload?.type === 'ZION_HANDSHAKE' && this.admissionVouchers.length
      ? { ...boundPayload, vouchers: this.admissionVouchers } : boundPayload;
    if (boundPayload?.type === 'ZION_HANDSHAKE_ACK' && this.storeVoucherRedemption) {
      // Proof bound to this session: both nonces + TLS channel binding.
      // A captured ACK/proof cannot redeem on another connection.
      const { voucher, requestedBytes, failureDomain, requestLeaseReceipt, renewLease } = this.storeVoucherRedemption;
      handshakePayload = { ...boundPayload, storeVoucherRedemption: {
        voucher,
        ...(requestLeaseReceipt ? { requestLeaseReceipt: true } : {}),
        ...(renewLease ? { renewLease: true } : {}),
        ...(requestedBytes !== undefined ? { requestedBytes } : {}),
        ...(failureDomain !== undefined ? { failureDomain } : {}),
        proof: createHandshakeRedemptionProof(this.identity, {
          networkId: this.networkId, proverNonce: boundPayload.nonce,
          verifierNonce: boundPayload.echo,
          channelBinding: boundPayload.channelBinding ?? null,
          subjectNodeId: this.identity.nodeId, voucherId: voucher.id }),
      } };
    }
    const { frame } = this.#signFrame(handshakePayload, { now: this.now() });
    if (frame.length > this.maxFrameBytes) { socket.destroy(); return; }
    socket.write(frame);
  }

  async #processFrame(socket, frame) {
    // Apply the cheap socket budget before parsing attacker-controlled JSON, checking integrity state,
    // deriving public keys, or verifying signatures. Frame length was already bounded by the parser.
    if (!(await this.#admitWithinRate(socket, this.socketRateLimiter, socket.__zionSession?.id ?? 'socket'))) { socket.destroy(); return; }
    // Opt-in subnet tier, still before parsing/signature work: identity or
    // socket rotation inside one /24 (v4) or /64 (v6) shares one budget.
    // An unidentifiable source address fails closed when the tier is on.
    let subnetKey = null;
    if (this.subnetRateLimiter) {
      subnetKey = subnetRateLimitKey(socket.remoteAddress);
      if (!subnetKey) { socket.destroy(); return; }
      if (!(await this.#admitWithinRate(socket, this.subnetRateLimiter, subnetKey))) { socket.destroy(); return; }
      if (socket.destroyed) { this.subnetRateLimiter.refund?.(subnetKey); return; }
    }
    // Per-socket budgets reset on reconnect; a shared global budget bounds aggregate signature work across churn.
    if (!(await this.#admitWithinRate(socket, this.globalRateLimiter, 'global'))) { socket.destroy(); return; }
    // The async admission continuation may lose a race with close/quarantine. Refund the
    // global/subnet tokens too: cancelled frames never reached parsing or cryptographic work.
    if (socket.destroyed) {
      this.globalRateLimiter.refund?.('global');
      if (subnetKey) this.subnetRateLimiter.refund?.(subnetKey);
      return;
    }
    if (this.networkMode === 'official') await this.integrityGuard.checkHealthy();
    // Integrity checks may yield while close() or quarantine destroys the socket.
    // Do not spend CPU parsing/verifying a frame whose connection is no longer live.
    if (socket.destroyed) return;
    const session = socket.__zionSession;
    // Frame AEAD fence (issue #262): on an authenticated AEAD-required
    // session every frame must arrive sealed; a clear frame after auth
    // is a downgrade attempt and destroys the socket, no fallback. A
    // sealed frame anywhere else (pre-auth, legacy, classical genesis)
    // is equally illegitimate. Unsealing happens only after the cheap
    // socket/subnet/global budgets above, before signature work.
    const sealedFrame = frame.subarray(0, PEER_FRAME_AEAD_PREFIX.length)
      .toString('utf8') === PEER_FRAME_AEAD_PREFIX;
    if (this.#frameAeadRequired() && session?.authenticated) {
      if (!sealedFrame) { socket.destroy(); return; }
      const plaintext = session.aeadIn?.open(frame);
      if (!plaintext) { socket.destroy(); return; }
      frame = plaintext;
    } else if (sealedFrame) { socket.destroy(); return; }
    let message;
    try { message = JSON.parse(frame.toString('utf8')); }
    catch { socket.destroy(); return; }
    const checked = verifyPeerMessage(message, { now: this.now(), maxBytes: this.maxFrameBytes, requirePostQuantum: this.requirePostQuantum });
    if (!checked.ok) { socket.destroy(); return; }
    const trustedByAllowlist = !this.trustedPeerIds || this.trustedPeerIds.has(checked.nodeId);
    if (!trustedByAllowlist && !this.admissionController) { socket.destroy(); return; }
    if (!this.#peerAdmitted(checked.nodeId)) { socket.destroy(); return; }
    // Identity binding: the TLS principal must be bound to the same nodeId
    // that signed this frame. Without it any CA-issued certificate could
    // carry frames for any nodeId, so certificate revocation/rotation
    // would not fence the identity. Checked per frame (legacy mode has no
    // handshake binding); the peer-certificate lookup is cached per socket.
    if (this.requireTlsIdentityBinding) {
      if (session && session.tlsNodeId === undefined) {
        session.tlsNodeId = peerCertificateNodeId(socket);
      }
      if (!session || session.tlsNodeId !== checked.nodeId) { socket.destroy(); return; }
    }
    // A genesis session is bound to the single identity that completed (or is
    // completing) its handshake. Without this binding, one admitted peer could
    // send application frames signed by fresh, never-admitted Sybil identities
    // over its authenticated socket, bypassing voucher admission, per-issuer
    // quotas and the authenticated rate tier (each new identity gets a fresh
    // bucket). Legacy mode has no handshake, so it keeps per-frame identity.
    if (this.genesis && session?.boundNodeId && session.boundNodeId !== checked.nodeId) { socket.destroy(); return; }
    if (!this.genesis && session) session.peerNodeId = checked.nodeId;
    // Reject an already-seen envelope before the identity tier is charged. Replayed frames
    // are signed by a third party, so charging them would let an attacker replay one captured
    // frame from fresh sockets and drain the victim's tier budget to lock out its real traffic.
    if (this.replayGuard.has?.(message) === true) { socket.destroy(); return; }
    // Reserve only transient processing ownership, not replay-cache admission. This
    // synchronous claim closes the gap between has() and the awaited limiter/admission
    // decision: two sockets carrying the same captured envelope must not both proceed.
    // Processing is serialized per socket and connections are capped, so this set is
    // bounded by the number of concurrently processing sockets.
    const inFlightKey = checked.nodeId + ':' + message.nonce;
    if (this.inFlightMessages.has(inFlightKey)) { socket.destroy(); return; }
    this.inFlightMessages.add(inFlightKey);
    try {
      // Enforce the peer tier before any potentially remote/transactional admission lookup.
      // Otherwise a validly signed pre-handshake flood can still force one backend read per frame.
      const tierLimiter = session?.authenticated ? this.rateLimiter : this.unauthenticatedRateLimiter;
      if (!(await this.#admitWithinRate(socket, tierLimiter, checked.nodeId))) { socket.destroy(); return; }
      // The async admission helper yields even for an immediate allow. A close can
      // run before this continuation, so recheck before mutating replay state or dispatching.
      if (socket.destroyed) {
        // The limiter charged synchronously, but its awaited result can resume after
        // close/quarantine. No replay entry or dispatch follows, so restore the token.
        tierLimiter.refund?.(checked.nodeId);
        return;
      }
      // Withdrawal/tombstone during awaited rate work fences every branch below.
      if (!this.#peerAdmitted(checked.nodeId)) { socket.destroy(); return; }
      // Size comes from the canonical text verifyPeerMessage already built; no second serialisation.
      const payloadBytes = checked.payloadBytes;
      if (!Number.isSafeInteger(payloadBytes) || payloadBytes > this.maxMessageBytes || !checked.payload || typeof checked.payload !== 'object' || Array.isArray(checked.payload)) { socket.destroy(); return; }
      // Replay-cache admission happens only after authorization is decided (below),
      // never for a rejected invite peer: unknown identities could otherwise fill
      // the bounded, fail-closed cache with validly signed junk handshakes and deny
      // service to legitimate peers until entries expire.
      const acceptReplay = () => this.replayGuard.accept(message, this.now());
      if (this.genesis && !session?.authenticated) {
        const payload = checked.payload;
        if (payload?.type === 'ZION_HANDSHAKE' && payload.networkId === this.networkId &&
            payload.channelBinding === this.#channelBinding(socket) && payload.protocolMajor === this.genesis.protocolMajor && typeof payload.nonce === 'string' && /^[a-f0-9]{64}$/.test(payload.nonce) &&
            (!this.#frameAeadRequired() || advertisesFrameAead(payload)) &&
            payload.nonce !== session.localNonce && (!session.remoteNonce || session.remoteNonce === payload.nonce)) {
          // Admission state is only needed for a new handshake. Avoid a remote/transactional
          // store read for every authenticated application frame from an already connected peer.
          let previouslyAdmitted;
          try {
            // Always consult the controller on a new handshake: the active-session
            // cache must not mask a revocation that happened after admission.
            previouslyAdmitted = this.admissionController ? await this.admissionController.isAdmitted(checked.nodeId) === true : false;
          } catch {
            // Backend failure is not the peer's fault: refund its tier token and
            // fail closed without consuming replay-cache capacity.
            tierLimiter.refund?.(checked.nodeId);
            socket.destroy(); return;
          }
          if (socket.destroyed) { tierLimiter.refund?.(checked.nodeId); return; }
          // The allowlist may have been updated live while the admission
          // read was in flight; decide on current membership, not the
          // snapshot from before the await, so a mid-handshake bootstrap
          // revocation fences authentication (and a mid-handshake
          // addition is honoured).
          const trustedNow = !this.trustedPeerIds || this.trustedPeerIds.has(checked.nodeId);
          if (!trustedNow && !previouslyAdmitted && !this.admissionController) { socket.destroy(); return; }
          if (!trustedNow && !previouslyAdmitted) {
            let admission;
            try { admission = await this.admissionController.admit({ subjectNodeId: checked.nodeId, vouchers: payload.vouchers }); }
            catch { tierLimiter.refund?.(checked.nodeId); socket.destroy(); return; }
            if (socket.destroyed) { tierLimiter.refund?.(checked.nodeId); return; }
            let admittedAfterAttempt;
            try { admittedAfterAttempt = await this.admissionController.isAdmitted(checked.nodeId); }
            catch { tierLimiter.refund?.(checked.nodeId); socket.destroy(); return; }
            if (socket.destroyed) { tierLimiter.refund?.(checked.nodeId); return; }
            if (!admission?.ok && !admittedAfterAttempt) { socket.destroy(); return; }
            this.admittedPeerIds.add(checked.nodeId);
          }
          if (!this.#peerAdmitted(checked.nodeId)) { socket.destroy(); return; }
          if (!acceptReplay()) { socket.destroy(); return; }
          session.boundNodeId = checked.nodeId;
          session.peerNodeId = checked.nodeId;
          // Peers admitted via the controller (not the bootstrap
          // allowlist) are subject to periodic revocation re-checks below.
          session.admittedViaController = Boolean(this.admissionController) && !trustedNow;
          session.lastAdmissionCheckAt = this.now();
          if (session.admittedViaController) { this.admittedPeerIds.add(checked.nodeId); this.#ensureAdmissionRecheckTimer(); }
          session.remoteNonce = payload.nonce;
          const ack = { type: 'ZION_HANDSHAKE_ACK', networkId: this.networkId, protocolMajor: this.genesis.protocolMajor, nonce: session.localNonce, echo: session.remoteNonce };
          if (this.requirePostQuantum) {
            // ML-KEM-768 encapsulation to the peer's bound key (issue
            // #262): the ciphertext + transcript confirmation ride in
            // the dual-signed ACK. The peer must decapsulate and match
            // the confirmation before it authenticates us; we do the
            // same with its ACK. No classical fallback either way.
            try {
              const enc = encapsulateMlKemHandshake({
                recipientMlKemPublicKeyPem: message.mlKemPublicKeyPem,
                transcript: { networkId: this.networkId,
                  senderNodeId: this.identity.nodeId,
                  recipientNodeId: checked.nodeId,
                  senderNonce: session.localNonce,
                  recipientNonce: session.remoteNonce,
                  channelBinding: this.#channelBinding(socket),
                  senderMlKemKeyId: this.identity.mlKemKeyId,
                  recipientMlKemKeyId: checked.mlKemKeyId } });
              ack.mlKemCiphertext = enc.ciphertext;
              ack.mlKemConfirmation = enc.confirmation;
              session.pqSessionKeys?.get(this.identity.nodeId)?.fill(0);
              (session.pqSessionKeys ??= new Map())
                .set(this.identity.nodeId, enc.sessionKey);
              // Outbound AEAD direction keyed by our encapsulation:
              // the peer derives the same channel when it decapsulates.
              session.aeadOut?.zeroize();
              session.aeadOut = new PeerFrameAeadChannel({
                sessionKey: enc.sessionKey, networkId: this.networkId,
                senderNodeId: this.identity.nodeId,
                recipientNodeId: checked.nodeId });
            } catch { socket.destroy(); return; }
          }
          this.#sendHandshake(socket, ack);
          return;
        }
        if (payload?.type === 'ZION_HANDSHAKE_ACK' && payload.networkId === this.networkId &&
            payload.channelBinding === this.#channelBinding(socket) && payload.protocolMajor === this.genesis.protocolMajor && payload.echo === session.localNonce &&
            (!this.#frameAeadRequired() || advertisesFrameAead(payload)) &&
            typeof payload.nonce === 'string' && payload.nonce === session.remoteNonce) {
          if (this.requirePostQuantum) {
            // Fail closed: a PQ ACK without a valid ML-KEM-768
            // encapsulation to our bound key (missing, malformed, or
            // tampered ciphertext / confirmation) never authenticates.
            const dec = decapsulateMlKemHandshake({
              identity: this.identity,
              ciphertext: payload.mlKemCiphertext,
              confirmation: payload.mlKemConfirmation,
              transcript: { networkId: this.networkId,
                senderNodeId: checked.nodeId,
                recipientNodeId: this.identity.nodeId,
                senderNonce: payload.nonce,
                recipientNonce: payload.echo,
                channelBinding: payload.channelBinding ?? null,
                senderMlKemKeyId: checked.mlKemKeyId,
                recipientMlKemKeyId: this.identity.mlKemKeyId } });
            if (!dec.ok) { socket.destroy(); return; }
            session.pqSessionKeys?.get(checked.nodeId)?.fill(0);
            (session.pqSessionKeys ??= new Map())
              .set(checked.nodeId, dec.sessionKey);
            // Inbound AEAD direction keyed by the peer's encapsulation.
            // Wire order (HANDSHAKE, ACK, sealed frames) plus per-socket
            // serialized processing guarantee this channel exists before
            // the first sealed frame is examined.
            session.aeadIn?.zeroize();
            session.aeadIn = new PeerFrameAeadChannel({
              sessionKey: dec.sessionKey, networkId: this.networkId,
              senderNodeId: checked.nodeId,
              recipientNodeId: this.identity.nodeId });
          }
          // A live allowlist revocation during the awaited rate/admission
          // work must fence authentication here too. With a controller,
          // the update sweep already moved the bound session under
          // admission re-checks instead.
          if (this.trustedPeerIds && !this.trustedPeerIds.has(checked.nodeId) && !this.admissionController) { socket.destroy(); return; }
          if (payload.storeVoucherRedemption !== undefined && this.storeVoucherAdmission) {
            // Opt-in wire redemption: challenge derived from THIS session
            // (prover nonce = ACK nonce, verifier nonce = our local nonce),
            // subject must be the handshake peer. Invalid proof fails
            // closed; an already-active lease (reconnect) is idempotent.
            const presented = payload.storeVoucherRedemption;
            if ((presented?.requestLeaseReceipt !== undefined &&
                typeof presented.requestLeaseReceipt !== 'boolean') ||
                (presented?.renewLease !== undefined &&
                typeof presented.renewLease !== 'boolean')) {
              socket.destroy(); return;
            }
            let outcome;
            try {
              outcome = this.storeVoucherAdmission.redeemFromHandshake({
                voucher: presented?.voucher, proof: presented?.proof,
                subjectPublicKeyPem: message.publicKeyPem,
                requestedBytes: presented?.requestedBytes,
                failureDomain: presented?.failureDomain,
                renewLease: presented?.renewLease,
                handshake: { networkId: this.networkId, proverNonce: payload.nonce,
                  verifierNonce: session.localNonce,
                  channelBinding: payload.channelBinding ?? null,
                  peerNodeId: checked.nodeId } });
            } catch { outcome = { ok: false }; }
            const alreadyAdmitted = !outcome?.ok &&
              outcome?.reason === 'already-admitted' &&
              this.storeVoucherAdmission.isAdmitted(checked.nodeId);
            if (!outcome?.ok && !alreadyAdmitted) {
              socket.destroy(); return;
            }
            if (presented.requestLeaseReceipt === true) {
              // Receipt for the minted (or already-held) lease, bound to
              // this session; sent after authentication below. A lease
              // that vanished meanwhile fails closed: the subject can
              // reconnect and re-request idempotently.
              session.pendingLeaseReceipt = outcome?.ok
                ? outcome.lease : this.storeVoucherAdmission.leaseOf(checked.nodeId);
              if (!session.pendingLeaseReceipt) { socket.destroy(); return; }
            }
          }
          if (!this.#peerAdmitted(checked.nodeId)) { socket.destroy(); return; }
          if (!acceptReplay()) { socket.destroy(); return; }
          session.boundNodeId = checked.nodeId;
          session.peerNodeId = checked.nodeId;
          session.authenticated = true;
          // Zombie-session budget: a peer that redials (mass reconnect
          // after a relay/bootstrap restart) leaves old half-open
          // sessions occupying slots until the idle timeout, so repeated
          // reconnects can double-book maxConnections and lock out
          // honest peers. Cap authenticated sessions per peer and
          // direction, evicting the oldest beyond the cap. The cap is
          // not 1: concurrent same-direction sessions are legitimate
          // (a long-lived relay-registration socket plus direct dials
          // to the same node), and evicting on every reconnect kills
          // the relay session. Only the identity key holder can
          // authenticate, so eviction only ever drops the peer's own
          // stale sessions; the opposite direction (mutual dial) is a
          // distinct budget and survives.
          const samePeerDirection = [...this.connections].filter(other => {
            if (other === socket || other.destroyed) return false;
            const otherSession = other.__zionSession;
            return otherSession?.authenticated &&
              otherSession.boundNodeId === checked.nodeId &&
              otherSession.inbound === session.inbound;
          });
          while (samePeerDirection.length >= MAX_SESSIONS_PER_PEER_DIRECTION) {
            samePeerDirection.shift().destroy();
          }
          for (const wake of session.authWaiters.splice(0)) wake(true);
          if (session.pendingLeaseReceipt) {
            const lease = session.pendingLeaseReceipt;
            session.pendingLeaseReceipt = null;
            try {
              const receipt = createLeaseReceipt({ lease,
                verifierNodeId: this.identity.nodeId, networkId: this.networkId,
                subjectNonce: payload.nonce, verifierNonce: session.localNonce,
                channelBinding: payload.channelBinding ?? null });
              const { frame } = this.#signFrame(
                { type: 'ZION_STORE_LEASE_RECEIPT', receipt }, { now: this.now() });
              if (frame.length > this.maxFrameBytes) { socket.destroy(); return; }
              // The lease receipt is a post-auth frame: sealed like any
              // application frame in AEAD-required mode, never clear.
              if (this.#frameAeadRequired()) {
                const sealed = this.#sealFrame(socket, frame);
                if (!sealed) { socket.destroy(); return; }
                socket.write(sealed);
              } else socket.write(frame);
            } catch { socket.destroy(); return; }
          }
          return;
        }
        socket.destroy(); return;
      }
      if (this.genesis && (checked.payload?.type === 'ZION_HANDSHAKE' || checked.payload?.type === 'ZION_HANDSHAKE_ACK')) { socket.destroy(); return; }
      // Revocation re-check: an admitted peer that is later revoked must not
      // keep using an already-authenticated socket indefinitely. Bounded to
      // one controller read per interval per session; fail closed on error.
      if (this.#admissionRecheckDue(session)) {
        if (!await this.#recheckAdmission(socket, session)) return;
      }
      // A live allowlist revocation during the awaited rate work above
      // must fence dispatch of this frame. Controller-admitted sessions
      // are governed by the re-check just performed instead.
      if (this.trustedPeerIds && !this.trustedPeerIds.has(checked.nodeId) &&
          !session?.admittedViaController && !this.admissionController) { socket.destroy(); return; }
      if (checked.payload?.type === 'ZION_STORE_LEASE_RECEIPT') {
        // Internal opt-in type (like the handshake): accepted only on an
        // authenticated genesis session where this node requested a
        // receipt, once per session, bound to this session's nonces,
        // network and channel, for this node, from the bound peer, and
        // never above the presented voucher's quota ceiling.
        let channelBinding;
        try { channelBinding = this.#channelBinding(socket); }
        catch { socket.destroy(); return; }
        const receipt = checked.payload.receipt;
        if (!this.genesis || !this.onStoreLeaseReceipt ||
            !this.storeVoucherRedemption?.requestLeaseReceipt ||
            session.storeLeaseReceiptReceived ||
            Reflect.ownKeys(checked.payload).length !== 2 ||
            checked.nodeId !== session.boundNodeId ||
            !validateLeaseReceipt(receipt, {
              networkId: this.networkId, subjectNonce: session.localNonce,
              verifierNonce: session.remoteNonce, channelBinding,
              subjectNodeId: this.identity.nodeId,
              verifierNodeId: checked.nodeId,
              maxQuotaBytes: this.storeVoucherRedemption.voucher.quotaBytes,
              now: this.now() })) {
          socket.destroy(); return;
        }
        if (!acceptReplay()) { socket.destroy(); return; }
        session.storeLeaseReceiptReceived = true;
        try { this.onStoreLeaseReceipt(Object.freeze({ ...receipt })); }
        catch { socket.destroy(); }
        return;
      }
      // EPOCH_END/EPOCH_NACK contract, fail-closed even if a caller
      // smuggled a type into a custom allowedTypes: only an opted-in
      // transport on a genesis-authenticated session bound to the
      // signing identity, with the exact shape ({type, endSeq:uint32}
      // or {type, seqs:uint32[<=64] strictly increasing}), may
      // dispatch it. Pre-handshake frames already died above; this
      // also fences legacy mode and malformed frames in non-official
      // mode.
      if ((checked.payload?.type === 'EPOCH_END' ||
           checked.payload?.type === 'EPOCH_NACK') &&
          (!this.allowEpochEnd || !this.genesis || !session?.authenticated ||
           session.boundNodeId !== checked.nodeId ||
           Reflect.ownKeys(checked.payload).length !== 2 ||
           (checked.payload.type === 'EPOCH_END'
             ? (!Number.isInteger(checked.payload.endSeq) ||
                checked.payload.endSeq < 0 ||
                checked.payload.endSeq > 0xffffffff)
             : !validEpochNackSeqs(checked.payload.seqs)))) {
        socket.destroy(); return;
      }
      // EPOCH_CELL fence, same fail-closed shape: opted-in transport,
      // genesis-authenticated session bound to the signer, exact
      // {type, cell:base64(4096 B shaped cell)} payload.
      if (checked.payload?.type === 'EPOCH_CELL' &&
          (!this.allowEpochCells || !this.genesis ||
           !session?.authenticated ||
           session.boundNodeId !== checked.nodeId ||
           Reflect.ownKeys(checked.payload).length !== 2 ||
           !validEpochCell(checked.payload.cell))) {
        socket.destroy(); return;
      }
      if (!this.allowedTypes.has(checked.payload?.type)) { socket.destroy(); return; }
      if (this.networkMode === 'official') {
        const operation = validateProtocolOperation(checked.payload, { genesis: this.genesis, now: this.now() });
        if (!operation.ok) { socket.destroy(); return; }
      }
      if (!acceptReplay()) { socket.destroy(); return; }
      try {
        await this.onMessage(Object.freeze({ nodeId: checked.nodeId, payload: checked.payload, envelope: message }), socket);
      } catch {
        // Fail closed on handler errors; do not leak internal error details to peers.
        socket.destroy();
      }
    } finally {
      this.inFlightMessages.delete(inFlightKey);
    }
  }

  /**
   * Rate limiting by backpressure: when a peer is briefly over its budget, stop reading from its socket (TCP
   * flow control slows the sender) and retry once tokens refill, instead of dropping an honest bulk transfer.
   * The wait is bounded and the socket idle timeout still applies; a limiter that cannot predict a refill time
   * (or one that needs longer than MAX_THROTTLE_MS) keeps the previous fail-closed behaviour of disconnecting.
   */
  async #admitWithinRate(socket, limiter, nodeId) {
    // A limiter may synchronously trigger teardown (for example, when policy state
    // changes). Never treat admission as successful if the socket is already gone.
    if (socket.destroyed) return false;
    if (limiter.allow(nodeId)) return true;
    if (typeof limiter.retryAfterMs !== 'function') return false;
    const session = socket.__zionSession;
    for (let attempt = 0; attempt < MAX_THROTTLE_WAITS; attempt++) {
      const waitMs = limiter.retryAfterMs(nodeId);
      if (!Number.isFinite(waitMs) || waitMs > MAX_THROTTLE_MS || socket.destroyed) return false;
      session.throttled = (session.throttled ?? 0) + 1;
      socket.pause();
      // A closed socket must cancel the refill sleep immediately. Otherwise a
      // throttled frame can keep a timer alive for seconds after close()/quarantine.
      await new Promise(resolve => {
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          socket.off('close', onClose);
          resolve();
        };
        const timer = setTimeout(finish, Math.max(1, waitMs));
        const onClose = () => finish();
        socket.once('close', onClose);
        if (socket.destroyed) finish();
      });
      session.throttled -= 1;
      if (session.throttled === 0 && !socket.destroyed) socket.resume();
      if (socket.destroyed) return false;
      if (limiter.allow(nodeId)) return true;
    }
    return false;
  }

  #admissionRecheckDue(session) {
    // An in-flight re-check (e.g. triggered by a live bootstrap-allowlist
    // removal) fences the session until it resolves, even when periodic
    // re-checks are disabled with a zero interval.
    return Boolean(this.genesis && session?.authenticated && session.admittedViaController && this.admissionController &&
      (session.admissionRecheckInFlight ||
        (this.admissionRecheckIntervalMs > 0 && this.now() - (session.lastAdmissionCheckAt ?? 0) >= this.admissionRecheckIntervalMs)));
  }

  // One controller read per session at a time; fail closed (destroy the
  // socket) on revocation or backend error. Returns true only when the
  // peer is still admitted and the socket is still usable.
  #recheckAdmission(socket, session) {
    if (session.admissionRecheckInFlight) return session.admissionRecheckInFlight;
    session.admissionRecheckInFlight = (async () => {
      // Bootstrap trust is independent of controller admission: a peer
      // (re-)added to the live allowlist survives controller revocation
      // or backend failure and leaves periodic re-checks. Re-read the
      // allowlist after the await as well as before it, so an update
      // that lands mid-re-check is honoured.
      const trustedNow = () => Boolean(this.trustedPeerIds?.has(session.boundNodeId));
      const exempt = () => {
        session.admittedViaController = false;
        session.lastAdmissionCheckAt = this.now();
        return !socket.destroyed;
      };
      if (trustedNow()) return exempt();
      let stillAdmitted;
      try { stillAdmitted = await this.admissionController.isAdmitted(session.boundNodeId) === true; }
      catch { if (trustedNow()) return exempt(); socket.destroy(); return false; }
      if (socket.destroyed) return false;
      if (!stillAdmitted) {
        if (trustedNow()) return exempt();
        this.admittedPeerIds.delete(session.boundNodeId); socket.destroy(); return false;
      }
      session.lastAdmissionCheckAt = this.now();
      return true;
    })().finally(() => { session.admissionRecheckInFlight = null; });
    return session.admissionRecheckInFlight;
  }

  // Revocation must also bite when the peer goes quiet: without a timer, a
  // revoked peer that stops sending could still receive outbound payloads
  // indefinitely. The timer pre-refreshes sessions before they come due
  // (tick = half the interval, bounded), so send() only has to fail closed
  // when a re-check is genuinely overdue.
  #ensureAdmissionRecheckTimer() {
    if (this.admissionRecheckTimer || !this.admissionController || this.admissionRecheckIntervalMs <= 0) return;
    const tickMs = Math.max(10, Math.min(30_000, Math.floor(this.admissionRecheckIntervalMs / 2)));
    this.admissionRecheckTimer = setInterval(() => {
      for (const socket of this.connections) {
        const session = socket.__zionSession;
        if (!session?.admittedViaController || socket.destroyed) continue;
        const ageMs = this.now() - (session.lastAdmissionCheckAt ?? 0);
        if (ageMs >= this.admissionRecheckIntervalMs - tickMs) void this.#recheckAdmission(socket, session);
      }
    }, tickMs);
    this.admissionRecheckTimer.unref?.();
  }

  send(socket, payload) {
    if (this.networkMode === 'official') this.integrityGuard.assertHealthy();
    if (!socket || socket.destroyed || !socket.writable) throw new Error('Peer socket is not writable');
    if (this.genesis && !socket.__zionSession?.authenticated) throw new Error('Protocol handshake has not completed');
    // Outbound path enforces the same revocation deadline as inbound:
    // never write to a controller-admitted session whose re-check is
    // overdue. Kick the re-check and fail this send closed; the socket
    // is destroyed by the re-check if the peer was actually revoked.
    if (this.#admissionRecheckDue(socket.__zionSession)) {
      void this.#recheckAdmission(socket, socket.__zionSession);
      throw new Error('Peer admission re-check overdue; send refused until revocation status is refreshed');
    }
    // Outbound mirror of the inbound allowlist fence: never write to a
    // session whose peer was removed from the live bootstrap allowlist
    // and is not governed by controller admission re-checks.
    const sessionPeerNodeId = socket.__zionSession?.boundNodeId ?? (this.genesis ? null : socket.__zionSession?.peerNodeId);
    if (sessionPeerNodeId && !this.#peerAdmitted(sessionPeerNodeId)) {
      socket.destroy();
      throw new Error('Peer not admitted or revoked; send refused');
    }
    if (sessionPeerNodeId && this.trustedPeerIds && !this.trustedPeerIds.has(sessionPeerNodeId) &&
        !socket.__zionSession?.admittedViaController && !this.admissionController) {
      socket.destroy();
      throw new Error('Peer removed from trustedPeerIds allowlist; send refused');
    }
    if (payload?.type === 'EPOCH_END' &&
        (!this.allowEpochEnd || Reflect.ownKeys(payload).length !== 2 ||
         !Number.isInteger(payload.endSeq) || payload.endSeq < 0 ||
         payload.endSeq > 0xffffffff)) {
      throw new TypeError('EPOCH_END requires allowEpochEnd and an exact {type, endSeq:uint32} payload');
    }
    if (payload?.type === 'EPOCH_NACK' &&
        (!this.allowEpochEnd || Reflect.ownKeys(payload).length !== 2 ||
         !validEpochNackSeqs(payload.seqs))) {
      throw new TypeError('EPOCH_NACK requires allowEpochEnd and an exact {type, seqs:uint32[<=64] strictly increasing} payload');
    }
    if (payload?.type === 'EPOCH_CELL' &&
        (!this.allowEpochCells || Reflect.ownKeys(payload).length !== 2 ||
         !validEpochCell(payload.cell))) {
      throw new TypeError('EPOCH_CELL requires allowEpochCells and an exact {type, cell:base64(4096 B shaped cell)} payload');
    }
    if (!payload || typeof payload !== 'object' || Array.isArray(payload) || typeof payload.type !== 'string' || !this.allowedTypes.has(payload.type)) throw new TypeError('Unsupported protocol message type');
    // One canonicalisation pass yields both the exact payload size and the signed frame. The size check keeps its
    // original precedence over operation validation; nothing is written to the socket unless every check passes.
    const { frame } = this.#signFrame(payload, { now: this.now(), maxPayloadBytes: this.maxMessageBytes, payloadTooLargeMessage: 'Protocol message exceeds configured genesis limit' });
    if (this.networkMode === 'official') {
      const operation = validateProtocolOperation(payload, { genesis: this.genesis, now: this.now() });
      if (!operation.ok) throw new TypeError(`Invalid official protocol operation: ${operation.reason}`);
    }
    if (frame.length > this.maxFrameBytes) throw new RangeError('Protocol frame too large');
    // Post-auth frames on an AEAD-required session are sealed with the
    // ML-KEM session key; the sealed length (base64 + tag + envelope)
    // must fit the same frame limit, checked before a seq is consumed.
    // No channel or no room means no write: never a cleartext fallback.
    let wireFrame = frame;
    if (this.#frameAeadRequired()) {
      wireFrame = this.#sealFrame(socket, frame);
      if (!wireFrame) throw new RangeError('Protocol frame too large');
    }
    if (this.transferScheduler) return this.transferScheduler.enqueue(socket, wireFrame);
    return socket.write(wireFrame);
  }

  #isolateForIntegrityFailure(_reason) {
    // Quarantine is terminal for this transport instance. Persist the state so a
    // concurrent listen() cannot start a server after an awaited health check returns.
    this.quarantined = true;
    // Stop accepting peers first, then terminate established sessions. Do not rely on
    // the next send/receive operation to notice quarantine.
    for (const socket of this.connections) socket.destroy();
    for (const socket of this.pendingOutboundSockets) socket.destroy();
    // Quarantine must also terminate raw inbound sockets that have not completed TLS.
    for (const socket of this.serverSockets) socket.destroy();
    this.connections.clear();
    if (this.server?.listening) {
      try { this.server.close(() => {}); } catch { /* quarantine remains fail-closed */ }
    }
    this.started = false;
  }

  close() {
    // Concurrent callers share one shutdown operation. Calling server.close() twice
    // can otherwise make one caller fail with ERR_SERVER_NOT_RUNNING, even though the
    // transport was successfully closed by the other caller.
    if (this.closeCompletion) return this.closeCompletion;
    this.closeOperations++;
    if (this.admissionRecheckTimer) { clearInterval(this.admissionRecheckTimer); this.admissionRecheckTimer = null; }
    this.closing = true;
    this.closeCompletion = (async () => {
      try {
        this.removeQuarantineListener?.();
        this.removeQuarantineListener = null;
        for (const socket of this.connections) socket.destroy();
        // Pending outbound sockets are not yet in connections: destroy them explicitly
        // so close() cancels TLS negotiation rather than leaving it alive until timeout.
        for (const socket of this.pendingOutboundSockets) socket.destroy();
        // Wait for connect() callers to run their finally blocks and release capacity
        // reservations; otherwise close() can return with pendingConnections still nonzero.
        await Promise.allSettled([...this.pendingOutboundSettlements]);
        // Includes raw sockets still negotiating inbound TLS, which are not yet in
        // connections because the TLS server invokes #accept only after secureConnect.
        for (const socket of this.serverSockets) socket.destroy();
        this.connections.clear();
        // If listen() is still awaiting a health check or the server's listening event,
        // wait until startup has either failed or fully closed its server before returning.
        const pendingListen = this.listenCompletion;
        if (pendingListen) await pendingListen;
        if (this.server?.listening) await new Promise((resolve, reject) => this.server.close(error => error ? reject(error) : resolve()));
        this.started = false;
      } finally {
        this.closeOperations--;
      }
    })();
    return this.closeCompletion;
  }
}
