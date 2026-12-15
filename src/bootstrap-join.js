// Bootstrap join: wires signed peer discovery (peer-discovery.js) to the
// live transport (peer-transport.js) so a fresh node that knows only
// operator-chosen bootstrap announcements can populate its PeerBook,
// dial discovered peers, and verify it reached the identity the signed
// announcement promised. See docs/PEER_DISCOVERY.md ("Bootstrap join
// and NAT", "Relay for outbound-only nodes") for the gates and the
// honest NAT limits: direct dial, opt-in relay, or
// "relay-required" -- no hole punching is implemented here.
import { randomBytes } from 'node:crypto';
import { PeerTransport } from './peer-transport.js';
import { createRelayEndpoint } from './peer-relay.js';
import { createRelayHealth, relayFailover, selectRelays }
  from './relay-selection.js';
import { verifyBootstrapManifestWithLifecycle }
  from './bootstrap-key-lifecycle.js';
import { PeerBook, classifyHost, handlePeerDiscoveryFrame,
  sendPeerAnnouncement, sendPeerExchangeRequest,
  verifyPeerAnnouncement } from './peer-discovery.js';

const MAX_BOOTSTRAP = 8;
const checkTimeout = (v, name) => {
  if (!Number.isSafeInteger(v) || v < 100 || v > 30_000) {
    throw new RangeError(`${name} must be an integer in [100, 30000]`);
  }
  return v;
};

/**
 * Honest reachability classification for one announced endpoint.
 * `dial` is null (not tried) or { ok, reason } from dialPeer().
 * A private/reserved endpoint is never publicly dialable; a failed or
 * unverified direct dial means the peer needs a relay (not implemented)
 * or a public endpoint -- it is never silently treated as reachable.
 */
export function classifyReachability(announcement, dial = null) {
  const addr = classifyHost(announcement?.host);
  if (!addr) return 'invalid-endpoint';
  if (dial?.ok) return 'direct';
  if (dial?.reason === 'identity-mismatch') return 'identity-mismatch';
  if (dial) return 'unreachable-relay-required';
  if (addr.private) return 'private-endpoint';
  return 'untested';
}

/**
 * Create a node whose transport answers discovery frames and PINGs
 * itself and forwards every other frame to `onMessage`.
 * Options: identity (required), onMessage, bookOptions (PeerBook;
 * selfNodeId is forced), selfAnnouncement (optional; omit it for an
 * outbound-only node behind NAT -- it then announces nothing rather
 * than announcing a private endpoint), transportOptions (PeerTransport;
 * identity/onMessage/allowPeerDiscovery are forced), relayOptions
 * (peer-relay.js endpoint options minus identity/sendFrame; null =
 * relay off, the default) and onRelayMessage for relayed payloads.
 */
export function createBootstrapNode(options = {}) {
  const known = ['identity', 'onMessage', 'bookOptions',
    'selfAnnouncement', 'transportOptions', 'relayOptions', 'onRelayMessage'];
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) {
    throw new TypeError('Unknown bootstrap node option');
  }
  const { identity, onMessage = async () => {}, bookOptions = {},
    selfAnnouncement = null, transportOptions = {},
    relayOptions = null, onRelayMessage = async () => {} } = options;
  if (!identity?.privateKey || !/^[a-f0-9]{64}$/.test(identity.nodeId ?? '')) {
    throw new TypeError('A node identity is required');
  }
  if (typeof onMessage !== 'function') throw new TypeError('onMessage must be a function');
  if (relayOptions !== null && (typeof relayOptions !== 'object' ||
      Array.isArray(relayOptions))) throw new TypeError('relayOptions must be an object or null');
  const book = new PeerBook({ ...bookOptions, selfNodeId: identity.nodeId });
  if (selfAnnouncement !== null) {
    const v = verifyPeerAnnouncement(selfAnnouncement,
      { allowPrivateAddresses: book.allowPrivateAddresses });
    if (!v.ok || selfAnnouncement.nodeId !== identity.nodeId) {
      throw new TypeError(`Invalid selfAnnouncement: ${v.ok ? 'identity-mismatch' : v.reason}`);
    }
  }

  // Pending solicited replies, keyed by requestId (exchange) / nonce
  // (PING). Unsolicited exchange responses are dropped, never booked:
  // only a bootstrap we dialed, answering our request, as the identity
  // its signed announcement promised, may populate the book via join().
  const pendingExchange = new Map();
  const pendingPing = new Map();
  let transport;
  const settle = (map, key, value) => {
    const p = map.get(key);
    if (p) { map.delete(key); clearTimeout(p.timer); p.resolve(value); }
    return Boolean(p);
  };

  const relay = relayOptions === null ? null : createRelayEndpoint({
    ...relayOptions, identity, onRelayMessage,
    sendFrame: (socket, payload) => transport.send(socket, payload) });
  transport = new PeerTransport({ ...transportOptions, identity,
    allowPeerDiscovery: true,
    allowRelay: Boolean(relay) || transportOptions.allowRelay === true,
    onMessage: async (message, socket) => {
      if (relay && await relay.handle(message, socket)) return;
      const { payload, nodeId } = message;
      switch (payload.type) {
        case 'PING':
          transport.send(socket, { type: 'PONG', nonce: payload.nonce });
          return;
        case 'PONG': {
          const p = pendingPing.get(payload.nonce);
          if (p && p.socket === socket) {
            settle(pendingPing, payload.nonce,
              nodeId === p.expectedNodeId
                ? { ok: true } : { ok: false, reason: 'identity-mismatch' });
          }
          return;
        }
        case 'PEER_EXCHANGE_REQUEST': {
          const r = handlePeerDiscoveryFrame(book, payload, { introducedBy: nodeId });
          if (r.response) transport.send(socket, r.response);
          return;
        }
        case 'PEER_ANNOUNCE':
          handlePeerDiscoveryFrame(book, payload, { introducedBy: nodeId });
          return;
        case 'PEER_EXCHANGE_RESPONSE': {
          const p = pendingExchange.get(payload.requestId);
          if (!p || p.socket !== socket) return; // unsolicited: drop
          if (nodeId !== p.expectedNodeId) {
            settle(pendingExchange, payload.requestId,
              { ok: false, reason: 'identity-mismatch' });
            return;
          }
          const r = handlePeerDiscoveryFrame(book, payload, { introducedBy: nodeId });
          settle(pendingExchange, payload.requestId,
            { ok: r.ok, accepted: r.accepted ?? 0, offered: r.offered ?? 0,
              ...(r.ok ? {} : { reason: r.reason }) });
          return;
        }
        default:
          await onMessage(message, socket);
      }
    } });

  const awaitReply = (map, key, expectedNodeId, socket, timeoutMs) =>
    new Promise(resolve => {
      const timer = setTimeout(() => {
        map.delete(key); resolve({ ok: false, reason: 'timeout' });
      }, timeoutMs);
      timer.unref?.();
      map.set(key, { resolve, expectedNodeId, socket, timer });
    });

  /**
   * Join via operator-chosen bootstrap announcements, tried in order
   * until one answers as its announced identity. Each seed is booked
   * with source 'bootstrap' (cap-exempt, still signature/expiry/address
   * checked); learned peers enter as 'pex' under the Sybil caps.
   * The bootstrap socket is closed after the exchange.
   */
  async function join(bootstrapAnnouncements,
      { want = 16, timeoutMs = 5_000 } = {}) {
    checkTimeout(timeoutMs, 'timeoutMs');
    if (!Array.isArray(bootstrapAnnouncements) ||
        bootstrapAnnouncements.length < 1 ||
        bootstrapAnnouncements.length > MAX_BOOTSTRAP) {
      throw new RangeError(`bootstrapAnnouncements must hold 1..${MAX_BOOTSTRAP} announcements`);
    }
    const failures = [];
    for (const ann of bootstrapAnnouncements) {
      const seeded = book.add(ann, { source: 'bootstrap' });
      if (!seeded.accepted && seeded.reason !== 'duplicate') {
        failures.push(Object.freeze({ nodeId: ann?.nodeId ?? null, reason: seeded.reason }));
        continue;
      }
      let socket;
      try {
        socket = await transport.connect(ann.host, ann.port);
        if (selfAnnouncement) sendPeerAnnouncement(transport, socket, selfAnnouncement);
        const requestId = sendPeerExchangeRequest(transport, socket, { want });
        const reply = await awaitReply(pendingExchange, requestId,
          ann.nodeId, socket, timeoutMs);
        if (reply.ok) {
          return Object.freeze({ ok: true, bootstrapNodeId: ann.nodeId,
            learned: reply.accepted, offered: reply.offered,
            bookSize: book.size, failures: Object.freeze(failures) });
        }
        failures.push(Object.freeze({ nodeId: ann.nodeId, reason: reply.reason }));
      } catch (error) {
        failures.push(Object.freeze({ nodeId: ann.nodeId,
          reason: error?.code ?? error?.message ?? 'dial-failed' }));
      } finally {
        socket?.destroy();
      }
    }
    return Object.freeze({ ok: false, bootstrapNodeId: null, learned: 0,
      offered: 0, bookSize: book.size, failures: Object.freeze(failures) });
  }

  /**
   * Dial one announced peer and prove the endpoint is that identity:
   * PING with a fresh nonce, require a signed PONG echoing it from the
   * announced nodeId on the same socket. On success the caller owns
   * the socket (transfer over it, then destroy/close). On any failure
   * the socket is destroyed and reachability says why -- a peer behind
   * NAT that cannot be dialed directly is 'unreachable-relay-required',
   * never silently reachable.
   */
  async function dialPeer(announcement, { timeoutMs = 5_000 } = {}) {
    checkTimeout(timeoutMs, 'timeoutMs');
    const v = verifyPeerAnnouncement(announcement,
      { allowPrivateAddresses: book.allowPrivateAddresses });
    if (!v.ok) {
      return Object.freeze({ ok: false, socket: null, reason: v.reason,
        reachability: classifyReachability(announcement, { ok: false, reason: v.reason }) });
    }
    let socket;
    try {
      socket = await transport.connect(announcement.host, announcement.port);
      const nonce = randomBytes(16).toString('hex');
      const replyPromise = awaitReply(pendingPing, nonce,
        announcement.nodeId, socket, timeoutMs);
      transport.send(socket, { type: 'PING', nonce });
      const reply = await replyPromise;
      if (!reply.ok) throw Object.assign(new Error(reply.reason), { reason: reply.reason });
      return Object.freeze({ ok: true, socket, reason: 'verified',
        reachability: 'direct' });
    } catch (error) {
      socket?.destroy();
      const reason = error?.reason ?? error?.code ?? error?.message ?? 'dial-failed';
      return Object.freeze({ ok: false, socket: null, reason,
        reachability: classifyReachability(announcement, { ok: false, reason }) });
    }
  }

  /** Dial up to `count` diverse peers from the book (see PeerBook.select). */
  async function dialDiscovered({ count = 4, timeoutMs = 5_000,
      excludeNodeIds = [] } = {}) {
    if (!Number.isSafeInteger(count) || count < 1 || count > 32) {
      throw new RangeError('count must be an integer in [1, 32]');
    }
    const results = [];
    for (const ann of book.select(count, { excludeNodeIds })) {
      results.push(Object.freeze({ nodeId: ann.nodeId,
        ...(await dialPeer(ann, { timeoutMs })) }));
    }
    return Object.freeze(results);
  }

  /**
   * Join from a signed public bootstrap manifest. Verification is
   * fail-closed and happens before any dial: an expired, substituted,
   * wrong-network, or unpinned-operator manifest joins nothing.
   */
  async function joinFromManifest(manifest, { pinnedOperatorNodeId,
      networkId, requireSubnetDiversity = false, operatorTransitions = [],
      operatorRevocations = [], ...joinOptions } = {}) {
    const v = verifyBootstrapManifestWithLifecycle(manifest,
      { pinnedOperatorNodeId, networkId, transitions: operatorTransitions,
        revocations: operatorRevocations, now: Date.now(),
        allowPrivateAddresses: book.allowPrivateAddresses,
        requireSubnetDiversity });
    if (!v.ok) {
      return Object.freeze({ ok: false, bootstrapNodeId: null, learned: 0,
        offered: 0, bookSize: book.size, reason: v.reason,
        failures: Object.freeze([]) });
    }
    const joined = await join(v.announcements, joinOptions);
    return Object.freeze({ ...joined, subnetCount: v.subnetCount,
      manifestExpiresAt: v.expiresAt, operatorNodeId: v.operatorNodeId });
  }

  /**
   * Register with a relay whose announcement identity is verified by
   * dialPeer first (PING/PONG), so deliveries are only accepted from
   * that identity on that socket. Requires relayOptions at creation.
   */
  const relayHealth = createRelayHealth();
  /**
   * Register via a ranked, diversity-capped relay set with bounded
   * failover (relay-selection.js): candidates are
   * [{announcement, introducedBy?}]; selection options pass through
   * (limit/maxPerSubnet/maxPerIntroducer/minDistinctSubnets/seed),
   * timeoutMs/keepalive go to each attempt. Result carries attempts[]
   * and diversityOk -- false means the set could not span enough
   * subnets (reported, not hidden); the session is result.result.
   */
  async function registerWithRelayPool(candidates, options = {}) {
    if (!relay) throw new TypeError('relayOptions are required to use a relay');
    const { timeoutMs = 5_000, keepalive, maxAttempts, ...selectionOptions } = options;
    const selection = selectRelays(candidates, {
      selfNodeId: identity.nodeId, health: relayHealth,
      allowPrivateAddresses: book.allowPrivateAddresses,
      ...selectionOptions });
    return relayFailover(selection, { health: relayHealth, maxAttempts,
      attempt: ({ announcement }) =>
        registerWithRelay(announcement, { timeoutMs, keepalive }) });
  }

  async function registerWithRelay(announcement, options = {}) {
    if (!relay) throw new TypeError('relayOptions are required to use a relay');
    const dialed = await dialPeer(announcement,
      { timeoutMs: options.timeoutMs ?? 5_000 });
    if (!dialed.ok) return Object.freeze({ ok: false, reason: dialed.reason,
      reachability: dialed.reachability });
    return relay.register(dialed.socket, announcement.nodeId, options);
  }

  /**
   * Message channel to a peer: direct dial first; when NAT makes the
   * peer undialable and a relay session is supplied, fall back to
   * relayed messages (reachability 'relay', never reported 'direct').
   * send(payload) resolves {ok} / {ok:false, reason} on both paths;
   * the direct path also exposes the verified socket for transfers.
   */
  async function openPeerChannel(announcement,
      { relaySession = null, timeoutMs = 5_000 } = {}) {
    const dialed = await dialPeer(announcement, { timeoutMs });
    if (dialed.ok) {
      return Object.freeze({ ok: true, via: 'direct',
        reachability: 'direct', socket: dialed.socket,
        send: async payload => {
          try { transport.send(dialed.socket, payload); return Object.freeze({ ok: true }); }
          catch (error) { return Object.freeze({ ok: false,
            reason: error?.message ?? 'send-failed' }); }
        },
        close: () => dialed.socket.destroy() });
    }
    if (relaySession?.ok) {
      return Object.freeze({ ok: true, via: 'relay',
        reachability: 'relay', socket: null, directReason: dialed.reason,
        send: payload => relaySession.send(announcement.nodeId, payload,
          { timeoutMs }),
        close: () => {} });
    }
    return Object.freeze({ ok: false, via: null, socket: null,
      reason: dialed.reason, reachability: dialed.reachability });
  }

  return Object.freeze({ identity, book, transport, join, joinFromManifest, dialPeer,
    dialDiscovered, registerWithRelay, registerWithRelayPool, openPeerChannel,
    relayStats: () => relay?.stats() ?? null,
    listen: () => transport.listen(),
    close: () => transport.close() });
}
