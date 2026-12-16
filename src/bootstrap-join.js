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
import { checkRevoked, createRelayHealth, relayFailover, selectRelays }
  from './relay-selection.js';
import { verifyBootstrapManifestWithLifecycle }
  from './bootstrap-key-lifecycle.js';
import { PeerBook, classifyHost, createPeerAnnouncement,
  handlePeerDiscoveryFrame, sendPeerAnnouncement, sendPeerExchangeRequest,
  verifyPeerAnnouncement } from './peer-discovery.js';
import { RelayBook, handleRelayDiscoveryFrame, sendRelayAnnouncement,
  sendRelayDiscoveryRequest, verifyRelayAnnouncement }
  from './relay-discovery.js';
import { MIN_DIALBACK_PORT, classifyNatProbe, normalizeObservedHost,
  validateNatProbeRequest, validateNatProbeResponse } from './nat-probe.js';
export { classifyNatProbe } from './nat-probe.js';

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
 * relay off, the default), onRelayMessage for relayed payloads, and
 * relayDiscoveryOptions (null = off, the default; otherwise RelayBook
 * options plus optional selfRelayAnnouncement for a serving node --
 * discovery alone never enables serving or registering), and
 * natProbeOptions (null = off, the default; otherwise serve NAT
 * observed-endpoint/dial-back probes, see nat-probe.js).
 */
export function createBootstrapNode(options = {}) {
  const known = ['identity', 'onMessage', 'bookOptions',
    'selfAnnouncement', 'transportOptions', 'relayOptions', 'onRelayMessage',
    'relayDiscoveryOptions', 'natProbeOptions'];
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) {
    throw new TypeError('Unknown bootstrap node option');
  }
  const { identity, onMessage = async () => {}, bookOptions = {},
    selfAnnouncement = null, transportOptions = {},
    relayOptions = null, onRelayMessage = async () => {},
    relayDiscoveryOptions = null, natProbeOptions = null } = options;
  if (!identity?.privateKey || !/^[a-f0-9]{64}$/.test(identity.nodeId ?? '')) {
    throw new TypeError('A node identity is required');
  }
  if (typeof onMessage !== 'function') throw new TypeError('onMessage must be a function');
  if (relayOptions !== null && (typeof relayOptions !== 'object' ||
      Array.isArray(relayOptions))) throw new TypeError('relayOptions must be an object or null');
  if (relayDiscoveryOptions !== null && (typeof relayDiscoveryOptions !== 'object' ||
      Array.isArray(relayDiscoveryOptions))) {
    throw new TypeError('relayDiscoveryOptions must be an object or null');
  }
  if (natProbeOptions !== null && (typeof natProbeOptions !== 'object' ||
      Array.isArray(natProbeOptions) ||
      Reflect.ownKeys(natProbeOptions).some(k =>
        !['allowDialback', 'dialbackTimeoutMs', 'cooldownMs',
          'maxConcurrentDialbacks'].includes(k)))) {
    throw new TypeError('Unknown natProbeOptions option');
  }
  const natProbe = natProbeOptions === null ? null : {
    allowDialback: natProbeOptions.allowDialback ?? true,
    dialbackTimeoutMs: checkTimeout(
      natProbeOptions.dialbackTimeoutMs ?? 3_000, 'dialbackTimeoutMs'),
    cooldownMs: natProbeOptions.cooldownMs ?? 10_000,
    maxConcurrentDialbacks: natProbeOptions.maxConcurrentDialbacks ?? 4 };
  if (natProbe && (typeof natProbe.allowDialback !== 'boolean' ||
      !Number.isSafeInteger(natProbe.cooldownMs) ||
      natProbe.cooldownMs < 0 || natProbe.cooldownMs > 300_000 ||
      !Number.isSafeInteger(natProbe.maxConcurrentDialbacks) ||
      natProbe.maxConcurrentDialbacks < 1 ||
      natProbe.maxConcurrentDialbacks > 32)) {
    throw new RangeError('Invalid natProbeOptions limits');
  }
  const book = new PeerBook({ ...bookOptions, selfNodeId: identity.nodeId });
  if (selfAnnouncement !== null) {
    const v = verifyPeerAnnouncement(selfAnnouncement,
      { allowPrivateAddresses: book.allowPrivateAddresses });
    if (!v.ok || selfAnnouncement.nodeId !== identity.nodeId) {
      throw new TypeError(`Invalid selfAnnouncement: ${v.ok ? 'identity-mismatch' : v.reason}`);
    }
  }
  // Mutable: announceFromNatProbe() may install a probe-proven
  // announcement after listen(); a later failed dial-back probe (or
  // staleness) withdraws only a probe-installed one, never an
  // operator-supplied selfAnnouncement.
  let currentSelfAnnouncement = selfAnnouncement;
  let selfAnnFromProbe = false;
  let lastNatProbe = null; // closure-held: not caller-forgeable

  // Pending solicited replies, keyed by requestId (exchange) / nonce
  // (PING). Unsolicited exchange responses are dropped, never booked:
  // only a bootstrap we dialed, answering our request, as the identity
  // its signed announcement promised, may populate the book via join().
  const pendingExchange = new Map();
  const pendingRelayDiscovery = new Map();
  const pendingPing = new Map();
  const pendingNatProbe = new Map();
  const natDialbackLast = new Map(); // nodeId|host -> last dial-back ms
  let natDialbacksInFlight = 0;
  const { selfRelayAnnouncement = null, ...relayBookOptions } =
    relayDiscoveryOptions ?? {};
  const relayBook = relayDiscoveryOptions === null ? null : new RelayBook({
    ...relayBookOptions, selfNodeId: identity.nodeId,
    allowPrivateAddresses: relayBookOptions.allowPrivateAddresses ??
      book.allowPrivateAddresses });
  // Mutable: the serving port is known only after listen(), and the
  // announcement must be renewable before expiry.
  let selfRelayAnn = null;
  function setSelfRelayAnnouncement(relayAnn) {
    if (!relayBook) throw new TypeError('relayDiscoveryOptions are required');
    const v = verifyRelayAnnouncement(relayAnn,
      { allowPrivateAddresses: relayBook.allowPrivateAddresses });
    if (!v.ok || relayAnn.nodeId !== identity.nodeId) {
      throw new TypeError(`Invalid selfRelayAnnouncement: ${v.ok ? 'identity-mismatch' : v.reason}`);
    }
    selfRelayAnn = relayAnn;
    return Object.freeze({ ok: true, expiresAt: relayAnn.expiresAt });
  }
  if (selfRelayAnnouncement !== null) setSelfRelayAnnouncement(selfRelayAnnouncement);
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
      // Inbound peer admission (docs/peer-inbound-authorizer.md): a
      // not-admitted or tombstoned peer gets no PONG, no exchange
      // answer, no announce/NAT-probe service and no onMessage --
      // dropped silently. Relay frames above keep their own gates.
      // Solicited replies to dials we initiated (e.g. PONG on the
      // relay-registration path, gated by authorizeRelay, not peer
      // admission) are not inbound service: exact pending key +
      // socket + expected identity, else the gate applies.
      const solicited = [[pendingPing, payload.nonce],
        [pendingExchange, payload.requestId],
        [pendingRelayDiscovery, payload.requestId],
        [pendingNatProbe, payload.requestId]].some(([map, key]) => {
          const p = typeof key === 'string' ? map.get(key) : null;
          return p && p.socket === socket && p.expectedNodeId === nodeId;
        });
      if (!solicited && !book.admits(nodeId)) return;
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
          // Join admission re-check (docs/join-authorizer.md): a seed
          // withdrawn/revoked during the exchange books nothing it
          // offered; learned peers the per-call authorizer refuses
          // are filtered before booking (offered = full offer).
          if (p.admit && !p.admit(nodeId)) {
            settle(pendingExchange, payload.requestId,
              { ok: false, reason: 'not-admitted' });
            return;
          }
          const offered = Array.isArray(payload.announcements)
            ? payload.announcements.length : 0;
          const frame = p.admit && Array.isArray(payload.announcements)
            ? { ...payload, announcements: payload.announcements.filter(a =>
                /^[a-f0-9]{64}$/.test(a?.nodeId ?? '') && p.admit(a.nodeId)) }
            : payload;
          const r = handlePeerDiscoveryFrame(book, frame, { introducedBy: nodeId });
          settle(pendingExchange, payload.requestId,
            { ok: r.ok, accepted: r.accepted ?? 0, offered,
              ...(r.ok ? {} : { reason: r.reason }) });
          return;
        }
        case 'NAT_PROBE_REQUEST':
          if (natProbe) await handleNatProbe(payload, socket, nodeId);
          return;
        case 'NAT_PROBE_RESPONSE': {
          const p = pendingNatProbe.get(payload.requestId);
          if (!p || p.socket !== socket) return; // unsolicited: drop
          if (nodeId !== p.expectedNodeId) {
            settle(pendingNatProbe, payload.requestId,
              { ok: false, reason: 'identity-mismatch' });
            return;
          }
          const v = validateNatProbeResponse(payload);
          settle(pendingNatProbe, payload.requestId, v.ok
            ? { ok: true, observedHost: payload.observedHost,
                observedPort: payload.observedPort,
                dialback: payload.dialback, reason: payload.reason }
            : { ok: false, reason: v.reason });
          return;
        }
        case 'RELAY_DISCOVERY_ANNOUNCE':
          if (relayBook) handleRelayDiscoveryFrame(relayBook, payload,
            { introducedBy: nodeId });
          return;
        case 'RELAY_DISCOVERY_REQUEST': {
          if (!relayBook) return;
          const r = handleRelayDiscoveryFrame(relayBook, payload,
            { introducedBy: nodeId, selfRelayAnn });
          if (r.response) transport.send(socket, r.response);
          return;
        }
        case 'RELAY_DISCOVERY_RESPONSE': {
          const p = pendingRelayDiscovery.get(payload.requestId);
          if (!p || p.socket !== socket || !relayBook) return; // unsolicited
          if (nodeId !== p.expectedNodeId) {
            settle(pendingRelayDiscovery, payload.requestId,
              { ok: false, reason: 'identity-mismatch' });
            return;
          }
          // Relay discovery re-check (docs/relay-discovery-recheck.md):
          // an introducer withdrawn/revoked during the exchange books
          // no relays it offered; each relay still passes RelayBook's
          // authorizeRelay/tombstone gate inside add().
          if (p.admit && !p.admit(nodeId)) {
            settle(pendingRelayDiscovery, payload.requestId,
              { ok: false, reason: 'not-admitted' });
            return;
          }
          const r = handleRelayDiscoveryFrame(relayBook, payload,
            { introducedBy: nodeId });
          settle(pendingRelayDiscovery, payload.requestId,
            { ok: r.ok, accepted: r.accepted ?? 0, offered: r.offered ?? 0,
              ...(r.ok ? {} : { reason: r.reason }) });
          return;
        }
        default:
          await onMessage(message, socket);
      }
    } });

  const awaitReply = (map, key, expectedNodeId, socket, timeoutMs,
      admit = null) =>
    new Promise(resolve => {
      const timer = setTimeout(() => {
        map.delete(key); resolve({ ok: false, reason: 'timeout' });
      }, timeoutMs);
      timer.unref?.();
      map.set(key, { resolve, expectedNodeId, socket, timer, admit });
    });

  // Serve one NAT probe: report the endpoint this socket actually came
  // from (never a client-supplied host -- the request schema has none)
  // and, if asked and allowed, dial observed-host:listenPort and require
  // a PONG from the requester identity. Dial-back is the only
  // server-initiated dial here, so it is opt-in, cooldown/concurrency
  // capped, refused for private observed hosts unless the operator
  // already allows private addresses, and refused for privileged ports.
  async function handleNatProbe(payload, socket, nodeId) {
    if (!validateNatProbeRequest(payload).ok) { socket.destroy(); return; }
    const observedHost = normalizeObservedHost(socket.remoteAddress);
    const observedPort = socket.remotePort;
    if (!observedHost || !Number.isSafeInteger(observedPort)) {
      socket.destroy(); return;
    }
    let dialback = 'not-requested'; let reason = null;
    if (payload.wantDialback) {
      const key = `${nodeId}|${observedHost}`;
      const now = Date.now();
      if (!natProbe.allowDialback) dialback = 'disabled';
      else if (payload.listenPort < MIN_DIALBACK_PORT) {
        dialback = 'refused-privileged-port';
      } else if (classifyHost(observedHost).private &&
          !book.allowPrivateAddresses) dialback = 'refused-private-observed';
      else if (natDialbacksInFlight >= natProbe.maxConcurrentDialbacks ||
          now - (natDialbackLast.get(key) ?? -Infinity) < natProbe.cooldownMs) {
        dialback = 'rate-limited';
      } else {
        natDialbackLast.set(key, now);
        if (natDialbackLast.size > 1024) {
          for (const [k, at] of natDialbackLast) {
            if (now - at >= natProbe.cooldownMs) natDialbackLast.delete(k);
          }
        }
        natDialbacksInFlight += 1;
        let back;
        try {
          back = await transport.connect(observedHost, payload.listenPort);
          if (!await transport.waitAuthenticated(back, { timeoutMs: natProbe.dialbackTimeoutMs })) throw new Error('handshake-not-authenticated');
          const nonce = randomBytes(16).toString('hex');
          const replyPromise = awaitReply(pendingPing, nonce, nodeId, back,
            natProbe.dialbackTimeoutMs);
          transport.send(back, { type: 'PING', nonce });
          const reply = await replyPromise;
          dialback = reply.ok ? 'verified' : 'failed';
          if (!reply.ok) reason = reply.reason === 'identity-mismatch'
            ? 'identity-mismatch' : 'dialback-unanswered';
        } catch (error) {
          dialback = 'failed';
          reason = error?.code === 'ECONNREFUSED' ? 'dialback-refused'
            : 'dialback-failed';
        } finally { back?.destroy(); natDialbacksInFlight -= 1; }
      }
    }
    try {
      transport.send(socket, { type: 'NAT_PROBE_RESPONSE',
        requestId: payload.requestId, observedHost, observedPort,
        dialback, reason });
    } catch { socket.destroy(); }
  }

  // Peer admission re-check before any dial (docs/peer-dial-authorizer.md):
  // undefined = book's authorizePeer, function = per-call replacement,
  // explicit null = disabled for this call (relay registration path,
  // gated by authorizeRelay instead). Exact true admits, else closed.
  const peerAdmitted = (authorizePeer, nodeId) => {
    if (authorizePeer === undefined) return book.admits(nodeId);
    if (authorizePeer === null) return true; // relay path, own gate
    if (typeof authorizePeer !== 'function') {
      throw new TypeError('authorizePeer must be a function');
    }
    // Operator tombstone wins over a per-call authorizer.
    if (book.isRevoked(nodeId)) return false;
    try { return authorizePeer(nodeId) === true; } catch { return false; }
  };

  /**
   * Probe NAT reachability via 1..8 operator bootstrap announcements:
   * each is signature-checked before dialing and must answer as its
   * announced identity on the solicited socket. Returns observations,
   * failures, and classifyNatProbe()'s verdict; a candidateEndpoint is
   * present only after a verified dial-back, and nothing is announced
   * or booked automatically -- the caller decides. timeoutMs must
   * exceed the server's dial-back timeout when wantDialback is set.
   */
  async function probeNat(bootstrapAnnouncements,
      { listenPort = null, wantDialback = false, timeoutMs = 5_000,
        authorizePeer } = {}) {
    checkTimeout(timeoutMs, 'timeoutMs');
    if (authorizePeer !== undefined && authorizePeer !== null &&
        typeof authorizePeer !== 'function') {
      throw new TypeError('authorizePeer must be a function');
    }
    // Admission re-check (docs/probenat-authorizer.md): same per-call
    // forms as dialPeer, but no second gate exists here, so an
    // operator tombstone wins over every form, including null.
    const probeAdmitted = nodeId =>
      !book.isRevoked(nodeId) && peerAdmitted(authorizePeer, nodeId);
    if (!Array.isArray(bootstrapAnnouncements) ||
        bootstrapAnnouncements.length < 1 ||
        bootstrapAnnouncements.length > MAX_BOOTSTRAP) {
      throw new RangeError(`bootstrapAnnouncements must hold 1..${MAX_BOOTSTRAP} announcements`);
    }
    if (typeof wantDialback !== 'boolean' ||
        !(listenPort === null ||
          (Number.isSafeInteger(listenPort) && listenPort >= 1 &&
            listenPort <= 65535)) ||
        (wantDialback && listenPort === null)) {
      throw new TypeError('wantDialback requires a valid listenPort');
    }
    const observations = []; const failures = [];
    for (const ann of bootstrapAnnouncements) {
      const v = verifyPeerAnnouncement(ann,
        { allowPrivateAddresses: book.allowPrivateAddresses });
      if (!v.ok) {
        failures.push(Object.freeze({ nodeId: ann?.nodeId ?? null,
          reason: v.reason }));
        continue;
      }
      if (!probeAdmitted(ann.nodeId)) {
        failures.push(Object.freeze({ nodeId: ann.nodeId,
          reason: 'not-admitted' }));
        continue;
      }
      let socket;
      try {
        socket = await transport.connect(ann.host, ann.port);
        if (!await transport.waitAuthenticated(socket, { timeoutMs })) throw new Error('handshake-not-authenticated');
        const requestId = randomBytes(16).toString('hex');
        const replyPromise = awaitReply(pendingNatProbe, requestId,
          ann.nodeId, socket, timeoutMs);
        transport.send(socket, { type: 'NAT_PROBE_REQUEST', requestId,
          listenPort, wantDialback });
        const reply = await replyPromise;
        if (reply.ok && !probeAdmitted(ann.nodeId)) {
          // Revoked/withdrawn in flight: the observation (and any
          // dial-back proof sourced from this bootstrap) is discarded.
          failures.push(Object.freeze({ nodeId: ann.nodeId,
            reason: 'not-admitted' }));
        } else if (reply.ok) {
          observations.push(Object.freeze({ bootstrapNodeId: ann.nodeId,
            observedHost: reply.observedHost,
            observedPort: reply.observedPort, dialback: reply.dialback,
            reason: reply.reason, listenPort }));
        } else {
          failures.push(Object.freeze({ nodeId: ann.nodeId,
            reason: reply.reason }));
        }
      } catch (error) {
        failures.push(Object.freeze({ nodeId: ann.nodeId,
          reason: error?.code ?? error?.message ?? 'dial-failed' }));
      } finally { socket?.destroy(); }
    }
    const verdict = classifyNatProbe(observations);
    const probedAt = Date.now();
    if (verdict.classification === 'inbound-verified') {
      lastNatProbe = Object.freeze({ ...verdict, probedAt });
    } else if (wantDialback) {
      // A dial-back that no longer verifies withdraws any announcement
      // an earlier probe installed: the endpoint may have moved.
      lastNatProbe = Object.freeze({ ...verdict, probedAt });
      if (selfAnnFromProbe) {
        currentSelfAnnouncement = null; selfAnnFromProbe = false;
      }
    } // observed-only probe: no reachability evidence either way, keep state
    return Object.freeze({ ok: observations.length > 0, ...verdict,
      probedAt, observations: Object.freeze(observations),
      failures: Object.freeze(failures) });
  }

  /**
   * Explicit opt-in: sign and install a self-announcement for the
   * endpoint the last probeNat() dial-back verified, so join() offers
   * it. Refuses (announcing nothing) without a verified probe, when
   * the proof is older than maxProbeAgeMs, or when the candidate is
   * private/reserved and the operator did not allow private addresses
   * (a loopback/LAN candidate is never announced as public). The
   * announcement expiry is capped at probedAt + maxProbeAgeMs, so it
   * never outlives the freshness window of its proof; re-probe to
   * renew. A verified dial-back proves inbound reachability only at
   * probe time from that bootstrap -- not durable public reachability.
   */
  function announceFromNatProbe({ ttlMs = 900_000,
      maxProbeAgeMs = 900_000, now = Date.now() } = {}) {
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 3_600_000 ||
        !Number.isSafeInteger(maxProbeAgeMs) || maxProbeAgeMs < 1_000 ||
        maxProbeAgeMs > 3_600_000 || !Number.isSafeInteger(now)) {
      throw new RangeError('Invalid announceFromNatProbe options');
    }
    const refuse = reason => Object.freeze({ ok: false, reason,
      announcement: null,
      classification: lastNatProbe?.classification ?? null });
    if (!lastNatProbe?.candidateEndpoint) {
      return refuse('no-verified-nat-probe');
    }
    const remainingMs = lastNatProbe.probedAt + maxProbeAgeMs - now;
    if (now < lastNatProbe.probedAt || remainingMs < 1_000) {
      if (selfAnnFromProbe) {
        currentSelfAnnouncement = null; selfAnnFromProbe = false;
      }
      return refuse('nat-probe-stale');
    }
    const { host, port } = lastNatProbe.candidateEndpoint;
    const privateCandidate = classifyHost(host)?.private ?? true;
    if (privateCandidate && !book.allowPrivateAddresses) {
      return refuse('private-candidate-not-announced');
    }
    const announcement = createPeerAnnouncement({ identity, host, port,
      issuedAt: now, ttlMs: Math.min(ttlMs, remainingMs) });
    const v = verifyPeerAnnouncement(announcement,
      { now, allowPrivateAddresses: book.allowPrivateAddresses });
    if (!v.ok) return refuse(v.reason);
    currentSelfAnnouncement = announcement; selfAnnFromProbe = true;
    return Object.freeze({ ok: true, reason: 'announced', announcement,
      expiresAt: announcement.expiresAt, privateCandidate,
      mappingConsistent: lastNatProbe.mappingConsistent,
      classification: lastNatProbe.classification });
  }

  /**
   * Join via operator-chosen bootstrap announcements, tried in order
   * until one answers as its announced identity. Each seed is booked
   * with source 'bootstrap' (cap-exempt, still signature/expiry/address
   * checked); learned peers enter as 'pex' under the Sybil caps.
   * The bootstrap socket is closed after the exchange.
   * authorizePeer (docs/join-authorizer.md): per-call admission for
   * seeds and learned peers, same forms as probeNat, tombstone wins
   * over every form; the book's authorizer remains a booking floor.
   */
  async function join(bootstrapAnnouncements,
      { want = 16, timeoutMs = 5_000, discoverRelays = relayBook !== null,
        relayWant = 8, relayTimeoutMs = 1_000, authorizePeer,
        revokedNodeIds = null } = {}) {
    checkTimeout(timeoutMs, 'timeoutMs');
    if (authorizePeer !== undefined && authorizePeer !== null &&
        typeof authorizePeer !== 'function') {
      throw new TypeError('authorizePeer must be a function');
    }
    // Tombstone seed wins over authorizePeer; live Set re-read per
    // admission so a mid-join revoke refuses later seeds. Malformed
    // seed throws via checkRevoked (fail-closed, nothing dialed).
    checkRevoked(revokedNodeIds);
    const joinAdmitted = nodeId =>
      !book.isRevoked(nodeId) &&
      !checkRevoked(revokedNodeIds)?.has(nodeId) &&
      peerAdmitted(authorizePeer, nodeId);
    if (typeof discoverRelays !== 'boolean' ||
        (discoverRelays && !relayBook)) {
      throw new TypeError('discoverRelays requires relayDiscoveryOptions');
    }
    if (discoverRelays) checkTimeout(relayTimeoutMs, 'relayTimeoutMs');
    if (!Array.isArray(bootstrapAnnouncements) ||
        bootstrapAnnouncements.length < 1 ||
        bootstrapAnnouncements.length > MAX_BOOTSTRAP) {
      throw new RangeError(`bootstrapAnnouncements must hold 1..${MAX_BOOTSTRAP} announcements`);
    }
    const failures = [];
    for (const ann of bootstrapAnnouncements) {
      if (/^[a-f0-9]{64}$/.test(ann?.nodeId ?? '') &&
          !joinAdmitted(ann.nodeId)) {
        failures.push(Object.freeze({ nodeId: ann.nodeId,
          reason: 'not-admitted' }));
        continue; // never seeded, never dialed
      }
      const seeded = book.add(ann, { source: 'bootstrap' });
      if (!seeded.accepted && seeded.reason !== 'duplicate') {
        failures.push(Object.freeze({ nodeId: ann?.nodeId ?? null, reason: seeded.reason }));
        continue;
      }
      let socket;
      try {
        socket = await transport.connect(ann.host, ann.port);
        if (!await transport.waitAuthenticated(socket, { timeoutMs })) { failures.push(Object.freeze({ nodeId: ann.nodeId, reason: 'handshake-not-authenticated' })); continue; }
        if (!joinAdmitted(ann.nodeId)) {
          // Withdrawn during dial: no self-announcement, no exchange.
          failures.push(Object.freeze({ nodeId: ann.nodeId,
            reason: 'not-admitted' }));
          continue;
        }
        if (currentSelfAnnouncement &&
            verifyPeerAnnouncement(currentSelfAnnouncement,
              { allowPrivateAddresses: book.allowPrivateAddresses }).ok) {
          sendPeerAnnouncement(transport, socket, currentSelfAnnouncement);
        } else if (selfAnnFromProbe) { // expired probe proof: withdraw
          currentSelfAnnouncement = null; selfAnnFromProbe = false;
        }
        if (selfRelayAnn) sendRelayAnnouncement(transport, socket, selfRelayAnn);
        const requestId = sendPeerExchangeRequest(transport, socket, { want });
        const reply = await awaitReply(pendingExchange, requestId,
          ann.nodeId, socket, timeoutMs, joinAdmitted);
        if (reply.ok) {
          // Relay discovery rides the same verified bootstrap socket;
          // failure (incl. a bootstrap without it) never fails the join.
          let relaysLearned = 0; let relaysOffered = 0; let relayReason = null;
          if (discoverRelays && !joinAdmitted(ann.nodeId)) {
            relayReason = 'not-admitted'; // no new trust post-withdrawal
          } else if (discoverRelays) {
            try {
              const rid = sendRelayDiscoveryRequest(transport, socket,
                { want: relayWant });
              const rr = await awaitReply(pendingRelayDiscovery, rid,
                ann.nodeId, socket, relayTimeoutMs, joinAdmitted);
              relaysLearned = rr.accepted ?? 0;
              relaysOffered = rr.offered ?? 0;
              if (!rr.ok) relayReason = rr.reason;
            } catch (error) { relayReason = error?.message ?? 'relay-discovery-failed'; }
          }
          return Object.freeze({ ok: true, bootstrapNodeId: ann.nodeId,
            learned: reply.accepted, offered: reply.offered,
            bookSize: book.size, relaysLearned, relaysOffered,
            relayBookSize: relayBook?.size ?? 0, relayReason,
            failures: Object.freeze(failures) });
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
  async function dialPeer(announcement,
      { timeoutMs = 5_000, authorizePeer } = {}) {
    checkTimeout(timeoutMs, 'timeoutMs');
    const v = verifyPeerAnnouncement(announcement,
      { allowPrivateAddresses: book.allowPrivateAddresses });
    if (!v.ok) {
      return Object.freeze({ ok: false, socket: null, reason: v.reason,
        reachability: classifyReachability(announcement, { ok: false, reason: v.reason }) });
    }
    if (!peerAdmitted(authorizePeer, announcement.nodeId)) {
      return Object.freeze({ ok: false, socket: null,
        reason: 'not-admitted',
        reachability: classifyReachability(announcement) });
    }
    let socket;
    try {
      socket = await transport.connect(announcement.host, announcement.port);
      if (!await transport.waitAuthenticated(socket, { timeoutMs })) throw Object.assign(new Error('handshake-not-authenticated'), { reason: 'handshake-not-authenticated' });
      const nonce = randomBytes(16).toString('hex');
      const replyPromise = awaitReply(pendingPing, nonce,
        announcement.nodeId, socket, timeoutMs);
      transport.send(socket, { type: 'PING', nonce });
      const reply = await replyPromise;
      if (!reply.ok) throw Object.assign(new Error(reply.reason), { reason: reply.reason });
      // Admission withdrawn during verification discards the dial
      // (docs/peer-channel-revocation.md); catch destroys the socket.
      if (!peerAdmitted(authorizePeer, announcement.nodeId)) {
        throw Object.assign(new Error('not-admitted'), { reason: 'not-admitted' });
      }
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
      excludeNodeIds = [], authorizePeer } = {}) {
    if (!Number.isSafeInteger(count) || count < 1 || count > 32) {
      throw new RangeError('count must be an integer in [1, 32]');
    }
    const results = [];
    for (const ann of book.select(count, { excludeNodeIds })) {
      results.push(Object.freeze({ nodeId: ann.nodeId,
        ...(await dialPeer(ann, { timeoutMs, authorizePeer })) }));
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
      operatorRevocations = [], revokedNodeIds = null, ...joinOptions } = {}) {
    const v = verifyBootstrapManifestWithLifecycle(manifest,
      { pinnedOperatorNodeId, networkId, transitions: operatorTransitions,
        revocations: operatorRevocations, now: Date.now(),
        allowPrivateAddresses: book.allowPrivateAddresses,
        requireSubnetDiversity, revokedNodeIds });
    if (!v.ok) {
      return Object.freeze({ ok: false, bootstrapNodeId: null, learned: 0,
        offered: 0, bookSize: book.size, reason: v.reason,
        failures: Object.freeze([]) });
    }
    // Seed also reaches join() so a mid-join live-Set revoke still wins.
    const joined = await join(v.announcements,
      revokedNodeIds === null ? joinOptions : { ...joinOptions, revokedNodeIds });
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
    const { timeoutMs = 5_000, keepalive, maxAttempts, authorizeRelay,
      revokedNodeIds, ...selectionOptions } = options;
    const selection = selectRelays(candidates, {
      selfNodeId: identity.nodeId, health: relayHealth,
      allowPrivateAddresses: book.allowPrivateAddresses,
      authorizeRelay, revokedNodeIds, ...selectionOptions });
    return relayFailover(selection, { health: relayHealth, maxAttempts,
      authorizeRelay, revokedNodeIds,
      attempt: ({ announcement }) => registerWithRelay(announcement,
        { timeoutMs, keepalive, authorizeRelay, revokedNodeIds }) });
  }

  /**
   * Register via relays learned through signed discovery: RelayBook
   * candidates (optionally requireE2E only) ranked by the existing
   * diversity-capped selection/failover. Still requires relayOptions.
   */
  async function registerWithDiscoveredRelays(options = {}) {
    if (!relayBook) throw new TypeError('relayDiscoveryOptions are required');
    const { requireE2E = false, ...poolOptions } = options;
    return registerWithRelayPool(
      [...relayBook.candidates({ requireE2E })], poolOptions);
  }

  async function registerWithRelay(announcement, options = {}) {
    if (!relay) throw new TypeError('relayOptions are required to use a relay');
    // Tombstone wins pre-dial over absent/admitting authorizeRelay
    // (docs/relay-tombstone-register-failover.md); malformed throws.
    if (checkRevoked(options.revokedNodeIds)?.has(announcement?.nodeId)) {
      return Object.freeze({ ok: false, reason: 'not-admitted',
        reachability: classifyReachability(announcement) });
    }
    // Optional authorizeRelay gate before any dial (exact-true,
    // fail-closed; docs/relay-selection-authorizer.md).
    if (options.authorizeRelay !== undefined &&
        options.authorizeRelay !== null) {
      if (typeof options.authorizeRelay !== 'function') {
        throw new TypeError('authorizeRelay must be a function');
      }
      let ok = false;
      try { ok = options.authorizeRelay(announcement?.nodeId) === true; }
      catch { ok = false; }
      if (!ok) return Object.freeze({ ok: false, reason: 'not-admitted',
        reachability: classifyReachability(announcement) });
    }
    const dialed = await dialPeer(announcement,
      { timeoutMs: options.timeoutMs ?? 5_000, authorizePeer: null });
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
      { relaySession = null, timeoutMs = 5_000, authorizePeer } = {}) {
    const dialed = await dialPeer(announcement,
      { timeoutMs, authorizePeer });
    if (dialed.ok) {
      return Object.freeze({ ok: true, via: 'direct',
        reachability: 'direct', socket: dialed.socket,
        send: async payload => {
          // Re-check per payload: revocation after open stops delivery.
          if (!peerAdmitted(authorizePeer, announcement.nodeId)) {
            return Object.freeze({ ok: false, reason: 'not-admitted' });
          }
          try { transport.send(dialed.socket, payload); return Object.freeze({ ok: true }); }
          catch (error) { return Object.freeze({ ok: false,
            reason: error?.message ?? 'send-failed' }); }
        },
        close: () => dialed.socket.destroy() });
    }
    if (relaySession?.ok && dialed.reason !== 'not-admitted') {
      return Object.freeze({ ok: true, via: 'relay',
        reachability: 'relay', socket: null, directReason: dialed.reason,
        send: async payload => peerAdmitted(authorizePeer, announcement.nodeId)
          ? relaySession.send(announcement.nodeId, payload, { timeoutMs })
          : Object.freeze({ ok: false, reason: 'not-admitted' }),
        close: () => {} });
    }
    return Object.freeze({ ok: false, via: null, socket: null,
      reason: dialed.reason, reachability: dialed.reachability });
  }

  return Object.freeze({ identity, book, relayBook, transport, join, joinFromManifest, probeNat,
    announceFromNatProbe, selfAnnouncement: () => currentSelfAnnouncement,
    dialPeer,
    dialDiscovered, registerWithRelay, registerWithRelayPool,
    registerWithDiscoveredRelays, setSelfRelayAnnouncement, openPeerChannel,
    relayStats: () => relay?.stats() ?? null,
    revokeRelayRegistration: nodeId =>
      relay?.revokeRegistration(nodeId) ?? false,
    listen: () => transport.listen(),
    close: () => transport.close() });
}
