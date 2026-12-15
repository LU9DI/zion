// Opt-in relay for outbound-only (behind-NAT) nodes: two nodes that
// cannot accept inbound connections each dial OUT to a reachable relay
// and register; the relay forwards inner envelopes between registered
// sockets. No hole punching, no store-and-forward: an unregistered or
// expired destination is refused, never queued.
//
// Trust: the inner envelope is signed by the origin node and bound to
// the destination nodeId, so the relay cannot forge or retarget a
// message (it verifies sender binding, destination, freshness, replay
// and size before forwarding; the recipient re-verifies all of it and
// only accepts deliveries on its own registered relay socket from the
// relay identity it dialed). The relay CAN read inner payloads and
// sees who talks to whom -- signed is not encrypted; end-to-end
// encryption against the relay is future work. Identity creation is
// free, so registration/bandwidth caps only bound one actor's share.
import { randomBytes } from 'node:crypto';
import { ReplayGuard, signPeerMessage, verifyPeerMessage }
  from './peer-security.js';

export const RELAY_TYPES = Object.freeze(['RELAY_REGISTER',
  'RELAY_REGISTERED', 'RELAY_SEND', 'RELAY_DELIVER', 'RELAY_RESULT']);
const NODE_ID = /^[a-f0-9]{64}$/;
const REQUEST_ID = /^[a-f0-9]{32}$/;
// Inner payloads may not smuggle control planes through the relay.
const DENIED_INNER = /^(RELAY_|PEER_|ZION_HANDSHAKE)/;

const boundedInt = (v, name, lo, hi) => {
  if (!Number.isSafeInteger(v) || v < lo || v > hi) {
    throw new RangeError(`${name} must be an integer in [${lo}, ${hi}]`);
  }
  return v;
};

/** Validate one inner envelope for `toNodeId`; pure, no replay state. */
export function verifyRelayEnvelope(envelope, { toNodeId,
    maxEnvelopeBytes = 128 * 1024, now = Date.now() } = {}) {
  const checked = verifyPeerMessage(envelope,
    { now, maxBytes: maxEnvelopeBytes });
  if (!checked.ok) return Object.freeze({ ok: false, reason: checked.reason });
  const p = checked.payload;
  if (p.type !== 'RELAYED' || p.toNodeId !== toNodeId ||
      !p.payload || typeof p.payload !== 'object' || Array.isArray(p.payload) ||
      typeof p.payload.type !== 'string' || DENIED_INNER.test(p.payload.type)) {
    return Object.freeze({ ok: false, reason: 'invalid-relayed-payload' });
  }
  return Object.freeze({ ok: true, fromNodeId: checked.nodeId,
    payload: p.payload, bytes: checked.payloadBytes });
}

/**
 * Relay endpoint bound to one node's transport. `sendFrame(socket,
 * payload)` writes a signed outer frame. Options: serve (accept
 * registrations; default false = client only), onRelayMessage
 * ({fromNodeId, payload, relayNodeId}), and server limits:
 * maxRegistrations, leaseMs, maxEnvelopeBytes,
 * maxMessagesPerMinute / maxBytesPerMinute (per registered sender).
 */
export function createRelayEndpoint(options = {}) {
  const known = ['identity', 'sendFrame', 'serve', 'onRelayMessage',
    'maxRegistrations', 'leaseMs', 'maxEnvelopeBytes',
    'maxMessagesPerMinute', 'maxBytesPerMinute', 'now'];
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Reflect.ownKeys(options).some(k => !known.includes(k))) {
    throw new TypeError('Unknown relay endpoint option');
  }
  const { identity, sendFrame, serve = false,
    onRelayMessage = async () => {}, now = () => Date.now() } = options;
  if (!identity?.privateKey || !NODE_ID.test(identity.nodeId ?? '')) {
    throw new TypeError('A node identity is required');
  }
  if (typeof sendFrame !== 'function' || typeof onRelayMessage !== 'function' ||
      typeof serve !== 'boolean') throw new TypeError('Invalid relay endpoint options');
  const maxRegistrations = boundedInt(options.maxRegistrations ?? 64,
    'maxRegistrations', 1, 4096);
  const leaseMs = boundedInt(options.leaseMs ?? 60_000, 'leaseMs', 100, 600_000);
  const maxEnvelopeBytes = boundedInt(options.maxEnvelopeBytes ?? 128 * 1024,
    'maxEnvelopeBytes', 1024, 192 * 1024);
  const maxMessagesPerMinute = boundedInt(options.maxMessagesPerMinute ?? 600,
    'maxMessagesPerMinute', 1, 100_000);
  const maxBytesPerMinute = boundedInt(options.maxBytesPerMinute ?? 16 * 1024 * 1024,
    'maxBytesPerMinute', 1024, 1024 * 1024 * 1024);

  const registry = new Map(); // nodeId -> {socket, expiresAt, windowStart, count, bytes}
  const sessions = new Set(); // client sessions this node holds
  const pending = new Map(); // requestId -> {resolve, socket, expectedNodeId, timer}
  const serverReplay = new ReplayGuard();
  const clientReplay = new ReplayGuard();
  const stats = { registered: 0, forwarded: 0, delivered: 0, refused: 0 };

  const live = (nodeId) => {
    const entry = registry.get(nodeId);
    if (!entry) return null;
    if (entry.expiresAt <= now() || entry.socket.destroyed) {
      registry.delete(nodeId); return null;
    }
    return entry;
  };
  const pruneRegistry = () => { for (const id of [...registry.keys()]) live(id); };

  const settle = (requestId, socket, nodeId, value) => {
    const p = pending.get(requestId);
    if (!p || p.socket !== socket) return false;
    pending.delete(requestId); clearTimeout(p.timer);
    p.resolve(nodeId === p.expectedNodeId ? value
      : { ok: false, reason: 'identity-mismatch' });
    return true;
  };
  const awaitReply = (requestId, socket, expectedNodeId, timeoutMs) =>
    new Promise(resolve => {
      const timer = setTimeout(() => {
        pending.delete(requestId); resolve({ ok: false, reason: 'timeout' });
      }, timeoutMs);
      timer.unref?.();
      pending.set(requestId, { resolve, socket, expectedNodeId, timer });
    });

  // --- server side -----------------------------------------------------
  function handleRegister(nodeId, payload, socket) {
    const reply = (ok, extra = {}) => {
      try { sendFrame(socket, { type: 'RELAY_REGISTERED',
        requestId: payload.requestId, ok, ...extra }); } catch { /* dead socket */ }
    };
    if (!REQUEST_ID.test(payload.requestId ?? '')) return;
    if (nodeId === identity.nodeId) { stats.refused++; return reply(false, { reason: 'self-registration' }); }
    pruneRegistry();
    const existing = registry.get(nodeId);
    if (!existing && registry.size >= maxRegistrations) {
      stats.refused++; return reply(false, { reason: 'relay-full' });
    }
    // Newest socket for an identity wins (same key proved by the outer
    // signed frame); the displaced socket simply stops receiving.
    const entry = { socket, expiresAt: now() + leaseMs,
      windowStart: existing?.windowStart ?? now(),
      count: existing?.count ?? 0, bytes: existing?.bytes ?? 0 };
    registry.set(nodeId, entry);
    socket.once('close', () => {
      if (registry.get(nodeId)?.socket === socket) registry.delete(nodeId);
    });
    stats.registered++;
    reply(true, { leaseMs, expiresAt: entry.expiresAt });
  }

  function handleSend(nodeId, payload, socket) {
    const reply = (ok, reason) => {
      try { sendFrame(socket, { type: 'RELAY_RESULT',
        requestId: payload.requestId, ok, ...(reason ? { reason } : {}) }); }
      catch { /* dead socket */ }
    };
    if (!REQUEST_ID.test(payload.requestId ?? '')) return;
    const refuse = reason => { stats.refused++; reply(false, reason); };
    const sender = live(nodeId);
    if (!sender || sender.socket !== socket) return refuse('sender-not-registered');
    if (!NODE_ID.test(payload.toNodeId ?? '') || payload.toNodeId === nodeId) {
      return refuse('invalid-destination');
    }
    const dest = live(payload.toNodeId);
    if (!dest) return refuse('not-registered');
    const v = verifyRelayEnvelope(payload.envelope,
      { toNodeId: payload.toNodeId, maxEnvelopeBytes, now: now() });
    if (!v.ok) return refuse(v.reason);
    if (v.fromNodeId !== nodeId) return refuse('sender-mismatch');
    if (serverReplay.has(payload.envelope)) return refuse('replay');
    // Per-sender fixed-window bandwidth budget, charged before forward.
    if (now() - sender.windowStart >= 60_000) {
      sender.windowStart = now(); sender.count = 0; sender.bytes = 0;
    }
    if (sender.count + 1 > maxMessagesPerMinute ||
        sender.bytes + v.bytes > maxBytesPerMinute) return refuse('rate-limited');
    if (!serverReplay.accept(payload.envelope, now())) return refuse('replay');
    sender.count++; sender.bytes += v.bytes;
    try {
      sendFrame(dest.socket, { type: 'RELAY_DELIVER', envelope: payload.envelope });
    } catch { return refuse('destination-unreachable'); }
    stats.forwarded++;
    reply(true);
  }

  // --- client side -----------------------------------------------------
  async function handleDeliver(nodeId, payload, socket) {
    const session = [...sessions].find(s => s.socket === socket &&
      s.relayNodeId === nodeId && !s.closed);
    if (!session) { stats.refused++; return; } // unsolicited: drop
    const v = verifyRelayEnvelope(payload.envelope,
      { toNodeId: identity.nodeId, maxEnvelopeBytes, now: now() });
    if (!v.ok || !clientReplay.accept(payload.envelope, now())) {
      stats.refused++; return;
    }
    stats.delivered++;
    await onRelayMessage(Object.freeze({ fromNodeId: v.fromNodeId,
      payload: v.payload, relayNodeId: nodeId }));
  }

  /** Returns true when the frame was a relay frame (handled/dropped). */
  async function handle(message, socket) {
    const { payload, nodeId } = message;
    switch (payload.type) {
      case 'RELAY_REGISTER':
        if (serve) handleRegister(nodeId, payload, socket);
        return true;
      case 'RELAY_SEND':
        if (serve) handleSend(nodeId, payload, socket);
        return true;
      case 'RELAY_REGISTERED':
        settle(payload.requestId, socket, nodeId,
          payload.ok ? { ok: true, leaseMs: payload.leaseMs,
            expiresAt: payload.expiresAt }
            : { ok: false, reason: payload.reason ?? 'registration-refused' });
        return true;
      case 'RELAY_RESULT':
        settle(payload.requestId, socket, nodeId,
          payload.ok ? { ok: true }
            : { ok: false, reason: payload.reason ?? 'relay-refused' });
        return true;
      case 'RELAY_DELIVER':
        await handleDeliver(nodeId, payload, socket);
        return true;
      default:
        return false;
    }
  }

  /**
   * Register this node on an already identity-verified relay socket.
   * The session renews at half the lease (keepalive) so a NAT mapping
   * and the registration stay alive; close() stops renewal and drops
   * the socket. send() resolves the relay's verdict -- 'not-registered'
   * means the destination is offline/expired, nothing was queued.
   */
  async function register(socket, relayNodeId,
      { timeoutMs = 5_000, keepalive = true } = {}) {
    boundedInt(timeoutMs, 'timeoutMs', 100, 30_000);
    if (!socket || socket.destroyed || !NODE_ID.test(relayNodeId ?? '')) {
      throw new TypeError('A live relay socket and relay nodeId are required');
    }
    const session = { socket, relayNodeId, closed: false,
      expiresAt: 0, timer: null };
    const renew = async () => {
      const requestId = randomBytes(16).toString('hex');
      const replyPromise = awaitReply(requestId, socket, relayNodeId, timeoutMs);
      try { sendFrame(socket, { type: 'RELAY_REGISTER', requestId }); }
      catch (error) {
        pending.delete(requestId);
        return { ok: false, reason: error?.message ?? 'send-failed' };
      }
      const reply = await replyPromise;
      if (reply.ok) {
        session.expiresAt = reply.expiresAt;
        if (keepalive && !session.closed) {
          clearTimeout(session.timer);
          session.timer = setTimeout(() => { void renew(); },
            Math.max(50, Math.floor((reply.leaseMs ?? leaseMs) / 2)));
          session.timer.unref?.();
        }
      }
      return reply;
    };
    sessions.add(session); // before the ack: a peer may send at once
    const first = await renew();
    if (!first.ok) { sessions.delete(session); socket.destroy();
      return Object.freeze({ ok: false, relayNodeId, reason: first.reason }); }
    socket.once('close', () => { session.closed = true;
      clearTimeout(session.timer); sessions.delete(session); });
    return Object.freeze({
      ok: true, relayNodeId,
      get expiresAt() { return session.expiresAt; },
      get closed() { return session.closed; },
      renew,
      async send(toNodeId, payload, { timeoutMs: sendTimeout = timeoutMs } = {}) {
        boundedInt(sendTimeout, 'timeoutMs', 100, 30_000);
        if (session.closed || socket.destroyed) {
          return Object.freeze({ ok: false, reason: 'relay-session-closed' });
        }
        if (!NODE_ID.test(toNodeId ?? '') || !payload ||
            typeof payload !== 'object' || Array.isArray(payload) ||
            typeof payload.type !== 'string' || DENIED_INNER.test(payload.type)) {
          return Object.freeze({ ok: false, reason: 'invalid-relayed-payload' });
        }
        let envelope;
        try {
          envelope = signPeerMessage(identity,
            { type: 'RELAYED', toNodeId, payload }, { now: now() });
        } catch (error) {
          return Object.freeze({ ok: false,
            reason: error?.message ?? 'envelope-too-large' });
        }
        const requestId = randomBytes(16).toString('hex');
        const replyPromise = awaitReply(requestId, socket, relayNodeId, sendTimeout);
        try {
          sendFrame(socket, { type: 'RELAY_SEND', requestId, toNodeId, envelope });
        } catch (error) {
          pending.delete(requestId);
          return Object.freeze({ ok: false,
            reason: error?.message ?? 'send-failed' });
        }
        return Object.freeze(await replyPromise);
      },
      close() {
        session.closed = true; clearTimeout(session.timer);
        sessions.delete(session); socket.destroy();
      },
    });
  }

  return Object.freeze({ handle, register,
    stats: () => Object.freeze({ ...stats,
      registrations: (pruneRegistry(), registry.size),
      sessions: sessions.size }) });
}
