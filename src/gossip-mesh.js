import { GossipRelay } from './gossip-relay.js';
import { GossipForwardScheduler } from './gossip-forward-scheduler.js';
import { GossipIngressBudget } from './gossip-ingress-budget.js';

const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['transport', 'identity', 'relay', 'fanout', 'maxPeers', 'onTransition', 'forwardBudget', 'ingressBudget', 'authorizePeer', 'revokedNodeIds'];

/**
 * Opt-in origin-signed gossip over the authenticated PeerTransport
 * (transport option allowGossip). Trust boundary: the transport frame
 * authenticates the *forwarder*; the event itself is authenticated by the
 * origin signature inside GossipRelay, so a forwarder cannot forge or alter
 * transitions, only drop/delay them. Amplification is bounded three ways:
 * only first-seen accepted events forward (dedup), hopsRemaining decrements
 * per hop (<=16), and each forward goes to at most `fanout` peers, never
 * back to the sender or to the origin. Inbound frames additionally pay
 * an ingress budget (global/per-sender/per-claimed-origin) before any
 * signature verification, so forged-event floods cannot burn unbounded
 * verify CPU or starve other senders. Events are hints only: consumers
 * must independently verify peer liveness / chunk availability.
 * Optional authorizePeer(nodeId): synchronous voucher-admission gate
 * (exact true, fail-closed; docs/gossip-mesh-authorizer.md) covering
 * attach, inbound sender + event origin, and every delivery, so a
 * not-admitted/revoked peer gets no slots, transitions or forwards.
 * Optional revokedNodeIds/revokePeer tombstones (docs/gossip-mesh-tombstones.md)
 * win over authorizePeer and existing slots; default off.
 * Not wired into bootstrap-join by default; operator opts in explicitly.
 * A peer socket is known only after attach() or after that peer sends a
 * frame (e.g. a peer-seen announce on join); silent inbound peers receive
 * no forwards until then.
 */
export class GossipMesh {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown gossip mesh option');
    }
    const { transport, identity, relay = new GossipRelay(),
      fanout = 8, maxPeers = 64, onTransition = null,
      forwardBudget = {}, ingressBudget = {}, authorizePeer = null, revokedNodeIds = null } = options;
    if (!transport || typeof transport.send !== 'function') {
      throw new TypeError('transport must expose send(socket, payload)');
    }
    if (!identity?.privateKey || !HASH.test(identity.nodeId ?? '')) {
      throw new TypeError('A valid node identity is required');
    }
    if (!relay || typeof relay.accept !== 'function' ||
        typeof relay.create !== 'function') {
      throw new TypeError('relay must be a GossipRelay');
    }
    if (!Number.isSafeInteger(fanout) || fanout < 1 || fanout > 32) {
      throw new RangeError('Invalid fanout');
    }
    if (!Number.isSafeInteger(maxPeers) || maxPeers < 1 || maxPeers > 1024) {
      throw new RangeError('Invalid maxPeers');
    }
    if (onTransition !== null && typeof onTransition !== 'function') {
      throw new TypeError('onTransition must be a function');
    }
    if (authorizePeer !== null && typeof authorizePeer !== 'function') {
      throw new TypeError('authorizePeer must be a function');
    }
    if (revokedNodeIds !== null) {
      const ids = revokedNodeIds instanceof Set ? [...revokedNodeIds] : revokedNodeIds;
      if (!Array.isArray(ids) || ids.length > 4096 ||
          ids.some(id => typeof id !== 'string' || !HASH.test(id))) {
        throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 SHA-256 node IDs');
      }
      if (ids.includes(identity.nodeId)) throw new Error('Own node identity is revoked');
    }
    this.scheduler = new GossipForwardScheduler(forwardBudget);
    this.ingress = new GossipIngressBudget(ingressBudget);
    this.transport = transport; this.identity = identity; this.relay = relay;
    this.fanout = fanout; this.maxPeers = maxPeers;
    this.onTransition = onTransition; this.authorizePeer = authorizePeer;
    this.revokedNodeIds = revokedNodeIds instanceof Set ? revokedNodeIds
      : revokedNodeIds === null ? new Set() : new Set(revokedNodeIds);
    this.peers = new Map(); // nodeId -> socket
    this.cursor = 0; this.drainTimer = null;
    this.stats = { published: 0, accepted: 0, rejected: 0, forwarded: 0,
      sendFailures: 0, ingressLimited: 0 };
  }

  /** Register an established peer socket. Returns false at capacity. */
  attach(nodeId, socket) {
    if (!HASH.test(nodeId ?? '') || !socket || typeof socket !== 'object') {
      throw new TypeError('attach requires a nodeId and socket');
    }
    if (nodeId === this.identity.nodeId) return false;
    if (!this.#admitted(nodeId)) return false; // pre-slot, no Sybil fill
    this.#prune();
    if (!this.peers.has(nodeId) && this.peers.size >= this.maxPeers) return false;
    this.peers.set(nodeId, socket); // reconnect replaces stale socket
    return true;
  }

  /** Tombstone a peer now: slot dropped, future attach/inbound/delivery refused. */
  revokePeer(nodeId) {
    if (!HASH.test(nodeId ?? '')) throw new TypeError('Invalid nodeId');
    if (nodeId === this.identity.nodeId) throw new Error('Own node identity is revoked');
    this.revokedNodeIds.add(nodeId);
    return this.peers.delete(nodeId);
  }

  detach(nodeId, socket = null) {
    if (socket && this.peers.get(nodeId) !== socket) return false;
    return this.peers.delete(nodeId);
  }

  /** Create a locally-originated event and send it to up to fanout peers. */
  publish(args = {}) {
    const event = this.relay.create({ ...args, identity: this.identity });
    const sent = this.#broadcast(event, null);
    this.stats.published++;
    return Object.freeze({ event, sent });
  }

  /**
   * Handle one inbound frame. Never throws on peer input; forwards only
   * accepted first-seen events. `fromNodeId` is the transport-authenticated
   * sender. Returns a frozen result for tests/metrics.
   */
  handleFrame(payload, { fromNodeId = null } = {}) {
    const bad = reason => {
      this.stats.rejected++;
      return Object.freeze({ ok: false, reason, forwarded: 0 });
    };
    if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
        payload.type !== 'GOSSIP_EVENT' ||
        Reflect.ownKeys(payload).length !== 2 ||
        !Object.hasOwn(payload, 'event')) return bad('invalid-frame');
    // Charged before relay.accept() so signature verification is inside
    // the budget; a denied frame is not marked seen and may be retried.
    const claimedOrigin = payload.event && typeof payload.event === 'object'
      ? payload.event.originId : null;
    // Admission before ingress budget/verify: a not-admitted sender or
    // origin is dropped unmarked (retryable if later admitted), and
    // cannot burn budget or trigger transitions/forwards.
    if (!this.#admitted(fromNodeId) ||
        (HASH.test(claimedOrigin ?? '') && !this.#admitted(claimedOrigin))) {
      return bad('not-admitted');
    }
    if (!this.ingress.tryAcquire(
      { senderId: fromNodeId, originId: claimedOrigin })) {
      this.stats.ingressLimited++;
      return bad('ingress-limited');
    }
    const result = this.relay.accept(payload.event);
    if (!result.accepted) return bad(result.reason);
    this.stats.accepted++;
    if (result.transition && this.onTransition) {
      try { this.onTransition(result.transition); } catch { /* consumer fault must not break forwarding */ }
    }
    let forwarded = 0;
    if (result.forward) {
      const destinations = this.#selectPeers(
        new Set([fromNodeId, payload.event.originId]));
      const bytes = Buffer.byteLength(JSON.stringify(
        { type: 'GOSSIP_EVENT', event: result.forward }));
      forwarded = this.scheduler.enqueue({ event: result.forward,
        senderId: fromNodeId, destinations, bytes,
        deliver: (nodeId, event) => this.#deliver(nodeId, event) });
      this.stats.forwarded += forwarded;
      this.#armDrainTimer();
    }
    return Object.freeze({ ok: true, reason: 'accepted',
      transition: result.transition, forwarded,
      queuedCopies: this.scheduler.snapshot().pendingCopies });
  }

  snapshot() {
    this.#prune();
    return Object.freeze({ peers: this.peers.size,
      transitions: this.relay.transitionSnapshot(),
      stats: Object.freeze({ ...this.stats }),
      ingressBudget: this.ingress.snapshot(),
      forwardScheduler: this.scheduler.snapshot() });
  }

  /** Drain queued forwards whose budget has refilled. Returns copies sent. */
  drainForwards() {
    const sent = this.scheduler.drain();
    this.stats.forwarded += sent;
    this.#armDrainTimer();
    return sent;
  }

  #broadcast(event, exclude) { // local publish: fanout-bounded, not queued
    let sent = 0;
    for (const nodeId of this.#selectPeers(exclude)) {
      if (this.#deliver(nodeId, event)) sent++;
    }
    return sent;
  }

  // Round-robin destination choice so insertion order cannot starve peers.
  #selectPeers(exclude) {
    this.#prune();
    const ids = [...this.peers.keys()].filter(id => !exclude?.has(id));
    if (ids.length === 0) return [];
    const start = this.cursor++ % ids.length;
    return [...ids.slice(start), ...ids.slice(0, start)].slice(0, this.fanout);
  }

  #deliver(nodeId, event) {
    if (!this.#admitted(nodeId)) { this.peers.delete(nodeId); return false; }
    const socket = this.peers.get(nodeId);
    if (!socket || socket.destroyed || socket.writable === false) {
      this.peers.delete(nodeId); return false;
    }
    try {
      this.transport.send(socket, { type: 'GOSSIP_EVENT', event });
      return true;
    } catch { this.stats.sendFailures++; this.peers.delete(nodeId); return false; }
  }

  #armDrainTimer() {
    if (this.scheduler.pendingJobs === 0) {
      if (this.drainTimer) { clearInterval(this.drainTimer); this.drainTimer = null; }
      return;
    }
    if (this.drainTimer) return;
    this.drainTimer = setInterval(() => this.drainForwards(), 250);
    this.drainTimer.unref?.();
  }

  #admitted(nodeId) {
    if (this.revokedNodeIds.has(nodeId)) return false; // tombstone wins
    if (!this.authorizePeer) return true;
    if (!HASH.test(nodeId ?? '')) return false;
    try { return this.authorizePeer(nodeId) === true; } catch { return false; }
  }

  #prune() {
    for (const [nodeId, socket] of this.peers) {
      if (socket.destroyed || socket.writable === false ||
          !this.#admitted(nodeId)) this.peers.delete(nodeId);
    }
  }
}
