// Multi-peer epoch-session registry (opt-in, fail-closed, unwired;
// docs/epoch-session-registry.md). Composition gap after #233 and
// the queued single-peer bootstrap wiring: every epoch bridge
// (EpochCellWire/EpochEndWire/EpochNackWire) binds exactly one
// expected peer, so a node that talks to more than one peer has no
// safe way to run shaped-cell sessions concurrently -- routing
// inbound frames to the wrong bridge would either reject honest
// cells or, worse, let one admitted peer drive another peer's
// reorder receiver. This registry is that missing layer for the
// data plane:
//
// - Sessions are created only by explicit register(peerNodeId, ...)
//   from local code. An inbound frame from an unregistered peer is
//   rejected as unknown-peer and never creates a session, so peer
//   input cannot grow memory (bounded by maxPeers, default 32).
// - Routing is by the transport-authenticated fromNodeId alone;
//   the payload never selects a session. The per-peer EpochCellWire
//   still re-checks expectedPeerNodeId, so routing and bridge
//   checks are independent layers.
// - Each session owns its receiver, retransmit sender and inbound
//   cell budget: one peer flooding or corrupting cells consumes
//   only its own budget and cannot mutate another peer's receiver.
// - An optional registry-wide inbound budget (default 32768 routed
//   frames / 60 s) bounds aggregate CPU across sessions; it is
//   counted before delegation, so a registry-limited frame does
//   not consume the peer's own budget. Pass null to disable it
//   only when the caller enforces an aggregate bound elsewhere.
//
// Disabled is not a passthrough: register/sendCells throw and
// handleFrame rejects, mirroring the epoch wires. No default or
// wire change; nothing is wired into bootstrap-join here (that
// queued slice is single-peer), and EPOCH_END/EPOCH_NACK routing
// stays with their bridges until a caller composes them per peer.
import { EpochCellWire } from './epoch-cell-wire.js';

const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['enabled', 'maxPeers', 'maxTotalCellsPerWindow',
  'windowMs', 'now'];
const SESSION_KNOWN = ['transport', 'receiver', 'sender', 'onFrames',
  'maxCellsPerWindow', 'windowMs', 'now'];

export class EpochSessionRegistry {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch-session registry option');
    }
    const { enabled = false, maxPeers = 32,
      maxTotalCellsPerWindow = 32768, windowMs = 60000,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('epoch-session registry: enabled must be boolean');
    }
    if (!Number.isInteger(maxPeers) || maxPeers < 1 ||
        maxPeers > 1024) {
      throw new TypeError('epoch-session registry: maxPeers must be 1..1024');
    }
    if (maxTotalCellsPerWindow !== null &&
        (!Number.isInteger(maxTotalCellsPerWindow) ||
         maxTotalCellsPerWindow < 1 ||
         maxTotalCellsPerWindow > 16777216)) {
      throw new TypeError('epoch-session registry: ' +
        'maxTotalCellsPerWindow must be null or 1..16777216');
    }
    if (!Number.isInteger(windowMs) || windowMs < 1 ||
        windowMs > 3600000 || typeof now !== 'function') {
      throw new TypeError('epoch-session registry: invalid windowMs/now');
    }
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.maxTotalCellsPerWindow = maxTotalCellsPerWindow;
    this.windowMs = windowMs;
    this.now = now;
    this.sessions = new Map(); // peerNodeId -> EpochCellWire
    this.budget = { windowStart: null, cells: 0 };
    this.stats = { routed: 0, unknownPeer: 0, registryRateLimited: 0 };
  }

  /** Register one peer session. Throws when disabled, on a
   * malformed/duplicate peer id, at the peer cap, or when the
   * underlying EpochCellWire construction fails closed (e.g. an
   * enabled wire on a transport without allowEpochCells); a failed
   * registration leaves no session behind. */
  register(peerNodeId, session = {}) {
    if (!this.enabled) {
      throw new Error('epoch-session registry: disabled, refusing to register');
    }
    if (!HASH.test(peerNodeId ?? '')) {
      throw new TypeError('peerNodeId must be a SHA-256 node ID');
    }
    if (this.sessions.has(peerNodeId)) {
      throw new Error('epoch-session registry: peer already registered');
    }
    if (this.sessions.size >= this.maxPeers) {
      throw new Error('epoch-session registry: maxPeers reached');
    }
    if (!session || typeof session !== 'object' ||
        Array.isArray(session) ||
        Reflect.ownKeys(session).some(k => !SESSION_KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch session option');
    }
    const wire = new EpochCellWire({ ...session,
      expectedPeerNodeId: peerNodeId, enabled: true });
    this.sessions.set(peerNodeId, wire);
    return wire;
  }

  /** Remove a session (peer disconnected/revoked). Returns whether
   * one existed; later frames from that peer are unknown-peer.
   * Re-registering afterwards starts from fresh receiver state and
   * is an explicit local decision, never peer-triggered. */
  unregister(peerNodeId) {
    return this.sessions.delete(peerNodeId);
  }

  has(peerNodeId) { return this.sessions.has(peerNodeId); }

  /** Send shaped cells on one peer's session. Unknown peer throws
   * and sends nothing; batch validation/retention stay in the
   * peer's EpochCellWire. */
  sendCells(peerNodeId, socket, cells) {
    if (!this.enabled) {
      throw new Error('epoch-session registry: disabled, refusing to send');
    }
    const wire = this.sessions.get(peerNodeId);
    if (!wire) {
      throw new Error('epoch-session registry: unknown peer, refusing to send');
    }
    return wire.sendCells(socket, cells);
  }

  /** Route one inbound frame by authenticated fromNodeId. Never
   * throws on peer input and never creates a session. */
  handleFrame(payload, { fromNodeId = null } = {}) {
    const bad = reason => Object.freeze(
      { ok: false, reason, seq: null, frames: null });
    if (!this.enabled) return bad('disabled');
    const wire = this.sessions.get(fromNodeId);
    if (!wire) {
      this.stats.unknownPeer++;
      return bad('unknown-peer');
    }
    if (this.maxTotalCellsPerWindow !== null) {
      const at = this.now();
      if (!Number.isFinite(at)) return bad('invalid-clock');
      if (this.budget.windowStart === null ||
          at - this.budget.windowStart >= this.windowMs) {
        this.budget = { windowStart: at, cells: 0 };
      }
      if (this.budget.cells + 1 > this.maxTotalCellsPerWindow) {
        this.stats.registryRateLimited++;
        return bad('registry-rate-limited');
      }
      this.budget.cells++;
    }
    this.stats.routed++;
    return wire.handleFrame(payload, { fromNodeId });
  }

  snapshot() {
    const perPeer = {};
    for (const [peerNodeId, wire] of this.sessions) {
      perPeer[peerNodeId] = wire.snapshot();
    }
    return Object.freeze({ enabled: this.enabled,
      peers: this.sessions.size, maxPeers: this.maxPeers,
      budgetCells: this.budget.cells, ...this.stats,
      perPeer: Object.freeze(perPeer) });
  }
}
