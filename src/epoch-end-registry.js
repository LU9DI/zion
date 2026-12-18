// Multi-peer EPOCH_END registry with an aggregate announcement
// budget (opt-in, fail-closed, unwired; docs/epoch-end-registry.md).
// Composition gap after #233 and the queued epoch registries:
// EpochEndWire binds exactly one expected peer, the queued
// epoch-session registry routes EPOCH_CELL and the queued
// epoch-nack registry routes EPOCH_NACK, but nothing routes inbound
// EPOCH_END to the right per-peer bridge -- the nack registry
// explicitly left EPOCH_END routing "until a caller composes it per
// peer". A node receiving shaped streams from many peers therefore
// had no safe multi-peer tail-loss recovery, and no aggregate
// bound: each accepted announcement drives a nackThrough scan plus
// an onNack that may answer EPOCH_NACK and trigger up to 64
// retransmitted cells, so per-peer caps alone multiply (32 peers x
// the queued per-peer 32 announcements/60 s = 1024 scans/min).
// This registry is that missing control-plane layer:
//
// - Sessions are created only by explicit register(peerNodeId, ...)
//   from local code. An inbound frame from an unregistered peer is
//   rejected as unknown-peer and never creates a session, so peer
//   input cannot grow memory (bounded by maxPeers, default 32).
// - Routing is by the transport-authenticated fromNodeId alone; the
//   payload never selects a session. The per-peer EpochEndWire
//   still re-checks expectedPeerNodeId and exact frame shape, so
//   routing and bridge checks are independent layers, and one
//   peer's announcement can never drive another peer's receiver.
// - Aggregate budget (default 256 accepted announcements / 60 s)
//   is checked before delegation and committed only when the
//   per-peer wire accepts: malformed and unknown-peer frames
//   consume no aggregate budget (another peer cannot burn it), and
//   an aggregate-limited announcement reaches no receiver and
//   calls no onNack -- recovery waits for the next window, never
//   partial. There is deliberately no null/off value for the
//   aggregate cap: bounding the sum is the point of this layer.
//   Fairness across peers comes from the queued per-peer budget
//   (night2, 32/60 s) once it lands; until then the aggregate
//   still bounds the total, it just does not apportion it.
// - unregister() does not refund the window: churn
//   (unregister/re-register) cannot reset the aggregate bound.
//
// Disabled is not a passthrough: register/announce throw and
// handleFrame rejects, mirroring the epoch wires. No default or
// wire change; nothing is wired into bootstrap-join here.
import { EpochEndWire, isValidEndSeq } from './epoch-end-wire.js';

const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['enabled', 'maxPeers',
  'maxTotalAnnouncementsPerWindow', 'windowMs', 'now'];
const SESSION_KNOWN = ['transport', 'receiver', 'onNack'];

export class EpochEndRegistry {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch-end registry option');
    }
    const { enabled = false, maxPeers = 32,
      maxTotalAnnouncementsPerWindow = 256, windowMs = 60000,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('epoch-end registry: enabled must be boolean');
    }
    if (!Number.isInteger(maxPeers) || maxPeers < 1 ||
        maxPeers > 1024) {
      throw new TypeError('epoch-end registry: maxPeers must be 1..1024');
    }
    if (!Number.isInteger(maxTotalAnnouncementsPerWindow) ||
        maxTotalAnnouncementsPerWindow < 1 ||
        maxTotalAnnouncementsPerWindow > 100000) {
      throw new TypeError('epoch-end registry: aggregate cap must ' +
        'be a finite positive integer (no off value)');
    }
    if (!Number.isInteger(windowMs) || windowMs < 1 ||
        windowMs > 3600000 || typeof now !== 'function') {
      throw new TypeError('epoch-end registry: invalid windowMs/now');
    }
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.maxTotalAnnouncementsPerWindow =
      maxTotalAnnouncementsPerWindow;
    this.windowMs = windowMs;
    this.now = now;
    this.sessions = new Map(); // peerNodeId -> EpochEndWire
    this.budget = { windowStart: null, announcements: 0 };
    this.stats = { routed: 0, unknownPeer: 0,
      registryRateLimited: 0 };
  }

  /** Register one peer session. Throws when disabled, on a
   * malformed/duplicate peer id, at the peer cap, or when the
   * underlying EpochEndWire construction fails closed (e.g. an
   * enabled wire on a transport without allowEpochEnd); a failed
   * registration leaves no session behind. */
  register(peerNodeId, session = {}) {
    if (!this.enabled) {
      throw new Error('epoch-end registry: disabled, refusing to register');
    }
    if (!HASH.test(peerNodeId ?? '')) {
      throw new TypeError('peerNodeId must be a SHA-256 node ID');
    }
    if (this.sessions.has(peerNodeId)) {
      throw new Error('epoch-end registry: peer already registered');
    }
    if (this.sessions.size >= this.maxPeers) {
      throw new Error('epoch-end registry: maxPeers reached');
    }
    if (!session || typeof session !== 'object' ||
        Array.isArray(session) ||
        Reflect.ownKeys(session).some(k => !SESSION_KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch end session option');
    }
    const wire = new EpochEndWire({ ...session,
      expectedPeerNodeId: peerNodeId, enabled: true });
    this.sessions.set(peerNodeId, wire);
    return wire;
  }

  /** Remove a session (peer disconnected/revoked). Returns whether
   * one existed; later frames from that peer are unknown-peer.
   * Aggregate budget already spent in the window is not refunded. */
  unregister(peerNodeId) {
    return this.sessions.delete(peerNodeId);
  }

  has(peerNodeId) { return this.sessions.has(peerNodeId); }

  /** Announce this sender's epoch end on one peer's session.
   * Unknown peer throws and sends nothing; endSeq validation stays
   * in the peer's EpochEndWire. Outbound announcements are not
   * aggregate-budgeted: the amplification risk is inbound-driven
   * nackThrough/onNack work. */
  announce(peerNodeId, socket, endSeq) {
    if (!this.enabled) {
      throw new Error('epoch-end registry: disabled, refusing to announce');
    }
    const wire = this.sessions.get(peerNodeId);
    if (!wire) {
      throw new Error('epoch-end registry: unknown peer, refusing to announce');
    }
    return wire.announce(socket, endSeq);
  }

  /** Route one inbound frame by authenticated fromNodeId. Never
   * throws on peer input and never creates a session. */
  handleFrame(payload, { fromNodeId = null } = {}) {
    const bad = reason => Object.freeze(
      { ok: false, reason, nack: null });
    if (!this.enabled) return bad('disabled');
    const wire = this.sessions.get(fromNodeId);
    if (!wire) {
      this.stats.unknownPeer++;
      return bad('unknown-peer');
    }
    // Shape pre-check only to decide aggregate accounting; the
    // per-peer wire re-validates everything on delegation. Frames
    // that are not well-formed EPOCH_END delegate directly and
    // consume no aggregate budget, so malformed input cannot burn
    // the window for honest peers.
    const wellFormed = payload && typeof payload === 'object' &&
      !Array.isArray(payload) && payload.type === 'EPOCH_END' &&
      Reflect.ownKeys(payload).length === 2 &&
      isValidEndSeq(payload.endSeq);
    if (!wellFormed) {
      this.stats.routed++;
      return wire.handleFrame(payload, { fromNodeId });
    }
    const at = this.now();
    if (!Number.isFinite(at)) return bad('invalid-clock');
    // A backwards clock never resets the window early.
    if (this.budget.windowStart === null ||
        at - this.budget.windowStart >= this.windowMs) {
      this.budget = { windowStart: at, announcements: 0 };
    }
    if (this.budget.announcements + 1 >
        this.maxTotalAnnouncementsPerWindow) {
      this.stats.registryRateLimited++;
      return bad('registry-rate-limited');
    }
    this.stats.routed++;
    const result = wire.handleFrame(payload, { fromNodeId });
    if (result.ok) this.budget.announcements++;
    return result;
  }

  snapshot() {
    const perPeer = {};
    for (const [peerNodeId, wire] of this.sessions) {
      perPeer[peerNodeId] = wire.snapshot();
    }
    return Object.freeze({ enabled: this.enabled,
      peers: this.sessions.size, maxPeers: this.maxPeers,
      budgetAnnouncements: this.budget.announcements,
      ...this.stats, perPeer: Object.freeze(perPeer) });
  }
}
