// Multi-peer EPOCH_NACK registry with an aggregate retransmit
// budget (opt-in, fail-closed, unwired; docs/epoch-nack-registry.md).
// Composition gap after #233 and the queued epoch-session registry:
// EpochNackWire binds exactly one expected peer and bounds accepted
// nacks per peer (default 32 frames / 1024 cells / 60 s), but a node
// serving many peers has (a) no safe routing of inbound EPOCH_NACK
// frames to the right per-peer bridge and (b) no aggregate bound --
// per-peer caps multiply: 32 peers x 1024 retained 4096 B cells is
// ~128 MiB/min of retransmission driven by small nack frames. This
// registry is that missing control-plane layer:
//
// - Sessions are created only by explicit register(peerNodeId, ...)
//   from local code. An inbound frame from an unregistered peer is
//   rejected as unknown-peer and never creates a session, so peer
//   input cannot grow memory (bounded by maxPeers, default 32).
// - Routing is by the transport-authenticated fromNodeId alone; the
//   payload never selects a session. The per-peer EpochNackWire
//   still re-checks expectedPeerNodeId and exact frame shape, so
//   routing and bridge checks are independent layers.
// - Aggregate budget (default 256 accepted frames / 4096 accepted
//   cells / 60 s, ~16 MiB/min of 4096 B cells) is checked before
//   delegation and committed only when the per-peer wire accepts,
//   mirroring the per-peer budget: invalid, not-retained and
//   per-peer-rate-limited nacks consume no aggregate budget, and an
//   aggregate-limited nack consumes no per-peer budget and triggers
//   no retransmission. There is deliberately no null/off value for
//   the aggregate caps: bounding the sum is the point of this layer.
// - One peer can consume at most its own per-peer cap of the
//   aggregate (1024 of 4096 cells by default), so a flooding peer
//   cannot monopolize retransmission; the rest stays for others.
//
// Disabled is not a passthrough: register/sendNack throw and
// handleFrame rejects, mirroring the epoch wires. No default or
// wire change; nothing is wired into bootstrap-join here, and
// EPOCH_END routing stays with its bridge until a caller composes
// it per peer.
import { EpochNackWire, isValidNackSeqs } from './epoch-nack-wire.js';

const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['enabled', 'maxPeers', 'maxTotalNackFramesPerWindow',
  'maxTotalRetransmitCellsPerWindow', 'windowMs', 'now'];
const SESSION_KNOWN = ['transport', 'sender', 'onRetransmit',
  'maxNackFramesPerWindow', 'maxRetransmitCellsPerWindow',
  'windowMs', 'now'];

export class EpochNackRegistry {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch-nack registry option');
    }
    const { enabled = false, maxPeers = 32,
      maxTotalNackFramesPerWindow = 256,
      maxTotalRetransmitCellsPerWindow = 4096, windowMs = 60000,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('epoch-nack registry: enabled must be boolean');
    }
    if (!Number.isInteger(maxPeers) || maxPeers < 1 ||
        maxPeers > 1024) {
      throw new TypeError('epoch-nack registry: maxPeers must be 1..1024');
    }
    if (!Number.isInteger(maxTotalNackFramesPerWindow) ||
        maxTotalNackFramesPerWindow < 1 ||
        maxTotalNackFramesPerWindow > 100000 ||
        !Number.isInteger(maxTotalRetransmitCellsPerWindow) ||
        maxTotalRetransmitCellsPerWindow < 1 ||
        maxTotalRetransmitCellsPerWindow > 16777216) {
      throw new TypeError('epoch-nack registry: aggregate caps must ' +
        'be finite positive integers (no off value)');
    }
    if (!Number.isInteger(windowMs) || windowMs < 1 ||
        windowMs > 3600000 || typeof now !== 'function') {
      throw new TypeError('epoch-nack registry: invalid windowMs/now');
    }
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.maxTotalNackFramesPerWindow = maxTotalNackFramesPerWindow;
    this.maxTotalRetransmitCellsPerWindow =
      maxTotalRetransmitCellsPerWindow;
    this.windowMs = windowMs;
    this.now = now;
    this.sessions = new Map(); // peerNodeId -> EpochNackWire
    this.budget = { windowStart: null, frames: 0, cells: 0 };
    this.stats = { routed: 0, unknownPeer: 0,
      registryRateLimited: 0, acceptedCells: 0 };
  }

  /** Register one peer session. Throws when disabled, on a
   * malformed/duplicate peer id, at the peer cap, or when the
   * underlying EpochNackWire construction fails closed (e.g. an
   * enabled wire on a transport without allowEpochEnd); a failed
   * registration leaves no session behind. */
  register(peerNodeId, session = {}) {
    if (!this.enabled) {
      throw new Error('epoch-nack registry: disabled, refusing to register');
    }
    if (!HASH.test(peerNodeId ?? '')) {
      throw new TypeError('peerNodeId must be a SHA-256 node ID');
    }
    if (this.sessions.has(peerNodeId)) {
      throw new Error('epoch-nack registry: peer already registered');
    }
    if (this.sessions.size >= this.maxPeers) {
      throw new Error('epoch-nack registry: maxPeers reached');
    }
    if (!session || typeof session !== 'object' ||
        Array.isArray(session) ||
        Reflect.ownKeys(session).some(k => !SESSION_KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch nack session option');
    }
    const wire = new EpochNackWire({ ...session,
      expectedPeerNodeId: peerNodeId, enabled: true });
    this.sessions.set(peerNodeId, wire);
    return wire;
  }

  /** Remove a session (peer disconnected/revoked). Returns whether
   * one existed; later frames from that peer are unknown-peer.
   * Aggregate budget already spent in the window is not refunded:
   * unregister/re-register cannot reset the aggregate bound. */
  unregister(peerNodeId) {
    return this.sessions.delete(peerNodeId);
  }

  has(peerNodeId) { return this.sessions.has(peerNodeId); }

  /** Send a nack on one peer's session. Unknown peer throws and
   * sends nothing; seq validation/splitting stay in the peer's
   * EpochNackWire. Outbound nacks are not aggregate-budgeted: the
   * amplification risk is inbound-driven retransmission. */
  sendNack(peerNodeId, socket, nack) {
    if (!this.enabled) {
      throw new Error('epoch-nack registry: disabled, refusing to nack');
    }
    const wire = this.sessions.get(peerNodeId);
    if (!wire) {
      throw new Error('epoch-nack registry: unknown peer, refusing to nack');
    }
    return wire.sendNack(socket, nack);
  }

  /** Route one inbound frame by authenticated fromNodeId. Never
   * throws on peer input and never creates a session. */
  handleFrame(payload, { fromNodeId = null } = {}) {
    const bad = reason => Object.freeze(
      { ok: false, reason, seqs: null, cells: null });
    if (!this.enabled) return bad('disabled');
    const wire = this.sessions.get(fromNodeId);
    if (!wire) {
      this.stats.unknownPeer++;
      return bad('unknown-peer');
    }
    // Shape pre-check only to size the aggregate reservation; the
    // per-peer wire re-validates everything on delegation. Frames
    // that are not well-formed EPOCH_NACK, and the empty-seqs no-op,
    // delegate directly and consume no aggregate budget (exactly as
    // they consume no per-peer budget).
    const wellFormed = payload && typeof payload === 'object' &&
      !Array.isArray(payload) && payload.type === 'EPOCH_NACK' &&
      Reflect.ownKeys(payload).length === 2 &&
      isValidNackSeqs(payload.seqs) && payload.seqs.length > 0;
    if (!wellFormed) {
      this.stats.routed++;
      return wire.handleFrame(payload, { fromNodeId });
    }
    const at = this.now();
    if (!Number.isFinite(at)) return bad('invalid-clock');
    if (this.budget.windowStart === null ||
        at - this.budget.windowStart >= this.windowMs) {
      this.budget = { windowStart: at, frames: 0, cells: 0 };
    }
    if (this.budget.frames + 1 > this.maxTotalNackFramesPerWindow ||
        this.budget.cells + payload.seqs.length >
          this.maxTotalRetransmitCellsPerWindow) {
      this.stats.registryRateLimited++;
      return bad('registry-rate-limited');
    }
    this.stats.routed++;
    const result = wire.handleFrame(payload, { fromNodeId });
    if (result.ok) {
      this.budget.frames++;
      this.budget.cells += payload.seqs.length;
      this.stats.acceptedCells += result.cells.length;
    }
    return result;
  }

  snapshot() {
    const perPeer = {};
    for (const [peerNodeId, wire] of this.sessions) {
      perPeer[peerNodeId] = wire.snapshot();
    }
    return Object.freeze({ enabled: this.enabled,
      peers: this.sessions.size, maxPeers: this.maxPeers,
      budgetFrames: this.budget.frames,
      budgetCells: this.budget.cells, ...this.stats,
      perPeer: Object.freeze(perPeer) });
  }
}
