// Authenticated epoch-cell data plane over PeerTransport, opt-in and
// fail-closed behind the allowEpochCells transport flag (default off;
// docs/nack-epoch-end-tail-loss.md). Until now the shaped cells
// themselves never crossed the transport: EPOCH_END (#229) and
// EPOCH_NACK (#230) rode authenticated genesis sessions, but the
// initial cells and the retransmitted cells were handed to the
// reorder receiver in-process. This bridge carries each fixed
// 4096 B cell (src/traffic-shaping-experiment.js) as one signed
// EPOCH_CELL {cell: base64} frame, so the full loop -- cells,
// epoch-end announcement, nack, retransmitted cells -- runs over
// the real transport without changing the default/legacy wire:
// EPOCH_CELL is not a default type, and the transport refuses to
// send or dispatch it unless allowEpochCells is on, which requires
// a protocol genesis (handshake-authenticated, identity-bound
// session; legacy mode has no session binding, so any self-signed
// identity could inject cells).
//
// Trust boundary: the transport authenticates *who* sent the cell;
// this bridge additionally requires the sender to be the one
// expected peer for this receiver, so another admitted peer cannot
// drive the reorder receiver. Shape is exact ({type, cell} only,
// canonical base64 of exactly 4096 B, magic/version pinned);
// CRC, seq window, duplicate/conflict and stream parsing stay in
// the reorder receiver, which throws before mutating state, so a
// malformed cell never causes partial/duplicate emission. Cover
// cells are accepted and emit nothing. Inbound cells are bounded
// per peer by a window budget (default 8192 cells / 60 s,
// configurable) counted on every shape-valid attempt from the
// expected peer, so invalid-cell floods cannot bypass it; the
// transport rate limiters still apply underneath. Outbound,
// sendCells validates every cell before sending any, retains data
// cells in the optional retransmit sender first (so a nack can
// always answer for a cell that was sent), and only then writes;
// a mid-batch transport refusal leaves earlier cells sent, which
// is safe because delivery and retransmission are idempotent.
const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['transport', 'receiver', 'sender', 'expectedPeerNodeId',
  'onFrames', 'enabled', 'maxCellsPerWindow', 'windowMs', 'now'];
export const EPOCH_CELL_BYTES = 4096;

export function isValidCellBytes(cell) {
  return cell instanceof Uint8Array && cell.length === EPOCH_CELL_BYTES &&
    cell[0] === 0x5a && cell[1] === 0x43 && cell[2] === 1;
}

/** Encode one shaped cell as an exact EPOCH_CELL payload. Throws on
 * anything that is not a fixed-size shaped cell: no unshaped
 * fallback ever reaches the wire. */
export function encodeEpochCell(cell) {
  if (!isValidCellBytes(cell)) {
    throw new RangeError('epoch-cell wire: cell must be exactly ' +
      '4096 B with shaped-cell magic/version');
  }
  return { type: 'EPOCH_CELL',
    cell: Buffer.from(cell.buffer, cell.byteOffset,
      cell.byteLength).toString('base64') };
}

/** Decode an exact EPOCH_CELL payload to its 4096 B cell, or null
 * when malformed (extra keys, non-canonical base64, wrong size or
 * magic/version). CRC/seq checks remain the receiver's. */
export function decodeEpochCell(payload) {
  if (!payload || typeof payload !== 'object' ||
      Array.isArray(payload) || payload.type !== 'EPOCH_CELL' ||
      Reflect.ownKeys(payload).length !== 2 ||
      typeof payload.cell !== 'string' ||
      payload.cell.length !== 5464) return null;
  const bytes = Buffer.from(payload.cell, 'base64');
  if (bytes.length !== EPOCH_CELL_BYTES ||
      bytes.toString('base64') !== payload.cell ||
      !isValidCellBytes(bytes)) return null;
  return Uint8Array.from(bytes);
}

export class EpochCellWire {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch-cell wire option');
    }
    const { transport, receiver = null, sender = null,
      expectedPeerNodeId, onFrames = null, enabled = false,
      maxCellsPerWindow = 8192, windowMs = 60000,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('epoch-cell wire: enabled must be boolean');
    }
    if (!transport || typeof transport.send !== 'function') {
      throw new TypeError('transport must expose send(socket, payload)');
    }
    // Fail closed at construction, mirroring EpochEndWire: an enabled
    // wire on a transport that did not opt in (allowEpochCells)
    // would silently never send or never dispatch.
    if (enabled && transport.allowEpochCells !== true) {
      throw new Error('epoch-cell wire: enabled requires PeerTransport ' +
        'allowEpochCells (genesis-authenticated sessions only)');
    }
    if (receiver !== null &&
        (typeof receiver !== 'object' ||
         typeof receiver.receive !== 'function')) {
      throw new TypeError('receiver must expose receive(cell) or be null');
    }
    if (sender !== null &&
        (typeof sender !== 'object' ||
         typeof sender.record !== 'function')) {
      throw new TypeError('sender must expose record(cell) or be null');
    }
    if (!HASH.test(expectedPeerNodeId ?? '')) {
      throw new TypeError('expectedPeerNodeId must be a SHA-256 node ID');
    }
    if (onFrames !== null && typeof onFrames !== 'function') {
      throw new TypeError('onFrames must be a function or null');
    }
    if (!Number.isInteger(maxCellsPerWindow) ||
        maxCellsPerWindow < 1 || maxCellsPerWindow > 1048576 ||
        !Number.isInteger(windowMs) || windowMs < 1 ||
        windowMs > 3600000 || typeof now !== 'function') {
      throw new TypeError('epoch-cell wire: invalid budget/window/now');
    }
    this.transport = transport; this.receiver = receiver;
    this.sender = sender; this.expectedPeerNodeId = expectedPeerNodeId;
    this.onFrames = onFrames; this.enabled = enabled;
    this.maxCellsPerWindow = maxCellsPerWindow;
    this.windowMs = windowMs; this.now = now;
    // Single expected peer per bridge, so one budget bucket is the
    // per-peer budget; wrong peers never reach it.
    this.budget = { windowStart: null, cells: 0 };
    this.stats = { sentCells: 0, accepted: 0, rejected: 0,
      rateLimited: 0, deliveredFrames: 0 };
  }

  /** Send shaped cells to the peer on `socket`, one EPOCH_CELL frame
   * each. Throws (sending nothing) when disabled or any cell is
   * malformed; data cells are retained in the retransmit sender
   * (when configured) before the first write, cover cells are sent
   * but never retained. The transport additionally refuses
   * pre-handshake/unauthenticated sessions and any send when
   * allowEpochCells is off. */
  sendCells(socket, cells) {
    if (!this.enabled) {
      throw new Error('epoch-cell wire: disabled, refusing to send');
    }
    if (!Array.isArray(cells) || cells.length === 0 ||
        cells.some(cell => !isValidCellBytes(cell))) {
      throw new RangeError('epoch-cell wire: cells must be a ' +
        'non-empty array of 4096 B shaped cells');
    }
    const payloads = cells.map(cell => encodeEpochCell(cell));
    if (this.sender) {
      for (const cell of cells) {
        if ((cell[3] & 1) === 0) this.sender.record(cell);
      }
    }
    const results = payloads.map(payload => {
      const result = this.transport.send(socket, payload);
      this.stats.sentCells++;
      return result;
    });
    return results.length === 1 ? results[0] : results;
  }

  /**
   * Handle one inbound frame. Never throws on peer input; rejected
   * frames leave receiver state unchanged and never call onFrames.
   * `fromNodeId` is the transport-authenticated (genesis-bound)
   * signer. On accept, returns the frames the reorder receiver
   * emitted (possibly none: buffered, duplicate or cover cell) and
   * invokes onFrames(frames, { fromNodeId, seq }) exactly once when
   * at least one frame completed.
   */
  handleFrame(payload, { fromNodeId = null } = {}) {
    const bad = reason => {
      this.stats.rejected++;
      if (reason === 'rate-limited') this.stats.rateLimited++;
      return Object.freeze({ ok: false, reason, seq: null, frames: null });
    };
    if (!this.enabled) return bad('disabled');
    const cell = decodeEpochCell(payload);
    if (cell === null) return bad('invalid-frame');
    if (fromNodeId !== this.expectedPeerNodeId) {
      return bad('unauthenticated-peer');
    }
    if (!this.receiver) return bad('no-receiver');
    const at = this.now();
    if (!Number.isFinite(at)) return bad('invalid-clock');
    if (this.budget.windowStart === null ||
        at - this.budget.windowStart >= this.windowMs) {
      this.budget = { windowStart: at, cells: 0 };
    }
    if (this.budget.cells + 1 > this.maxCellsPerWindow) {
      return bad('rate-limited');
    }
    this.budget.cells++;
    let frames;
    try { frames = this.receiver.receive(cell); }
    catch { return bad('invalid-cell'); }
    const seq = new DataView(cell.buffer, cell.byteOffset,
      cell.byteLength).getUint32(4);
    this.stats.accepted++;
    this.stats.deliveredFrames += frames.length;
    if (frames.length > 0 && this.onFrames) {
      this.onFrames(frames, { fromNodeId, seq });
    }
    return Object.freeze({ ok: true, reason: null, seq, frames });
  }

  snapshot() {
    return Object.freeze({ enabled: this.enabled, ...this.stats,
      budgetCells: this.budget.cells });
  }
}
