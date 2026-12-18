// Authenticated epoch-nack (missing-seqs) return wire over
// PeerTransport, opt-in and fail-closed behind the same allowEpochEnd
// flag as EPOCH_END (default off; docs/nack-epoch-end-tail-loss.md).
// This closes the loop #229 left open: EpochEndWire.onNack produced a
// nackThrough report on the receiver with no wire back to the sender.
// Now the receiver answers EPOCH_NACK {seqs: uint32[<=64]} on the
// same genesis-authenticated, identity-bound session, and the sender
// bridge retransmits only cells createRetransmitSender still retains.
//
// Trust boundary: the transport authenticates *who* nacked; this
// bridge additionally requires the nacker to be the one expected peer
// for this sender (the receiver of the cell stream), so another
// admitted peer cannot drive retransmission. Shape is exact and
// seqs strictly increasing (no duplicates, cap 64, mirroring the
// nackThrough/sender cap); anything else is rejected with sender and
// budget state unchanged. A seq never retained or already evicted
// fails the whole nack closed (handleNack is atomic: no partial
// retransmit) and consumes no budget. Anti-amplification: a small
// nack frame can request up to 64 retained 4096 B cells, so accepted
// nacks are bounded per peer by a frame+cell budget per window
// (defaults 32 frames / 1024 cells / 60 s); over-budget nacks are
// rejected before handleNack, state unchanged. A duplicate nack is
// idempotent at delivery (the reorder receiver drops duplicate
// cells); it still counts against the budget, and an empty seqs list
// is an accepted no-op. Note: seqs must be strictly increasing, so a
// nackThrough report crossing the uint32 wrap boundary (missing seqs
// like [4294967294, 4294967295, 0, 1]) is split by sendNack into
// strictly increasing runs, one EPOCH_NACK frame each; the wire
// format itself never carries a non-increasing list.
const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['transport', 'sender', 'expectedPeerNodeId',
  'onRetransmit', 'enabled', 'maxNackFramesPerWindow',
  'maxRetransmitCellsPerWindow', 'windowMs', 'now'];
export const MAX_EPOCH_NACK_SEQS = 64;

export function isValidNackSeqs(seqs) {
  return Array.isArray(seqs) && seqs.length <= MAX_EPOCH_NACK_SEQS &&
    seqs.every((seq, i) => Number.isInteger(seq) && seq >= 0 &&
      seq <= 0xffffffff && (i === 0 || seq > seqs[i - 1]));
}

/**
 * Split a receiver nack report into wire-valid strictly increasing
 * runs. A report is valid iff it is <=64 uint32 seqs in stream order:
 * every step moves forward modulo 2^32 by 1..2^31-1 (so a descent is
 * only the single uint32 wrap, never an arbitrary reorder like
 * [5, 3], whose forward step is ~2^32). Returns null when malformed;
 * [] splits to one empty run (the accepted no-op frame).
 */
export function splitNackSeqs(seqs) {
  if (!Array.isArray(seqs) || seqs.length > MAX_EPOCH_NACK_SEQS ||
      seqs.some(seq => !Number.isInteger(seq) || seq < 0 ||
        seq > 0xffffffff)) return null;
  if (seqs.length === 0) return [[]];
  const runs = [[seqs[0]]];
  for (let i = 1; i < seqs.length; i++) {
    const step = (seqs[i] - seqs[i - 1]) >>> 0;
    if (step === 0 || step > 0x7fffffff) return null;
    if (seqs[i] < seqs[i - 1]) runs.push([]);
    runs[runs.length - 1].push(seqs[i]);
  }
  return runs.length <= 2 ? runs : null;
}

export class EpochNackWire {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch-nack wire option');
    }
    const { transport, sender = null, expectedPeerNodeId,
      onRetransmit = null, enabled = false,
      maxNackFramesPerWindow = 32,
      maxRetransmitCellsPerWindow = 1024, windowMs = 60000,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('epoch-nack wire: enabled must be boolean');
    }
    if (!transport || typeof transport.send !== 'function') {
      throw new TypeError('transport must expose send(socket, payload)');
    }
    // Fail closed at construction, mirroring EpochEndWire: an enabled
    // wire on a transport that did not opt in (allowEpochEnd) would
    // silently never nack or never dispatch.
    if (enabled && transport.allowEpochEnd !== true) {
      throw new Error('epoch-nack wire: enabled requires PeerTransport ' +
        'allowEpochEnd (genesis-authenticated sessions only)');
    }
    if (sender !== null &&
        (typeof sender !== 'object' ||
         typeof sender.handleNack !== 'function')) {
      throw new TypeError('sender must expose handleNack(nack) or be null');
    }
    if (!HASH.test(expectedPeerNodeId ?? '')) {
      throw new TypeError('expectedPeerNodeId must be a SHA-256 node ID');
    }
    if (onRetransmit !== null && typeof onRetransmit !== 'function') {
      throw new TypeError('onRetransmit must be a function or null');
    }
    if (!Number.isInteger(maxNackFramesPerWindow) ||
        maxNackFramesPerWindow < 1 || maxNackFramesPerWindow > 10000 ||
        !Number.isInteger(maxRetransmitCellsPerWindow) ||
        maxRetransmitCellsPerWindow < 1 ||
        maxRetransmitCellsPerWindow > 65536 ||
        !Number.isInteger(windowMs) || windowMs < 1 ||
        windowMs > 3600000 || typeof now !== 'function') {
      throw new TypeError('epoch-nack wire: invalid budget/window/now');
    }
    this.transport = transport; this.sender = sender;
    this.expectedPeerNodeId = expectedPeerNodeId;
    this.onRetransmit = onRetransmit; this.enabled = enabled;
    this.maxNackFramesPerWindow = maxNackFramesPerWindow;
    this.maxRetransmitCellsPerWindow = maxRetransmitCellsPerWindow;
    this.windowMs = windowMs; this.now = now;
    // Single expected peer per bridge, so one budget bucket is the
    // per-peer budget; wrong peers never reach it.
    this.budget = { windowStart: null, frames: 0, cells: 0 };
    this.stats = { nacksSent: 0, accepted: 0, rejected: 0,
      rateLimited: 0, retransmittedCells: 0 };
  }

  /** Send one receiver nack (a nackThrough report or a seqs array) to
   * the sender on `socket`. Throws (sending nothing) when disabled or
   * seqs is malformed; the transport additionally refuses
   * pre-handshake/unauthenticated sessions and any send when
   * allowEpochEnd is off. */
  sendNack(socket, nack) {
    if (!this.enabled) {
      throw new Error('epoch-nack wire: disabled, refusing to nack');
    }
    const seqs = Array.isArray(nack) ? nack : nack?.missing;
    const runs = splitNackSeqs(seqs);
    if (!runs) {
      throw new RangeError('epoch-nack wire: malformed nack seqs');
    }
    // One frame per increasing run (two only across the uint32 wrap).
    // If a later run's send is refused, earlier runs already sent are
    // safe: retransmission is idempotent and re-announcement retries.
    const results = runs.map(run => {
      const result = this.transport.send(socket,
        { type: 'EPOCH_NACK', seqs: [...run] });
      this.stats.nacksSent++;
      return result;
    });
    return results.length === 1 ? results[0] : results;
  }

  /**
   * Handle one inbound frame on the sender side. Never throws on peer
   * input; rejected frames leave sender and budget state unchanged
   * and never call onRetransmit. `fromNodeId` is the
   * transport-authenticated (genesis-bound) signer. On accept,
   * returns the retained cells (exact copies from handleNack) and
   * invokes onRetransmit(cells, { fromNodeId, seqs }) exactly once.
   */
  handleFrame(payload, { fromNodeId = null } = {}) {
    const bad = reason => {
      this.stats.rejected++;
      if (reason === 'rate-limited') this.stats.rateLimited++;
      return Object.freeze({ ok: false, reason, seqs: null, cells: null });
    };
    if (!this.enabled) return bad('disabled');
    if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
        payload.type !== 'EPOCH_NACK' ||
        Reflect.ownKeys(payload).length !== 2 ||
        !isValidNackSeqs(payload.seqs)) {
      return bad('invalid-frame');
    }
    if (fromNodeId !== this.expectedPeerNodeId) {
      return bad('unauthenticated-peer');
    }
    const seqs = [...payload.seqs];
    if (seqs.length === 0) { // idempotent no-op, consumes no budget
      this.stats.accepted++;
      return Object.freeze({ ok: true, reason: null,
        seqs: Object.freeze(seqs), cells: Object.freeze([]) });
    }
    if (!this.sender) return bad('no-sender');
    const at = this.now();
    if (!Number.isFinite(at)) return bad('invalid-clock');
    if (this.budget.windowStart === null ||
        at - this.budget.windowStart >= this.windowMs) {
      this.budget = { windowStart: at, frames: 0, cells: 0 };
    }
    if (this.budget.frames + 1 > this.maxNackFramesPerWindow ||
        this.budget.cells + seqs.length >
          this.maxRetransmitCellsPerWindow) {
      return bad('rate-limited');
    }
    let cells;
    try { cells = this.sender.handleNack({ missing: seqs }); }
    catch { return bad('not-retained'); } // atomic: nothing resent
    this.budget.frames++;
    this.budget.cells += seqs.length;
    this.stats.accepted++;
    this.stats.retransmittedCells += cells.length;
    if (this.onRetransmit) {
      this.onRetransmit(cells, { fromNodeId, seqs: Object.freeze(seqs) });
    }
    return Object.freeze({ ok: true, reason: null,
      seqs: Object.freeze(seqs), cells });
  }

  snapshot() {
    return Object.freeze({ enabled: this.enabled, ...this.stats,
      budgetFrames: this.budget.frames, budgetCells: this.budget.cells });
  }
}
