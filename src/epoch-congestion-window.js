
/**
 * EpochCongestionWindow — opt-in, unwired, default off.
 *
 * Per-peer AIMD congestion window (in whole epoch cells) for the
 * epoch plane. Queued/merged guards bound *permission* (egress
 * gate, fair-share, flow credit = receiver capacity, NACK budgets)
 * and night23 estimates *when* loss is declared (RTO), but nothing
 * adapts *how much may be in flight* to observed path capacity:
 * a fixed inflight cap either floods a slow relay path (loss,
 * retransmits spending the guards' budgets, queueing delay for
 * every peer sharing the relay) or starves a fast path. This slice
 * owns only the window arithmetic and inflight accounting; it
 * sends nothing and parses no wire frames.
 *
 * Semantics (enabled only; disabled = admits everything, records
 * nothing, so the caller keeps its legacy path and default
 * behavior / wire format are unchanged):
 * - tryAcquire(peerId, cells=1): admitted iff inflight + cells
 *   fits in floor(cwnd). Denial ('window-full' / 'table-full')
 *   mutates no peer state. A full peer table fails closed for
 *   unknown peers instead of evicting a tracked peer (eviction
 *   would silently reset a collapsed window back to initial).
 * - ack(peerId, cells=1): releases inflight and grows cwnd —
 *   slow start (+cells per ack, ~doubling per RTT) while
 *   cwnd < ssthresh, congestion avoidance (+cells/cwnd, ~+1 cell
 *   per RTT) at/above it; capped at maxWindowCells.
 * - loss(peerId, cells=1): releases inflight, multiplicative
 *   decrease: ssthresh = cwnd = max(minWindowCells, cwnd/2).
 * - ecn(peerId): explicit congestion mark without loss: gentler
 *   decrease (x0.8) into ssthresh/cwnd, inflight untouched.
 * - timeout(peerId): ssthresh = max(min, cwnd/2), cwnd collapses
 *   to minWindowCells, inflight is cleared (all presumed lost);
 *   a later ack for those cells throws instead of double-counting.
 * - ack/loss/ecn/timeout on an unknown peer throw: feedback never
 *   creates a peer, so forged/unmatched feedback cannot mint or
 *   inflate state. Feedback exceeding inflight throws and mutates
 *   nothing. Invalid peerId/cells/options throw, mutating nothing.
 * - window(peerId) reads without creating a peer (unknown =
 *   initial window, zero inflight); snapshot() counts only, no
 *   peer IDs and no per-peer windows.
 *
 * Caller contract: only feed ack/loss/ecn/timeout from
 * authenticated epoch feedback for cells previously admitted by
 * tryAcquire, exactly once per cell (ack xor loss xor timeout).
 *
 * Non-claims: not a sender, not pacing, not receiver flow control
 * (that is the queued flow-credit gate), not authentication, no
 * WAN/NAT/public-network claim. Local evidence only; the external
 * 72h canary remains a separate gate.
 */

const DEFAULT_MAX_PEERS = 256;
const DEFAULT_INITIAL_WINDOW_CELLS = 10;
const DEFAULT_MIN_WINDOW_CELLS = 1;
const DEFAULT_MAX_WINDOW_CELLS = 1024;
const DEFAULT_INITIAL_SSTHRESH_CELLS = 64;
const MAX_PEER_ID_LENGTH = 128;
const LOSS_BETA = 0.5;
const ECN_BETA = 0.8;

function validatePeerId(peerId) {
  if (typeof peerId !== 'string' || peerId.length === 0 ||
      peerId.length > MAX_PEER_ID_LENGTH) {
    throw new TypeError('peerId must be a non-empty string <= 128 chars');
  }
}

function validateCells(cells, maxWindowCells) {
  if (!Number.isSafeInteger(cells) || cells < 1 || cells > maxWindowCells) {
    throw new RangeError('cells must be a safe integer in [1, maxWindowCells]');
  }
}

class EpochCongestionWindow {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    const {
      enabled = false,
      maxPeers = DEFAULT_MAX_PEERS,
      initialWindowCells = DEFAULT_INITIAL_WINDOW_CELLS,
      minWindowCells = DEFAULT_MIN_WINDOW_CELLS,
      maxWindowCells = DEFAULT_MAX_WINDOW_CELLS,
      initialSsthreshCells = DEFAULT_INITIAL_SSTHRESH_CELLS,
    } = options;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    const ints = { maxPeers, initialWindowCells, minWindowCells,
      maxWindowCells, initialSsthreshCells };
    for (const [name, value] of Object.entries(ints)) {
      if (!Number.isSafeInteger(value) || value < 1) {
        throw new RangeError(name + ' must be a safe integer >= 1');
      }
    }
    if (minWindowCells > maxWindowCells) {
      throw new RangeError('minWindowCells must be <= maxWindowCells');
    }
    if (initialWindowCells < minWindowCells || initialWindowCells > maxWindowCells) {
      throw new RangeError('initialWindowCells must be within [minWindowCells, maxWindowCells]');
    }
    if (initialSsthreshCells > maxWindowCells) {
      throw new RangeError('initialSsthreshCells must be <= maxWindowCells');
    }
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.initialWindowCells = initialWindowCells;
    this.minWindowCells = minWindowCells;
    this.maxWindowCells = maxWindowCells;
    this.initialSsthreshCells = initialSsthreshCells;
    this._peers = new Map(); // peerId -> {cwnd, ssthresh, inflight}
    this._admitted = 0;
    this._windowFull = 0;
    this._tableFull = 0;
    this._acks = 0;
    this._losses = 0;
    this._ecnMarks = 0;
    this._timeouts = 0;
  }

  _newPeer() {
    return { cwnd: this.initialWindowCells,
      ssthresh: this.initialSsthreshCells, inflight: 0 };
  }

  _view(peer, extra) {
    return Object.assign({
      windowCells: Math.floor(peer.cwnd),
      inflight: peer.inflight,
      slowStart: peer.cwnd < peer.ssthresh,
    }, extra);
  }

  tryAcquire(peerId, cells = 1) {
    validatePeerId(peerId);
    validateCells(cells, this.maxWindowCells);
    if (!this.enabled) {
      return { allowed: true, reason: 'disabled',
        windowCells: this.initialWindowCells, inflight: 0 };
    }
    let peer = this._peers.get(peerId);
    if (!peer) {
      if (this._peers.size >= this.maxPeers) {
        this._tableFull += 1;
        return { allowed: false, reason: 'table-full',
          windowCells: this.initialWindowCells, inflight: 0 };
      }
      peer = this._newPeer();
      this._peers.set(peerId, peer);
    }
    if (peer.inflight + cells > Math.floor(peer.cwnd)) {
      this._windowFull += 1;
      return this._view(peer, { allowed: false, reason: 'window-full' });
    }
    peer.inflight += cells;
    this._admitted += cells;
    return this._view(peer, { allowed: true, reason: 'admitted' });
  }

  _disabledView() {
    return { reason: 'disabled', windowCells: this.initialWindowCells,
      inflight: 0,
      slowStart: this.initialWindowCells < this.initialSsthreshCells };
  }

  _tracked(peerId, cells) {
    validatePeerId(peerId);
    if (cells !== undefined) validateCells(cells, this.maxWindowCells);
    const peer = this._peers.get(peerId);
    if (!peer) throw new RangeError('unknown peer: feedback never creates a peer');
    if (cells !== undefined && cells > peer.inflight) {
      throw new RangeError('feedback cells exceed inflight');
    }
    return peer;
  }

  ack(peerId, cells = 1) {
    validatePeerId(peerId); validateCells(cells, this.maxWindowCells);
    if (!this.enabled) return this._disabledView();
    const peer = this._tracked(peerId, cells);
    peer.inflight -= cells;
    const growth = peer.cwnd < peer.ssthresh ? cells : cells / peer.cwnd;
    peer.cwnd = Math.min(this.maxWindowCells, peer.cwnd + growth);
    this._acks += cells;
    return this._view(peer, { reason: 'acked' });
  }

  loss(peerId, cells = 1) {
    validatePeerId(peerId); validateCells(cells, this.maxWindowCells);
    if (!this.enabled) return this._disabledView();
    const peer = this._tracked(peerId, cells);
    peer.inflight -= cells;
    peer.ssthresh = Math.max(this.minWindowCells, peer.cwnd * LOSS_BETA);
    peer.cwnd = peer.ssthresh;
    this._losses += cells;
    return this._view(peer, { reason: 'loss' });
  }

  ecn(peerId) {
    validatePeerId(peerId);
    if (!this.enabled) return this._disabledView();
    const peer = this._tracked(peerId);
    peer.ssthresh = Math.max(this.minWindowCells, peer.cwnd * ECN_BETA);
    peer.cwnd = peer.ssthresh;
    this._ecnMarks += 1;
    return this._view(peer, { reason: 'ecn' });
  }

  timeout(peerId) {
    validatePeerId(peerId);
    if (!this.enabled) return this._disabledView();
    const peer = this._tracked(peerId);
    peer.ssthresh = Math.max(this.minWindowCells, peer.cwnd * LOSS_BETA);
    peer.cwnd = this.minWindowCells;
    peer.inflight = 0;
    this._timeouts += 1;
    return this._view(peer, { reason: 'timeout' });
  }

  window(peerId) {
    validatePeerId(peerId);
    const peer = this._peers.get(peerId);
    if (!peer) {
      return { windowCells: this.initialWindowCells, inflight: 0,
        slowStart: this.initialWindowCells < this.initialSsthreshCells };
    }
    return this._view(peer);
  }

  forget(peerId) {
    validatePeerId(peerId);
    return this._peers.delete(peerId);
  }

  snapshot() {
    let totalInflight = 0;
    let slowStartPeers = 0;
    for (const peer of this._peers.values()) {
      totalInflight += peer.inflight;
      if (peer.cwnd < peer.ssthresh) slowStartPeers += 1;
    }
    return {
      enabled: this.enabled,
      peers: this._peers.size,
      slowStartPeers,
      totalInflight,
      admitted: this._admitted,
      windowFull: this._windowFull,
      tableFull: this._tableFull,
      acks: this._acks,
      losses: this._losses,
      ecnMarks: this._ecnMarks,
      timeouts: this._timeouts,
    };
  }
}

export { EpochCongestionWindow };
