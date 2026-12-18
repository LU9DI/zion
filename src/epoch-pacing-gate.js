
/**
 * EpochPacingGate — opt-in, unwired, default off.
 *
 * Sender-side pacing for the epoch plane. Merged/queued guards bound
 * WHETHER and HOW MUCH may be sent (egress batch admission, fair
 * share, receiver flow credit, congestion window) and in what ORDER
 * (priority lanes), but none spaces sends out in TIME: a full
 * congestion window / credit grant can still leave as one burst,
 * which is exactly what overflows shallow relay queues and turns
 * tail loss into correlated loss. The congestion-window slice even
 * lists pacing as an explicit non-claim.
 *
 * This slice owns only pacing arithmetic (a per-peer token bucket);
 * it sends nothing, parses no wire frames, stores no payloads, and
 * starts no timers — the caller asks trySend() before handing cells
 * to the normal send path and, on rejection, waits retryAfterMs.
 *
 * Semantics (enabled only; disabled is NOT a passthrough — trySend
 * rejects 'disabled' and register/unregister throw, mirroring the
 * epoch wires, so default behavior / wire are unchanged):
 * - Per-peer bucket refills at rateCellsPerSec, capped at burstCells.
 *   Integer milli-cell arithmetic only (no float drift): refill is
 *   exactly elapsedMs * rateCellsPerSec milli-cells (integer ms and
 *   integer rate, so nothing is rounded in the sender's favor).
 * - Buckets start EMPTY at registration and accrue from then, so
 *   unregister/re-register churn cannot refund a fresh burst — a
 *   rejoined peer waits exactly as long as one that stayed.
 * - trySend(peerId, cells, nowMs) is atomic: either the whole batch
 *   is debited or nothing is. cells > burstCells can never pass and
 *   rejects 'exceeds-burst' with retryAfterMs null (caller must
 *   split the batch); insufficient tokens reject 'pacing' with the
 *   exact ceil wait until enough tokens accrue. Unknown peers
 *   reject 'unknown-peer' — sending never creates state, so forged
 *   or unmatched sends cannot mint buckets.
 * - Bounded, fail-closed: at most maxPeers registered peers;
 *   registering beyond the cap throws and evicts nobody.
 * - Time must be monotonic non-decreasing across calls; a regressed
 *   clock throws and mutates nothing (no manufactured refill).
 * - snapshot() counts only — no peer IDs, no per-peer buckets.
 *
 * Caller contract: register only authenticated peers; ask trySend
 * for every batch actually sent, exactly once; on 'pacing', retry
 * no earlier than retryAfterMs (earlier retries just reject again).
 * This slice grants no permission to send by itself — admission,
 * credit, and window guards still apply upstream.
 *
 * Non-claims: not admission/flow/congestion control, not a sender
 * or wire format, not QoS on any real network; no WAN/NAT/public-
 * network claim. Local evidence only; the external 72h canary
 * remains a separate gate.
 */

const DEFAULT_RATE_CELLS_PER_SEC = 100;
const DEFAULT_BURST_CELLS = 20;
const DEFAULT_MAX_PEERS = 256;
const MAX_PEER_ID_LENGTH = 128;

function validatePeerId(peerId) {
  if (typeof peerId !== 'string' || peerId.length === 0 ||
      peerId.length > MAX_PEER_ID_LENGTH) {
    throw new TypeError('peerId must be a non-empty string <= 128 chars');
  }
}

function validatePositiveInt(name, value, max) {
  if (!Number.isSafeInteger(value) || value < 1 || value > max) {
    throw new RangeError(`${name} must be a safe integer in [1, ${max}]`);
  }
}

class EpochPacingGate {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    const {
      enabled = false,
      rateCellsPerSec = DEFAULT_RATE_CELLS_PER_SEC,
      burstCells = DEFAULT_BURST_CELLS,
      maxPeers = DEFAULT_MAX_PEERS,
    } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    // Caps keep milli-cell products safely inside Number.MAX_SAFE_INTEGER
    // for any plausible elapsed time between refills.
    validatePositiveInt('rateCellsPerSec', rateCellsPerSec, 1_000_000);
    validatePositiveInt('burstCells', burstCells, 1_000_000);
    validatePositiveInt('maxPeers', maxPeers, 65_536);
    this.enabled = enabled;
    this.rateCellsPerSec = rateCellsPerSec;
    this.burstCells = burstCells;
    this.maxPeers = maxPeers;
    this._peers = new Map(); // peerId -> { milliCells, lastRefillMs }
    this._lastNowMs = null;
    this._counters = {
      registered: 0, unregistered: 0, allowedBatches: 0, allowedCells: 0,
      rejectedDisabled: 0, rejectedUnknownPeer: 0,
      rejectedExceedsBurst: 0, rejectedPacing: 0,
    };
  }

  _assertEnabled(action) {
    if (!this.enabled) {
      throw new Error(`epoch pacing gate: disabled, refusing to ${action}`);
    }
  }

  _advanceClock(nowMs) {
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
      throw new RangeError('nowMs must be a non-negative safe integer');
    }
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('nowMs regressed; refusing (fail-closed)');
    }
    this._lastNowMs = nowMs;
  }

  register(peerId, nowMs) {
    this._assertEnabled('register');
    validatePeerId(peerId);
    this._advanceClock(nowMs);
    if (this._peers.has(peerId)) {
      throw new Error('peer already registered');
    }
    if (this._peers.size >= this.maxPeers) {
      throw new Error('peer table full; refusing (fail-closed, no eviction)');
    }
    // Starts empty: churn cannot refund a burst.
    this._peers.set(peerId, { milliCells: 0, lastRefillMs: nowMs });
    this._counters.registered += 1;
  }

  unregister(peerId) {
    this._assertEnabled('unregister');
    validatePeerId(peerId);
    if (!this._peers.delete(peerId)) {
      throw new Error('peer not registered');
    }
    this._counters.unregistered += 1;
  }

  _refill(peer, nowMs) {
    const elapsedMs = nowMs - peer.lastRefillMs;
    if (elapsedMs <= 0) return;
    const capMilli = this.burstCells * 1000;
    // elapsed * rate milli-cells, exact in integers. When already
    // full, just move the watermark (no banking beyond burst).
    if (peer.milliCells >= capMilli) {
      peer.lastRefillMs = nowMs;
      return;
    }
    const gainedMilli = elapsedMs * this.rateCellsPerSec;
    peer.milliCells = Math.min(capMilli, peer.milliCells + gainedMilli);
    peer.lastRefillMs = nowMs;
  }

  trySend(peerId, cells, nowMs) {
    validatePeerId(peerId);
    validatePositiveInt('cells', cells, Number.MAX_SAFE_INTEGER);
    if (!this.enabled) {
      this._counters.rejectedDisabled += 1;
      return { allowed: false, reason: 'disabled', retryAfterMs: null };
    }
    this._advanceClock(nowMs);
    const peer = this._peers.get(peerId);
    if (!peer) {
      this._counters.rejectedUnknownPeer += 1;
      return { allowed: false, reason: 'unknown-peer', retryAfterMs: null };
    }
    if (cells > this.burstCells) {
      this._counters.rejectedExceedsBurst += 1;
      return { allowed: false, reason: 'exceeds-burst', retryAfterMs: null };
    }
    this._refill(peer, nowMs);
    const costMilli = cells * 1000;
    if (peer.milliCells < costMilli) {
      const deficitMilli = costMilli - peer.milliCells;
      // rateCellsPerSec milli-cells accrue per ms; ceil the wait.
      const retryAfterMs = Math.ceil(deficitMilli / this.rateCellsPerSec);
      this._counters.rejectedPacing += 1;
      return { allowed: false, reason: 'pacing', retryAfterMs };
    }
    peer.milliCells -= costMilli;
    this._counters.allowedBatches += 1;
    this._counters.allowedCells += cells;
    return { allowed: true, reason: 'ok', retryAfterMs: 0 };
  }

  /** Whole cells currently sendable by peerId at nowMs (0 if unknown).
   *  Read-only apart from the monotonic-clock check; creates nothing. */
  availableCells(peerId, nowMs) {
    validatePeerId(peerId);
    if (!this.enabled) return 0;
    this._advanceClock(nowMs);
    const peer = this._peers.get(peerId);
    if (!peer) return 0;
    this._refill(peer, nowMs);
    return Math.floor(peer.milliCells / 1000);
  }

  snapshot() {
    return {
      enabled: this.enabled,
      peers: this._peers.size,
      rateCellsPerSec: this.rateCellsPerSec,
      burstCells: this.burstCells,
      maxPeers: this.maxPeers,
      ...this._counters,
    };
  }
}

export { EpochPacingGate };
