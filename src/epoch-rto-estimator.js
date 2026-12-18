
/**
 * EpochRtoEstimator — opt-in, unwired, default off.
 *
 * Per-peer adaptive retransmission-timeout (RTO) estimation for the
 * epoch plane (Jacobson/Karels, as in RFC 6298). The merged stack
 * and queued local slices decide *whether* a retransmit may happen
 * (NACK registry/budget, egress gate with retransmit reserve, nack
 * coalescer, gap watchdog, flow credit); none of them estimates
 * *when* a missing acknowledgement should be treated as loss. A
 * fixed timeout is either too eager on a slow path (spurious
 * retransmits spend the very budgets those guards protect) or too
 * lazy on a fast path (tail loss stalls until EPOCH_END). This
 * slice owns only the timing estimate; it sends nothing.
 *
 * Semantics (enabled only; disabled = records nothing and reports
 * the configured initial RTO, so the caller keeps its legacy path
 * and default behavior / wire format are unchanged):
 * - observe(peerId, rttMs, { retransmitted }) folds one RTT sample
 *   into the peer's SRTT/RTTVAR (alpha 1/8, beta 1/4, K = 4) and
 *   returns the peer's current RTO, clamped to [minRtoMs, maxRtoMs].
 * - Karn's rule: a sample from a retransmitted cell is ambiguous
 *   (which transmission it acknowledges is unknowable), so it is
 *   ignored ('karn-ignored') and mutates no estimate. It also does
 *   not create a peer.
 * - onTimeout(peerId) applies exponential backoff: the effective
 *   RTO doubles per consecutive timeout, capped at maxRtoMs, until
 *   the next accepted (non-retransmitted) sample resets the backoff
 *   exponent to 0 and recomputes RTO from SRTT/RTTVAR. A timeout
 *   for an unknown peer starts from initialRtoMs.
 * - Full peer table fails closed for unknown peers ('table-full'),
 *   never by evicting a tracked peer (eviction would silently reset
 *   a peer's backoff and re-arm spurious retransmits).
 * - Invalid peerId/sample/options throw and mutate nothing.
 * - rto(peerId) reads the effective RTO without creating a peer
 *   (unknown peer = initialRtoMs); snapshot() exposes counts only,
 *   no peer IDs and no per-peer timings.
 *
 * Non-claims: not a retransmit sender, not congestion control, not
 * authentication, no WAN/NAT/public-network claim. Local evidence
 * only; the external 72h canary remains a separate gate.
 */

const DEFAULT_MAX_PEERS = 256;
const DEFAULT_INITIAL_RTO_MS = 1000;
const DEFAULT_MIN_RTO_MS = 100;
const DEFAULT_MAX_RTO_MS = 60000;
const DEFAULT_MAX_SAMPLE_MS = 60000;
const MAX_PEER_ID_LENGTH = 128;
const ALPHA = 1 / 8;
const BETA = 1 / 4;
const K = 4;

function validatePeerId(peerId) {
  if (typeof peerId !== 'string' || peerId.length === 0 ||
      peerId.length > MAX_PEER_ID_LENGTH) {
    throw new TypeError('peerId must be a non-empty string <= 128 chars');
  }
}

function validatePositiveFinite(name, value) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new RangeError(name + ' must be a finite number > 0');
  }
}

class EpochRtoEstimator {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    const {
      enabled = false,
      maxPeers = DEFAULT_MAX_PEERS,
      initialRtoMs = DEFAULT_INITIAL_RTO_MS,
      minRtoMs = DEFAULT_MIN_RTO_MS,
      maxRtoMs = DEFAULT_MAX_RTO_MS,
      maxSampleMs = DEFAULT_MAX_SAMPLE_MS,
    } = options;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (!Number.isSafeInteger(maxPeers) || maxPeers < 1) {
      throw new RangeError('maxPeers must be a safe integer >= 1');
    }
    validatePositiveFinite('initialRtoMs', initialRtoMs);
    validatePositiveFinite('minRtoMs', minRtoMs);
    validatePositiveFinite('maxRtoMs', maxRtoMs);
    validatePositiveFinite('maxSampleMs', maxSampleMs);
    if (minRtoMs > maxRtoMs) throw new RangeError('minRtoMs must be <= maxRtoMs');
    if (initialRtoMs < minRtoMs || initialRtoMs > maxRtoMs) {
      throw new RangeError('initialRtoMs must be within [minRtoMs, maxRtoMs]');
    }
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.initialRtoMs = initialRtoMs;
    this.minRtoMs = minRtoMs;
    this.maxRtoMs = maxRtoMs;
    this.maxSampleMs = maxSampleMs;
    this._peers = new Map(); // peerId -> {srtt, rttvar, backoffExp, samples}
    this._accepted = 0;
    this._karnIgnored = 0;
    this._timeouts = 0;
    this._tableFull = 0;
  }

  _clamp(ms) {
    return Math.min(this.maxRtoMs, Math.max(this.minRtoMs, ms));
  }

  _baseRto(peer) {
    if (!peer || peer.srtt === null) return this.initialRtoMs;
    return this._clamp(peer.srtt + K * peer.rttvar);
  }

  _effectiveRto(peer) {
    if (!peer) return this.initialRtoMs;
    return this._clamp(this._baseRto(peer) * 2 ** peer.backoffExp);
  }

  // Returns the peer record, creating it if allowed; null if the
  // table is full and the peer is unknown (fail closed, no eviction).
  _admit(peerId) {
    let peer = this._peers.get(peerId);
    if (peer) return peer;
    if (this._peers.size >= this.maxPeers) return null;
    peer = { srtt: null, rttvar: null, backoffExp: 0, samples: 0 };
    this._peers.set(peerId, peer);
    return peer;
  }

  observe(peerId, rttMs, opts = {}) {
    validatePeerId(peerId);
    validatePositiveFinite('rttMs', rttMs);
    if (rttMs > this.maxSampleMs) {
      throw new RangeError('rttMs must be <= maxSampleMs');
    }
    if (opts === null || typeof opts !== 'object' || Array.isArray(opts)) {
      throw new TypeError('opts must be an object');
    }
    const retransmitted = opts.retransmitted === undefined ? false : opts.retransmitted;
    if (typeof retransmitted !== 'boolean') {
      throw new TypeError('retransmitted must be a boolean');
    }
    if (!this.enabled) {
      return { accepted: false, rtoMs: this.initialRtoMs, reason: 'disabled' };
    }
    if (retransmitted) {
      this._karnIgnored += 1;
      return {
        accepted: false,
        rtoMs: this._effectiveRto(this._peers.get(peerId)),
        reason: 'karn-ignored',
      };
    }
    const peer = this._admit(peerId);
    if (!peer) {
      this._tableFull += 1;
      return { accepted: false, rtoMs: this.initialRtoMs, reason: 'table-full' };
    }
    if (peer.srtt === null) {
      peer.srtt = rttMs;
      peer.rttvar = rttMs / 2;
    } else {
      const err = Math.abs(peer.srtt - rttMs);
      peer.rttvar = (1 - BETA) * peer.rttvar + BETA * err;
      peer.srtt = (1 - ALPHA) * peer.srtt + ALPHA * rttMs;
    }
    peer.samples += 1;
    peer.backoffExp = 0;
    this._accepted += 1;
    return { accepted: true, rtoMs: this._effectiveRto(peer), reason: 'accepted' };
  }

  onTimeout(peerId) {
    validatePeerId(peerId);
    if (!this.enabled) {
      return { backedOff: false, rtoMs: this.initialRtoMs, reason: 'disabled' };
    }
    const peer = this._admit(peerId);
    if (!peer) {
      this._tableFull += 1;
      return { backedOff: false, rtoMs: this.initialRtoMs, reason: 'table-full' };
    }
    peer.backoffExp += 1;
    this._timeouts += 1;
    return { backedOff: true, rtoMs: this._effectiveRto(peer), reason: 'backed-off' };
  }

  rto(peerId) {
    validatePeerId(peerId);
    return this._effectiveRto(this._peers.get(peerId));
  }

  forget(peerId) {
    validatePeerId(peerId);
    return this._peers.delete(peerId);
  }

  snapshot() {
    let backedOffPeers = 0;
    for (const peer of this._peers.values()) {
      if (peer.backoffExp > 0) backedOffPeers += 1;
    }
    return {
      enabled: this.enabled,
      peers: this._peers.size,
      backedOffPeers,
      accepted: this._accepted,
      karnIgnored: this._karnIgnored,
      timeouts: this._timeouts,
      tableFull: this._tableFull,
    };
  }
}

export { EpochRtoEstimator };
