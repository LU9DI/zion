
/**
 * EpochLossDetector — opt-in, unwired, default off, no timers.
 *
 * Loss declaration for the epoch plane, RFC 9002 style. The queued
 * slices estimate *when* to give up waiting (EpochRtoEstimator,
 * night23), ask for missing cells (NACK coalescer/registry,
 * nights 7/19), react to loss once declared (AIMD congestion
 * window, night24; retransmit ledger, night28) and measure the
 * resulting delivery rate (night32) — but nothing owns the decision
 * itself: given what was sent and what has been acked, which
 * in-flight cells are declared lost, and by which rule? Without a
 * single owner, every caller improvises its own threshold, so the
 * congestion window, the ledger and the metrics can disagree about
 * the same cell, and reordering on a relay path is indistinguishable
 * from loss.
 *
 * Semantics (one instance per session; the caller owns peer
 * identity, retransmission and any timer):
 * - Disabled (default) holds no state: recordSent/onAck/detect
 *   return status 'disabled' and declare nothing, so default
 *   behavior and wire are unchanged. reset() throws while disabled.
 * - recordSent(seq, nowMs): seq must be a safe integer >= 0 and
 *   strictly greater than every previously recorded seq (the epoch
 *   sequence allocator, night22, already guarantees monotonicity;
 *   a regression or duplicate here is a caller bug and throws,
 *   mutating nothing). Retransmissions must carry a fresh seq, as
 *   in QUIC. The in-flight table is bounded (maxInFlight, default
 *   4096): at capacity recordSent returns status 'table-full'
 *   instead of evicting a tracked cell, because eviction would
 *   silently forgive a possible loss. The caller must slow down,
 *   exactly as a congestion/flow-control bound requires.
 * - onAck(ackedSeqs, nowMs): ackedSeqs is an array of at most
 *   maxInFlight safe integers >= 0, duplicate-free. An ack for a
 *   seq never sent (> highest recorded) is protocol-invalid and
 *   throws, mutating nothing (the whole batch is validated first).
 *   Acking an in-flight cell removes it and counts it acked.
 *   Acking an already-acked or unknown-but-plausible seq counts as
 *   a duplicate ack and changes nothing else (duplicate ACKs are
 *   normal on a relay path; the ACK coalescer, night29, is the
 *   sender-side counterpart). Acking a cell previously declared
 *   lost counts as a spurious loss — the cell was reordered, not
 *   lost — so operators can see threshold mis-tuning. Recently
 *   lost seqs are remembered in a bounded history (maxInFlight
 *   entries, oldest forgotten first); forgetting only degrades
 *   that metric, never a declaration.
 * - detect(nowMs, smoothedRttMs, latestRttMs): declares lost every
 *   in-flight cell that is older than the largest acked seq and
 *   meets either rule, checked packet-threshold first:
 *     packet threshold: largestAcked - seq >= packetThreshold
 *       (default 3, RFC 9002 recommendation);
 *     time threshold: nowMs - sentAt >=
 *       max(smoothedRttMs, latestRttMs) * timeThresholdNum /
 *       timeThresholdDen (default 9/8, RFC 9002 recommendation).
 *   Cells at or after largestAcked are never declared lost here:
 *   with no ack beyond them there is no evidence of loss, only of
 *   silence, which is the RTO/PTO path's job (night23), not this
 *   detector's. Declared cells leave the in-flight table, so each
 *   cell is declared at most once. Returns the lost seqs sorted
 *   ascending, split by rule, for the caller to retransmit / feed
 *   the congestion window and ledger. RTT inputs must be finite,
 *   > 0 and <= 60000 ms; invalid input throws, mutating nothing.
 * - nextLossDeadlineMs(smoothedRttMs, latestRttMs): the earliest
 *   time at which detect() could declare a time-threshold loss
 *   among cells older than largestAcked, or null when no such cell
 *   exists — so the caller can arm its own timer instead of
 *   polling. This module never sets a timer.
 * - Clock regression (nowMs below any previously seen nowMs)
 *   throws, mutating nothing. snapshot() is counts only: no seqs,
 *   no timestamps, no peer identifiers (the instance holds none).
 *
 * Non-claims: declares loss, retransmits nothing, parses no wire,
 * authenticates nobody, and makes no WAN/NAT/public-network claim.
 * Thresholds are the RFC 9002 defaults, not measurements from any
 * real path; the external 72h canary remains Lucas's gate, and
 * tuning against it is future work. Relay-first and the opt-in,
 * fail-closed public profile are untouched: unwired and off by
 * default, this changes no default behavior.
 */

const DEFAULT_PACKET_THRESHOLD = 3;
const DEFAULT_TIME_THRESHOLD_NUM = 9;
const DEFAULT_TIME_THRESHOLD_DEN = 8;
const DEFAULT_MAX_IN_FLIGHT = 4096;
const MAX_RTT_MS = 60000;

function isSeq(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function isTimeMs(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

function isRttMs(value) {
  return (
    typeof value === 'number' &&
    Number.isFinite(value) &&
    value > 0 &&
    value <= MAX_RTT_MS
  );
}

class EpochLossDetector {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    const allowed = new Set([
      'enabled',
      'packetThreshold',
      'timeThresholdNum',
      'timeThresholdDen',
      'maxInFlight',
    ]);
    for (const key of Object.keys(options)) {
      if (!allowed.has(key)) throw new TypeError(`unknown option: ${key}`);
    }
    const {
      enabled = false,
      packetThreshold = DEFAULT_PACKET_THRESHOLD,
      timeThresholdNum = DEFAULT_TIME_THRESHOLD_NUM,
      timeThresholdDen = DEFAULT_TIME_THRESHOLD_DEN,
      maxInFlight = DEFAULT_MAX_IN_FLIGHT,
    } = options;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (!Number.isSafeInteger(packetThreshold) || packetThreshold < 1 || packetThreshold > 64) {
      throw new RangeError('packetThreshold must be an integer in 1..64');
    }
    if (!Number.isSafeInteger(timeThresholdNum) || timeThresholdNum < 1 || timeThresholdNum > 64) {
      throw new RangeError('timeThresholdNum must be an integer in 1..64');
    }
    if (!Number.isSafeInteger(timeThresholdDen) || timeThresholdDen < 1 || timeThresholdDen > 64) {
      throw new RangeError('timeThresholdDen must be an integer in 1..64');
    }
    if (timeThresholdNum < timeThresholdDen) {
      throw new RangeError('time threshold ratio must be >= 1 (num >= den)');
    }
    if (!Number.isSafeInteger(maxInFlight) || maxInFlight < 1 || maxInFlight > 1048576) {
      throw new RangeError('maxInFlight must be an integer in 1..1048576');
    }
    this.enabled = enabled;
    this.packetThreshold = packetThreshold;
    this.timeThresholdNum = timeThresholdNum;
    this.timeThresholdDen = timeThresholdDen;
    this.maxInFlight = maxInFlight;
    this._inFlight = new Map(); // seq -> sentAtMs
    this._lostHistory = new Set(); // recently declared-lost seqs, FIFO-bounded
    this._highestSent = -1;
    this._largestAcked = -1;
    this._lastNowMs = null;
    this._counts = {
      sent: 0,
      acked: 0,
      lostPacketThreshold: 0,
      lostTimeThreshold: 0,
      spuriousLosses: 0,
      duplicateAcks: 0,
      tableFull: 0,
    };
  }

  _checkClock(nowMs) {
    if (!isTimeMs(nowMs)) throw new TypeError('nowMs must be a finite number >= 0');
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('clock regression');
    }
  }

  _advanceClock(nowMs) {
    this._lastNowMs = nowMs;
  }

  recordSent(seq, nowMs) {
    if (!this.enabled) return { status: 'disabled' };
    if (!isSeq(seq)) throw new TypeError('seq must be a safe integer >= 0');
    this._checkClock(nowMs);
    if (seq <= this._highestSent) {
      throw new RangeError('seq must strictly increase (retransmits need a fresh seq)');
    }
    if (this._inFlight.size >= this.maxInFlight) {
      this._advanceClock(nowMs);
      this._counts.tableFull += 1;
      return { status: 'table-full', inFlight: this._inFlight.size };
    }
    this._advanceClock(nowMs);
    this._inFlight.set(seq, nowMs);
    this._highestSent = seq;
    this._counts.sent += 1;
    return { status: 'recorded', inFlight: this._inFlight.size };
  }

  onAck(ackedSeqs, nowMs) {
    if (!this.enabled) return { status: 'disabled' };
    if (!Array.isArray(ackedSeqs) || ackedSeqs.length > this.maxInFlight) {
      throw new TypeError('ackedSeqs must be an array of at most maxInFlight seqs');
    }
    this._checkClock(nowMs);
    const seen = new Set();
    for (const seq of ackedSeqs) {
      if (!isSeq(seq)) throw new TypeError('acked seq must be a safe integer >= 0');
      if (seen.has(seq)) throw new TypeError('ackedSeqs must be duplicate-free');
      seen.add(seq);
      if (seq > this._highestSent) {
        throw new RangeError('ack for a seq never sent');
      }
    }
    this._advanceClock(nowMs);
    let acked = 0;
    let spurious = 0;
    let duplicates = 0;
    for (const seq of ackedSeqs) {
      if (seq > this._largestAcked) this._largestAcked = seq;
      if (this._inFlight.delete(seq)) {
        acked += 1;
      } else if (this._lostHistory.delete(seq)) {
        spurious += 1;
      } else {
        duplicates += 1;
      }
    }
    this._counts.acked += acked;
    this._counts.spuriousLosses += spurious;
    this._counts.duplicateAcks += duplicates;
    return {
      status: 'acked',
      acked,
      spuriousLosses: spurious,
      duplicateAcks: duplicates,
      inFlight: this._inFlight.size,
    };
  }

  _lossDelayMs(smoothedRttMs, latestRttMs) {
    if (!isRttMs(smoothedRttMs)) throw new TypeError('smoothedRttMs must be in (0, 60000]');
    if (!isRttMs(latestRttMs)) throw new TypeError('latestRttMs must be in (0, 60000]');
    return (Math.max(smoothedRttMs, latestRttMs) * this.timeThresholdNum) / this.timeThresholdDen;
  }

  detect(nowMs, smoothedRttMs, latestRttMs) {
    if (!this.enabled) return { status: 'disabled', lost: [], byPacketThreshold: [], byTimeThreshold: [] };
    this._checkClock(nowMs);
    const lossDelayMs = this._lossDelayMs(smoothedRttMs, latestRttMs);
    this._advanceClock(nowMs);
    const byPacketThreshold = [];
    const byTimeThreshold = [];
    if (this._largestAcked >= 0) {
      for (const [seq, sentAtMs] of this._inFlight) {
        if (seq >= this._largestAcked) continue;
        if (this._largestAcked - seq >= this.packetThreshold) {
          byPacketThreshold.push(seq);
        } else if (nowMs - sentAtMs >= lossDelayMs) {
          byTimeThreshold.push(seq);
        }
      }
    }
    const lost = [...byPacketThreshold, ...byTimeThreshold].sort((a, b) => a - b);
    for (const seq of lost) {
      this._inFlight.delete(seq);
      this._lostHistory.add(seq);
      while (this._lostHistory.size > this.maxInFlight) {
        this._lostHistory.delete(this._lostHistory.values().next().value);
      }
    }
    this._counts.lostPacketThreshold += byPacketThreshold.length;
    this._counts.lostTimeThreshold += byTimeThreshold.length;
    return {
      status: 'detected',
      lost,
      byPacketThreshold: byPacketThreshold.sort((a, b) => a - b),
      byTimeThreshold: byTimeThreshold.sort((a, b) => a - b),
      inFlight: this._inFlight.size,
    };
  }

  nextLossDeadlineMs(smoothedRttMs, latestRttMs) {
    if (!this.enabled) return null;
    const lossDelayMs = this._lossDelayMs(smoothedRttMs, latestRttMs);
    if (this._largestAcked < 0) return null;
    let earliest = null;
    for (const [seq, sentAtMs] of this._inFlight) {
      if (seq >= this._largestAcked) continue;
      const deadline = sentAtMs + lossDelayMs;
      if (earliest === null || deadline < earliest) earliest = deadline;
    }
    return earliest;
  }

  reset() {
    if (!this.enabled) throw new Error('reset() while disabled');
    this._inFlight.clear();
    this._lostHistory.clear();
    this._highestSent = -1;
    this._largestAcked = -1;
    this._lastNowMs = null;
    for (const key of Object.keys(this._counts)) this._counts[key] = 0;
  }

  snapshot() {
    return {
      enabled: this.enabled,
      inFlight: this._inFlight.size,
      sent: this._counts.sent,
      acked: this._counts.acked,
      lostPacketThreshold: this._counts.lostPacketThreshold,
      lostTimeThreshold: this._counts.lostTimeThreshold,
      spuriousLosses: this._counts.spuriousLosses,
      duplicateAcks: this._counts.duplicateAcks,
      tableFull: this._counts.tableFull,
    };
  }
}

export { EpochLossDetector };
