
/**
 * EpochAckFrameGuard — opt-in, unwired, default off.
 *
 * Semantic validation of inbound ACK frames for the epoch
 * plane, in the spirit of RFC 9000 section 19.3: an ACK frame
 * is peer-controlled input that drives loss detection,
 * congestion control and RTT estimation, so a malformed or
 * forged one must be rejected whole before any consumer sees
 * it. Queued neighbours own adjacent disciplines — the SACK
 * block builder (night30) builds outbound ranges, the ack
 * coalescer (night29) times outbound ACKs, ack-frequency
 * (night59) admits peer ACK parameters, the loss detector
 * (night43) consumes already-trusted acked seqs, ECN
 * validation (night46) checks ECN counters, frame admission
 * (night60) only knows ACK is legal at a level — but none
 * validates the inbound ACK frame itself: ranges that overlap
 * or ascend, a largest-acked beyond anything sent (future
 * ack), ranges covering seqs never sent or sent
 * non-ack-eliciting (ack-of-unsent), an ack-delay that is
 * absurd or mis-scaled, or a frame acking unbounded seqs to
 * force unbounded per-seq work.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the caller keeps its legacy path and
 * default behavior / wire format are unchanged):
 * - One instance per epoch/connection. No timers, no clock,
 *   no RNG. The caller notes every ack-eliciting seq it sends
 *   via noteSent({seq}); seqs must strictly increase
 *   (retransmits carry a fresh seq). Non-ack-eliciting sends
 *   are simply not noted, so an ACK covering one is
 *   ack-of-unsent. Tracked sends are bounded by
 *   maxTrackedSent (default 8192); at capacity noteSent is
 *   denied 'table-full' rather than evicting history, because
 *   eviction would make duplicate-vs-unsent undecidable.
 * - receiveAck({largestAcked, ackDelayMs, ranges}) where
 *   ranges is a non-empty array of {start, end} inclusive
 *   ranges. Peer-semantic violations are denied whole and
 *   unmutated (only the denial counter moves), in order:
 *   'too-many-ranges' (> maxAckRanges, default 32),
 *   'ranges-invalid' (first range end != largestAcked, any
 *   start > end, ranges not strictly descending with at
 *   least one unacked seq gap between consecutive ranges),
 *   'ack-too-large' (total acked seqs > maxAckedPerFrame,
 *   default 4096, computed without iterating the span),
 *   'ack-delay-too-large' (ackDelayMs > maxAckDelayMs,
 *   default 1000), 'future-ack' (largestAcked beyond the
 *   highest noted sent seq, or nothing sent yet),
 *   'ack-of-unsent' (any acked seq never noted as sent).
 * - An admitted frame reports newlyAcked (seqs leaving the
 *   outstanding set), duplicateAcked (already-acked seqs
 *   re-acked, counted, never an error) and stale (true when
 *   largestAcked is below the highest largestAcked admitted
 *   so far — reordered ACKs are legal, just flagged). Only
 *   newly acked seqs should reach loss/congestion consumers.
 * - Inputs are exact-keys validated; invalid shape or range
 *   (caller bug) throws unmutated. reset() zeroes all state
 *   (and throws when disabled). snapshot() exposes counts
 *   and boolean flags only — no seq values, no peer IDs.
 *
 * Caller contract: note every ack-eliciting send before it
 * can be acked, feed only decrypted/authenticated frames,
 * and act on a denial by dropping the whole ACK frame.
 * The guard authenticates nothing, parses no wire, decodes
 * no ack-delay exponent (caller supplies ackDelayMs), and
 * declares no loss.
 *
 * Non-claims: not SACK building, not ACK scheduling, not
 * loss detection or ECN validation, no WAN/NAT/public-
 * network claim (all evidence is local/synthetic until the
 * external 72h canary gate, which stays Lucas's call).
 */

const DEFAULTS = {
  maxAckRanges: 32,
  maxAckedPerFrame: 4096,
  maxAckDelayMs: 1000,
  maxTrackedSent: 8192,
};
const LIMITS = {
  maxAckRanges: [1, 256],
  maxAckedPerFrame: [1, 65536],
  maxAckDelayMs: [0, 60000],
  maxTrackedSent: [1, 262144],
};

function isPlainObject(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function exactKeys(obj, keys, what) {
  const got = Object.keys(obj).sort();
  const want = [...keys].sort();
  if (got.length !== want.length || got.some((k, i) => k !== want[i])) {
    throw new TypeError(`${what} must have exactly keys: ${want.join(', ')}`);
  }
}
function nonNegInt(v, what) {
  if (!Number.isSafeInteger(v) || v < 0) {
    throw new TypeError(`${what} must be a non-negative safe integer`);
  }
  return v;
}

class EpochAckFrameGuard {
  #enabled;
  #cfg;
  #sent; // Set of every noted ack-eliciting seq (bounded)
  #outstanding; // subset of #sent not yet acked
  #lastSentSeq; // null until first noteSent
  #maxLargestAcked; // null until first admitted ACK
  #counters;

  constructor(options = {}) {
    if (!isPlainObject(options)) throw new TypeError('options must be an object');
    for (const k of Object.keys(options)) {
      if (!['enabled', ...Object.keys(DEFAULTS)].includes(k)) {
        throw new TypeError(`unknown option: ${k}`);
      }
    }
    const enabled = options.enabled === undefined ? false : options.enabled;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be boolean');
    this.#enabled = enabled;
    this.#cfg = {};
    for (const [key, def] of Object.entries(DEFAULTS)) {
      const v = options[key] === undefined ? def : options[key];
      const [lo, hi] = LIMITS[key];
      if (!Number.isSafeInteger(v) || v < lo || v > hi) {
        throw new TypeError(`${key} must be an integer in [${lo}, ${hi}]`);
      }
      this.#cfg[key] = v;
    }
    this.#zero();
  }

  #zero() {
    this.#sent = new Set();
    this.#outstanding = new Set();
    this.#lastSentSeq = null;
    this.#maxLargestAcked = null;
    this.#counters = {
      sends: 0, sendDenials: 0,
      ackFramesAdmitted: 0, ackFramesDenied: 0,
      newlyAckedTotal: 0, duplicateAckedTotal: 0,
      staleAckFrames: 0,
    };
  }

  noteSent(input) {
    if (!isPlainObject(input)) throw new TypeError('noteSent input must be an object');
    exactKeys(input, ['seq'], 'noteSent input');
    const seq = nonNegInt(input.seq, 'seq');
    if (!this.#enabled) return { admitted: true, reason: 'disabled' };
    if (this.#lastSentSeq !== null && seq <= this.#lastSentSeq) {
      this.#counters.sendDenials += 1;
      return { admitted: false, reason: 'seq-not-increasing' };
    }
    if (this.#sent.size >= this.#cfg.maxTrackedSent) {
      this.#counters.sendDenials += 1;
      return { admitted: false, reason: 'table-full' };
    }
    this.#sent.add(seq);
    this.#outstanding.add(seq);
    this.#lastSentSeq = seq;
    this.#counters.sends += 1;
    return { admitted: true, reason: null };
  }

  receiveAck(input) {
    if (!isPlainObject(input)) throw new TypeError('receiveAck input must be an object');
    exactKeys(input, ['largestAcked', 'ackDelayMs', 'ranges'], 'receiveAck input');
    const largestAcked = nonNegInt(input.largestAcked, 'largestAcked');
    const ackDelayMs = nonNegInt(input.ackDelayMs, 'ackDelayMs');
    if (!Array.isArray(input.ranges) || input.ranges.length === 0) {
      throw new TypeError('ranges must be a non-empty array');
    }
    const ranges = input.ranges.map((r, i) => {
      if (!isPlainObject(r)) throw new TypeError(`ranges[${i}] must be an object`);
      exactKeys(r, ['start', 'end'], `ranges[${i}]`);
      return {
        start: nonNegInt(r.start, `ranges[${i}].start`),
        end: nonNegInt(r.end, `ranges[${i}].end`),
      };
    });
    if (!this.#enabled) {
      return { admitted: true, reason: 'disabled', newlyAcked: 0, duplicateAcked: 0, stale: false };
    }
    const deny = (reason) => {
      this.#counters.ackFramesDenied += 1;
      return { admitted: false, reason, newlyAcked: 0, duplicateAcked: 0, stale: false };
    };
    if (ranges.length > this.#cfg.maxAckRanges) return deny('too-many-ranges');
    if (ranges[0].end !== largestAcked) return deny('ranges-invalid');
    for (let i = 0; i < ranges.length; i += 1) {
      if (ranges[i].start > ranges[i].end) return deny('ranges-invalid');
      // Strictly descending with >=1 unacked gap: next range must
      // end at most one below this range's start, minus the gap.
      if (i > 0 && ranges[i].end >= ranges[i - 1].start - 1) {
        return deny('ranges-invalid');
      }
    }
    let total = 0;
    for (const r of ranges) {
      total += r.end - r.start + 1;
      if (total > this.#cfg.maxAckedPerFrame) return deny('ack-too-large');
    }
    if (ackDelayMs > this.#cfg.maxAckDelayMs) return deny('ack-delay-too-large');
    if (this.#lastSentSeq === null || largestAcked > this.#lastSentSeq) {
      return deny('future-ack');
    }
    // Total is capped above, so per-seq iteration is bounded.
    let newlyAcked = 0;
    let duplicateAcked = 0;
    for (const r of ranges) {
      for (let seq = r.start; seq <= r.end; seq += 1) {
        if (!this.#sent.has(seq)) return deny('ack-of-unsent');
        if (this.#outstanding.has(seq)) newlyAcked += 1;
        else duplicateAcked += 1;
      }
    }
    for (const r of ranges) {
      for (let seq = r.start; seq <= r.end; seq += 1) {
        this.#outstanding.delete(seq);
      }
    }
    const stale = this.#maxLargestAcked !== null
      && largestAcked < this.#maxLargestAcked;
    if (this.#maxLargestAcked === null || largestAcked > this.#maxLargestAcked) {
      this.#maxLargestAcked = largestAcked;
    }
    this.#counters.ackFramesAdmitted += 1;
    this.#counters.newlyAckedTotal += newlyAcked;
    this.#counters.duplicateAckedTotal += duplicateAcked;
    if (stale) this.#counters.staleAckFrames += 1;
    return { admitted: true, reason: null, newlyAcked, duplicateAcked, stale };
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() requires an enabled guard');
    this.#zero();
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      hasSent: this.#lastSentSeq !== null,
      trackedSent: this.#sent.size,
      outstanding: this.#outstanding.size,
      sends: this.#counters.sends,
      sendDenials: this.#counters.sendDenials,
      ackFramesAdmitted: this.#counters.ackFramesAdmitted,
      ackFramesDenied: this.#counters.ackFramesDenied,
      newlyAckedTotal: this.#counters.newlyAckedTotal,
      duplicateAckedTotal: this.#counters.duplicateAckedTotal,
      staleAckFrames: this.#counters.staleAckFrames,
    };
  }
}

export { EpochAckFrameGuard };
