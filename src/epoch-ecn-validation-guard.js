
/**
 * EpochEcnValidationGuard — opt-in, unwired, default off, no timers.
 *
 * ECN feedback validation for the epoch plane, RFC 9002 §7.1 /
 * RFC 8311 style. The queued congestion window (night24) already
 * reacts to an ECN-CE signal and the delivery-rate estimator
 * (night32) measures acked bytes — but nothing validates the ECN
 * feedback itself before a caller feeds it to that window. The
 * cumulative ECT(0)/ECT(1)/CE counters a peer reports in ACKs are
 * peer-controlled input, and trusting them unchecked fails both
 * ways: (a) a forged or buggy CE jump forces spurious congestion
 * collapse (or, inverted, a counter that never moves hides real
 * marking), and (b) a path that bleaches ECT to Not-ECT makes the
 * sender mark forever into a void, believing ECN works when no
 * marking can ever be signalled back.
 *
 * Semantics (one instance per peer/path; the caller owns packet
 * tracking, the congestion response and any timer):
 * - Disabled (default) holds no state: noteSent/evaluateAck/
 *   markDecision return status 'disabled' and account nothing, so
 *   default behavior and wire are unchanged. reset() throws.
 * - noteSent({packets, ectPackets}): local-only accounting of what
 *   was actually sent, so later ACK claims can be bounded by it.
 * - evaluateAck({newlyAcked, newlyAckedEct, ect0, ect1, ce}):
 *   newlyAcked/newlyAckedEct are the caller's local packet-tracking
 *   facts for this ACK; ect0/ect1/ce are the peer's cumulative ECN
 *   counters. Local inconsistency (acking more than was sent, or
 *   more ECT than was sent ECT) is a caller bug and throws,
 *   mutating nothing. Peer inconsistency latches the guard into
 *   state 'failed' (fail-closed: ECN is no longer trusted on this
 *   path) and is reported, not thrown:
 *     * any cumulative counter regressing -> 'invalid-regression';
 *     * ect0+ect1+ce exceeding cumulative acked packets, or the
 *       counters' increase exceeding newlyAcked -> 'invalid-excess';
 *     * bleaching: newlyAckedEct > 0 while the ECT+CE counters do
 *       not move at all is a bleach strike; maxBleachStrikes
 *       (default 3) consecutive strikes -> 'invalid-bleaching'.
 *       A strike is cleared by any ACK whose counters do move.
 *   A valid ACK returns 'ce-marked' with the exact ceDelta when CE
 *   increased (the only value a caller should feed a congestion
 *   window), otherwise 'ok'. The first valid ACK whose ECT/CE
 *   counters move moves state 'validating' -> 'validated': the
 *   path demonstrably echoes marking. Once 'failed', evaluateAck
 *   returns 'ecn-failed' and mutates only counters — the latch
 *   clears only via reset() (e.g. a genuinely new path, caller's
 *   decision), never by later well-formed feedback.
 * - markDecision(): 'mark-ect' while validating/validated,
 *   'do-not-mark' once failed. Probing while validating is the
 *   point: without ECT sent, bleaching can never be detected.
 * - Invalid input (types, ranges, unknown fields) throws,
 *   mutating nothing. snapshot() is counts only plus state: no
 *   peer IDs, no addresses, no timestamps.
 *
 * Non-claims: decides only — sends nothing, parses no wire, marks
 * no packet, runs no congestion control, and makes no
 * WAN/NAT/public-network claim. It cannot distinguish a bleaching
 * middlebox from a peer that simply does not count ECN; both end
 * in the same safe place (stop trusting/marking ECN here). Whether
 * ECN marking survives real paths is a canary question, and the
 * external 72h canary remains Lucas's gate
 * (hosts/cost/CA/genesis/TTL). Relay-first and the opt-in,
 * fail-closed public profile are untouched: unwired and off by
 * default, this changes no default behavior.
 */

const DEFAULT_MAX_BLEACH_STRIKES = 3;
const MAX_BATCH_PACKETS = 1_000_000;

class EpochEcnValidationGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    const allowed = new Set(['enabled', 'maxBleachStrikes']);
    for (const key of Object.keys(options)) {
      if (!allowed.has(key)) throw new TypeError(`unknown option: ${key}`);
    }
    const { enabled = false, maxBleachStrikes = DEFAULT_MAX_BLEACH_STRIKES } = options;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (!Number.isSafeInteger(maxBleachStrikes)
      || maxBleachStrikes < 1 || maxBleachStrikes > 1000) {
      throw new RangeError('maxBleachStrikes must be an integer in 1..1000');
    }
    this.enabled = enabled;
    this.maxBleachStrikes = maxBleachStrikes;
    this._state = 'validating'; // validating | validated | failed
    this._sent = 0;
    this._sentEct = 0;
    this._acked = 0;
    this._ackedEct = 0;
    this._last = { ect0: 0, ect1: 0, ce: 0 };
    this._bleachStrikes = 0;
    this._counts = {
      sentReports: 0,
      ackReports: 0,
      validAcks: 0,
      ceMarkedAcks: 0,
      cePacketsTotal: 0,
      bleachStrikesTotal: 0,
      failuresRegression: 0,
      failuresExcess: 0,
      failuresBleaching: 0,
      acksAfterFailure: 0,
    };
  }

  _checkCount(value, what, max = MAX_BATCH_PACKETS) {
    if (!Number.isSafeInteger(value) || value < 0 || value > max) {
      throw new RangeError(`${what} must be an integer in 0..${max}`);
    }
  }

  _checkReport(report, fields) {
    if (report === null || typeof report !== 'object' || Array.isArray(report)) {
      throw new TypeError('report must be an object');
    }
    const allowed = new Set(fields);
    for (const key of Object.keys(report)) {
      if (!allowed.has(key)) throw new TypeError(`unknown report field: ${key}`);
    }
    for (const field of fields) {
      if (!(field in report)) throw new TypeError(`missing report field: ${field}`);
    }
  }

  noteSent(report) {
    if (!this.enabled) return { status: 'disabled' };
    this._checkReport(report, ['packets', 'ectPackets']);
    const { packets, ectPackets } = report;
    this._checkCount(packets, 'packets');
    this._checkCount(ectPackets, 'ectPackets');
    if (ectPackets > packets) {
      throw new RangeError('ectPackets must not exceed packets');
    }
    if (this._sent + packets > Number.MAX_SAFE_INTEGER
      || this._sentEct + ectPackets > Number.MAX_SAFE_INTEGER) {
      throw new RangeError('sent counters would overflow');
    }
    this._sent += packets;
    this._sentEct += ectPackets;
    this._counts.sentReports += 1;
    return { status: 'recorded' };
  }

  _fail(kind, counter) {
    this._state = 'failed';
    this._counts[counter] += 1;
    return { status: kind, ceDelta: 0, state: this._state };
  }

  evaluateAck(report) {
    if (!this.enabled) return { status: 'disabled' };
    this._checkReport(report, ['newlyAcked', 'newlyAckedEct', 'ect0', 'ect1', 'ce']);
    const { newlyAcked, newlyAckedEct, ect0, ect1, ce } = report;
    this._checkCount(newlyAcked, 'newlyAcked');
    this._checkCount(newlyAckedEct, 'newlyAckedEct');
    // Peer cumulative counters may legitimately be large; bound
    // them only by safe-integer range, consistency checks below do
    // the real work.
    this._checkCount(ect0, 'ect0', Number.MAX_SAFE_INTEGER);
    this._checkCount(ect1, 'ect1', Number.MAX_SAFE_INTEGER);
    this._checkCount(ce, 'ce', Number.MAX_SAFE_INTEGER);
    if (newlyAckedEct > newlyAcked) {
      throw new RangeError('newlyAckedEct must not exceed newlyAcked');
    }
    // Caller-bug checks, before any mutation (and before the
    // failure latch short-circuit, so local accounting bugs stay
    // loud even after ECN has failed).
    if (this._acked + newlyAcked > this._sent) {
      throw new RangeError('newlyAcked exceeds packets sent');
    }
    if (this._ackedEct + newlyAckedEct > this._sentEct) {
      throw new RangeError('newlyAckedEct exceeds ECT packets sent');
    }

    this._counts.ackReports += 1;
    if (this._state === 'failed') {
      this._counts.acksAfterFailure += 1;
      return { status: 'ecn-failed', ceDelta: 0, state: this._state };
    }

    const dEct0 = ect0 - this._last.ect0;
    const dEct1 = ect1 - this._last.ect1;
    const dCe = ce - this._last.ce;
    if (dEct0 < 0 || dEct1 < 0 || dCe < 0) {
      return this._fail('invalid-regression', 'failuresRegression');
    }
    const ackedAfter = this._acked + newlyAcked;
    const countedTotal = ect0 + ect1 + ce;
    const countedDelta = dEct0 + dEct1 + dCe;
    if (countedTotal > ackedAfter || countedDelta > newlyAcked) {
      return this._fail('invalid-excess', 'failuresExcess');
    }

    // Feedback is internally consistent; commit local accounting.
    this._acked = ackedAfter;
    this._ackedEct += newlyAckedEct;
    this._last = { ect0, ect1, ce };

    if (newlyAckedEct > 0 && countedDelta === 0) {
      // ECT packets were acked but the peer counted none of them
      // as ECT or CE: marking was bleached (or never counted).
      this._bleachStrikes += 1;
      this._counts.bleachStrikesTotal += 1;
      if (this._bleachStrikes >= this.maxBleachStrikes) {
        return this._fail('invalid-bleaching', 'failuresBleaching');
      }
      return { status: 'bleach-suspected', ceDelta: 0, state: this._state };
    }
    if (countedDelta > 0) {
      this._bleachStrikes = 0;
      if (this._state === 'validating') this._state = 'validated';
    }
    this._counts.validAcks += 1;
    if (dCe > 0) {
      this._counts.ceMarkedAcks += 1;
      this._counts.cePacketsTotal += dCe;
      return { status: 'ce-marked', ceDelta: dCe, state: this._state };
    }
    return { status: 'ok', ceDelta: 0, state: this._state };
  }

  markDecision() {
    if (!this.enabled) return { status: 'disabled' };
    if (this._state === 'failed') return { status: 'do-not-mark', state: this._state };
    return { status: 'mark-ect', state: this._state };
  }

  reset() {
    if (!this.enabled) throw new Error('reset() while disabled');
    this._state = 'validating';
    this._sent = 0;
    this._sentEct = 0;
    this._acked = 0;
    this._ackedEct = 0;
    this._last = { ect0: 0, ect1: 0, ce: 0 };
    this._bleachStrikes = 0;
    for (const key of Object.keys(this._counts)) this._counts[key] = 0;
    return { status: 'reset' };
  }

  snapshot() {
    return {
      enabled: this.enabled,
      state: this._state,
      sent: this._sent,
      sentEct: this._sentEct,
      acked: this._acked,
      ackedEct: this._ackedEct,
      bleachStrikes: this._bleachStrikes,
      ...this._counts,
    };
  }
}

export { EpochEcnValidationGuard };
