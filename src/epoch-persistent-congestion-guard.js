
/**
 * EpochPersistentCongestionGuard — opt-in, unwired, default off.
 *
 * Persistent-congestion decision for the epoch plane, in the
 * spirit of RFC 9002 section 7.6. Queued/merged neighbours own
 * the adjacent disciplines — the loss detector declares packets
 * lost, the RTO estimator owns probe timing, the congestion
 * window owns AIMD halving/growth, pacing owns send spacing —
 * but none owns the stronger verdict: when ack-eliciting packets
 * keep being lost across a span longer than the persistent
 * congestion duration with nothing acknowledged in between, the
 * path is not merely congested, it is in persistent congestion,
 * and the window must collapse to its minimum (the TCP RTO
 * response) instead of merely halving. Without that owner, a
 * dead or black-holed relay path gets repeated halvings while
 * the sender keeps a large window aimed at it, spending the
 * egress/fair-share budgets of every peer sharing the relay.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, never declares, so the caller keeps its
 * legacy path and default behavior / wire format are unchanged):
 * - One instance per connection/path. No timers, no clock, no
 *   RNG: the caller supplies monotonic millisecond timestamps.
 *   Timestamps must be non-decreasing across all calls; packet
 *   sequence numbers must strictly increase across noteSent.
 * - observeRttSample({smoothedRttMs, rttVarMs, atMs}) records
 *   the caller's RTT estimate (this guard estimates nothing).
 *   The first sample time is remembered: packets sent before it
 *   can never be persistent-congestion endpoints (RFC 9002
 *   requires a prior RTT sample when the packets were sent).
 * - noteSent({seq, sentAtMs, ackEliciting}) tracks one sent
 *   packet. The table is bounded (maxTrackedPackets); a full
 *   table fails closed with {admitted:false,
 *   reason:'table-full'} and mutates no packet state, rather
 *   than evicting history the verdict depends on.
 * - noteAcked({seq, atMs}) / declareLost({seq, atMs}) resolve a
 *   tracked packet exactly once. Unknown or already-resolved
 *   seq throws and mutates nothing: unmatched feedback can
 *   neither mint nor erase evidence.
 * - After every resolution and every RTT sample the guard
 *   evaluates the RFC 9002 7.6.2 conditions over all tracked
 *   packets (across packet number spaces, as the RFC
 *   recommends): two ack-eliciting packets, both sent at/after
 *   the first RTT sample, both declared lost, no packet sent
 *   between them acknowledged, and the span between their send
 *   times strictly exceeding the persistent congestion
 *   duration (smoothedRtt + max(4*rttVar, granularity) +
 *   maxAckDelay) * threshold. Non-ack-eliciting lost packets
 *   are never endpoints; any acknowledged packet between the
 *   endpoints (ack-eliciting or not) breaks the period;
 *   still-in-flight packets between them do not.
 * - On declaration the triggering call returns
 *   {persistentCongestion:true, collapseToCells,
 *   periodSpanMs, durationMs, lostInPeriod} exactly once for
 *   that period: every packet up to the period end is pruned
 *   (watermark), so the same evidence cannot re-declare and a
 *   later declaration needs fresh packets. The guard decides
 *   nothing else — the caller maps collapseToCells onto the
 *   congestion window (and ssthresh policy stays the caller's).
 * - Inputs are exact-keys validated; invalid shape, range,
 *   ordering or resolution throws unmutated. reset() zeroes
 *   all state (and throws when disabled). snapshot() exposes
 *   counts/flags and the current duration only — no sequence
 *   numbers, no timestamps, no peer IDs, no payload.
 *
 * Caller contract: feed noteSent for every packet sent on the
 * path (ack-eliciting flagged honestly), resolve each exactly
 * once from authenticated feedback / the loss detector, and
 * feed RTT samples from the path's estimator. A caller that
 * under-reports sends or acks can only weaken the verdict; the
 * guard cannot authenticate its inputs.
 *
 * Non-claims: not a loss detector, not an RTT estimator, not a
 * congestion window, not pacing, no WAN/NAT/public-network
 * claim (all evidence is local/synthetic until the external
 * 72h canary gate, which stays Lucas's call). No silent aging:
 * resolved history is retained until a declaration watermark
 * or reset, so a long-lived wiring must size
 * maxTrackedPackets for its epoch or reset per epoch — the
 * table-full denial makes that pressure visible instead of
 * silently dropping evidence.
 */

const DEFAULT_MAX_ACK_DELAY_MS = 25;
const DEFAULT_THRESHOLD = 3;
const DEFAULT_GRANULARITY_MS = 1;
const DEFAULT_MAX_TRACKED_PACKETS = 4096;
const DEFAULT_MINIMUM_WINDOW_CELLS = 2;
const MAX_MS = 3600000; // 1h sanity bound on any ms input
const MAX_TRACKED_LIMIT = 1048576;

function exactKeys(obj, keys, what) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new TypeError(`${what} must be an object`);
  }
  const got = Object.keys(obj);
  if (got.length !== keys.length || !keys.every((k) => Object.hasOwn(obj, k))) {
    throw new TypeError(`${what} must have exactly the keys: ${keys.join(', ')}`);
  }
}

function checkMs(value, name, { allowZero = true } = {}) {
  if (typeof value !== 'number' || !Number.isFinite(value) ||
      value < 0 || value > MAX_MS || (!allowZero && value === 0)) {
    throw new RangeError(`${name} must be a finite number in ` +
      `${allowZero ? '[0' : '(0'}, ${MAX_MS}]`);
  }
}

function checkInt(value, name, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer in [${min}, ${max}]`);
  }
}

class EpochPersistentCongestionGuard {
  #enabled;
  #maxAckDelayMs;
  #threshold;
  #granularityMs;
  #maxTrackedPackets;
  #minimumWindowCells;

  #packets = new Map(); // seq -> {sentAtMs, ackEliciting, state}
  #lastSeq = null;
  #lastAtMs = null;
  #firstSampleAtMs = null;
  #smoothedRttMs = null;
  #rttVarMs = null;

  #sentAdmitted = 0;
  #tableFullDenials = 0;
  #acked = 0;
  #lost = 0;
  #declarations = 0;
  #rttSamples = 0;

  constructor(options = {}) {
    exactKeys(options, Object.keys(options).filter((k) => [
      'enabled', 'maxAckDelayMs', 'persistentCongestionThreshold',
      'granularityMs', 'maxTrackedPackets', 'minimumWindowCells',
    ].includes(k)), 'options');
    const {
      enabled = false,
      maxAckDelayMs = DEFAULT_MAX_ACK_DELAY_MS,
      persistentCongestionThreshold = DEFAULT_THRESHOLD,
      granularityMs = DEFAULT_GRANULARITY_MS,
      maxTrackedPackets = DEFAULT_MAX_TRACKED_PACKETS,
      minimumWindowCells = DEFAULT_MINIMUM_WINDOW_CELLS,
    } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    checkMs(maxAckDelayMs, 'maxAckDelayMs');
    checkMs(granularityMs, 'granularityMs');
    if (typeof persistentCongestionThreshold !== 'number' ||
        !Number.isFinite(persistentCongestionThreshold) ||
        persistentCongestionThreshold <= 0 ||
        persistentCongestionThreshold > 100) {
      throw new RangeError(
        'persistentCongestionThreshold must be a finite number in (0, 100]');
    }
    checkInt(maxTrackedPackets, 'maxTrackedPackets', 2, MAX_TRACKED_LIMIT);
    checkInt(minimumWindowCells, 'minimumWindowCells', 1, MAX_TRACKED_LIMIT);
    this.#enabled = enabled;
    this.#maxAckDelayMs = maxAckDelayMs;
    this.#threshold = persistentCongestionThreshold;
    this.#granularityMs = granularityMs;
    this.#maxTrackedPackets = maxTrackedPackets;
    this.#minimumWindowCells = minimumWindowCells;
  }

  #checkMonotonic(atMs) {
    if (this.#lastAtMs !== null && atMs < this.#lastAtMs) {
      throw new RangeError('timestamps must be non-decreasing');
    }
  }

  #durationMs() {
    if (this.#smoothedRttMs === null) return null;
    return (this.#smoothedRttMs +
      Math.max(4 * this.#rttVarMs, this.#granularityMs) +
      this.#maxAckDelayMs) * this.#threshold;
  }

  // Scan segments separated by acknowledged packets. Within a
  // segment the earliest eligible lost ack-eliciting packet is
  // the only start that can qualify first, and the earliest
  // eligible lost packet whose span from it exceeds the
  // duration is the period end. Returns null or the period.
  #evaluate() {
    const durationMs = this.#durationMs();
    if (durationMs === null || this.#firstSampleAtMs === null) return null;
    let start = null; // {seq, sentAtMs}
    let lostInPeriod = 0;
    for (const [seq, p] of this.#packets) {
      if (p.state === 'acked') {
        start = null;
        lostInPeriod = 0;
        continue;
      }
      const eligible = p.state === 'lost' && p.ackEliciting &&
        p.sentAtMs >= this.#firstSampleAtMs;
      if (!eligible) continue;
      if (start === null) {
        start = { seq, sentAtMs: p.sentAtMs };
        lostInPeriod = 1;
        continue;
      }
      lostInPeriod += 1;
      const spanMs = p.sentAtMs - start.sentAtMs;
      if (spanMs > durationMs) {
        return { endSeq: seq, periodSpanMs: spanMs, durationMs, lostInPeriod };
      }
    }
    return null;
  }

  #verdict() {
    const period = this.#evaluate();
    if (period === null) return { persistentCongestion: false };
    for (const seq of [...this.#packets.keys()]) {
      if (seq > period.endSeq) break;
      this.#packets.delete(seq);
    }
    this.#declarations += 1;
    return {
      persistentCongestion: true,
      collapseToCells: this.#minimumWindowCells,
      periodSpanMs: period.periodSpanMs,
      durationMs: period.durationMs,
      lostInPeriod: period.lostInPeriod,
    };
  }

  observeRttSample(input) {
    exactKeys(input, ['smoothedRttMs', 'rttVarMs', 'atMs'], 'rtt sample');
    checkMs(input.smoothedRttMs, 'smoothedRttMs', { allowZero: false });
    checkMs(input.rttVarMs, 'rttVarMs');
    checkMs(input.atMs, 'atMs');
    if (!this.#enabled) return { persistentCongestion: false, tracked: false };
    this.#checkMonotonic(input.atMs);
    this.#lastAtMs = input.atMs;
    if (this.#firstSampleAtMs === null) this.#firstSampleAtMs = input.atMs;
    this.#smoothedRttMs = input.smoothedRttMs;
    this.#rttVarMs = input.rttVarMs;
    this.#rttSamples += 1;
    return { ...this.#verdict(), tracked: true };
  }

  noteSent(input) {
    exactKeys(input, ['seq', 'sentAtMs', 'ackEliciting'], 'sent packet');
    checkInt(input.seq, 'seq', 0, Number.MAX_SAFE_INTEGER);
    checkMs(input.sentAtMs, 'sentAtMs');
    if (typeof input.ackEliciting !== 'boolean') {
      throw new TypeError('ackEliciting must be a boolean');
    }
    if (!this.#enabled) return { admitted: true, tracked: false };
    this.#checkMonotonic(input.sentAtMs);
    if (this.#lastSeq !== null && input.seq <= this.#lastSeq) {
      throw new RangeError('seq must strictly increase across noteSent');
    }
    if (this.#packets.size >= this.#maxTrackedPackets) {
      this.#tableFullDenials += 1;
      return { admitted: false, reason: 'table-full', tracked: false };
    }
    this.#lastAtMs = input.sentAtMs;
    this.#lastSeq = input.seq;
    this.#packets.set(input.seq, {
      sentAtMs: input.sentAtMs,
      ackEliciting: input.ackEliciting,
      state: 'inflight',
    });
    this.#sentAdmitted += 1;
    return { admitted: true, tracked: true };
  }

  #resolve(input, state) {
    exactKeys(input, ['seq', 'atMs'], 'resolution');
    checkInt(input.seq, 'seq', 0, Number.MAX_SAFE_INTEGER);
    checkMs(input.atMs, 'atMs');
    if (!this.#enabled) return { persistentCongestion: false, tracked: false };
    this.#checkMonotonic(input.atMs);
    const packet = this.#packets.get(input.seq);
    if (packet === undefined) {
      throw new RangeError('unknown seq: packet was never tracked or was pruned');
    }
    if (packet.state !== 'inflight') {
      throw new RangeError('seq already resolved');
    }
    this.#lastAtMs = input.atMs;
    packet.state = state;
    if (state === 'acked') this.#acked += 1; else this.#lost += 1;
    return { ...this.#verdict(), tracked: true };
  }

  noteAcked(input) {
    return this.#resolve(input, 'acked');
  }

  declareLost(input) {
    return this.#resolve(input, 'lost');
  }

  reset() {
    if (!this.#enabled) {
      throw new Error('reset() on a disabled EpochPersistentCongestionGuard');
    }
    this.#packets.clear();
    this.#lastSeq = null;
    this.#lastAtMs = null;
    this.#firstSampleAtMs = null;
    this.#smoothedRttMs = null;
    this.#rttVarMs = null;
    this.#sentAdmitted = 0;
    this.#tableFullDenials = 0;
    this.#acked = 0;
    this.#lost = 0;
    this.#declarations = 0;
    this.#rttSamples = 0;
  }

  snapshot() {
    let inflight = 0;
    let ackedTracked = 0;
    let lostTracked = 0;
    for (const p of this.#packets.values()) {
      if (p.state === 'inflight') inflight += 1;
      else if (p.state === 'acked') ackedTracked += 1;
      else lostTracked += 1;
    }
    return {
      enabled: this.#enabled,
      hasRttSample: this.#firstSampleAtMs !== null,
      durationMs: this.#durationMs(),
      trackedPackets: this.#packets.size,
      inflight,
      ackedTracked,
      lostTracked,
      sentAdmitted: this.#sentAdmitted,
      tableFullDenials: this.#tableFullDenials,
      acked: this.#acked,
      lost: this.#lost,
      declarations: this.#declarations,
      rttSamples: this.#rttSamples,
    };
  }
}

export { EpochPersistentCongestionGuard };
