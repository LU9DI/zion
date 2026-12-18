
/**
 * EpochSlowStartExitGuard — opt-in, unwired, default off.
 *
 * Delay-based slow-start exit for the epoch plane, in the
 * spirit of HyStart++ (RFC 9406): exponential window growth
 * that only stops on loss or a fixed ssthresh overshoots the
 * path, and the overshoot is paid as a burst of loss exactly
 * when a fresh epoch session can least afford it. Queued
 * neighbours own adjacent disciplines — the AIMD congestion
 * window (night24) grows/halves cwnd and exits slow start
 * only at ssthresh or on loss, the RTO estimator (night23)
 * times silence, the delivery-rate estimator (night32)
 * measures throughput, persistent congestion (night69)
 * decides collapse, ECN validation (night46) checks marks —
 * but none watches RTT delay growth round over round to
 * leave slow start *before* the loss burst. This guard is
 * that single owner: it only decides the growth regime; it
 * holds no cwnd and sends nothing.
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, so the caller keeps its legacy path and
 * default behavior / wire format are unchanged):
 * - One instance per epoch/connection. No timers, no clock,
 *   no RNG. The caller feeds authenticated RTT samples via
 *   observeRtt({rttMs}) and closes each flight round with
 *   endRound(). A round needs at least minSamplesPerRound
 *   samples (default 8); endRound() on a shorter round is
 *   denied 'round-too-short' unmutated, so a thin round can
 *   never move the regime. A sample above maxRttMs
 *   (default 10000) is denied 'rtt-too-large' unmutated:
 *   one absurd peer-influenced sample must not poison the
 *   round minimum's round (it cannot lower the minimum, but
 *   it must not count toward the sample quorum either).
 * - Phases: 'slow-start' (growthDivisor 1: full exponential
 *   growth, as night24 does today), 'css' — conservative
 *   slow start (growthDivisor 4: caller grows cwnd by
 *   acked/4 per RFC 9406) — and 'exited' (growthDivisor 0:
 *   no exponential growth; congestion avoidance is the
 *   AIMD window's job).
 * - Round comparison uses each round's minimum RTT. When a
 *   slow-start round's minimum exceeds the previous round's
 *   minimum by at least eta = clamp(prevMin/8, 4, 16) ms
 *   (RFC 9406), the guard enters CSS instead of continuing
 *   to double into a queueing path. In CSS, if a round's
 *   minimum falls back below the entry threshold
 *   (prevMin + eta at entry), the delay subsided and the
 *   guard returns to slow start; if cssMaxRounds
 *   (default 5) CSS rounds complete with delay still
 *   elevated, it exits slow start for good. noteLoss()
 *   exits immediately from slow start or CSS; loss after
 *   exit is a counted duplicate, never an error. Samples
 *   and rounds after exit are admitted and counted but move
 *   nothing — exit is terminal for the instance (a new
 *   epoch gets a new instance).
 * - Inputs are exact-keys validated; invalid shape or range
 *   (caller bug) throws unmutated. reset() zeroes all state
 *   (and throws when disabled). snapshot() exposes counts
 *   and boolean flags only — no RTT values, no peer IDs.
 *
 * Caller contract: feed only RTT samples from authenticated
 * epoch feedback, close rounds at flight boundaries, and
 * apply growthDivisor to slow-start growth (1, then 4 in
 * CSS, then stop exponential growth at 0). The guard
 * measures no RTT itself, holds no window, and declares
 * no loss.
 *
 * Non-claims: not congestion control, not pacing, not RTT
 * estimation, no WAN/NAT/public-network claim (all evidence
 * is local/synthetic until the external 72h canary gate,
 * which stays Lucas's call).
 */

const DEFAULTS = {
  minSamplesPerRound: 8,
  cssMaxRounds: 5,
  maxRttMs: 10000,
};
const LIMITS = {
  minSamplesPerRound: [1, 1024],
  cssMaxRounds: [1, 32],
  maxRttMs: [1, 600000],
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
function posInt(v, what) {
  if (!Number.isSafeInteger(v) || v < 1) {
    throw new TypeError(`${what} must be a positive safe integer`);
  }
  return v;
}
// RFC 9406 delay-increase threshold: clamp(minRtt/8, 4, 16) ms.
function etaMs(prevMin) {
  return Math.min(16, Math.max(4, Math.floor(prevMin / 8)));
}

class EpochSlowStartExitGuard {
  #enabled;
  #cfg;
  #phase; // 'slow-start' | 'css' | 'exited'
  #samplesInRound;
  #curMin; // null until first sample of the round
  #prevMin; // null until first completed round
  #cssEntryThreshold; // prevMin + eta at CSS entry, else null
  #cssRounds; // completed CSS rounds in this CSS episode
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
    this.#phase = 'slow-start';
    this.#samplesInRound = 0;
    this.#curMin = null;
    this.#prevMin = null;
    this.#cssEntryThreshold = null;
    this.#cssRounds = 0;
    this.#counters = {
      samples: 0, sampleDenials: 0,
      rounds: 0, roundDenials: 0,
      cssEntries: 0, cssReturns: 0,
      exits: 0, lossExits: 0, duplicateLosses: 0,
    };
  }

  #growthDivisor() {
    if (this.#phase === 'slow-start') return 1;
    if (this.#phase === 'css') return 4;
    return 0;
  }

  #verdict(admitted, reason) {
    return {
      admitted,
      reason,
      phase: this.#phase,
      growthDivisor: this.#growthDivisor(),
    };
  }

  observeRtt(input) {
    if (!isPlainObject(input)) throw new TypeError('observeRtt input must be an object');
    exactKeys(input, ['rttMs'], 'observeRtt input');
    const rttMs = posInt(input.rttMs, 'rttMs');
    if (!this.#enabled) return this.#verdict(true, 'disabled');
    if (rttMs > this.#cfg.maxRttMs) {
      this.#counters.sampleDenials += 1;
      return this.#verdict(false, 'rtt-too-large');
    }
    this.#counters.samples += 1;
    if (this.#phase !== 'exited') {
      this.#samplesInRound += 1;
      if (this.#curMin === null || rttMs < this.#curMin) this.#curMin = rttMs;
    }
    return this.#verdict(true, null);
  }

  endRound(input = {}) {
    if (!isPlainObject(input)) throw new TypeError('endRound input must be an object');
    exactKeys(input, [], 'endRound input');
    if (!this.#enabled) return this.#verdict(true, 'disabled');
    if (this.#phase === 'exited') {
      this.#counters.rounds += 1;
      return this.#verdict(true, null);
    }
    if (this.#samplesInRound < this.#cfg.minSamplesPerRound) {
      this.#counters.roundDenials += 1;
      return this.#verdict(false, 'round-too-short');
    }
    const curMin = this.#curMin;
    this.#counters.rounds += 1;
    if (this.#phase === 'slow-start') {
      if (this.#prevMin !== null && curMin >= this.#prevMin + etaMs(this.#prevMin)) {
        this.#phase = 'css';
        this.#cssEntryThreshold = this.#prevMin + etaMs(this.#prevMin);
        this.#cssRounds = 0;
        this.#counters.cssEntries += 1;
      }
    } else { // css
      this.#cssRounds += 1;
      if (curMin < this.#cssEntryThreshold) {
        this.#phase = 'slow-start';
        this.#cssEntryThreshold = null;
        this.#cssRounds = 0;
        this.#counters.cssReturns += 1;
      } else if (this.#cssRounds >= this.#cfg.cssMaxRounds) {
        this.#phase = 'exited';
        this.#cssEntryThreshold = null;
        this.#counters.exits += 1;
      }
    }
    this.#prevMin = curMin;
    this.#samplesInRound = 0;
    this.#curMin = null;
    return this.#verdict(true, null);
  }

  noteLoss(input = {}) {
    if (!isPlainObject(input)) throw new TypeError('noteLoss input must be an object');
    exactKeys(input, [], 'noteLoss input');
    if (!this.#enabled) return this.#verdict(true, 'disabled');
    if (this.#phase === 'exited') {
      this.#counters.duplicateLosses += 1;
      return this.#verdict(true, null);
    }
    this.#phase = 'exited';
    this.#cssEntryThreshold = null;
    this.#samplesInRound = 0;
    this.#curMin = null;
    this.#counters.exits += 1;
    this.#counters.lossExits += 1;
    return this.#verdict(true, null);
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() requires an enabled guard');
    this.#zero();
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      inSlowStart: this.#phase === 'slow-start',
      inCss: this.#phase === 'css',
      exited: this.#phase === 'exited',
      samplesInRound: this.#samplesInRound,
      cssRounds: this.#cssRounds,
      samples: this.#counters.samples,
      sampleDenials: this.#counters.sampleDenials,
      rounds: this.#counters.rounds,
      roundDenials: this.#counters.roundDenials,
      cssEntries: this.#counters.cssEntries,
      cssReturns: this.#counters.cssReturns,
      exits: this.#counters.exits,
      lossExits: this.#counters.lossExits,
      duplicateLosses: this.#counters.duplicateLosses,
    };
  }
}

export { EpochSlowStartExitGuard };
