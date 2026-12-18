
/**
 * EpochCwndValidationGuard — opt-in, unwired, default off.
 *
 * Congestion-window validation for the epoch plane, in the
 * spirit of RFC 7661 (cwnd validation / use-it-or-lose-it)
 * and the RFC 5681 restart window: a window earned on a busy
 * path is not evidence the path still accepts it after the
 * sender goes idle or application-limited, yet a naive sender
 * resumes by bursting the full stale cwnd into a path that
 * may have changed. Queued neighbours own adjacent
 * disciplines — the AIMD window (night24) grows/halves cwnd
 * on ack/loss, slow-start exit (night73) decides the growth
 * regime, pacing (night27) times sends, the idle sweeper
 * (night10) expires sessions — but none decays the *usable*
 * window when it stops being exercised, nor collapses it to
 * a restart window after idle. This guard is that single
 * owner: it holds only a validated ceiling in cells; the
 * caller caps its cwnd at min(cwnd, validatedCells).
 *
 * Semantics (enabled only; disabled = admits everything,
 * records nothing, capFor echoes the caller's cwnd, so the
 * legacy path and default/wire behavior are unchanged):
 * - One instance per epoch/connection. No timers, no clock,
 *   no RNG: the caller reports each flight round via
 *   noteRound({inflightCells, cwndCells, appLimited}) and
 *   idle gaps via noteIdle({idleRtts}).
 * - validatedCells starts at initialWindowCells (default
 *   10). A fully utilized round (inflight >= cwnd > 0)
 *   validates the whole window: validated = cwnd, and any
 *   pending restart clears. A partially utilized round
 *   (application- or receiver-limited) proves only what was
 *   in flight: if inflight >= validated, validated rises to
 *   inflight (proven use); otherwise it decays halfway
 *   toward max(restartWindowCells, inflight), i.e.
 *   validated = max(restart, inflight, ceil(validated/2)),
 *   so an unexercised window halves per round but never
 *   falls below the restart window or below proven inflight.
 * - noteIdle: idleRtts >= idleThresholdRtts (default 1)
 *   collapses validated to restartWindowCells (default 10)
 *   and sets restartPending until a fully utilized round
 *   revalidates; shorter idle is admitted, counted, and
 *   changes nothing. Repeated idle collapses are counted
 *   duplicates, never errors.
 * - capFor({cwndCells}) returns capCells =
 *   min(cwndCells, validatedCells): the burst ceiling the
 *   caller must apply on resume. It mutates nothing.
 * - Denials are unmutated: any cell count above maxCells
 *   (default 1048576) is denied 'cells-too-large', and
 *   idleRtts above maxIdleRtts (default 1000000) is denied
 *   'idle-too-large' — one absurd peer-influenced report
 *   must neither inflate the validated ceiling nor force a
 *   spurious restart. Inputs are exact-keys validated;
 *   invalid shape/range (caller bug) throws unmutated.
 *   reset() restores the initial state (throws when
 *   disabled). snapshot() exposes counts/flags only — no
 *   peer IDs, no RTT values.
 *
 * Caller contract: report rounds at flight boundaries with
 * authenticated inflight/cwnd figures, report idle gaps in
 * whole RTTs, and apply capCells before bursting. The guard
 * holds no cwnd of its own, sends nothing, and measures no
 * time.
 *
 * Non-claims: not congestion control, not pacing, not loss
 * detection, no WAN/NAT/public-network claim (all evidence
 * is local/synthetic until the external 72h canary gate,
 * which stays Lucas's call).
 */

const DEFAULTS = {
  initialWindowCells: 10,
  restartWindowCells: 10,
  idleThresholdRtts: 1,
  maxCells: 1048576,
  maxIdleRtts: 1000000,
};
const LIMITS = {
  initialWindowCells: [1, 1024],
  restartWindowCells: [1, 1024],
  idleThresholdRtts: [1, 1024],
  maxCells: [1, 16777216],
  maxIdleRtts: [1, 100000000],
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
function posInt(v, what) {
  if (!Number.isSafeInteger(v) || v < 1) {
    throw new TypeError(`${what} must be a positive safe integer`);
  }
  return v;
}

class EpochCwndValidationGuard {
  #enabled;
  #cfg;
  #validated;
  #restartPending;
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
    if (this.#cfg.initialWindowCells > this.#cfg.maxCells
        || this.#cfg.restartWindowCells > this.#cfg.maxCells) {
      throw new TypeError('initial/restart window must not exceed maxCells');
    }
    if (this.#cfg.idleThresholdRtts > this.#cfg.maxIdleRtts) {
      throw new TypeError('idleThresholdRtts must not exceed maxIdleRtts');
    }
    this.#zero();
  }

  #zero() {
    this.#validated = this.#cfg.initialWindowCells;
    this.#restartPending = false;
    this.#counters = {
      rounds: 0, fullRounds: 0, partialRounds: 0,
      appLimitedRounds: 0, decays: 0, provenRaises: 0,
      idleReports: 0, shortIdles: 0, restarts: 0,
      duplicateRestarts: 0, capQueries: 0, denials: 0,
    };
  }

  #verdict(admitted, reason, capCells) {
    const v = {
      admitted,
      reason,
      validatedCells: this.#validated,
      restartPending: this.#restartPending,
    };
    if (capCells !== undefined) v.capCells = capCells;
    return v;
  }

  noteRound(input) {
    if (!isPlainObject(input)) throw new TypeError('noteRound input must be an object');
    exactKeys(input, ['inflightCells', 'cwndCells', 'appLimited'], 'noteRound input');
    const inflight = nonNegInt(input.inflightCells, 'inflightCells');
    const cwnd = nonNegInt(input.cwndCells, 'cwndCells');
    if (typeof input.appLimited !== 'boolean') {
      throw new TypeError('appLimited must be boolean');
    }
    if (!this.#enabled) return this.#verdict(true, 'disabled');
    if (inflight > this.#cfg.maxCells || cwnd > this.#cfg.maxCells) {
      this.#counters.denials += 1;
      return this.#verdict(false, 'cells-too-large');
    }
    this.#counters.rounds += 1;
    if (cwnd > 0 && inflight >= cwnd) {
      this.#counters.fullRounds += 1;
      this.#validated = cwnd;
      this.#restartPending = false;
    } else {
      this.#counters.partialRounds += 1;
      if (input.appLimited) this.#counters.appLimitedRounds += 1;
      if (inflight >= this.#validated) {
        if (inflight > this.#validated) this.#counters.provenRaises += 1;
        this.#validated = Math.max(this.#cfg.restartWindowCells, inflight);
      } else {
        const next = Math.max(
          this.#cfg.restartWindowCells, inflight, Math.ceil(this.#validated / 2));
        if (next < this.#validated) this.#counters.decays += 1;
        this.#validated = next;
      }
    }
    return this.#verdict(true, null);
  }

  noteIdle(input) {
    if (!isPlainObject(input)) throw new TypeError('noteIdle input must be an object');
    exactKeys(input, ['idleRtts'], 'noteIdle input');
    const idleRtts = posInt(input.idleRtts, 'idleRtts');
    if (!this.#enabled) return this.#verdict(true, 'disabled');
    if (idleRtts > this.#cfg.maxIdleRtts) {
      this.#counters.denials += 1;
      return this.#verdict(false, 'idle-too-large');
    }
    this.#counters.idleReports += 1;
    if (idleRtts < this.#cfg.idleThresholdRtts) {
      this.#counters.shortIdles += 1;
      return this.#verdict(true, null);
    }
    if (this.#restartPending && this.#validated === this.#cfg.restartWindowCells) {
      this.#counters.duplicateRestarts += 1;
    } else {
      this.#counters.restarts += 1;
    }
    this.#validated = this.#cfg.restartWindowCells;
    this.#restartPending = true;
    return this.#verdict(true, null);
  }

  capFor(input) {
    if (!isPlainObject(input)) throw new TypeError('capFor input must be an object');
    exactKeys(input, ['cwndCells'], 'capFor input');
    const cwnd = nonNegInt(input.cwndCells, 'cwndCells');
    if (!this.#enabled) return this.#verdict(true, 'disabled', cwnd);
    if (cwnd > this.#cfg.maxCells) {
      this.#counters.denials += 1;
      return this.#verdict(false, 'cells-too-large', this.#validated);
    }
    this.#counters.capQueries += 1;
    return this.#verdict(true, null, Math.min(cwnd, this.#validated));
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() requires an enabled guard');
    this.#zero();
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      validatedCells: this.#validated,
      restartPending: this.#restartPending,
      rounds: this.#counters.rounds,
      fullRounds: this.#counters.fullRounds,
      partialRounds: this.#counters.partialRounds,
      appLimitedRounds: this.#counters.appLimitedRounds,
      decays: this.#counters.decays,
      provenRaises: this.#counters.provenRaises,
      idleReports: this.#counters.idleReports,
      shortIdles: this.#counters.shortIdles,
      restarts: this.#counters.restarts,
      duplicateRestarts: this.#counters.duplicateRestarts,
      capQueries: this.#counters.capQueries,
      denials: this.#counters.denials,
    };
  }
}

export { EpochCwndValidationGuard };
