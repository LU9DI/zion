
/**
 * EpochZeroWindowProbeGuard — opt-in, unwired, default off, no timers.
 *
 * Sender-side persist-probe guard for the epoch plane. The queued
 * flow-credit gate makes a sender respect the receiver's advertised
 * room and fails closed when credit is zero or stale — but that
 * creates the classic zero-window deadlock: if the receiver later
 * frees room and its window update is lost, the sender waits
 * forever on credit it will never hear about, and the receiver
 * waits forever for cells that never come. The standard cure is a
 * persist timer: while the usable window is zero and data is
 * pending, occasionally send a tiny probe to elicit a fresh window
 * advertisement. Nothing queued owns that decision: heartbeat is
 * peer liveness, pacing/cwnd bound sending when sending is allowed,
 * RTO covers unacknowledged data already sent — none schedules,
 * bounds or backs off probes for data that cannot be sent at all.
 * Unbounded probing is its own failure (a probe flood spends the
 * egress/fair-share budgets the other guards protect), and resuming
 * bulk sending on a trickle of 1-cell window updates is silly-window
 * syndrome: one cell per round trip, each spending a full cell of
 * relay/egress work. This slice owns only the probe decision. It
 * sends nothing, parses no wire frames, authenticates nobody and
 * starts no timers; the caller polls admitProbe() and feeds
 * authenticated window advertisements to noteWindow().
 *
 * Semantics:
 * - Disabled (default) never withholds: noteWindow() reports state
 *   'disabled' with the caller's usableCells echoed, admitProbe()
 *   allows with reason 'disabled', and no state is held, so default
 *   behavior and wire are unchanged. State calls (forget, prune)
 *   throw while disabled, so nothing accumulates behind the flag.
 * - Enabled: noteWindow(peerId, usableCells, hasPending, nowMs)
 *   records the latest authenticated advertisement. usableCells
 *   >= minUsableCells (default 4) is 'open': bulk sending may
 *   resume and the probe episode (count and backoff) resets.
 *   usableCells in 1..minUsableCells-1 with data pending is
 *   'tiny-window': the caller must not resume bulk sending on it
 *   (silly-window avoidance) and it does NOT reset the probe
 *   episode — a peer trickling 1-cell updates can neither mint a
 *   fresh probe budget nor force cell-at-a-time sending.
 *   usableCells 0 with data pending is 'zero-window'. Either
 *   blocked state starts/continues one probe episode. No pending
 *   data is 'idle' regardless of window: no probes are owed and
 *   the episode resets, since there is nothing to deadlock.
 * - admitProbe(peerId, nowMs): the first probe of an episode is
 *   due initialProbeDelayMs (default 1000) after the episode
 *   started — never immediately, so a flapping window cannot mint
 *   instant probes — and each admitted probe schedules the next
 *   after a delay that doubles (backoffMultiplier, default 2) up
 *   to maxProbeDelayMs (default 60000). A probe carries at most
 *   probeCells (default 1) cells. Across episodes, probes to one
 *   peer are also spaced at least minProbeIntervalMs (default:
 *   initialProbeDelayMs) apart, so open/zero flapping cannot beat
 *   the backoff. After maxProbes (default 12) admitted probes in
 *   one episode, admitProbe denies 'probe-budget-exhausted' and
 *   the peer reports state 'exhausted': the caller should fail or
 *   drain the session (circuit breaker / drain coordinator own
 *   that) instead of probing forever. Only a genuinely open
 *   window or pending data clearing ends an exhausted episode.
 * - Fail-closed bounds: at most maxPeers (default 256) tracked,
 *   never evicted (eviction would forget a probe budget and mint
 *   a fresh one); a new peer at a full table gets state
 *   'tracking-full' from noteWindow and 'unknown-peer' from
 *   admitProbe, mutating nothing. admitProbe for an unknown,
 *   open or idle peer denies without creating state. forget() is
 *   the explicit counted discard; prune() expires only open/idle
 *   peers idle for stateTtlMs (default 300000) — a blocked peer
 *   with pending data is never expired, or its probe budget would
 *   silently refill.
 * - Clock regression and invalid inputs throw, mutating nothing.
 *   snapshot() is counts only: no peer IDs, no window values.
 */

const DEFAULTS = {
  enabled: false,
  maxPeers: 256,
  minUsableCells: 4,
  probeCells: 1,
  initialProbeDelayMs: 1000,
  maxProbeDelayMs: 60000,
  backoffMultiplier: 2,
  maxProbes: 12,
  minProbeIntervalMs: null, // defaults to initialProbeDelayMs
  stateTtlMs: 300000,
  maxUsableCells: 65536,
};

function isInt(v) { return Number.isInteger(v); }

function validateOptions(o) {
  if (typeof o.enabled !== 'boolean') throw new TypeError('enabled must be boolean');
  const posInt = (name, min, max) => {
    if (!isInt(o[name]) || o[name] < min || o[name] > max) {
      throw new RangeError(`${name} must be an integer in [${min}, ${max}]`);
    }
  };
  posInt('maxPeers', 1, 65536);
  posInt('minUsableCells', 1, 65536);
  posInt('probeCells', 1, 1024);
  posInt('initialProbeDelayMs', 1, 3600000);
  posInt('maxProbeDelayMs', 1, 86400000);
  posInt('maxProbes', 1, 1024);
  posInt('stateTtlMs', 1, 86400000);
  posInt('maxUsableCells', 1, 16777216);
  if (o.minProbeIntervalMs !== null) posInt('minProbeIntervalMs', 0, 3600000);
  if (typeof o.backoffMultiplier !== 'number' || !Number.isFinite(o.backoffMultiplier)
      || o.backoffMultiplier < 1 || o.backoffMultiplier > 16) {
    throw new RangeError('backoffMultiplier must be a number in [1, 16]');
  }
  if (o.maxProbeDelayMs < o.initialProbeDelayMs) {
    throw new RangeError('maxProbeDelayMs must be >= initialProbeDelayMs');
  }
  if (o.minUsableCells > o.maxUsableCells) {
    throw new RangeError('minUsableCells must be <= maxUsableCells');
  }
  if (o.probeCells >= o.minUsableCells && o.minUsableCells > 1) {
    // A probe must stay smaller than the window that counts as open,
    // or probing itself becomes the silly-window traffic.
    throw new RangeError('probeCells must be < minUsableCells');
  }
}

class EpochZeroWindowProbeGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    for (const k of Object.keys(options)) {
      if (!(k in DEFAULTS)) throw new TypeError(`unknown option: ${k}`);
    }
    this._o = { ...DEFAULTS, ...options };
    validateOptions(this._o);
    if (this._o.minProbeIntervalMs === null) {
      this._o.minProbeIntervalMs = this._o.initialProbeDelayMs;
    }
    this._peers = new Map(); // peerId -> record
    this._lastNowMs = null;
    this._c = {
      episodes: 0, windowReopens: 0, probesAdmitted: 0,
      probesDenied: 0, exhaustedEpisodes: 0, trackingFull: 0,
      forgotten: 0, pruned: 0,
    };
  }

  get enabled() { return this._o.enabled; }

  _checkClock(nowMs) {
    if (!isInt(nowMs) || nowMs < 0) throw new RangeError('nowMs must be a non-negative integer');
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('clock regression');
    }
  }

  _checkPeerId(peerId) {
    if (typeof peerId !== 'string' || peerId.length === 0 || peerId.length > 256) {
      throw new TypeError('peerId must be a non-empty string <= 256 chars');
    }
  }

  _stateOf(rec) {
    if (!rec.hasPending) return 'idle';
    if (rec.usableCells >= this._o.minUsableCells) return 'open';
    if (rec.probesSent >= this._o.maxProbes) return 'exhausted';
    return rec.usableCells === 0 ? 'zero-window' : 'tiny-window';
  }

  _resetEpisode(rec) {
    rec.episodeStartedAtMs = null;
    rec.probesSent = 0;
    rec.nextDelayMs = this._o.initialProbeDelayMs;
    rec.nextProbeDueAtMs = null;
  }

  noteWindow(peerId, usableCells, hasPending, nowMs) {
    this._checkPeerId(peerId);
    if (!isInt(usableCells) || usableCells < 0 || usableCells > this._o.maxUsableCells) {
      throw new RangeError(`usableCells must be an integer in [0, ${this._o.maxUsableCells}]`);
    }
    if (typeof hasPending !== 'boolean') throw new TypeError('hasPending must be boolean');
    this._checkClock(nowMs);
    if (!this._o.enabled) {
      return { state: 'disabled', usableCells, bulkSendAllowed: true, nextProbeDueAtMs: null };
    }
    this._lastNowMs = nowMs;
    let rec = this._peers.get(peerId);
    if (!rec) {
      if (this._peers.size >= this._o.maxPeers) {
        this._c.trackingFull += 1;
        return { state: 'tracking-full', usableCells, bulkSendAllowed: false, nextProbeDueAtMs: null };
      }
      rec = {
        usableCells, hasPending, lastSeenAtMs: nowMs,
        episodeStartedAtMs: null, probesSent: 0,
        nextDelayMs: this._o.initialProbeDelayMs,
        nextProbeDueAtMs: null, lastProbeAtMs: null,
      };
      this._peers.set(peerId, rec);
    }
    rec.usableCells = usableCells;
    rec.hasPending = hasPending;
    rec.lastSeenAtMs = nowMs;
    const state = this._stateOf(rec);
    if (state === 'open' || state === 'idle') {
      if (rec.episodeStartedAtMs !== null && state === 'open') this._c.windowReopens += 1;
      this._resetEpisode(rec);
    } else if (rec.episodeStartedAtMs === null) {
      rec.episodeStartedAtMs = nowMs;
      this._c.episodes += 1;
      let due = nowMs + this._o.initialProbeDelayMs;
      if (rec.lastProbeAtMs !== null) {
        due = Math.max(due, rec.lastProbeAtMs + this._o.minProbeIntervalMs);
      }
      rec.nextProbeDueAtMs = due;
    }
    return {
      state: this._stateOf(rec),
      usableCells,
      bulkSendAllowed: state === 'open',
      nextProbeDueAtMs: rec.nextProbeDueAtMs,
    };
  }

  admitProbe(peerId, nowMs) {
    this._checkPeerId(peerId);
    this._checkClock(nowMs);
    if (!this._o.enabled) {
      return { allow: true, reason: 'disabled', probeCells: this._o.probeCells, nextProbeDueAtMs: null };
    }
    const deny = (reason, nextProbeDueAtMs = null) => {
      this._c.probesDenied += 1;
      return { allow: false, reason, probeCells: 0, nextProbeDueAtMs };
    };
    this._lastNowMs = nowMs;
    const rec = this._peers.get(peerId);
    if (!rec) return deny('unknown-peer');
    const state = this._stateOf(rec);
    if (state === 'open') return deny('window-open');
    if (state === 'idle') return deny('no-pending-data');
    if (state === 'exhausted') return deny('probe-budget-exhausted');
    if (nowMs < rec.nextProbeDueAtMs) return deny('probe-not-due', rec.nextProbeDueAtMs);
    rec.probesSent += 1;
    rec.lastProbeAtMs = nowMs;
    rec.lastSeenAtMs = nowMs;
    this._c.probesAdmitted += 1;
    if (rec.probesSent >= this._o.maxProbes) {
      rec.nextProbeDueAtMs = null;
      this._c.exhaustedEpisodes += 1;
    } else {
      rec.nextDelayMs = Math.min(
        this._o.maxProbeDelayMs,
        Math.ceil(rec.nextDelayMs * this._o.backoffMultiplier),
      );
      rec.nextProbeDueAtMs = Math.max(
        nowMs + rec.nextDelayMs,
        nowMs + this._o.minProbeIntervalMs,
      );
    }
    return {
      allow: true, reason: state, probeCells: this._o.probeCells,
      probesSent: rec.probesSent, nextProbeDueAtMs: rec.nextProbeDueAtMs,
    };
  }

  forget(peerId) {
    this._checkPeerId(peerId);
    if (!this._o.enabled) throw new Error('disabled: no state held');
    if (this._peers.delete(peerId)) { this._c.forgotten += 1; return true; }
    return false;
  }

  prune(nowMs) {
    this._checkClock(nowMs);
    if (!this._o.enabled) throw new Error('disabled: no state held');
    this._lastNowMs = nowMs;
    let removed = 0;
    for (const [peerId, rec] of this._peers) {
      const state = this._stateOf(rec);
      if ((state === 'open' || state === 'idle')
          && nowMs - rec.lastSeenAtMs >= this._o.stateTtlMs) {
        this._peers.delete(peerId);
        removed += 1;
      }
    }
    this._c.pruned += removed;
    return removed;
  }

  snapshot() {
    const counts = { open: 0, idle: 0, zeroWindow: 0, tinyWindow: 0, exhausted: 0 };
    for (const rec of this._peers.values()) {
      const s = this._stateOf(rec);
      if (s === 'zero-window') counts.zeroWindow += 1;
      else if (s === 'tiny-window') counts.tinyWindow += 1;
      else counts[s] += 1;
    }
    return {
      enabled: this._o.enabled,
      peers: this._peers.size,
      ...counts,
      episodes: this._c.episodes,
      windowReopens: this._c.windowReopens,
      probesAdmitted: this._c.probesAdmitted,
      probesDenied: this._c.probesDenied,
      exhaustedEpisodes: this._c.exhaustedEpisodes,
      trackingFull: this._c.trackingFull,
      forgotten: this._c.forgotten,
      pruned: this._c.pruned,
    };
  }
}

export { EpochZeroWindowProbeGuard };
