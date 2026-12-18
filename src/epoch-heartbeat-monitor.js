
/**
 * EpochHeartbeatMonitor — opt-in, unwired, default off.
 *
 * Per-peer liveness for the epoch plane. Queued/merged guards bound
 * permission and volume (egress, fair-share, flow credit, circuit
 * breaker on invalid frames), the idle sweeper evicts idle sessions,
 * relay health aging scores relays, and the gap watchdog deadlines a
 * wedged sequence gap — but nothing decides whether a peer is still
 * alive, when a keepalive probe is due, or when silence must fail
 * closed. Without it a vanished peer keeps its session/registry slots
 * until an unrelated sweeper fires, and senders keep spending egress
 * and congestion-window budget into a black hole.
 *
 * This slice owns only liveness arithmetic; it sends nothing, parses
 * no wire frames, and starts no timers — the caller drives tick()
 * and sends probes for the peers dueProbes() returns.
 *
 * Semantics (enabled only; disabled = records nothing, reports no
 * probes/transitions, so default behavior / wire are unchanged):
 * - observe(peerId, nowMs): authenticated inbound activity. Creates
 *   the peer (alive) or refreshes lastSeen and clears suspect back
 *   to alive. A full table fails closed for unknown peers
 *   ({accepted:false, reason:'table-full'}) and never evicts —
 *   eviction would silently resurrect a dead peer as fresh.
 * - A dead peer is NOT revived by observe(): it returns
 *   {accepted:false, reason:'dead'} and stays dead until the caller
 *   forget()s it after a fresh authenticated handshake. Late/forged
 *   traffic cannot resurrect a peer declared dead.
 * - tick(nowMs): missed = floor((nowMs - lastSeenMs) / intervalMs).
 *   missed >= deadAfterMissed => dead; >= suspectAfterMissed =>
 *   suspect; otherwise alive. Returns only the transitions since
 *   the previous tick, so the caller can stop sending to / drain a
 *   peer exactly once per state change.
 * - dueProbes(nowMs): peers (not dead) whose silence reached one
 *   interval and whose last probe is at least one interval old —
 *   at most one outstanding probe per peer per interval, so probing
 *   cannot become a flood. markProbeSent(peerId, nowMs) records it;
 *   marking a peer that is not due, unknown, or dead throws and
 *   mutates nothing.
 * - Time must be monotonic non-decreasing across calls; a regressed
 *   clock throws and mutates nothing (fail-closed against clock
 *   games extending a dead peer's life).
 * - status(peerId) reads without creating a peer ('unknown' if
 *   absent); snapshot() counts only — no peer IDs, no graph leak.
 *
 * Caller contract: observe() only for authenticated epoch traffic;
 * on a 'dead' transition stop sending and tear down via the drain /
 * registry path, then forget(); re-admit only via a new handshake.
 *
 * Non-claims: not a sender/probe wire format, not authentication,
 * not session eviction (idle sweeper), not relay scoring; no
 * WAN/NAT/public-network claim. Local evidence only; the external
 * 72h canary remains a separate gate.
 */

const DEFAULT_INTERVAL_MS = 5000;
const DEFAULT_SUSPECT_AFTER_MISSED = 2;
const DEFAULT_DEAD_AFTER_MISSED = 4;
const DEFAULT_MAX_PEERS = 256;
const MAX_PEER_ID_LENGTH = 128;

function validatePeerId(peerId) {
  if (typeof peerId !== 'string' || peerId.length === 0 ||
      peerId.length > MAX_PEER_ID_LENGTH) {
    throw new TypeError('peerId must be a non-empty string <= 128 chars');
  }
}

function validateNow(nowMs) {
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs) || nowMs < 0) {
    throw new RangeError('nowMs must be a finite number >= 0');
  }
}

function intOption(value, fallback, name, min, max) {
  const v = value === undefined ? fallback : value;
  if (!Number.isSafeInteger(v) || v < min || v > max) {
    throw new RangeError(`${name} must be a safe integer in [${min}, ${max}]`);
  }
  return v;
}

class EpochHeartbeatMonitor {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    this.enabled = options.enabled === undefined ? false : options.enabled;
    if (typeof this.enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    this.intervalMs = intOption(options.intervalMs, DEFAULT_INTERVAL_MS,
      'intervalMs', 100, 3600000);
    this.suspectAfterMissed = intOption(options.suspectAfterMissed,
      DEFAULT_SUSPECT_AFTER_MISSED, 'suspectAfterMissed', 1, 1000);
    this.deadAfterMissed = intOption(options.deadAfterMissed,
      DEFAULT_DEAD_AFTER_MISSED, 'deadAfterMissed', 1, 1000);
    if (this.deadAfterMissed <= this.suspectAfterMissed) {
      throw new RangeError('deadAfterMissed must exceed suspectAfterMissed');
    }
    this.maxPeers = intOption(options.maxPeers, DEFAULT_MAX_PEERS,
      'maxPeers', 1, 65536);
    this._peers = new Map(); // peerId -> {lastSeenMs,lastProbeMs,state}
    this._lastNowMs = null;
    this._totals = {
      observed: 0, probesSent: 0, transitions: 0,
      tableFullRejections: 0, deadRejections: 0,
    };
  }

  _advanceClock(nowMs) {
    validateNow(nowMs);
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('nowMs must be monotonic non-decreasing');
    }
    this._lastNowMs = nowMs;
  }

  _stateFor(peer, nowMs) {
    const missed = Math.floor((nowMs - peer.lastSeenMs) / this.intervalMs);
    if (missed >= this.deadAfterMissed) return 'dead';
    if (missed >= this.suspectAfterMissed) return 'suspect';
    return 'alive';
  }

  observe(peerId, nowMs) {
    validatePeerId(peerId); validateNow(nowMs);
    if (!this.enabled) return { accepted: false, reason: 'disabled' };
    this._advanceClock(nowMs);
    const peer = this._peers.get(peerId);
    if (!peer) {
      if (this._peers.size >= this.maxPeers) {
        this._totals.tableFullRejections += 1;
        return { accepted: false, reason: 'table-full' };
      }
      this._peers.set(peerId,
        { lastSeenMs: nowMs, lastProbeMs: null, state: 'alive' });
      this._totals.observed += 1;
      return { accepted: true, state: 'alive' };
    }
    if (peer.state === 'dead' || this._stateFor(peer, nowMs) === 'dead') {
      peer.state = 'dead';
      this._totals.deadRejections += 1;
      return { accepted: false, reason: 'dead' };
    }
    peer.lastSeenMs = nowMs;
    peer.lastProbeMs = null;
    peer.state = 'alive';
    this._totals.observed += 1;
    return { accepted: true, state: 'alive' };
  }

  tick(nowMs) {
    validateNow(nowMs);
    if (!this.enabled) return [];
    this._advanceClock(nowMs);
    const transitions = [];
    for (const [peerId, peer] of this._peers) {
      if (peer.state === 'dead') continue; // terminal until forget()
      const next = this._stateFor(peer, nowMs);
      if (next !== peer.state) {
        transitions.push({ peerId, from: peer.state, to: next });
        peer.state = next;
        this._totals.transitions += 1;
      }
    }
    return transitions;
  }

  dueProbes(nowMs) {
    validateNow(nowMs);
    if (!this.enabled) return [];
    this._advanceClock(nowMs);
    const due = [];
    for (const [peerId, peer] of this._peers) {
      if (peer.state === 'dead' || this._stateFor(peer, nowMs) === 'dead') continue;
      const silentMs = nowMs - peer.lastSeenMs;
      const probeAgeOk = peer.lastProbeMs === null ||
        nowMs - peer.lastProbeMs >= this.intervalMs;
      if (silentMs >= this.intervalMs && probeAgeOk) due.push(peerId);
    }
    return due;
  }

  markProbeSent(peerId, nowMs) {
    validatePeerId(peerId); validateNow(nowMs);
    if (!this.enabled) return false;
    // Validate against due set before mutating clock/state.
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('nowMs must be monotonic non-decreasing');
    }
    const peer = this._peers.get(peerId);
    if (!peer || peer.state === 'dead' ||
        this._stateFor(peer, nowMs) === 'dead' ||
        nowMs - peer.lastSeenMs < this.intervalMs ||
        (peer.lastProbeMs !== null &&
          nowMs - peer.lastProbeMs < this.intervalMs)) {
      throw new Error('peer is not due a probe');
    }
    this._lastNowMs = nowMs;
    peer.lastProbeMs = nowMs;
    this._totals.probesSent += 1;
    return true;
  }

  status(peerId) {
    validatePeerId(peerId);
    if (!this.enabled) return 'disabled';
    const peer = this._peers.get(peerId);
    return peer ? peer.state : 'unknown';
  }

  forget(peerId) {
    validatePeerId(peerId);
    if (!this.enabled) return false;
    return this._peers.delete(peerId);
  }

  snapshot() {
    const counts = { alive: 0, suspect: 0, dead: 0 };
    for (const peer of this._peers.values()) counts[peer.state] += 1;
    return {
      enabled: this.enabled,
      peers: this._peers.size,
      ...counts,
      ...this._totals,
    };
  }
}

export { EpochHeartbeatMonitor };
