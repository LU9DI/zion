
/**
 * EpochDeliveryRateEstimator — opt-in, unwired, default off,
 * no timers.
 *
 * Sender-side per-peer delivery-rate estimation for the epoch
 * plane (the ACK clock). Queued guards bound whether/how much may
 * be sent (egress, fair-share, flow credit, AIMD congestion
 * window), in what order (priority lanes) and how sends are
 * spaced in time (pacing gate) — but the pacing rate there is a
 * fixed configured constant (default 100 cells/s) and the AIMD
 * window reacts only to loss/ECN/timeout. Nothing measures the
 * rate at which cells are actually being delivered to a peer, so
 * a caller wiring pacing + cwnd has no evidence-based rate to
 * feed them: too low wastes a fast path, too high re-creates the
 * bursts pacing exists to prevent. Main's adaptive-bandwidth
 * policy is a host-level ceiling from measured uplink, not a
 * per-peer epoch delivery rate. This slice owns only that
 * measurement. It sends nothing, parses no wire frames,
 * authenticates nobody, and starts no timers.
 *
 * Semantics:
 * - Disabled (default) never fabricates a rate: estimate()
 *   returns { available: false, reason: 'disabled',
 *   milliCellsPerSec: 0 } and holds no state, so the caller keeps
 *   its configured rate and default behavior/wire are unchanged.
 *   register/noteAck/unregister/abandon throw while disabled, so
 *   no state accumulates behind the flag.
 * - Enabled: register(peerId, nowMs) anchors the peer's ACK
 *   clock. noteAck(peerId, ackedCells, nowMs) reports newly
 *   acknowledged cells (the caller feeds only authenticated
 *   cumulative/selective ACK advance, e.g. from the retransmit
 *   ledger; retransmitted or duplicate ACKs must not be counted
 *   twice — this slice cannot tell). Acked cells accumulate as
 *   pending until at least minIntervalMs (default 10) has elapsed
 *   since the anchor, then one sample is taken:
 *   rate = pendingCells / elapsed, in integer milli-cells/s.
 *   Sub-interval ACK bursts (ACK compression) therefore cannot
 *   mint an inflated instantaneous rate, and dt = 0 never divides.
 * - estimate(peerId, nowMs) is a windowed max filter (BBR-style):
 *   the highest sample still fresh within windowMs (default
 *   10000, a sample exactly windowMs old is expired). A max
 *   filter is the right shape here because app-limited or
 *   idle-tainted samples only ever underestimate the path, while
 *   expiry bounds how long a stale high rate survives a path
 *   degradation: with no fresh sample the estimate is
 *   { available: false, reason: 'no-fresh-sample' } — fail
 *   closed, the caller falls back to its configured conservative
 *   rate instead of trusting an ancient measurement forever.
 * - Every sample is capped at maxCellsPerSec (default 100000):
 *   a forged or buggy ACK report cannot push the estimate past
 *   the cap, and capped samples are counted. Per-call ackedCells
 *   is bounded by maxAckCells (default 8192) and pending
 *   accumulation by maxPendingCells (default 65536); exceeding
 *   either throws with nothing mutated.
 * - Bounds fail closed: peer table maxPeers (default 256) with
 *   no eviction, per-peer sample ring maxSamplesPerPeer
 *   (default 32, oldest sample overwritten — samples are
 *   measurements, not owed state), unknown peer throws creating
 *   nothing, duplicate register throws, per-peer clock
 *   regression throws unmutated (time never rewinds an anchor to
 *   inflate a rate).
 * - unregister() throws while acked cells are still pending
 *   un-sampled (the measurement must not silently vanish);
 *   abandon() is the explicit, counted discard.
 * - snapshot() counts only — no peer IDs, no per-peer rates.
 *
 * Caller contract: noteAck only on authenticated ACK advance for
 * that peer, in cells (shaped cells are fixed-size, so cells/s is
 * proportional to bytes/s); poll estimate() when setting the
 * pacing rate / cwnd target and treat unavailable as "keep the
 * configured rate", never as zero or infinity. The estimate is
 * evidence, not permission: egress, fair-share, flow credit,
 * cwnd and pacing still bound every send.
 *
 * Non-claims: not congestion control, pacing, flow control,
 * RTT/RTO estimation, loss detection, authentication, a sender,
 * timer, or wire format; not persistence (restart forgets all
 * samples, fail-closed to the configured rate); no claim that a
 * windowed max equals true bottleneck bandwidth under arbitrary
 * ACK manipulation — the cap and min interval bound, not
 * eliminate, that risk, which is why only authenticated ACK
 * advance may be fed in. No WAN/NAT/public-network claim; local
 * evidence only, the external 72h canary remains a separate gate.
 */

const DEFAULT_MAX_PEERS = 256;
const DEFAULT_MIN_INTERVAL_MS = 10;
const DEFAULT_WINDOW_MS = 10000;
const DEFAULT_MAX_CELLS_PER_SEC = 100000;
const DEFAULT_MAX_ACK_CELLS = 8192;
const DEFAULT_MAX_PENDING_CELLS = 65536;
const DEFAULT_MAX_SAMPLES_PER_PEER = 32;
const MAX_PEER_ID_LENGTH = 128;

function validatePeerId(peerId) {
  if (typeof peerId !== 'string' || peerId.length === 0 ||
      peerId.length > MAX_PEER_ID_LENGTH) {
    throw new TypeError('peerId must be a non-empty string <= 128 chars');
  }
}

function validateInt(name, value, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new TypeError(
      name + ' must be a safe integer in [' + min + ', ' + max + ']');
  }
}

function validateNow(nowMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new TypeError('nowMs must be a non-negative safe integer');
  }
}

class EpochDeliveryRateEstimator {
  constructor(options) {
    const opts = options || {};
    if (typeof opts !== 'object' || Array.isArray(opts)) {
      throw new TypeError('options must be an object');
    }
    this.enabled = opts.enabled === undefined ? false : opts.enabled;
    if (typeof this.enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    this.maxPeers = opts.maxPeers === undefined
      ? DEFAULT_MAX_PEERS : opts.maxPeers;
    this.minIntervalMs = opts.minIntervalMs === undefined
      ? DEFAULT_MIN_INTERVAL_MS : opts.minIntervalMs;
    this.windowMs = opts.windowMs === undefined
      ? DEFAULT_WINDOW_MS : opts.windowMs;
    this.maxCellsPerSec = opts.maxCellsPerSec === undefined
      ? DEFAULT_MAX_CELLS_PER_SEC : opts.maxCellsPerSec;
    this.maxAckCells = opts.maxAckCells === undefined
      ? DEFAULT_MAX_ACK_CELLS : opts.maxAckCells;
    this.maxPendingCells = opts.maxPendingCells === undefined
      ? DEFAULT_MAX_PENDING_CELLS : opts.maxPendingCells;
    this.maxSamplesPerPeer = opts.maxSamplesPerPeer === undefined
      ? DEFAULT_MAX_SAMPLES_PER_PEER : opts.maxSamplesPerPeer;
    validateInt('maxPeers', this.maxPeers, 1, 65536);
    validateInt('minIntervalMs', this.minIntervalMs, 1, 60000);
    validateInt('windowMs', this.windowMs, 1, 3600000);
    if (this.windowMs < this.minIntervalMs) {
      throw new TypeError('windowMs must be >= minIntervalMs');
    }
    validateInt('maxCellsPerSec', this.maxCellsPerSec, 1, 10000000);
    validateInt('maxAckCells', this.maxAckCells, 1, 1048576);
    validateInt('maxPendingCells', this.maxPendingCells, 1, 16777216);
    if (this.maxPendingCells < this.maxAckCells) {
      throw new TypeError('maxPendingCells must be >= maxAckCells');
    }
    validateInt('maxSamplesPerPeer', this.maxSamplesPerPeer, 1, 1024);
    this.peers = new Map();
    this.counters = {
      registered: 0, ackReports: 0, ackedCells: 0, samples: 0,
      cappedSamples: 0, expiredSamples: 0, estimatesAvailable: 0,
      estimatesUnavailable: 0, abandoned: 0, unregistered: 0,
    };
  }

  _requireEnabled(op) {
    if (!this.enabled) {
      throw new Error('EpochDeliveryRateEstimator disabled: ' + op);
    }
  }

  _peer(peerId, nowMs) {
    validatePeerId(peerId);
    validateNow(nowMs);
    const peer = this.peers.get(peerId);
    if (!peer) throw new Error('unknown peer');
    if (nowMs < peer.lastNowMs) {
      throw new Error('clock regression');
    }
    return peer;
  }

  _prune(peer, nowMs) {
    const before = peer.samples.length;
    peer.samples = peer.samples.filter(
      (s) => nowMs - s.atMs < this.windowMs);
    this.counters.expiredSamples += before - peer.samples.length;
  }

  register(peerId, nowMs) {
    this._requireEnabled('register');
    validatePeerId(peerId);
    validateNow(nowMs);
    if (this.peers.has(peerId)) throw new Error('peer already registered');
    if (this.peers.size >= this.maxPeers) {
      throw new Error('peer table full');
    }
    this.peers.set(peerId, {
      anchorMs: nowMs, pendingCells: 0, samples: [], lastNowMs: nowMs,
    });
    this.counters.registered += 1;
    return { registered: true };
  }

  noteAck(peerId, ackedCells, nowMs) {
    this._requireEnabled('noteAck');
    validateInt('ackedCells', ackedCells, 1, this.maxAckCells);
    const peer = this._peer(peerId, nowMs);
    if (peer.pendingCells + ackedCells > this.maxPendingCells) {
      throw new Error('pending acked cells exceed maxPendingCells');
    }
    peer.pendingCells += ackedCells;
    peer.lastNowMs = nowMs;
    this.counters.ackReports += 1;
    this.counters.ackedCells += ackedCells;
    const elapsedMs = nowMs - peer.anchorMs;
    if (elapsedMs < this.minIntervalMs) {
      return { sampled: false, reason: 'accumulating',
        pendingCells: peer.pendingCells };
    }
    // pendingCells <= 16777216, so pending * 1e6 stays a safe integer.
    let milliCellsPerSec = Math.floor(
      (peer.pendingCells * 1000000) / elapsedMs);
    const capMilli = this.maxCellsPerSec * 1000;
    let capped = false;
    if (milliCellsPerSec > capMilli) {
      milliCellsPerSec = capMilli;
      capped = true;
      this.counters.cappedSamples += 1;
    }
    this._prune(peer, nowMs);
    peer.samples.push({ atMs: nowMs, milliCellsPerSec });
    if (peer.samples.length > this.maxSamplesPerPeer) {
      peer.samples.shift();
    }
    peer.pendingCells = 0;
    peer.anchorMs = nowMs;
    this.counters.samples += 1;
    return { sampled: true, milliCellsPerSec, capped,
      elapsedMs };
  }

  estimate(peerId, nowMs) {
    if (!this.enabled) {
      return { available: false, reason: 'disabled',
        milliCellsPerSec: 0, cellsPerSec: 0, freshSamples: 0 };
    }
    const peer = this._peer(peerId, nowMs);
    peer.lastNowMs = nowMs;
    this._prune(peer, nowMs);
    if (peer.samples.length === 0) {
      this.counters.estimatesUnavailable += 1;
      return { available: false, reason: 'no-fresh-sample',
        milliCellsPerSec: 0, cellsPerSec: 0, freshSamples: 0 };
    }
    let best = 0;
    let newestMs = 0;
    for (const s of peer.samples) {
      if (s.milliCellsPerSec > best) best = s.milliCellsPerSec;
      if (s.atMs > newestMs) newestMs = s.atMs;
    }
    this.counters.estimatesAvailable += 1;
    return { available: true, reason: 'windowed-max',
      milliCellsPerSec: best,
      cellsPerSec: Math.floor(best / 1000),
      freshSamples: peer.samples.length,
      newestSampleAgeMs: nowMs - newestMs };
  }

  unregister(peerId) {
    this._requireEnabled('unregister');
    validatePeerId(peerId);
    const peer = this.peers.get(peerId);
    if (!peer) throw new Error('unknown peer');
    if (peer.pendingCells > 0) {
      throw new Error('pending acked cells un-sampled; sample or abandon');
    }
    this.peers.delete(peerId);
    this.counters.unregistered += 1;
    return { unregistered: true };
  }

  abandon(peerId) {
    this._requireEnabled('abandon');
    validatePeerId(peerId);
    if (!this.peers.delete(peerId)) throw new Error('unknown peer');
    this.counters.abandoned += 1;
    return { abandoned: true };
  }

  snapshot() {
    let peersWithSamples = 0;
    let pendingCells = 0;
    for (const peer of this.peers.values()) {
      if (peer.samples.length > 0) peersWithSamples += 1;
      pendingCells += peer.pendingCells;
    }
    return {
      enabled: this.enabled,
      peers: this.peers.size,
      peersWithSamples,
      pendingCells,
      ...this.counters,
    };
  }
}

export { EpochDeliveryRateEstimator };
