
/**
 * EpochTransitionGuard — opt-in, unwired, default off, no timers.
 *
 * Receiver-side epoch-acceptance policy for the epoch plane. The
 * queued sender-side sequence allocator (night22) rolls a peer to a
 * strictly greater epoch and restarts seq, and the queued duplicate
 * suppressor (night21) rejects replays inside one epoch's window,
 * but nothing on the receiver decides which epoch a cell may belong
 * to. Without that, a captured cell from a dead epoch can be
 * replayed after rollover (its seq is fresh again in the new epoch),
 * and a forged far-future epoch can pin receiver state — while a
 * hard cutover with no grace drops honest in-flight cells from the
 * previous epoch and forces needless NACK repair. This slice owns
 * only that acceptance decision. It sends nothing, parses no wire
 * frames, authenticates nobody, and starts no timers.
 *
 * Semantics:
 * - Disabled (default) never withholds: classify() accepts with
 *   reason 'disabled' and holds no state, so default behavior/wire
 *   are unchanged. register/advance/expireGrace/unregister/abandon
 *   throw while disabled, so no state accumulates behind the flag.
 * - Enabled: register(peerId, epoch, nowMs) pins the peer's current
 *   epoch. classify(peerId, epoch, nowMs) accepts exactly the
 *   current epoch ('current') plus, during a bounded grace window
 *   after an advance, the immediately previous epoch
 *   ('previous-grace'). Anything older is 'stale-epoch', a previous
 *   epoch past its deadline is 'grace-expired', and anything newer
 *   than current is 'future-epoch' — the data plane never advances
 *   state, so a forged future epoch cannot pin or roll the peer;
 *   only the caller's authenticated control path may advance().
 * - advance(peerId, newEpoch, nowMs) requires a strictly greater
 *   epoch, at most maxEpochJump (default 1) ahead, so a forged or
 *   corrupted rotation cannot skip the peer into an epoch honest
 *   cells will never match. The old current becomes the single
 *   retained previous epoch with deadline nowMs + graceMs (default
 *   5000, exclusive: at the deadline grace is over; graceMs 0 means
 *   no grace at all). Advancing again discards the older previous
 *   epoch immediately — at most two epochs are ever acceptable.
 * - Grace is also count-bounded: at most maxGraceCells (default 64,
 *   mirroring the reorder buffer) previous-epoch cells are accepted
 *   per transition, so the grace window is not an unbounded replay
 *   channel; beyond that, 'grace-exhausted'. The counter resets on
 *   each advance and is spent only on accepted grace cells.
 * - expireGrace(peerId, nowMs) is the timer-free poll: it drops a
 *   previous epoch whose deadline has passed and reports whether it
 *   did. classify() enforces the deadline whether or not it runs.
 * - Bounds fail closed with nothing mutated on rejection: peer
 *   table maxPeers (default 256); epoch space 0..2^32-1; unknown
 *   peer throws creating nothing; duplicate register throws;
 *   per-peer clock regression throws unmutated (time never rewinds
 *   a grace deadline back open); deadline overflow throws.
 * - unregister() throws while a previous epoch is still retained
 *   (the peer must not vanish mid-transition owing grace state);
 *   expireGrace() past the deadline or abandon() — the explicit,
 *   counted discard — clears the way.
 * - snapshot() counts only — no peer IDs, no epochs.
 *
 * Caller contract: register only authenticated peers with the epoch
 * from the authenticated session/genesis, advance only on an
 * authenticated rotation signal (never on a data-plane cell), and
 * classify before the reorder receiver / duplicate suppressor so a
 * stale-epoch cell never reaches seq state. Acceptance here is not
 * delivery: budgets, circuit breaker, and seq guards still apply.
 *
 * Non-claims: not authentication, key rotation, a sender, timer,
 * congestion/flow control, or wire format; not persistence (restart
 * forgets transitions, so the caller re-registers from the session
 * epoch and grace simply does not survive — fail-closed, never
 * fail-open); no WAN/NAT/public-network claim. Local evidence only;
 * the external 72h canary remains a separate gate.
 */

const DEFAULT_MAX_PEERS = 256;
const DEFAULT_GRACE_MS = 5000;
const DEFAULT_MAX_GRACE_CELLS = 64;
const DEFAULT_MAX_EPOCH_JUMP = 1;
const MAX_EPOCH = 4294967295; // 2^32 - 1, the epoch space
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

function validateEpoch(name, value) {
  validateInt(name, value, 0, MAX_EPOCH);
}

function validateNow(nowMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new TypeError('nowMs must be a non-negative safe integer');
  }
}

class EpochTransitionGuard {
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
    this.graceMs = opts.graceMs === undefined
      ? DEFAULT_GRACE_MS : opts.graceMs;
    this.maxGraceCells = opts.maxGraceCells === undefined
      ? DEFAULT_MAX_GRACE_CELLS : opts.maxGraceCells;
    this.maxEpochJump = opts.maxEpochJump === undefined
      ? DEFAULT_MAX_EPOCH_JUMP : opts.maxEpochJump;
    validateInt('maxPeers', this.maxPeers, 1, 65536);
    validateInt('graceMs', this.graceMs, 0, 3600000);
    validateInt('maxGraceCells', this.maxGraceCells, 1, 4096);
    validateInt('maxEpochJump', this.maxEpochJump, 1, 1024);
    this.peers = new Map();
    this.counters = {
      registered: 0, advances: 0, acceptedCurrent: 0,
      acceptedGrace: 0, rejectedStale: 0, rejectedFuture: 0,
      rejectedGraceExpired: 0, rejectedGraceExhausted: 0,
      graceExpired: 0, abandoned: 0, unregistered: 0,
    };
  }

  _requireEnabled(op) {
    if (!this.enabled) {
      throw new Error('EpochTransitionGuard disabled: ' + op);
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

  register(peerId, epoch, nowMs) {
    this._requireEnabled('register');
    validatePeerId(peerId);
    validateEpoch('epoch', epoch);
    validateNow(nowMs);
    if (this.peers.has(peerId)) throw new Error('peer already registered');
    if (this.peers.size >= this.maxPeers) {
      throw new Error('peer table full');
    }
    this.peers.set(peerId, {
      current: epoch, previous: null, graceDeadlineMs: null,
      graceCellsUsed: 0, lastNowMs: nowMs,
    });
    this.counters.registered += 1;
    return { registered: true };
  }

  advance(peerId, newEpoch, nowMs) {
    this._requireEnabled('advance');
    validateEpoch('newEpoch', newEpoch);
    const peer = this._peer(peerId, nowMs);
    if (newEpoch <= peer.current) {
      throw new Error('epoch must strictly increase');
    }
    if (newEpoch - peer.current > this.maxEpochJump) {
      throw new Error('epoch jump exceeds maxEpochJump');
    }
    const deadline = nowMs + this.graceMs;
    if (!Number.isSafeInteger(deadline)) {
      throw new Error('grace deadline overflow');
    }
    peer.previous = peer.current;
    peer.current = newEpoch;
    peer.graceDeadlineMs = deadline;
    peer.graceCellsUsed = 0;
    peer.lastNowMs = nowMs;
    this.counters.advances += 1;
    return { advanced: true, graceDeadlineMs: deadline };
  }

  classify(peerId, epoch, nowMs) {
    if (!this.enabled) {
      return { accepted: true, reason: 'disabled' };
    }
    validateEpoch('epoch', epoch);
    const peer = this._peer(peerId, nowMs);
    peer.lastNowMs = nowMs;
    if (epoch === peer.current) {
      this.counters.acceptedCurrent += 1;
      return { accepted: true, reason: 'current' };
    }
    if (peer.previous !== null && epoch === peer.previous) {
      if (nowMs >= peer.graceDeadlineMs) {
        this.counters.rejectedGraceExpired += 1;
        return { accepted: false, reason: 'grace-expired' };
      }
      if (peer.graceCellsUsed >= this.maxGraceCells) {
        this.counters.rejectedGraceExhausted += 1;
        return { accepted: false, reason: 'grace-exhausted' };
      }
      peer.graceCellsUsed += 1;
      this.counters.acceptedGrace += 1;
      return {
        accepted: true, reason: 'previous-grace',
        graceCellsRemaining: this.maxGraceCells - peer.graceCellsUsed,
      };
    }
    if (epoch < peer.current) {
      this.counters.rejectedStale += 1;
      return { accepted: false, reason: 'stale-epoch' };
    }
    this.counters.rejectedFuture += 1;
    return { accepted: false, reason: 'future-epoch' };
  }

  expireGrace(peerId, nowMs) {
    this._requireEnabled('expireGrace');
    const peer = this._peer(peerId, nowMs);
    peer.lastNowMs = nowMs;
    if (peer.previous !== null && nowMs >= peer.graceDeadlineMs) {
      peer.previous = null;
      peer.graceDeadlineMs = null;
      peer.graceCellsUsed = 0;
      this.counters.graceExpired += 1;
      return { expired: true };
    }
    return { expired: false };
  }

  unregister(peerId) {
    this._requireEnabled('unregister');
    validatePeerId(peerId);
    const peer = this.peers.get(peerId);
    if (!peer) throw new Error('unknown peer');
    if (peer.previous !== null) {
      throw new Error('previous epoch still retained; expire or abandon');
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
    let inGrace = 0;
    for (const peer of this.peers.values()) {
      if (peer.previous !== null) inGrace += 1;
    }
    return {
      enabled: this.enabled,
      peers: this.peers.size,
      peersInGrace: inGrace,
      ...this.counters,
    };
  }
}

export { EpochTransitionGuard, MAX_EPOCH };
