
/**
 * EpochPendingHandshakeGuard — opt-in, unwired, default off, no timers.
 *
 * Bounded, expiring table of in-flight (not yet established) epoch
 * handshakes. The queued guards register established sessions, sweep
 * idle ones, damp join flaps, waitlist admissions, revoke peers and
 * issue resumption tickets, but nothing owns the window between
 * "handshake started" and "session established". That window is the
 * classic slowloris surface: a peer that starts handshakes and never
 * finishes pins a slot (and whatever buffers the caller allocated
 * per attempt) forever, and a peer that re-starts the same attempt
 * can keep refreshing its own deadline. Unbounded in-flight attempts
 * are also a memory surface. This slice owns only the pending-
 * attempt lifecycle decision and its bounds. It generates no
 * randomness (the caller supplies a high-entropy attemptId from its
 * own CSPRNG), parses no wire frames, authenticates nobody by
 * itself, sends nothing and starts no timers; the caller polls
 * prune() to reclaim expired attempts.
 *
 * Semantics:
 * - Disabled (default) never withholds: begin()/complete() return
 *   status 'disabled' and hold no state, so default behavior and
 *   wire are unchanged. State calls (abort, abortPeer, prune) throw
 *   while disabled, so nothing accumulates behind the flag.
 * - Enabled: begin(peerId, attemptId, epoch, nowMs) records an
 *   attempt bound to exactly that peer and epoch, expiring at
 *   nowMs + handshakeTimeoutMs. attemptId must be a string of
 *   16..128 chars (a floor against guessable attempts; entropy
 *   itself is the caller's job). An attemptId already live for ANY
 *   peer is 'duplicate' and mutates nothing — in particular it does
 *   NOT extend the deadline, so re-beginning cannot keep a stalled
 *   handshake alive, and one peer cannot rebind or burn another's
 *   attempt. Expired attempts are swept (counted) before bounds are
 *   checked, so a table full of corpses does not deny fresh begins.
 * - Bounds fail closed, never evict: at most maxPeers peers with
 *   pending attempts, maxAttemptsPerPeer per peer,
 *   maxAttemptsGlobal overall. Crossing any bound denies whole
 *   ('table-full', 'peer-attempt-limit', 'global-attempt-limit');
 *   evicting a live attempt to make room would let begin floods
 *   flush other peers' in-flight handshakes.
 * - complete(peerId, attemptId, epoch, nowMs) is single-use:
 *   success ('completed') removes the attempt, so it can never
 *   establish twice. Unknown attempt: 'unknown'. Attempt bound to a
 *   different peer: 'peer-mismatch', NOT consumed — a wrong-peer
 *   presentation must not burn the rightful owner's attempt. Epoch
 *   different from the begin epoch: 'epoch-mismatch', not consumed
 *   (a handshake is negotiated for one epoch; after rollover the
 *   caller starts a fresh attempt rather than completing a stale
 *   negotiation into the new epoch). Expiry is absolute: valid
 *   while nowMs < begunAtMs + handshakeTimeoutMs, at or after that
 *   'expired' and the attempt is dropped (counted). Nothing extends
 *   an attempt's life.
 * - abort/abortPeer are explicit counted discards (e.g. transport
 *   closed mid-handshake). prune(nowMs) drops every expired attempt
 *   and returns how many.
 * - Clock regression and invalid inputs throw, mutating nothing.
 *   snapshot() is counts only: no peer or attempt IDs.
 */

const DEFAULTS = {
  enabled: false,
  maxPeers: 64,
  maxAttemptsPerPeer: 2,
  maxAttemptsGlobal: 128,
  handshakeTimeoutMs: 10000,
};

function validateOptions(o) {
  if (typeof o.enabled !== 'boolean') throw new TypeError('enabled must be boolean');
  const intIn = (name, min, max) => {
    if (!Number.isInteger(o[name]) || o[name] < min || o[name] > max) {
      throw new RangeError(`${name} must be an integer in [${min}, ${max}]`);
    }
  };
  intIn('maxPeers', 1, 65536);
  intIn('maxAttemptsPerPeer', 1, 1024);
  intIn('maxAttemptsGlobal', 1, 1048576);
  intIn('handshakeTimeoutMs', 1, 86400000);
  // maxAttemptsGlobal may legitimately be tighter than
  // maxPeers * maxAttemptsPerPeer; whichever bound hits first denies.
}

function checkPeerId(peerId) {
  if (typeof peerId !== 'string' || peerId.length === 0 || peerId.length > 128) {
    throw new TypeError('peerId must be a string of 1..128 chars');
  }
}
function checkAttemptId(attemptId) {
  if (typeof attemptId !== 'string' || attemptId.length < 16 || attemptId.length > 128) {
    throw new TypeError('attemptId must be a string of 16..128 chars');
  }
}
function checkEpoch(epoch) {
  if (!Number.isSafeInteger(epoch) || epoch < 0) {
    throw new TypeError('epoch must be a non-negative safe integer');
  }
}
function checkNow(nowMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new TypeError('nowMs must be a non-negative safe integer');
  }
}

class EpochPendingHandshakeGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    for (const k of Object.keys(options)) {
      if (!(k in DEFAULTS)) throw new TypeError(`unknown option: ${k}`);
    }
    this._o = { ...DEFAULTS, ...options };
    validateOptions(this._o);
    // attemptId -> { peerId, epoch, begunAtMs }
    this._attempts = new Map();
    // peerId -> Set(attemptId)
    this._byPeer = new Map();
    this._lastNowMs = null;
    this._counts = {
      begun: 0, completed: 0, denied: 0, duplicate: 0,
      unknown: 0, peerMismatch: 0, epochMismatch: 0,
      expired: 0, aborted: 0,
    };
  }

  _advanceClock(nowMs) {
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('clock regression');
    }
    this._lastNowMs = nowMs;
  }

  _isExpired(a, nowMs) {
    return nowMs >= a.begunAtMs + this._o.handshakeTimeoutMs;
  }

  _drop(attemptId) {
    const a = this._attempts.get(attemptId);
    if (!a) return false;
    this._attempts.delete(attemptId);
    const set = this._byPeer.get(a.peerId);
    if (set) {
      set.delete(attemptId);
      if (set.size === 0) this._byPeer.delete(a.peerId);
    }
    return true;
  }

  _sweepExpired(nowMs) {
    let n = 0;
    for (const [attemptId, a] of this._attempts) {
      if (this._isExpired(a, nowMs)) {
        this._drop(attemptId);
        n++;
      }
    }
    this._counts.expired += n;
    return n;
  }

  begin(peerId, attemptId, epoch, nowMs) {
    checkPeerId(peerId);
    checkAttemptId(attemptId);
    checkEpoch(epoch);
    checkNow(nowMs);
    if (!this._o.enabled) return { status: 'disabled' };
    this._advanceClock(nowMs);
    this._sweepExpired(nowMs);
    if (this._attempts.has(attemptId)) {
      this._counts.duplicate++;
      this._counts.denied++;
      return { status: 'duplicate' };
    }
    const set = this._byPeer.get(peerId);
    if (!set && this._byPeer.size >= this._o.maxPeers) {
      this._counts.denied++;
      return { status: 'table-full' };
    }
    if (set && set.size >= this._o.maxAttemptsPerPeer) {
      this._counts.denied++;
      return { status: 'peer-attempt-limit' };
    }
    if (this._attempts.size >= this._o.maxAttemptsGlobal) {
      this._counts.denied++;
      return { status: 'global-attempt-limit' };
    }
    this._attempts.set(attemptId, { peerId, epoch, begunAtMs: nowMs });
    if (set) set.add(attemptId);
    else this._byPeer.set(peerId, new Set([attemptId]));
    this._counts.begun++;
    return { status: 'begun', expiresAtMs: nowMs + this._o.handshakeTimeoutMs };
  }

  complete(peerId, attemptId, epoch, nowMs) {
    checkPeerId(peerId);
    checkAttemptId(attemptId);
    checkEpoch(epoch);
    checkNow(nowMs);
    if (!this._o.enabled) return { status: 'disabled' };
    this._advanceClock(nowMs);
    const a = this._attempts.get(attemptId);
    if (!a) {
      this._counts.unknown++;
      this._counts.denied++;
      return { status: 'unknown' };
    }
    if (this._isExpired(a, nowMs)) {
      this._drop(attemptId);
      this._counts.expired++;
      this._counts.denied++;
      return { status: 'expired' };
    }
    if (a.peerId !== peerId) {
      this._counts.peerMismatch++;
      this._counts.denied++;
      return { status: 'peer-mismatch' };
    }
    if (epoch !== a.epoch) {
      this._counts.epochMismatch++;
      this._counts.denied++;
      return { status: 'epoch-mismatch' };
    }
    this._drop(attemptId);
    this._counts.completed++;
    return { status: 'completed', begunEpoch: a.epoch };
  }

  abort(peerId, attemptId) {
    checkPeerId(peerId);
    checkAttemptId(attemptId);
    if (!this._o.enabled) throw new Error('abort while disabled');
    const a = this._attempts.get(attemptId);
    if (!a || a.peerId !== peerId) return false;
    this._drop(attemptId);
    this._counts.aborted++;
    return true;
  }

  abortPeer(peerId) {
    checkPeerId(peerId);
    if (!this._o.enabled) throw new Error('abortPeer while disabled');
    const set = this._byPeer.get(peerId);
    if (!set) return 0;
    const ids = [...set];
    for (const id of ids) this._drop(id);
    this._counts.aborted += ids.length;
    return ids.length;
  }

  prune(nowMs) {
    checkNow(nowMs);
    if (!this._o.enabled) throw new Error('prune while disabled');
    this._advanceClock(nowMs);
    return this._sweepExpired(nowMs);
  }

  snapshot() {
    return {
      enabled: this._o.enabled,
      peers: this._byPeer.size,
      attempts: this._attempts.size,
      ...this._counts,
    };
  }
}

export { EpochPendingHandshakeGuard };
