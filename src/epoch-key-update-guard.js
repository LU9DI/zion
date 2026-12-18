
/**
 * EpochKeyUpdateGuard — opt-in, unwired, default off, no timers.
 *
 * Key-update protocol state machine for the epoch plane,
 * RFC 9001 §6 style. The key-usage guard (night35) decides WHEN
 * an epoch's key material is spent (rekeyRequired / rekey-advised)
 * and the transition guard (night31) decides which epoch a
 * receiver accepts — but nothing owns HOW an update proceeds, and
 * unchecked that fails four ways:
 * (a) initiating an update before the handshake is confirmed, or
 *     a second update before the peer acked a cell sent under the
 *     current keys, leaves both sides unable to tell which key
 *     generation a phase bit refers to;
 * (b) a peer that flips its key phase repeatedly (buggy or
 *     hostile) forces unbounded rekey churn — CPU and state —
 *     unless a second peer update before our ACK, or updates
 *     faster than a floor interval, latch the connection failed;
 * (c) discarding old keys the instant new keys appear drops
 *     in-flight cells protected with them, while keeping old keys
 *     forever defeats the update; old keys need a bounded grace
 *     window after which a previous-phase cell is stale and must
 *     be dropped, fail-closed;
 * (d) simultaneous updates (both sides flip at once) are
 *     ambiguous for phase-bit accounting, so they latch failed
 *     rather than guess a generation.
 * This guard is that accounting decision and nothing else: it
 * derives no keys, encrypts/decrypts nothing, parses no wire and
 * schedules nothing — the caller owns key material, AEAD, frame
 * parsing/sending and any timer (it polls canDiscardOldKeys).
 *
 * Semantics (one instance per peer/connection; only counts, a
 * phase bit and caller-supplied timestamps cross the API):
 * - Disabled (default) holds no state: every method returns
 *   status 'disabled' and accounts nothing, so default behavior
 *   and wire are unchanged. reset() throws.
 * - Generation starts at 0, phase = generation % 2. Every accepted
 *   update (ours or the peer's) increments generation by exactly
 *   one and flips the phase; generations never regress or skip.
 * - noteHandshakeConfirmed(nowMs) is idempotent. initiate(nowMs)
 *   is denied (no mutation beyond counters/clock) with a reason
 *   when: handshake not confirmed, our previous update is still
 *   unacked, a peer update is still unacked by us, fewer than
 *   minCellsBetweenUpdates cells were sent since the last update
 *   (noteCellsSent feeds the count), or minUpdateIntervalMs has
 *   not elapsed since the last update. On success our update is
 *   in flight until noteUpdateAcked(nowMs) — the caller asserts
 *   the peer acked a cell protected with the new keys; acking
 *   with nothing in flight is a caller bug and throws unmutated.
 * - notePeerUpdate(nowMs): the peer flipped its phase. Accepted
 *   updates owe an ACK: noteAckSent(nowMs) clears the obligation
 *   (acking with none owed throws unmutated), and we may not
 *   initiate our own update until it is cleared. Peer protocol
 *   violations latch state 'failed' (reported, not thrown; clears
 *   only via reset(), never by later good events):
 *     * peer update before handshake confirmation;
 *     * peer update while our own update is in flight
 *       (simultaneous update — ambiguous, fail-closed);
 *     * a second peer update before we acked the first;
 *     * peer updates closer than minPeerUpdateIntervalMs
 *       (rekey-churn flood bound).
 *   A latching event mutates nothing except the latch/counters.
 * - Old-key grace: each accepted update sets a discard deadline
 *   nowMs + oldKeyGraceMs. classifyPhase(bit, nowMs) returns
 *   'current' for the live phase, 'previous' for the other phase
 *   only while generation >= 1, old keys not yet discarded and
 *   nowMs is before the deadline, else 'stale' (drop the cell).
 *   canDiscardOldKeys(nowMs) / noteOldKeysDiscarded(nowMs) gate
 *   the caller's key destruction; discarding early or with no
 *   old keys held throws unmutated.
 * - Invalid input (types, ranges, unknown fields) and clock
 *   regression throw, mutating nothing. snapshot() is counts
 *   only plus state/flags: no peer IDs, no key material, no
 *   timestamps.
 *
 * Non-claims: decides only — no key derivation, no AEAD, no wire
 * parsing, no frame sending, no timers, and no WAN/NAT/public-
 * network claim. It cannot tell a buggy peer from a hostile one
 * (same safe outcome: latch failed, stop trusting its updates).
 * Whether updates interoperate on real paths is a canary
 * question; the external 72h canary remains Lucas's gate
 * (hosts/cost/CA/genesis/TTL). Unwired and off by default, this
 * changes no default behavior.
 */

const DEFAULT_MIN_CELLS_BETWEEN_UPDATES = 1024;
const DEFAULT_MIN_UPDATE_INTERVAL_MS = 1000;
const DEFAULT_MIN_PEER_UPDATE_INTERVAL_MS = 1000;
const DEFAULT_OLD_KEY_GRACE_MS = 3000;
const MAX_CELLS_FLOOR = 2 ** 31;
const MAX_INTERVAL_MS = 2 ** 31;
const CELLS_SATURATION = 2 ** 53 - 1;

function checkOptions(options, allowed) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('options must be an object');
  }
  for (const key of Object.keys(options)) {
    if (!allowed.has(key)) throw new TypeError(`unknown option: ${key}`);
  }
}

function checkInt(name, value, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer in [${min}, ${max}]`);
  }
}

class EpochKeyUpdateGuard {
  constructor(options = {}) {
    checkOptions(options, new Set([
      'enabled', 'minCellsBetweenUpdates', 'minUpdateIntervalMs',
      'minPeerUpdateIntervalMs', 'oldKeyGraceMs',
    ]));
    const {
      enabled = false,
      minCellsBetweenUpdates = DEFAULT_MIN_CELLS_BETWEEN_UPDATES,
      minUpdateIntervalMs = DEFAULT_MIN_UPDATE_INTERVAL_MS,
      minPeerUpdateIntervalMs = DEFAULT_MIN_PEER_UPDATE_INTERVAL_MS,
      oldKeyGraceMs = DEFAULT_OLD_KEY_GRACE_MS,
    } = options;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    checkInt('minCellsBetweenUpdates', minCellsBetweenUpdates, 0, MAX_CELLS_FLOOR);
    checkInt('minUpdateIntervalMs', minUpdateIntervalMs, 0, MAX_INTERVAL_MS);
    checkInt('minPeerUpdateIntervalMs', minPeerUpdateIntervalMs, 0, MAX_INTERVAL_MS);
    checkInt('oldKeyGraceMs', oldKeyGraceMs, 0, MAX_INTERVAL_MS);
    this.enabled = enabled;
    this.minCellsBetweenUpdates = minCellsBetweenUpdates;
    this.minUpdateIntervalMs = minUpdateIntervalMs;
    this.minPeerUpdateIntervalMs = minPeerUpdateIntervalMs;
    this.oldKeyGraceMs = oldKeyGraceMs;
    this._init();
  }

  _init() {
    this.state = 'active'; // 'active' | 'failed'
    this.generation = 0;
    this.handshakeConfirmed = false;
    this.ownUpdateInFlight = false;
    this.peerAckOwed = false;
    this.cellsSinceUpdate = 0;
    this.lastUpdateAtMs = null;
    this.lastPeerUpdateAtMs = null;
    this.oldKeyDiscardAtMs = null; // null: no old keys held
    this.lastNowMs = null;
    this.counts = {
      ownUpdates: 0, peerUpdates: 0, deniedInitiations: 0,
      updateAcks: 0, acksSent: 0, cellsSent: 0,
      phaseCurrent: 0, phasePrevious: 0, phaseStale: 0,
      oldKeysDiscarded: 0, failures: 0, rejectedAfterFailure: 0,
    };
  }

  get phase() { return this.generation % 2; }

  _checkNow(nowMs) {
    checkInt('nowMs', nowMs, 0, Number.MAX_SAFE_INTEGER);
    if (this.lastNowMs !== null && nowMs < this.lastNowMs) {
      throw new RangeError('nowMs regressed');
    }
  }

  _failedGate() {
    if (this.state !== 'failed') return null;
    this.counts.rejectedAfterFailure += 1;
    return Object.freeze({ status: 'failed', reason: 'latched-failed' });
  }

  _latch(reason) {
    this.state = 'failed';
    this.counts.failures += 1;
    return Object.freeze({ status: 'failed', reason });
  }

  _applyUpdate(nowMs) {
    this.generation += 1;
    this.cellsSinceUpdate = 0;
    this.lastUpdateAtMs = nowMs;
    this.oldKeyDiscardAtMs = nowMs + this.oldKeyGraceMs;
    if (!Number.isSafeInteger(this.oldKeyDiscardAtMs)) {
      // Deadline overflow: saturate far future rather than wrap;
      // old keys then simply never become discardable by clock.
      this.oldKeyDiscardAtMs = Number.MAX_SAFE_INTEGER;
    }
  }

  noteHandshakeConfirmed(nowMs) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    this._checkNow(nowMs);
    const failed = this._failedGate();
    if (failed) return failed;
    this.lastNowMs = nowMs;
    const already = this.handshakeConfirmed;
    this.handshakeConfirmed = true;
    return Object.freeze({ status: 'ok', alreadyConfirmed: already });
  }

  noteCellsSent(count, nowMs) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    checkInt('count', count, 1, MAX_CELLS_FLOOR);
    this._checkNow(nowMs);
    const failed = this._failedGate();
    if (failed) return failed;
    this.lastNowMs = nowMs;
    this.cellsSinceUpdate = Math.min(
      CELLS_SATURATION, this.cellsSinceUpdate + count);
    this.counts.cellsSent = Math.min(
      CELLS_SATURATION, this.counts.cellsSent + count);
    return Object.freeze({ status: 'ok' });
  }

  canInitiate(nowMs) {
    if (!this.enabled) {
      return Object.freeze({ allowed: false, reason: 'disabled' });
    }
    this._checkNow(nowMs);
    // Pure query: does not advance the clock or any counter.
    if (this.state === 'failed') {
      return Object.freeze({ allowed: false, reason: 'latched-failed' });
    }
    if (!this.handshakeConfirmed) {
      return Object.freeze({ allowed: false, reason: 'handshake-not-confirmed' });
    }
    if (this.ownUpdateInFlight) {
      return Object.freeze({ allowed: false, reason: 'update-in-flight' });
    }
    if (this.peerAckOwed) {
      return Object.freeze({ allowed: false, reason: 'peer-update-unacked' });
    }
    if (this.cellsSinceUpdate < this.minCellsBetweenUpdates) {
      return Object.freeze({ allowed: false, reason: 'cooldown-cells' });
    }
    if (this.lastUpdateAtMs !== null &&
        nowMs - this.lastUpdateAtMs < this.minUpdateIntervalMs) {
      return Object.freeze({ allowed: false, reason: 'cooldown-time' });
    }
    return Object.freeze({ allowed: true, reason: null });
  }

  initiate(nowMs) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    this._checkNow(nowMs);
    const failed = this._failedGate();
    if (failed) return failed;
    this.lastNowMs = nowMs;
    const verdict = this.canInitiate(nowMs);
    if (!verdict.allowed) {
      this.counts.deniedInitiations += 1;
      return Object.freeze({ status: 'denied', reason: verdict.reason });
    }
    this._applyUpdate(nowMs);
    this.ownUpdateInFlight = true;
    this.counts.ownUpdates += 1;
    return Object.freeze({
      status: 'ok', generation: this.generation, phase: this.phase,
    });
  }

  noteUpdateAcked(nowMs) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    this._checkNow(nowMs);
    const failed = this._failedGate();
    if (failed) return failed;
    if (!this.ownUpdateInFlight) {
      throw new RangeError('no own update in flight to ack');
    }
    this.lastNowMs = nowMs;
    this.ownUpdateInFlight = false;
    this.counts.updateAcks += 1;
    return Object.freeze({ status: 'ok', generation: this.generation });
  }

  notePeerUpdate(nowMs) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    this._checkNow(nowMs);
    const failed = this._failedGate();
    if (failed) return failed;
    this.lastNowMs = nowMs;
    if (!this.handshakeConfirmed) return this._latch('peer-update-before-handshake');
    if (this.ownUpdateInFlight) return this._latch('simultaneous-update');
    if (this.peerAckOwed) return this._latch('peer-update-before-ack');
    if (this.lastPeerUpdateAtMs !== null &&
        nowMs - this.lastPeerUpdateAtMs < this.minPeerUpdateIntervalMs) {
      return this._latch('peer-update-churn');
    }
    this._applyUpdate(nowMs);
    this.lastPeerUpdateAtMs = nowMs;
    this.peerAckOwed = true;
    this.counts.peerUpdates += 1;
    return Object.freeze({
      status: 'ok', generation: this.generation, phase: this.phase,
      ackOwed: true,
    });
  }

  noteAckSent(nowMs) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    this._checkNow(nowMs);
    const failed = this._failedGate();
    if (failed) return failed;
    if (!this.peerAckOwed) {
      throw new RangeError('no peer update awaiting our ack');
    }
    this.lastNowMs = nowMs;
    this.peerAckOwed = false;
    this.counts.acksSent += 1;
    return Object.freeze({ status: 'ok', generation: this.generation });
  }

  classifyPhase(bit, nowMs) {
    if (!this.enabled) return Object.freeze({ status: 'disabled', class: null });
    checkInt('bit', bit, 0, 1);
    this._checkNow(nowMs);
    const failed = this._failedGate();
    if (failed) return Object.freeze({ ...failed, class: null });
    this.lastNowMs = nowMs;
    let cls;
    if (bit === this.phase) cls = 'current';
    else if (this.generation >= 1 && this.oldKeyDiscardAtMs !== null &&
             nowMs < this.oldKeyDiscardAtMs) cls = 'previous';
    else cls = 'stale';
    this.counts[`phase${cls[0].toUpperCase()}${cls.slice(1)}`] += 1;
    return Object.freeze({ status: 'ok', class: cls });
  }

  canDiscardOldKeys(nowMs) {
    if (!this.enabled) return Object.freeze({ allowed: false, reason: 'disabled' });
    this._checkNow(nowMs);
    if (this.state === 'failed') {
      return Object.freeze({ allowed: false, reason: 'latched-failed' });
    }
    if (this.oldKeyDiscardAtMs === null) {
      return Object.freeze({ allowed: false, reason: 'no-old-keys' });
    }
    if (nowMs < this.oldKeyDiscardAtMs) {
      return Object.freeze({ allowed: false, reason: 'grace-not-elapsed' });
    }
    return Object.freeze({ allowed: true, reason: null });
  }

  noteOldKeysDiscarded(nowMs) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    this._checkNow(nowMs);
    const failed = this._failedGate();
    if (failed) return failed;
    const verdict = this.canDiscardOldKeys(nowMs);
    if (!verdict.allowed) {
      throw new RangeError(`old keys not discardable: ${verdict.reason}`);
    }
    this.lastNowMs = nowMs;
    this.oldKeyDiscardAtMs = null;
    this.counts.oldKeysDiscarded += 1;
    return Object.freeze({ status: 'ok' });
  }

  reset() {
    if (!this.enabled) throw new RangeError('disabled guard holds no state to reset');
    this._init();
    return Object.freeze({ status: 'ok' });
  }

  snapshot() {
    if (!this.enabled) {
      return Object.freeze({
        state: 'disabled', generation: 0, handshakeConfirmed: false,
        ownUpdateInFlight: false, peerAckOwed: false,
        oldKeysHeld: 0, counts: Object.freeze({ ...this.counts }),
      });
    }
    return Object.freeze({
      state: this.state,
      generation: this.generation,
      handshakeConfirmed: this.handshakeConfirmed,
      ownUpdateInFlight: this.ownUpdateInFlight,
      peerAckOwed: this.peerAckOwed,
      oldKeysHeld: this.oldKeyDiscardAtMs === null ? 0 : 1,
      counts: Object.freeze({ ...this.counts }),
    });
  }
}

export { EpochKeyUpdateGuard };
