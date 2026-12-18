
/**
 * EpochMaxStreamsGuard — opt-in, unwired, default off, no timers.
 *
 * Cumulative stream-count flow control for the epoch plane,
 * RFC 9000 §4.6 (MAX_STREAMS / STREAMS_BLOCKED) style. Neighbours
 * cover other budgets — flow-credit (night17) is receiver byte
 * credit, session registry/idle sweeper (nights 6/10) track
 * sessions, fair-share (night13) splits aggregate budgets — but
 * nothing owns how many streams a peer may ever open, and
 * unchecked that fails four ways:
 * (a) a peer opening streams without bound forces unbounded
 *     per-stream state (buffers, reassembly, scheduling) even if
 *     each stream is tiny and short-lived;
 * (b) treating the limit as "concurrently open" refunds credit on
 *     close, so a peer churning open/close forever never hits any
 *     bound — the RFC limit is cumulative: streams ever opened
 *     count, closing refunds nothing, only an explicit limit
 *     increase admits more;
 * (c) a limit that regresses (buggy or hostile MAX_STREAMS below
 *     the current value) is a flow-control error in the RFC;
 *     silently accepting it would strand already-open streams in
 *     an undefined state, so it latches the connection failed;
 * (d) without a blocked signal the sender cannot tell "peer will
 *     raise the limit" from "stuck", and re-signalling on every
 *     denied open floods the peer — one STREAMS_BLOCKED per
 *     blocked episode, cleared by a limit increase or by sending.
 * This guard is that accounting decision and nothing else: it
 * opens no stream, parses no wire, sends no frame and schedules
 * nothing — the caller owns stream objects, frame parsing/sending
 * and any policy for when to raise our advertised limit.
 *
 * Semantics (one instance per peer/connection; two independent
 * classes, 'bidi' and 'uni'; only counts cross the API):
 * - Disabled (default) holds no state: every method returns
 *   status 'disabled' (canOpen: allowed false) and accounts
 *   nothing, so default behavior and wire are unchanged.
 *   reset() throws.
 * - Sender side: the peer's cumulative limit per class starts at
 *   initialBidiLimit / initialUniLimit. openStream(kind) is
 *   denied unmutated (reason 'stream-limit', blocked episode
 *   latched for shouldSendBlocked) when streams ever opened in
 *   that class reached the limit; on success it returns the
 *   per-class sequence number (0-based, never reused).
 *   closeStream(kind) decrements active only — it never refunds
 *   cumulative credit. Closing with none active is a caller bug
 *   and throws unmutated.
 * - noteLimitUpdate(kind, newLimit): the peer raised (or
 *   retransmitted) MAX_STREAMS. Equal is an idempotent no-op.
 *   Greater raises the limit and clears any blocked episode.
 *   Smaller, or greater than maxLimitCap (our hard ceiling), is
 *   a peer protocol violation: state latches 'failed', mutating
 *   nothing else, cleared only via reset() — later good events
 *   never clear it. While failed, every mutating method returns
 *   status 'failed' and accounts only rejectedAfterFailure.
 * - Receiver side: we advertise advertisedBidiLimit /
 *   advertisedUniLimit. notePeerStreamOpened(kind) counts peer
 *   streams cumulatively against it; exceeding it latches
 *   'failed' (peer violated flow control). notePeerStreamClosed
 *   decrements peer-active only, no refund; closing with none
 *   active throws unmutated. raiseAdvertisedLimit(kind, newLimit)
 *   is our own decision: strictly increasing and within
 *   maxLimitCap, else denied unmutated with a reason (caller
 *   policy error, not a peer violation, so no latch).
 * - shouldSendBlocked(kind) is a pure query: true while a denied
 *   open has not been signalled and no limit increase cleared it.
 *   noteBlockedSent(kind) clears the episode; signalling with no
 *   episode pending throws unmutated.
 * - Invalid input (types, ranges, unknown kind/fields) throws,
 *   mutating nothing. snapshot() is counts and limits only:
 *   no peer IDs, no stream IDs, no timestamps.
 *
 * Non-claims: decides only — no stream I/O, no wire parsing, no
 * frame sending, no timers, and no WAN/NAT/public-network claim.
 * It cannot tell a buggy peer from a hostile one (same safe
 * outcome: latch failed). Whether stream limits interoperate on
 * real paths is a canary question; the external 72h canary
 * remains Lucas's gate (hosts/cost/CA/genesis/TTL). Unwired and
 * off by default, this changes no default behavior.
 */

const DEFAULT_INITIAL_LIMIT = 16;
const DEFAULT_ADVERTISED_LIMIT = 16;
const DEFAULT_MAX_LIMIT_CAP = 2 ** 20;
const KINDS = new Set(['bidi', 'uni']);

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

function checkKind(kind) {
  if (!KINDS.has(kind)) throw new TypeError("kind must be 'bidi' or 'uni'");
}

class EpochMaxStreamsGuard {
  constructor(options = {}) {
    checkOptions(options, new Set([
      'enabled', 'initialBidiLimit', 'initialUniLimit',
      'advertisedBidiLimit', 'advertisedUniLimit', 'maxLimitCap',
    ]));
    const {
      enabled = false,
      initialBidiLimit = DEFAULT_INITIAL_LIMIT,
      initialUniLimit = DEFAULT_INITIAL_LIMIT,
      advertisedBidiLimit = DEFAULT_ADVERTISED_LIMIT,
      advertisedUniLimit = DEFAULT_ADVERTISED_LIMIT,
      maxLimitCap = DEFAULT_MAX_LIMIT_CAP,
    } = options;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    checkInt('maxLimitCap', maxLimitCap, 0, 2 ** 31);
    checkInt('initialBidiLimit', initialBidiLimit, 0, maxLimitCap);
    checkInt('initialUniLimit', initialUniLimit, 0, maxLimitCap);
    checkInt('advertisedBidiLimit', advertisedBidiLimit, 0, maxLimitCap);
    checkInt('advertisedUniLimit', advertisedUniLimit, 0, maxLimitCap);
    this.enabled = enabled;
    this.maxLimitCap = maxLimitCap;
    this._initial = { bidi: initialBidiLimit, uni: initialUniLimit };
    this._advertisedInitial = { bidi: advertisedBidiLimit, uni: advertisedUniLimit };
    this._init();
  }

  _init() {
    this.state = 'active'; // 'active' | 'failed'
    this.per = {};
    for (const kind of KINDS) {
      this.per[kind] = {
        limit: this._initial[kind],       // peer's cumulative limit on us
        opened: 0,                        // ever opened by us (never refunded)
        active: 0,
        blockedPending: false,
        advertised: this._advertisedInitial[kind], // our limit on the peer
        peerOpened: 0,                    // ever opened by peer (never refunded)
        peerActive: 0,
      };
    }
    this.counts = {
      opened: 0, closed: 0, deniedOpens: 0, blockedSent: 0,
      limitUpdates: 0, limitRetransmits: 0,
      peerOpened: 0, peerClosed: 0, advertisedRaises: 0,
      deniedRaises: 0, failures: 0, rejectedAfterFailure: 0,
    };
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

  canOpen(kind) {
    if (!this.enabled) return Object.freeze({ allowed: false, reason: 'disabled' });
    checkKind(kind);
    // Pure query: mutates no counter.
    if (this.state === 'failed') {
      return Object.freeze({ allowed: false, reason: 'latched-failed' });
    }
    const p = this.per[kind];
    if (p.opened >= p.limit) {
      return Object.freeze({ allowed: false, reason: 'stream-limit' });
    }
    return Object.freeze({ allowed: true, reason: null });
  }

  openStream(kind) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    checkKind(kind);
    const failed = this._failedGate();
    if (failed) return failed;
    const p = this.per[kind];
    if (p.opened >= p.limit) {
      p.blockedPending = true;
      this.counts.deniedOpens += 1;
      return Object.freeze({ status: 'denied', reason: 'stream-limit', kind });
    }
    const sequence = p.opened;
    p.opened += 1;
    p.active += 1;
    this.counts.opened += 1;
    return Object.freeze({ status: 'ok', kind, sequence });
  }

  closeStream(kind) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    checkKind(kind);
    const failed = this._failedGate();
    if (failed) return failed;
    const p = this.per[kind];
    if (p.active === 0) throw new RangeError(`no active ${kind} stream to close`);
    p.active -= 1; // cumulative credit is NOT refunded
    this.counts.closed += 1;
    return Object.freeze({ status: 'ok', kind, active: p.active });
  }

  noteLimitUpdate(kind, newLimit) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    checkKind(kind);
    checkInt('newLimit', newLimit, 0, Number.MAX_SAFE_INTEGER);
    const failed = this._failedGate();
    if (failed) return failed;
    const p = this.per[kind];
    if (newLimit < p.limit) return this._latch('limit-regressed');
    if (newLimit > this.maxLimitCap) return this._latch('limit-over-cap');
    if (newLimit === p.limit) {
      this.counts.limitRetransmits += 1;
      return Object.freeze({ status: 'ok', kind, limit: p.limit, raised: false });
    }
    p.limit = newLimit;
    p.blockedPending = false;
    this.counts.limitUpdates += 1;
    return Object.freeze({ status: 'ok', kind, limit: p.limit, raised: true });
  }

  shouldSendBlocked(kind) {
    if (!this.enabled) return Object.freeze({ allowed: false, reason: 'disabled' });
    checkKind(kind);
    if (this.state === 'failed') {
      return Object.freeze({ allowed: false, reason: 'latched-failed' });
    }
    // Pure query: mutates no counter.
    return Object.freeze({
      allowed: this.per[kind].blockedPending,
      reason: this.per[kind].blockedPending ? null : 'not-blocked',
    });
  }

  noteBlockedSent(kind) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    checkKind(kind);
    const failed = this._failedGate();
    if (failed) return failed;
    const p = this.per[kind];
    if (!p.blockedPending) {
      throw new RangeError(`no blocked ${kind} episode to signal`);
    }
    p.blockedPending = false;
    this.counts.blockedSent += 1;
    return Object.freeze({ status: 'ok', kind });
  }

  notePeerStreamOpened(kind) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    checkKind(kind);
    const failed = this._failedGate();
    if (failed) return failed;
    const p = this.per[kind];
    if (p.peerOpened >= p.advertised) {
      return this._latch('peer-exceeded-advertised-limit');
    }
    const sequence = p.peerOpened;
    p.peerOpened += 1;
    p.peerActive += 1;
    this.counts.peerOpened += 1;
    return Object.freeze({ status: 'ok', kind, sequence });
  }

  notePeerStreamClosed(kind) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    checkKind(kind);
    const failed = this._failedGate();
    if (failed) return failed;
    const p = this.per[kind];
    if (p.peerActive === 0) {
      throw new RangeError(`no active peer ${kind} stream to close`);
    }
    p.peerActive -= 1; // cumulative credit is NOT refunded
    this.counts.peerClosed += 1;
    return Object.freeze({ status: 'ok', kind, peerActive: p.peerActive });
  }

  raiseAdvertisedLimit(kind, newLimit) {
    if (!this.enabled) return Object.freeze({ status: 'disabled' });
    checkKind(kind);
    checkInt('newLimit', newLimit, 0, Number.MAX_SAFE_INTEGER);
    const failed = this._failedGate();
    if (failed) return failed;
    const p = this.per[kind];
    if (newLimit <= p.advertised) {
      this.counts.deniedRaises += 1;
      return Object.freeze({ status: 'denied', reason: 'not-increasing', kind });
    }
    if (newLimit > this.maxLimitCap) {
      this.counts.deniedRaises += 1;
      return Object.freeze({ status: 'denied', reason: 'over-cap', kind });
    }
    p.advertised = newLimit;
    this.counts.advertisedRaises += 1;
    return Object.freeze({ status: 'ok', kind, advertised: p.advertised });
  }

  available(kind) {
    if (!this.enabled) return 0;
    checkKind(kind);
    const p = this.per[kind];
    return Math.max(0, p.limit - p.opened);
  }

  reset() {
    if (!this.enabled) throw new RangeError('disabled guard holds no state to reset');
    this._init();
    return Object.freeze({ status: 'ok' });
  }

  snapshot() {
    const per = {};
    for (const kind of KINDS) {
      const p = this.per[kind];
      per[kind] = Object.freeze(this.enabled ? {
        limit: p.limit, opened: p.opened, active: p.active,
        blockedPending: p.blockedPending ? 1 : 0,
        advertised: p.advertised, peerOpened: p.peerOpened,
        peerActive: p.peerActive,
      } : {
        limit: 0, opened: 0, active: 0, blockedPending: 0,
        advertised: 0, peerOpened: 0, peerActive: 0,
      });
    }
    return Object.freeze({
      state: this.enabled ? this.state : 'disabled',
      bidi: per.bidi,
      uni: per.uni,
      counts: Object.freeze({ ...this.counts }),
    });
  }
}

export { EpochMaxStreamsGuard };
