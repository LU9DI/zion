
/**
 * EpochMaxDataGuard — opt-in, unwired, default off, no timers.
 *
 * Sender-side connection-level flow-control limit for the epoch
 * plane, in the spirit of QUIC MAX_DATA / DATA_BLOCKED (RFC 9000
 * sections 4.1 and 19.9/19.12): the peer advertises a cumulative
 * byte limit for all stream data on the connection; that limit
 * only ever increases, and the sender must never send new stream
 * data past it. The queued guards do not own this: receiver
 * flow credit (night18) bounds what we grant a peer, max streams
 * (night49) counts streams, final size (night53) fixes per-stream
 * ends, AIMD (night24) bounds in-flight bytes for congestion —
 * none remembers the peer's cumulative MAX_DATA, so a sender
 * could overrun the peer's receive buffer, or silently accept a
 * regressed limit and wedge (or double-spend credit it already
 * used), while passing every queued budget.
 *
 * This guard is that accounting decision and nothing else: it
 * stores no payload (only cumulative limit/sent counts), parses
 * no wire and schedules nothing — no timers; the caller reports
 * limit advertisements and asks before sending new data.
 * Retransmissions do not consume flow-control credit and must
 * NOT be reported to trySend(); only first transmission of new
 * stream-data bytes counts, matching QUIC accounting.
 *
 * Semantics (one instance per peer/connection):
 * - Disabled (default) holds no state: every method returns
 *   status 'disabled' and accounts nothing, so default behavior
 *   and wire are unchanged. reset() throws.
 * - observeLimit(limit): a peer MAX_DATA advertisement. A higher
 *   limit is accepted and clears any pending blocked state. An
 *   equal limit is an idempotent duplicate (reordering/repeat
 *   is legitimate). A lower limit latches 'failed'
 *   ('limit-regressed'): MAX_DATA is cumulative and monotonic,
 *   so regression is a protocol violation, never applied. A
 *   limit above the local hardCeiling (default 2^40 cumulative
 *   bytes) is denied unmutated ('limit-above-ceiling'): we
 *   simply never grant ourselves more than the ceiling, keeping
 *   the previous limit — fail-closed without killing the
 *   connection over a peer value we can safely ignore.
 * - trySend(bytes): admitted iff bytes fit in the remaining
 *   credit (limit - sent); on admission sent advances by bytes.
 *   Otherwise denied unmutated ('flow-control-blocked') and the
 *   pending-blocked flag is set. Partial admission never
 *   happens: the caller splits chunks itself.
 * - admitBlockedSignal(): admits one DATA_BLOCKED-style signal
 *   per distinct limit value, and only after a trySend() denial
 *   at the current limit. Denied unmutated otherwise:
 *   'not-blocked' (no denial pending) or
 *   'blocked-already-signaled' (this limit already signaled;
 *   repeats are pure overhead/amplification surface). A limit
 *   increase re-arms signaling for the new value.
 * - While failed, every mutating method returns status 'failed'
 *   with the latched reason and accounts only
 *   rejectedAfterFailure; later good advertisements never clear
 *   the latch. Only reset() clears it, restoring initialLimit.
 * - Invalid input (types, ranges, unknown option fields) throws,
 *   mutating nothing — including while failed. snapshot() is
 *   counts/flags only: no peer identity, no content.
 *
 * Non-claims: decides only — stores no payload, parses no wire,
 * enforces no per-stream limit, delivers nothing, no timers,
 * and no WAN/NAT/public-network claim. It cannot tell a buggy
 * peer from a hostile one (same safe latch/denial). Whether the
 * ceiling and initial limit fit real peers is a canary question;
 * the external 72h canary remains Lucas's gate
 * (hosts/cost/CA/genesis/TTL). Unwired and off by default, this
 * changes no default behavior.
 */

const DEFAULT_HARD_CEILING = 2 ** 40;
const KNOWN_OPTIONS = new Set(['enabled', 'initialLimit', 'hardCeiling']);

function requireCount(name, value, min) {
  if (!Number.isSafeInteger(value) || value < min) {
    throw new TypeError(`${name} must be a safe integer >= ${min}`);
  }
  return value;
}

class EpochMaxDataGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    for (const field of Object.keys(options)) {
      if (!KNOWN_OPTIONS.has(field)) {
        throw new TypeError(`unknown option: ${field}`);
      }
    }
    const {
      enabled = false,
      initialLimit = 0,
      hardCeiling = DEFAULT_HARD_CEILING,
    } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    requireCount('initialLimit', initialLimit, 0);
    requireCount('hardCeiling', hardCeiling, 0);
    if (initialLimit > hardCeiling) {
      throw new RangeError('initialLimit must not exceed hardCeiling');
    }
    this._enabled = enabled;
    this._initialLimit = initialLimit;
    this._hardCeiling = hardCeiling;
    this._clear();
  }

  _clear() {
    this._limit = this._initialLimit;
    this._sent = 0;
    this._blockedPending = false;
    this._lastSignaledLimit = null;
    this._failed = null;
    this._counters = {
      limitIncreases: 0,
      limitDuplicates: 0,
      limitAboveCeilingDenied: 0,
      sendsAccepted: 0,
      blockedAttempts: 0,
      blockedSignals: 0,
      blockedSignalDenied: 0,
      rejectedAfterFailure: 0,
      violations: { limitRegressed: 0 },
    };
  }

  _gate() {
    if (!this._enabled) return { status: 'disabled' };
    return null;
  }

  _failedGate() {
    if (this._failed !== null) {
      this._counters.rejectedAfterFailure += 1;
      return { status: 'failed', reason: this._failed };
    }
    return null;
  }

  observeLimit(limit) {
    const gate = this._gate();
    if (gate) return gate;
    requireCount('limit', limit, 0);
    const failed = this._failedGate();
    if (failed) return failed;
    if (limit < this._limit) {
      this._failed = 'limit-regressed';
      this._counters.violations.limitRegressed += 1;
      return { status: 'failed', reason: this._failed };
    }
    if (limit === this._limit) {
      this._counters.limitDuplicates += 1;
      return { status: 'accepted', duplicate: true };
    }
    if (limit > this._hardCeiling) {
      this._counters.limitAboveCeilingDenied += 1;
      return { status: 'denied', reason: 'limit-above-ceiling' };
    }
    this._limit = limit;
    this._blockedPending = false;
    this._counters.limitIncreases += 1;
    return { status: 'accepted' };
  }

  trySend(bytes) {
    const gate = this._gate();
    if (gate) return gate;
    requireCount('bytes', bytes, 1);
    const failed = this._failedGate();
    if (failed) return failed;
    if (bytes > this._limit - this._sent) {
      this._blockedPending = true;
      this._counters.blockedAttempts += 1;
      return { status: 'denied', reason: 'flow-control-blocked' };
    }
    this._sent += bytes;
    this._counters.sendsAccepted += 1;
    return { status: 'accepted' };
  }

  admitBlockedSignal() {
    const gate = this._gate();
    if (gate) return gate;
    const failed = this._failedGate();
    if (failed) return failed;
    if (!this._blockedPending) {
      this._counters.blockedSignalDenied += 1;
      return { status: 'denied', reason: 'not-blocked' };
    }
    if (this._lastSignaledLimit === this._limit) {
      this._counters.blockedSignalDenied += 1;
      return { status: 'denied', reason: 'blocked-already-signaled' };
    }
    this._lastSignaledLimit = this._limit;
    this._blockedPending = false;
    this._counters.blockedSignals += 1;
    return { status: 'accepted' };
  }

  reset() {
    if (!this._enabled) {
      throw new Error('reset() on a disabled EpochMaxDataGuard');
    }
    this._clear();
    return { status: 'accepted' };
  }

  snapshot() {
    if (!this._enabled) return { status: 'disabled' };
    return {
      status: this._failed === null ? 'active' : 'failed',
      failureReason: this._failed,
      limit: this._limit,
      sentBytes: this._sent,
      remainingBytes: this._limit - this._sent,
      hardCeiling: this._hardCeiling,
      blockedPending: this._blockedPending,
      counters: {
        ...this._counters,
        violations: { ...this._counters.violations },
      },
    };
  }
}

export { EpochMaxDataGuard };
