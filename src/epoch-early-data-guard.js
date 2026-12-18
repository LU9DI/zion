
/**
 * EpochEarlyDataGuard — opt-in, unwired, default off, no timers.
 *
 * Early-data (0-RTT style, QUIC RFC 9001 section 4.6 / RFC 9000
 * section 7.4 spirit) admission for one epoch-plane connection:
 * application data offered before the handshake completes, while
 * the peer has not yet accepted or rejected it. The queued guards
 * do not own this decision: the session-ticket guard (night39)
 * owns the resumption credential a returning peer presents, the
 * negotiation guard (night42) owns version/capability agreement,
 * the duplicate suppressor (night21) owns the receive-side packet
 * replay window, and the pending-handshake table (night40) owns
 * handshake slots — none remembers, for one connection, that
 * early data was begun, how much of it was admitted, whether the
 * peer accepted or rejected it, or that the handshake has since
 * confirmed. Without that owner a buggy caller could send
 * non-replay-safe operations as early data (they may be replayed
 * by an attacker or silently dropped on rejection), exceed any
 * sane pre-handshake byte budget, keep sending "early" after
 * rejection or after handshake confirmation, accept after
 * rejecting (or vice versa), or stretch the early window forever
 * by beginning again.
 *
 * This guard is that state machine and nothing else: it stores
 * no payload, no ticket and no peer identity, parses no wire and
 * schedules nothing — no timers; the caller supplies a monotonic
 * millisecond clock on every call and asks before sending.
 * Whether an operation is replay-safe is the caller's assertion;
 * the guard only refuses to admit early data not so asserted.
 *
 * Semantics (one instance per connection):
 * - Disabled (default) holds no state: every method returns
 *   status 'disabled' and accounts nothing, so default behavior
 *   and wire are unchanged. reset() throws.
 * - beginEarly(nowMs): from 'idle' enters 'early' and fixes the
 *   window deadline at nowMs + earlyWindowMs (default 3000).
 *   Once per connection only: a second begin is denied unmutated
 *   ('already-begun', or the terminal-state reason below), so
 *   the window can never be restarted or extended.
 * - trySendEarly(nowMs, bytes, replaySafe): admitted only in
 *   'early' or 'accepted'. replaySafe must be exactly true, else
 *   denied unmutated ('not-replay-safe') — early data may be
 *   replayed or dropped, so only idempotent operations qualify.
 *   Cumulative admitted bytes must stay within maxEarlyBytes
 *   (default 16384) and admitted messages within
 *   maxEarlyMessages (default 64); over either bound the send is
 *   denied unmutated ('early-byte-limit' /
 *   'early-message-limit'), never partially admitted. In 'idle'
 *   denied 'not-begun'; in 'rejected' denied 'early-rejected'
 *   (caller must retransmit after the handshake); in 'expired'
 *   denied 'early-window-expired'; in 'established' denied
 *   'handshake-confirmed' (use the normal path).
 * - acceptEarly(nowMs) / rejectEarly(nowMs): the peer's decision,
 *   from 'early' only. The first decision wins: repeating it is
 *   an idempotent duplicate, the opposite decision afterwards is
 *   denied unmutated ('already-accepted' / 'already-rejected').
 *   Before begin denied 'not-begun'; after expiry denied
 *   'early-window-expired'; after confirmation denied
 *   'handshake-confirmed'. On rejection the admitted byte/message
 *   counts remain visible in snapshot() so the caller knows how
 *   much it must retransmit as post-handshake data.
 * - confirmHandshake(nowMs): from any state except 'established'
 *   enters 'established' (early data, accepted or not, is over);
 *   a duplicate confirmation is idempotent. Confirmation is
 *   allowed even after the early window expired.
 * - Expiry is lazy and exact: any call with nowMs >= deadline
 *   while 'early' first moves to 'expired' (counted once in
 *   expirations), then is judged against 'expired'. Once the
 *   peer accepted, the window no longer expires the state
 *   ('accepted' stands until confirmation). poll(nowMs) observes
 *   the current state without attempting an operation.
 * - The clock must be monotonic: a nowMs earlier than any
 *   previously seen latches 'failed' ('clock-regressed'), since a
 *   regressed clock could reopen an expired early window. While
 *   failed, every method returns status 'failed' with the
 *   latched reason and accounts only rejectedAfterFailure. Only
 *   reset() clears it (and all early state; reuse is for a new
 *   connection only).
 * - Invalid input (types, ranges, unknown option fields) throws,
 *   mutating nothing — including while failed. snapshot() is
 *   counts/flags only: no timestamps, no payload, no identity.
 *
 * Non-claims: decides only — stores no payload, parses no wire,
 * sends nothing itself, delivers nothing, no timers, and no
 * WAN/NAT/public-network claim. It cannot verify that an
 * operation really is replay-safe, that the peer really accepted,
 * or that replay is impossible on the wire; those stay the
 * caller's and the transport's job. Whether earlyWindowMs,
 * maxEarlyBytes and maxEarlyMessages fit real peers is a canary
 * question; the external 72h canary remains Lucas's gate
 * (hosts/cost/CA/genesis/TTL). Unwired and off by default, this
 * changes no default behavior.
 */

const DEFAULT_EARLY_WINDOW_MS = 3000;
const MAX_EARLY_WINDOW_MS = 3600000;
const DEFAULT_MAX_EARLY_BYTES = 16384;
const MAX_EARLY_BYTES_CAP = 16777216;
const DEFAULT_MAX_EARLY_MESSAGES = 64;
const MAX_EARLY_MESSAGES_CAP = 65536;
const KNOWN_OPTIONS = new Set([
  'enabled',
  'earlyWindowMs',
  'maxEarlyBytes',
  'maxEarlyMessages',
]);

function requireBoundedInt(name, value, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

class EpochEarlyDataGuard {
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
      earlyWindowMs = DEFAULT_EARLY_WINDOW_MS,
      maxEarlyBytes = DEFAULT_MAX_EARLY_BYTES,
      maxEarlyMessages = DEFAULT_MAX_EARLY_MESSAGES,
    } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    this._enabled = enabled;
    this._earlyWindowMs = requireBoundedInt(
      'earlyWindowMs', earlyWindowMs, 1, MAX_EARLY_WINDOW_MS);
    this._maxEarlyBytes = requireBoundedInt(
      'maxEarlyBytes', maxEarlyBytes, 0, MAX_EARLY_BYTES_CAP);
    this._maxEarlyMessages = requireBoundedInt(
      'maxEarlyMessages', maxEarlyMessages, 0, MAX_EARLY_MESSAGES_CAP);
    this._clear();
  }

  _clear() {
    // idle | early | accepted | rejected | expired | established
    this._state = 'idle';
    this._deadlineMs = null;
    this._lastNowMs = null;
    this._bytesAdmitted = 0;
    this._messagesAdmitted = 0;
    this._failed = null;
    this._counters = {
      begins: 0,
      beginsDenied: 0,
      sendsAdmitted: 0,
      sendsDenied: 0,
      accepts: 0,
      acceptDuplicates: 0,
      rejects: 0,
      rejectDuplicates: 0,
      decisionsDenied: 0,
      confirmations: 0,
      confirmationDuplicates: 0,
      expirations: 0,
      rejectedAfterFailure: 0,
      violations: { clockRegressed: 0 },
    };
  }

  _gate() {
    if (!this._enabled) return { status: 'disabled' };
    return null;
  }

  _requireNow(nowMs) {
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
      throw new TypeError('nowMs must be a safe integer >= 0');
    }
    if (nowMs > Number.MAX_SAFE_INTEGER - this._earlyWindowMs) {
      throw new RangeError('nowMs is too large to add earlyWindowMs safely');
    }
    return nowMs;
  }

  // Validate the clock, apply the failure latch, then lazy
  // expiry. Returns a result object to short-circuit with, or
  // null to proceed against the (possibly just-expired) state.
  _advance(nowMs) {
    if (this._failed !== null) {
      this._counters.rejectedAfterFailure += 1;
      return { status: 'failed', reason: this._failed };
    }
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      this._failed = 'clock-regressed';
      this._counters.violations.clockRegressed += 1;
      return { status: 'failed', reason: this._failed };
    }
    this._lastNowMs = nowMs;
    if (this._state === 'early' && nowMs >= this._deadlineMs) {
      this._state = 'expired';
      this._counters.expirations += 1;
    }
    return null;
  }

  _stateReason() {
    switch (this._state) {
      case 'idle': return 'not-begun';
      case 'rejected': return 'early-rejected';
      case 'expired': return 'early-window-expired';
      case 'established': return 'handshake-confirmed';
      default: return 'already-begun';
    }
  }

  beginEarly(nowMs) {
    const gate = this._gate();
    if (gate) return gate;
    this._requireNow(nowMs);
    const stop = this._advance(nowMs);
    if (stop) return stop;
    if (this._state === 'idle') {
      this._state = 'early';
      this._deadlineMs = nowMs + this._earlyWindowMs;
      this._counters.begins += 1;
      return { status: 'accepted', state: this._state };
    }
    this._counters.beginsDenied += 1;
    return { status: 'denied', reason: this._stateReason(), state: this._state };
  }

  trySendEarly(nowMs, bytes, replaySafe) {
    const gate = this._gate();
    if (gate) return gate;
    this._requireNow(nowMs);
    requireBoundedInt('bytes', bytes, 1, MAX_EARLY_BYTES_CAP);
    if (typeof replaySafe !== 'boolean') {
      throw new TypeError('replaySafe must be a boolean');
    }
    const stop = this._advance(nowMs);
    if (stop) return stop;
    const deny = (reason) => {
      this._counters.sendsDenied += 1;
      return { status: 'denied', reason, state: this._state };
    };
    if (this._state !== 'early' && this._state !== 'accepted') {
      return deny(this._stateReason());
    }
    if (!replaySafe) return deny('not-replay-safe');
    if (this._messagesAdmitted >= this._maxEarlyMessages) {
      return deny('early-message-limit');
    }
    if (bytes > this._maxEarlyBytes - this._bytesAdmitted) {
      return deny('early-byte-limit');
    }
    this._bytesAdmitted += bytes;
    this._messagesAdmitted += 1;
    this._counters.sendsAdmitted += 1;
    return { status: 'accepted', state: this._state };
  }

  _decide(nowMs, decision) {
    const gate = this._gate();
    if (gate) return gate;
    this._requireNow(nowMs);
    const stop = this._advance(nowMs);
    if (stop) return stop;
    const target = decision === 'accept' ? 'accepted' : 'rejected';
    if (this._state === 'early') {
      this._state = target;
      this._counters[decision === 'accept' ? 'accepts' : 'rejects'] += 1;
      return { status: 'accepted', state: this._state };
    }
    if (this._state === target) {
      this._counters[decision === 'accept' ? 'acceptDuplicates' : 'rejectDuplicates'] += 1;
      return { status: 'accepted', duplicate: true, state: this._state };
    }
    this._counters.decisionsDenied += 1;
    const reason =
      this._state === 'accepted' ? 'already-accepted'
        : this._state === 'rejected' ? 'already-rejected'
          : this._stateReason();
    return { status: 'denied', reason, state: this._state };
  }

  acceptEarly(nowMs) {
    return this._decide(nowMs, 'accept');
  }

  rejectEarly(nowMs) {
    return this._decide(nowMs, 'reject');
  }

  confirmHandshake(nowMs) {
    const gate = this._gate();
    if (gate) return gate;
    this._requireNow(nowMs);
    const stop = this._advance(nowMs);
    if (stop) return stop;
    if (this._state === 'established') {
      this._counters.confirmationDuplicates += 1;
      return { status: 'accepted', duplicate: true, state: this._state };
    }
    this._state = 'established';
    this._counters.confirmations += 1;
    return { status: 'accepted', state: this._state };
  }

  poll(nowMs) {
    const gate = this._gate();
    if (gate) return gate;
    this._requireNow(nowMs);
    const stop = this._advance(nowMs);
    if (stop) return stop;
    return { status: 'accepted', state: this._state };
  }

  reset() {
    if (!this._enabled) {
      throw new Error('reset() on a disabled EpochEarlyDataGuard');
    }
    this._clear();
    return { status: 'accepted' };
  }

  snapshot() {
    if (!this._enabled) return { status: 'disabled' };
    return {
      status: this._failed === null ? 'active' : 'failed',
      failureReason: this._failed,
      state: this._state,
      bytesAdmitted: this._bytesAdmitted,
      messagesAdmitted: this._messagesAdmitted,
      earlyWindowMs: this._earlyWindowMs,
      maxEarlyBytes: this._maxEarlyBytes,
      maxEarlyMessages: this._maxEarlyMessages,
      counters: {
        ...this._counters,
        violations: { ...this._counters.violations },
      },
    };
  }
}

export { EpochEarlyDataGuard };
