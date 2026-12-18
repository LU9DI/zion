
/**
 * EpochConnectionCloseGuard — opt-in, unwired, default off, no timers.
 *
 * Per-connection close handshake for the epoch plane, in the
 * spirit of QUIC CONNECTION_CLOSE (RFC 9000 section 10.2): an
 * endpoint that sends a close enters "closing" (it may only
 * re-send the close, rate-limited, in response to peer packets);
 * an endpoint that receives a close enters "draining" (it must
 * send nothing at all); either state ends in "closed" once the
 * close period (conventionally 3xPTO, caller-chosen here) has
 * elapsed. The queued guards do not own this: the drain
 * coordinator (night16) stops the whole epoch plane, the
 * epoch-end registry (night11) tracks EPOCH_END across peers,
 * the stateless-reset guard (night45) handles resets for
 * unknown connections, and revocation/idle (nights 9/10) decide
 * *whether* to terminate — none remembers, for one connection,
 * that a close was sent or received, so a buggy caller could
 * keep sending data after closing, answer packets while
 * draining (defeating the peer's own close), re-close with a
 * second error kind, or extend the close period forever by
 * repeating the close.
 *
 * This guard is that state machine and nothing else: it stores
 * no payload, no error codes and no reason phrases (only the
 * close kind, never exposed), parses no wire and schedules
 * nothing — no timers; the caller supplies a monotonic
 * millisecond clock on every call and asks before sending.
 *
 * Semantics (one instance per peer/connection):
 * - Disabled (default) holds no state: every method returns
 *   status 'disabled' and accounts nothing, so default behavior
 *   and wire are unchanged. reset() throws.
 * - initiateClose(nowMs, kind): kind is 'transport' or
 *   'application'. From 'open' it enters 'closing', fixes the
 *   deadline at nowMs + closePeriodMs and admits the first
 *   close send. While 'closing' it is an idempotent duplicate:
 *   the first kind wins and the deadline never extends. While
 *   'draining' or 'closed' it is denied unmutated
 *   ('already-draining' / 'already-closed'): a peer close
 *   already ended the connection, there is nothing to add.
 * - observePeerClose(nowMs, kind): from 'open' it enters
 *   'draining' with deadline nowMs + closePeriodMs; from
 *   'closing' it enters 'draining' keeping the original
 *   deadline (never extended). While 'draining' it is an
 *   idempotent duplicate. While 'closed' it is denied
 *   unmutated ('already-closed'), creating nothing.
 * - trySend(nowMs, packetKind): packetKind is 'data', 'ack' or
 *   'probe' (close sends go through initiateClose /
 *   admitCloseResponse). Admitted only while 'open'; denied
 *   unmutated otherwise ('connection-closing',
 *   'connection-draining', 'already-closed').
 * - admitCloseResponse(nowMs): while 'closing', admits one
 *   close re-send per call up to maxCloseResponses (default 8)
 *   for the whole closing period, then denies unmutated
 *   ('close-response-limit') — a peer flooding packets cannot
 *   make us flood closes back. While 'open' denied
 *   ('not-closing'); while 'draining' denied
 *   ('connection-draining': draining sends nothing, not even a
 *   close); while 'closed' denied ('already-closed').
 * - Expiry is lazy and exact: any call with nowMs >= deadline
 *   first moves 'closing'/'draining' to 'closed' (counted once
 *   in expirations), then is judged against 'closed'. poll(nowMs)
 *   exists so the caller can observe that transition without
 *   attempting an operation; it returns the current state.
 * - The clock must be monotonic: a nowMs earlier than any
 *   previously seen latches 'failed' ('clock-regressed'), since
 *   a regressed clock could resurrect a closed connection or
 *   stretch the close period. While failed, every mutating
 *   method returns status 'failed' with the latched reason and
 *   accounts only rejectedAfterFailure. Only reset() clears it
 *   (and all close state; reuse is for a new connection only).
 * - Invalid input (types, ranges, unknown option fields,
 *   unknown kinds) throws, mutating nothing — including while
 *   failed. snapshot() is counts/flags only: no timestamps, no
 *   error kinds or codes, no content.
 *
 * Non-claims: decides only — stores no payload, parses no wire,
 * sends nothing itself, delivers nothing, no timers, and no
 * WAN/NAT/public-network claim. It cannot tell a buggy caller
 * or peer from a hostile one (same safe denial/latch). Whether
 * closePeriodMs (default 3000) and maxCloseResponses fit real
 * peers is a canary question; the external 72h canary remains
 * Lucas's gate (hosts/cost/CA/genesis/TTL). Unwired and off by
 * default, this changes no default behavior.
 */

const DEFAULT_CLOSE_PERIOD_MS = 3000;
const MAX_CLOSE_PERIOD_MS = 3600000;
const MAX_CLOSE_RESPONSES_CAP = 1024;
const KNOWN_OPTIONS = new Set(['enabled', 'closePeriodMs', 'maxCloseResponses']);
const CLOSE_KINDS = new Set(['transport', 'application']);
const PACKET_KINDS = new Set(['data', 'ack', 'probe']);

function requireKind(name, value, allowed) {
  if (typeof value !== 'string' || !allowed.has(value)) {
    throw new TypeError(`${name} must be one of: ${[...allowed].join(', ')}`);
  }
  return value;
}

class EpochConnectionCloseGuard {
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
      closePeriodMs = DEFAULT_CLOSE_PERIOD_MS,
      maxCloseResponses = 8,
    } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    if (
      !Number.isSafeInteger(closePeriodMs) ||
      closePeriodMs < 1 ||
      closePeriodMs > MAX_CLOSE_PERIOD_MS
    ) {
      throw new RangeError(`closePeriodMs must be an integer in [1, ${MAX_CLOSE_PERIOD_MS}]`);
    }
    if (
      !Number.isSafeInteger(maxCloseResponses) ||
      maxCloseResponses < 0 ||
      maxCloseResponses > MAX_CLOSE_RESPONSES_CAP
    ) {
      throw new RangeError(
        `maxCloseResponses must be an integer in [0, ${MAX_CLOSE_RESPONSES_CAP}]`,
      );
    }
    this._enabled = enabled;
    this._closePeriodMs = closePeriodMs;
    this._maxCloseResponses = maxCloseResponses;
    this._clear();
  }

  _clear() {
    this._state = 'open'; // open | closing | draining | closed
    this._deadlineMs = null;
    this._lastNowMs = null;
    this._localKind = null;
    this._peerKind = null;
    this._closeResponsesUsed = 0;
    this._failed = null;
    this._counters = {
      localCloses: 0,
      localCloseDuplicates: 0,
      localCloseDenied: 0,
      peerCloses: 0,
      peerCloseDuplicates: 0,
      peerCloseDenied: 0,
      sendsAccepted: 0,
      sendsDenied: 0,
      closeResponses: 0,
      closeResponsesDenied: 0,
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
    if (nowMs > Number.MAX_SAFE_INTEGER - this._closePeriodMs) {
      throw new RangeError('nowMs is too large to add closePeriodMs safely');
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
    if (
      (this._state === 'closing' || this._state === 'draining') &&
      nowMs >= this._deadlineMs
    ) {
      this._state = 'closed';
      this._counters.expirations += 1;
    }
    return null;
  }

  initiateClose(nowMs, kind) {
    const gate = this._gate();
    if (gate) return gate;
    this._requireNow(nowMs);
    requireKind('kind', kind, CLOSE_KINDS);
    const stop = this._advance(nowMs);
    if (stop) return stop;
    if (this._state === 'open') {
      this._state = 'closing';
      this._localKind = kind;
      this._deadlineMs = nowMs + this._closePeriodMs;
      this._counters.localCloses += 1;
      return { status: 'accepted', state: this._state };
    }
    if (this._state === 'closing') {
      this._counters.localCloseDuplicates += 1;
      return { status: 'accepted', duplicate: true, state: this._state };
    }
    this._counters.localCloseDenied += 1;
    return {
      status: 'denied',
      reason: this._state === 'draining' ? 'already-draining' : 'already-closed',
      state: this._state,
    };
  }

  observePeerClose(nowMs, kind) {
    const gate = this._gate();
    if (gate) return gate;
    this._requireNow(nowMs);
    requireKind('kind', kind, CLOSE_KINDS);
    const stop = this._advance(nowMs);
    if (stop) return stop;
    if (this._state === 'open' || this._state === 'closing') {
      if (this._state === 'open') {
        this._deadlineMs = nowMs + this._closePeriodMs;
      }
      // From 'closing' the original deadline stands: a peer
      // close never extends the close period.
      this._state = 'draining';
      this._peerKind = kind;
      this._counters.peerCloses += 1;
      return { status: 'accepted', state: this._state };
    }
    if (this._state === 'draining') {
      this._counters.peerCloseDuplicates += 1;
      return { status: 'accepted', duplicate: true, state: this._state };
    }
    this._counters.peerCloseDenied += 1;
    return { status: 'denied', reason: 'already-closed', state: this._state };
  }

  trySend(nowMs, packetKind) {
    const gate = this._gate();
    if (gate) return gate;
    this._requireNow(nowMs);
    requireKind('packetKind', packetKind, PACKET_KINDS);
    const stop = this._advance(nowMs);
    if (stop) return stop;
    if (this._state === 'open') {
      this._counters.sendsAccepted += 1;
      return { status: 'accepted', state: this._state };
    }
    this._counters.sendsDenied += 1;
    const reason =
      this._state === 'closing'
        ? 'connection-closing'
        : this._state === 'draining'
          ? 'connection-draining'
          : 'already-closed';
    return { status: 'denied', reason, state: this._state };
  }

  admitCloseResponse(nowMs) {
    const gate = this._gate();
    if (gate) return gate;
    this._requireNow(nowMs);
    const stop = this._advance(nowMs);
    if (stop) return stop;
    if (this._state === 'closing') {
      if (this._closeResponsesUsed >= this._maxCloseResponses) {
        this._counters.closeResponsesDenied += 1;
        return { status: 'denied', reason: 'close-response-limit', state: this._state };
      }
      this._closeResponsesUsed += 1;
      this._counters.closeResponses += 1;
      return { status: 'accepted', state: this._state };
    }
    this._counters.closeResponsesDenied += 1;
    const reason =
      this._state === 'open'
        ? 'not-closing'
        : this._state === 'draining'
          ? 'connection-draining'
          : 'already-closed';
    return { status: 'denied', reason, state: this._state };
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
      throw new Error('reset() on a disabled EpochConnectionCloseGuard');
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
      hasLocalClose: this._localKind !== null,
      hasPeerClose: this._peerKind !== null,
      closeResponsesUsed: this._closeResponsesUsed,
      closePeriodMs: this._closePeriodMs,
      maxCloseResponses: this._maxCloseResponses,
      counters: {
        ...this._counters,
        violations: { ...this._counters.violations },
      },
    };
  }
}

export { EpochConnectionCloseGuard };
