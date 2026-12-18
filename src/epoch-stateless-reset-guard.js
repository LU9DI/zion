
/**
 * EpochStatelessResetGuard — opt-in, unwired, default off, no timers.
 *
 * Stateless-reset guard for the epoch plane, RFC 9000 §10.3 style.
 * Queued slices register established sessions (nights 6/11), bound
 * pending handshakes (40), prove return routability before state
 * (41), revoke peers (9) and drain gracefully (16) — but nothing
 * owns the reset path itself: when a peer restarts and loses all
 * session state, it can only signal teardown with a stateless
 * reset carrying a token issued during the handshake. Without a
 * single owner, two failure modes are improvised per caller:
 * (a) accepting a reset without checking the token, so any forged
 * reset kills an honest session (trivial DoS), and (b) answering
 * unknown-connection traffic with unbounded, oversized resets,
 * turning this node into a reflector and allowing reset loops
 * (a reset answering a reset, ping-ponging forever).
 *
 * Semantics (one instance per peer/session; the caller owns peer
 * identity, token issuance, the actual teardown and any timer):
 * - Disabled (default) holds no state: arm/disarm/evaluateInbound/
 *   tryOutbound return status 'disabled' and accept/account
 *   nothing, so default behavior and wire are unchanged. The
 *   caller must treat 'disabled' as "guard not in force", exactly
 *   as today. reset() throws while disabled.
 * - arm(token): local-only. Records only the SHA-256 digest of the
 *   expected token (16..64 bytes); the raw token is never retained
 *   and never appears in snapshot(). Re-arming replaces the digest
 *   (token rotation) and is counted.
 * - evaluateInbound(token, nowMs): fail-closed. Not armed ->
 *   'rejected-not-armed' (a reset is never accepted without an
 *   armed expectation). Digest match (constant-time compare) ->
 *   'accepted' exactly once: the guard disarms itself, so replay
 *   of the same reset is rejected thereafter. Mismatch ->
 *   'rejected-mismatch', mutating only counters — the session
 *   expectation stays armed for the genuine reset. Inbound
 *   attempts are window-bounded (maxInboundAttemptsPerWindow,
 *   default 64 per windowMs, default 60 s): excess returns
 *   'rate-limited' without hashing, bounding CPU an attacker can
 *   force with forged resets. Rate limiting never disarms.
 * - tryOutbound({triggerBytes, resetBytes, triggerWasReset}, nowMs):
 *   sender-side decision for answering unknown-connection traffic.
 *   triggerWasReset -> 'blocked-reset-loop' (never answer a reset
 *   with a reset). resetBytes > triggerBytes ->
 *   'blocked-amplification' (a reset must not be larger than what
 *   triggered it). Outbound resets are window-bounded
 *   (maxOutboundResetsPerWindow, default 10 per windowMs); excess
 *   -> 'blocked-rate'. Blocked decisions mutate only counters.
 * - Windows are caller-clocked (nowMs): a window rolls only when
 *   nowMs reaches windowStart + windowMs; clock regression never
 *   rewinds a window or refills a budget. Inbound and outbound
 *   windows are independent.
 * - disarm(): local-only teardown of the expectation (session
 *   ended by other means); counted, idempotent.
 * - reset(): clears all state. Tests / caller reuse only.
 * - Invalid input (token type/length, byte counts, nowMs) throws,
 *   mutating nothing. snapshot() is counts only plus the armed
 *   flag: no token, no digest, no peer IDs, no timestamps.
 *
 * Non-claims: decides only — sends nothing, parses no wire,
 * issues no token, authenticates nobody beyond token equality,
 * and makes no WAN/NAT/public-network claim. Token generation
 * quality (CSPRNG, per-connection uniqueness, binding to the
 * connection ID) is the caller's handshake responsibility; a
 * guessable token defeats this guard. Whether resets are needed
 * at all on real paths is a canary question, and the external 72h
 * canary remains Lucas's gate (hosts/cost/CA/genesis/TTL).
 * Relay-first and the opt-in, fail-closed public profile are
 * untouched: unwired and off by default, this changes no default
 * behavior.
 */

import crypto from 'node:crypto';

const DEFAULT_WINDOW_MS = 60_000;
const DEFAULT_MAX_INBOUND_ATTEMPTS = 64;
const DEFAULT_MAX_OUTBOUND_RESETS = 10;
const MIN_TOKEN_BYTES = 16;
const MAX_TOKEN_BYTES = 64;
const MAX_DATAGRAM_BYTES = 16 * 1024 * 1024;

function digestOf(token) {
  return crypto.createHash('sha256').update(token).digest();
}

class EpochStatelessResetGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    const allowed = new Set([
      'enabled', 'windowMs', 'maxInboundAttemptsPerWindow', 'maxOutboundResetsPerWindow',
    ]);
    for (const key of Object.keys(options)) {
      if (!allowed.has(key)) throw new TypeError(`unknown option: ${key}`);
    }
    const {
      enabled = false,
      windowMs = DEFAULT_WINDOW_MS,
      maxInboundAttemptsPerWindow = DEFAULT_MAX_INBOUND_ATTEMPTS,
      maxOutboundResetsPerWindow = DEFAULT_MAX_OUTBOUND_RESETS,
    } = options;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (!Number.isSafeInteger(windowMs) || windowMs < 1 || windowMs > 86_400_000) {
      throw new RangeError('windowMs must be an integer in 1..86400000');
    }
    if (!Number.isSafeInteger(maxInboundAttemptsPerWindow)
      || maxInboundAttemptsPerWindow < 1 || maxInboundAttemptsPerWindow > 1_000_000) {
      throw new RangeError('maxInboundAttemptsPerWindow must be an integer in 1..1000000');
    }
    if (!Number.isSafeInteger(maxOutboundResetsPerWindow)
      || maxOutboundResetsPerWindow < 1 || maxOutboundResetsPerWindow > 1_000_000) {
      throw new RangeError('maxOutboundResetsPerWindow must be an integer in 1..1000000');
    }
    this.enabled = enabled;
    this.windowMs = windowMs;
    this.maxInboundAttemptsPerWindow = maxInboundAttemptsPerWindow;
    this.maxOutboundResetsPerWindow = maxOutboundResetsPerWindow;
    this._expectedDigest = null;
    this._inboundWindow = { startMs: null, used: 0 };
    this._outboundWindow = { startMs: null, used: 0 };
    this._counts = {
      arms: 0,
      rotations: 0,
      disarms: 0,
      inboundAttempts: 0,
      accepted: 0,
      rejectedNotArmed: 0,
      rejectedMismatch: 0,
      inboundRateLimited: 0,
      outboundAllowed: 0,
      outboundBlockedLoop: 0,
      outboundBlockedAmplification: 0,
      outboundBlockedRate: 0,
    };
  }

  _checkToken(token) {
    if (!(token instanceof Uint8Array)) {
      throw new TypeError('token must be a Uint8Array/Buffer');
    }
    if (token.length < MIN_TOKEN_BYTES || token.length > MAX_TOKEN_BYTES) {
      throw new RangeError(`token must be ${MIN_TOKEN_BYTES}..${MAX_TOKEN_BYTES} bytes`);
    }
  }

  _checkNow(nowMs) {
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
      throw new RangeError('nowMs must be a non-negative safe integer');
    }
  }

  _checkBytes(bytes, what) {
    if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > MAX_DATAGRAM_BYTES) {
      throw new RangeError(`${what} must be an integer in 1..${MAX_DATAGRAM_BYTES}`);
    }
  }

  // Returns true if budget remains in the (possibly rolled) window.
  // Clock regression never rewinds: nowMs before the window end
  // stays in the current window.
  _consume(window, nowMs, max) {
    if (window.startMs === null || nowMs >= window.startMs + this.windowMs) {
      window.startMs = nowMs;
      window.used = 0;
    }
    if (window.used >= max) return false;
    window.used += 1;
    return true;
  }

  arm(token) {
    if (!this.enabled) return { status: 'disabled' };
    this._checkToken(token);
    const digest = digestOf(token);
    if (this._expectedDigest !== null) this._counts.rotations += 1;
    this._expectedDigest = digest;
    this._counts.arms += 1;
    return { status: 'armed' };
  }

  disarm() {
    if (!this.enabled) return { status: 'disabled' };
    if (this._expectedDigest === null) return { status: 'already-disarmed' };
    this._expectedDigest = null;
    this._counts.disarms += 1;
    return { status: 'disarmed' };
  }

  evaluateInbound(token, nowMs) {
    if (!this.enabled) return { status: 'disabled' };
    this._checkToken(token);
    this._checkNow(nowMs);
    this._counts.inboundAttempts += 1;
    if (this._expectedDigest === null) {
      this._counts.rejectedNotArmed += 1;
      return { status: 'rejected-not-armed' };
    }
    if (!this._consume(this._inboundWindow, nowMs, this.maxInboundAttemptsPerWindow)) {
      this._counts.inboundRateLimited += 1;
      return { status: 'rate-limited' };
    }
    const presented = digestOf(token);
    if (crypto.timingSafeEqual(presented, this._expectedDigest)) {
      this._expectedDigest = null; // single-use: replay is rejected
      this._counts.accepted += 1;
      return { status: 'accepted' };
    }
    this._counts.rejectedMismatch += 1;
    return { status: 'rejected-mismatch' };
  }

  tryOutbound(request, nowMs) {
    if (!this.enabled) return { status: 'disabled' };
    if (request === null || typeof request !== 'object' || Array.isArray(request)) {
      throw new TypeError('request must be an object');
    }
    const allowed = new Set(['triggerBytes', 'resetBytes', 'triggerWasReset']);
    for (const key of Object.keys(request)) {
      if (!allowed.has(key)) throw new TypeError(`unknown request field: ${key}`);
    }
    const { triggerBytes, resetBytes, triggerWasReset = false } = request;
    this._checkBytes(triggerBytes, 'triggerBytes');
    this._checkBytes(resetBytes, 'resetBytes');
    if (typeof triggerWasReset !== 'boolean') {
      throw new TypeError('triggerWasReset must be a boolean');
    }
    this._checkNow(nowMs);
    if (triggerWasReset) {
      this._counts.outboundBlockedLoop += 1;
      return { status: 'blocked-reset-loop' };
    }
    if (resetBytes > triggerBytes) {
      this._counts.outboundBlockedAmplification += 1;
      return { status: 'blocked-amplification' };
    }
    if (!this._consume(this._outboundWindow, nowMs, this.maxOutboundResetsPerWindow)) {
      this._counts.outboundBlockedRate += 1;
      return { status: 'blocked-rate' };
    }
    this._counts.outboundAllowed += 1;
    return { status: 'allowed' };
  }

  reset() {
    if (!this.enabled) throw new Error('reset() while disabled');
    this._expectedDigest = null;
    this._inboundWindow = { startMs: null, used: 0 };
    this._outboundWindow = { startMs: null, used: 0 };
    for (const key of Object.keys(this._counts)) this._counts[key] = 0;
    return { status: 'reset' };
  }

  snapshot() {
    return {
      enabled: this.enabled,
      armed: this._expectedDigest !== null,
      windowMs: this.windowMs,
      ...this._counts,
    };
  }
}

export { EpochStatelessResetGuard };
