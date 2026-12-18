
/**
 * EpochFrameAdmissionGuard — opt-in, unwired, default off, no timers.
 *
 * Frame-type x encryption-level admission for the epoch plane, in
 * the spirit of RFC 9000 section 12.4: each frame type is legal
 * only at certain packet protection levels (initial / handshake /
 * early (0-RTT) / application (1-RTT)). The queued guards each own
 * one frame family's semantics once it is admitted (MAX_DATA,
 * MAX_STREAMS, early data, connection close, ACK frequency, ...),
 * but none owns the prior question: may this frame type appear at
 * this level at all? Without that owner, a buggy/hostile peer can
 * smuggle application-only frames (NEW_TOKEN, HANDSHAKE_DONE)
 * into initial/handshake packets, replay ACK/CRYPTO at the early
 * level, or flood reserved "grease" frame types (0x21 + 0x1f*N,
 * which a receiver must tolerate for extensibility) without any
 * budget — and every downstream guard then reasons about frames
 * that should never have been admitted.
 *
 * This guard is that admission table and nothing else: it parses
 * no wire framing (the caller extracts the integer frame type and
 * the level it decrypted at), stores no payload and no peer
 * identity, sends nothing and schedules nothing. One instance per
 * connection. The level table below is this slice's policy in the
 * RFC 9000 section 12.4 shape; re-verify it against the RFC (and
 * any negotiated extensions, e.g. datagrams) at wiring time.
 *
 * Semantics:
 * - Disabled (default) holds no state: admit() returns status
 *   'disabled' and accounts nothing, so default behavior and wire
 *   are unchanged. reset() throws.
 * - admit({frameType, level}): exact keys; frameType a
 *   non-negative safe integer; level one of 'initial',
 *   'handshake', 'early', 'application'. Invalid input throws
 *   unmutated.
 * - Known frame type at an allowed level: admitted.
 * - Grease frame type (0x21 + 0x1f*N) at any level: admitted up
 *   to maxGreaseFrames (default 1024) per connection — tolerance
 *   for extensibility, bounded against flood. Beyond the budget:
 *   denied 'grease-budget-exhausted' and counted as a violation.
 * - Known type at a disallowed level: denied
 *   'frame-not-allowed-at-level', counted as a violation.
 * - Unknown non-grease type: denied 'unknown-frame-type',
 *   counted as a violation (fail closed: unknown is never
 *   silently ignored, so a future frame type needs a table entry
 *   here before any peer may use it).
 * - Violation budget: when violations reach maxViolations
 *   (default 16) the guard latches 'failed'; every later admit()
 *   is denied 'guard-failed' — even a legal frame — until
 *   reset(). Fail closed rather than keep admitting for a peer
 *   that has proven it does not follow the frame rules.
 * - snapshot() exposes counts and flags only: no frame types, no
 *   levels, no identity.
 */

const LEVELS = Object.freeze(['initial', 'handshake', 'early', 'application']);

// Level sets, RFC 9000 section 12.4 shape.
const ALL = Object.freeze(['initial', 'handshake', 'early', 'application']);
const NO_EARLY = Object.freeze(['initial', 'handshake', 'application']);
const APP = Object.freeze(['early', 'application']);
const ONE_RTT = Object.freeze(['application']);

// Exact frame types -> allowed levels. STREAM (0x08-0x0f) and
// DATAGRAM (0x30-0x31, RFC 9221) are ranges, handled separately.
const FRAME_LEVELS = new Map([
  [0x00, ALL], // PADDING
  [0x01, ALL], // PING
  [0x02, NO_EARLY], // ACK
  [0x03, NO_EARLY], // ACK_ECN
  [0x04, APP], // RESET_STREAM
  [0x05, APP], // STOP_SENDING
  [0x06, NO_EARLY], // CRYPTO
  [0x07, ONE_RTT], // NEW_TOKEN
  [0x10, APP], // MAX_DATA
  [0x11, APP], // MAX_STREAM_DATA
  [0x12, APP], // MAX_STREAMS_BIDI
  [0x13, APP], // MAX_STREAMS_UNI
  [0x14, APP], // DATA_BLOCKED
  [0x15, APP], // STREAM_DATA_BLOCKED
  [0x16, APP], // STREAMS_BLOCKED_BIDI
  [0x17, APP], // STREAMS_BLOCKED_UNI
  [0x18, APP], // NEW_CONNECTION_ID
  [0x19, APP], // RETIRE_CONNECTION_ID
  [0x1a, APP], // PATH_CHALLENGE
  [0x1b, APP], // PATH_RESPONSE
  [0x1c, NO_EARLY], // CONNECTION_CLOSE (transport)
  [0x1d, APP], // CONNECTION_CLOSE (application)
  [0x1e, ONE_RTT], // HANDSHAKE_DONE
]);

function allowedLevels(frameType) {
  if (frameType >= 0x08 && frameType <= 0x0f) return APP; // STREAM
  if (frameType === 0x30 || frameType === 0x31) return APP; // DATAGRAM
  return FRAME_LEVELS.get(frameType) || null;
}

function isGrease(frameType) {
  return frameType >= 0x21 && (frameType - 0x21) % 0x1f === 0;
}

function isNonNegativeSafeInteger(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function checkExactKeys(obj, keys, what) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new TypeError(`${what} must be an object`);
  }
  const actual = Object.keys(obj);
  if (actual.length !== keys.length || !keys.every((k) => Object.hasOwn(obj, k))) {
    throw new TypeError(`${what} must have exactly the keys: ${keys.join(', ')}`);
  }
}

class EpochFrameAdmissionGuard {
  #enabled;
  #maxGreaseFrames;
  #maxViolations;
  #admitted = 0;
  #greaseAdmitted = 0;
  #denied = 0;
  #violations = 0;
  #failed = false;

  constructor(options = {}) {
    checkExactKeys(options, Object.keys(options), 'options');
    const allowed = ['enabled', 'maxGreaseFrames', 'maxViolations'];
    for (const key of Object.keys(options)) {
      if (!allowed.includes(key)) throw new TypeError(`unknown option: ${key}`);
    }
    const { enabled = false, maxGreaseFrames = 1024, maxViolations = 16 } = options;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (!isNonNegativeSafeInteger(maxGreaseFrames)) {
      throw new TypeError('maxGreaseFrames must be a non-negative safe integer');
    }
    if (!Number.isSafeInteger(maxViolations) || maxViolations < 1) {
      throw new TypeError('maxViolations must be a positive safe integer');
    }
    this.#enabled = enabled;
    this.#maxGreaseFrames = maxGreaseFrames;
    this.#maxViolations = maxViolations;
  }

  #deny(reason, violation) {
    this.#denied += 1;
    if (violation) {
      this.#violations += 1;
      if (this.#violations >= this.#maxViolations) this.#failed = true;
    }
    return Object.freeze({ status: 'denied', reason, failed: this.#failed });
  }

  admit(input) {
    if (!this.#enabled) return Object.freeze({ status: 'disabled' });
    checkExactKeys(input, ['frameType', 'level'], 'input');
    const { frameType, level } = input;
    if (!isNonNegativeSafeInteger(frameType)) {
      throw new TypeError('frameType must be a non-negative safe integer');
    }
    if (!LEVELS.includes(level)) {
      throw new TypeError(`level must be one of: ${LEVELS.join(', ')}`);
    }
    if (this.#failed) return this.#deny('guard-failed', false);

    const levels = allowedLevels(frameType);
    if (levels !== null) {
      if (!levels.includes(level)) return this.#deny('frame-not-allowed-at-level', true);
      this.#admitted += 1;
      return Object.freeze({ status: 'admitted', grease: false });
    }
    if (isGrease(frameType)) {
      if (this.#greaseAdmitted >= this.#maxGreaseFrames) {
        return this.#deny('grease-budget-exhausted', true);
      }
      this.#greaseAdmitted += 1;
      this.#admitted += 1;
      return Object.freeze({ status: 'admitted', grease: true });
    }
    return this.#deny('unknown-frame-type', true);
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled guard');
    this.#admitted = 0;
    this.#greaseAdmitted = 0;
    this.#denied = 0;
    this.#violations = 0;
    this.#failed = false;
  }

  snapshot() {
    return Object.freeze({
      enabled: this.#enabled,
      failed: this.#failed,
      admitted: this.#admitted,
      greaseAdmitted: this.#greaseAdmitted,
      denied: this.#denied,
      violations: this.#violations,
      maxGreaseFrames: this.#maxGreaseFrames,
      maxViolations: this.#maxViolations,
    });
  }
}

export { EpochFrameAdmissionGuard };
