
/**
 * EpochRetryGuard — opt-in, unwired, default off, no
 * timers, no clock, no RNG.
 *
 * Client-side Retry packet discipline for the epoch plane,
 * in the spirit of RFC 9000 sections 8.1 and 17.2.5. The
 * queued guards own the neighbouring pieces — return
 * routability issues/verifies server-side cookies before
 * state exists, NEW_TOKEN owns tokens for *future*
 * connections, negotiation owns version/capability
 * agreement, pending-handshake owns attempt slots — but
 * none owns the Retry a client receives for the *current*
 * attempt: whether it may still be accepted, whether its
 * integrity was verified, and whether every following
 * Initial echoes its token exactly. Without that owner a
 * spoofed or replayed Retry can redirect an attempt that
 * already heard from the real server, a second Retry can
 * swap the token mid-handshake, and a wiring bug can send
 * Initials that silently drop or alter the token, breaking
 * address validation the server already demanded.
 *
 * Semantics (one instance per connection attempt that
 * started tokenless; an attempt that begins by echoing a
 * NEW_TOKEN token is out of scope — see docs):
 * - State machine: 'awaiting' (no server packet processed
 *   yet) -> 'retry-accepted' (one Retry accepted) or
 *   'server-seen' (a non-Retry server packet arrived
 *   first); 'retry-accepted' -> 'established' on the first
 *   non-Retry server packet after the Retry.
 * - observeRetry() accepts only in 'awaiting', only with
 *   integrityTagVerified === true (the caller verifies the
 *   Retry integrity tag; this guard holds no keys), and
 *   only a non-empty token of at most maxTokenBytes
 *   (default 1024). Only the token's SHA-256 digest and
 *   length are stored, never the raw bytes. Unverified
 *   integrity, empty and oversized tokens are violations
 *   and mutate nothing, so a later well-formed Retry can
 *   still be accepted. This is stricter than RFC 9000,
 *   which merely discards such packets: on this plane a
 *   forged Retry is counted toward the failure latch.
 * - A well-formed Retry outside 'awaiting' (duplicate, or
 *   after a server packet was processed) is discarded,
 *   not a violation, per RFC 9000 17.2.5.2 — but discards
 *   are bounded by maxDiscardedRetries (default 64);
 *   crossing the bound is a 'retry-discard-flood'
 *   violation, so a spoofed Retry flood is never free.
 * - noteOutgoingInitial() enforces the echo: before any
 *   Retry is accepted the token must be absent
 *   ('unexpected-initial-token' otherwise); in
 *   'retry-accepted' every Initial must carry the exact
 *   accepted token ('retry-token-missing' /
 *   'retry-token-mismatch'); in 'established' the token
 *   may be dropped, but if present it must still match.
 *   Digest comparison is constant-time.
 * - Violations reaching maxViolations (default 8) latch
 *   'failed'; every later call is denied 'guard-failed'
 *   until reset() starts a fresh attempt. The guard never
 *   decides to close: the caller maps 'failed' to its own
 *   close path.
 * - Disabled (default) holds no state: every call returns
 *   status 'disabled', reset() throws, default behavior
 *   and wire are unchanged. Inputs are exact-keys
 *   validated; invalid shape throws unmutated. snapshot()
 *   exposes counts/flags only — no token, no digest, no
 *   connection IDs.
 *
 * This guard parses no packets and verifies no integrity
 * tag itself (the caller extracts the token and asserts
 * tag verification), issues no Retry (server-side issuance
 * stays with return-routability), sends nothing and
 * schedules nothing.
 */

import { createHash, timingSafeEqual } from 'node:crypto';

const DEFAULTS = Object.freeze({
  enabled: false,
  maxTokenBytes: 1024,
  maxDiscardedRetries: 64,
  maxViolations: 8,
});

const SERVER_PACKET_KINDS = Object.freeze(['initial', 'handshake', 'application']);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function boundedInt(value, min, max, name) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new TypeError(`${name} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function exactKeys(input, expected, what) {
  if (!isPlainObject(input)) throw new TypeError(`${what} input must be an object`);
  const keys = Object.keys(input).sort();
  const want = [...expected].sort();
  if (keys.length !== want.length || keys.some((k, i) => k !== want[i])) {
    throw new TypeError(`${what} input must have exactly the keys: ${expected.join(', ')}`);
  }
}

function tokenBytes(value, what) {
  if (value === null) return null;
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${what} token must be a Buffer/Uint8Array or null`);
  }
  return value;
}

function digestOf(bytes) {
  return createHash('sha256').update(bytes).digest();
}

class EpochRetryGuard {
  #enabled;
  #maxTokenBytes;
  #maxDiscardedRetries;
  #maxViolations;

  #state = 'awaiting';
  #tokenDigest = null;
  #tokenBytes = 0;
  #failed = false;

  #retriesAccepted = 0;
  #retriesDiscarded = 0;
  #discardFloods = 0;
  #integrityFailures = 0;
  #serverPackets = 0;
  #outgoingInitials = 0;
  #tokenEchoes = 0;
  #violations = 0;
  #guardFailedDenied = 0;

  constructor(options = {}) {
    if (!isPlainObject(options)) throw new TypeError('options must be an object');
    const allowed = Object.keys(DEFAULTS);
    for (const key of Object.keys(options)) {
      if (!allowed.includes(key)) throw new TypeError(`unknown option: ${key}`);
    }
    const opts = { ...DEFAULTS, ...options };
    if (typeof opts.enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    this.#enabled = opts.enabled;
    this.#maxTokenBytes = boundedInt(opts.maxTokenBytes, 1, 16384, 'maxTokenBytes');
    this.#maxDiscardedRetries = boundedInt(
      opts.maxDiscardedRetries, 0, 1000000, 'maxDiscardedRetries');
    this.#maxViolations = boundedInt(opts.maxViolations, 1, 1000, 'maxViolations');
  }

  #violate(reason) {
    this.#violations += 1;
    if (reason === 'retry-discard-flood') this.#discardFloods += 1;
    if (reason === 'retry-integrity-unverified') this.#integrityFailures += 1;
    if (this.#violations >= this.#maxViolations) this.#failed = true;
    return { status: 'denied', reason };
  }

  #guardFailed() {
    this.#guardFailedDenied += 1;
    return { status: 'denied', reason: 'guard-failed' };
  }

  observeRetry(input) {
    if (!this.#enabled) return { status: 'disabled' };
    exactKeys(input, ['token', 'integrityTagVerified'], 'observeRetry');
    const token = tokenBytes(input.token, 'observeRetry');
    if (token === null) throw new TypeError('observeRetry token must not be null');
    if (typeof input.integrityTagVerified !== 'boolean') {
      throw new TypeError('integrityTagVerified must be a boolean');
    }
    if (this.#failed) return this.#guardFailed();
    if (this.#state !== 'awaiting') {
      // RFC 9000 17.2.5.2: discard, do not process. Bounded
      // so a Retry flood still costs the sender a latch.
      if (this.#retriesDiscarded >= this.#maxDiscardedRetries) {
        return this.#violate('retry-discard-flood');
      }
      this.#retriesDiscarded += 1;
      return {
        status: 'ignored',
        reason: this.#tokenDigest !== null ? 'duplicate-retry' : 'retry-after-server-packet',
      };
    }
    if (!input.integrityTagVerified) return this.#violate('retry-integrity-unverified');
    if (token.length === 0) return this.#violate('empty-retry-token');
    if (token.length > this.#maxTokenBytes) return this.#violate('retry-token-too-large');
    this.#tokenDigest = digestOf(token);
    this.#tokenBytes = token.length;
    this.#state = 'retry-accepted';
    this.#retriesAccepted += 1;
    return { status: 'accepted', tokenBytes: this.#tokenBytes };
  }

  observeServerPacket(input) {
    if (!this.#enabled) return { status: 'disabled' };
    exactKeys(input, ['kind'], 'observeServerPacket');
    if (!SERVER_PACKET_KINDS.includes(input.kind)) {
      throw new TypeError(`kind must be one of: ${SERVER_PACKET_KINDS.join(', ')}`);
    }
    if (this.#failed) return this.#guardFailed();
    this.#serverPackets += 1;
    if (this.#state === 'awaiting') this.#state = 'server-seen';
    else if (this.#state === 'retry-accepted') this.#state = 'established';
    return { status: 'ok', state: this.#state };
  }

  noteOutgoingInitial(input) {
    if (!this.#enabled) return { status: 'disabled' };
    exactKeys(input, ['token'], 'noteOutgoingInitial');
    const token = tokenBytes(input.token, 'noteOutgoingInitial');
    if (this.#failed) return this.#guardFailed();
    const present = token !== null && token.length > 0;
    if (this.#tokenDigest === null) {
      if (present) return this.#violate('unexpected-initial-token');
    } else if (!present) {
      if (this.#state === 'retry-accepted') return this.#violate('retry-token-missing');
    } else if (!timingSafeEqual(digestOf(token), this.#tokenDigest)) {
      return this.#violate('retry-token-mismatch');
    } else {
      this.#tokenEchoes += 1;
    }
    this.#outgoingInitials += 1;
    return { status: 'ok', tokenEchoed: present && this.#tokenDigest !== null };
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled EpochRetryGuard');
    this.#state = 'awaiting';
    this.#tokenDigest = null;
    this.#tokenBytes = 0;
    this.#failed = false;
    this.#retriesAccepted = 0;
    this.#retriesDiscarded = 0;
    this.#discardFloods = 0;
    this.#integrityFailures = 0;
    this.#serverPackets = 0;
    this.#outgoingInitials = 0;
    this.#tokenEchoes = 0;
    this.#violations = 0;
    this.#guardFailedDenied = 0;
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      failed: this.#failed,
      state: this.#state,
      retryAccepted: this.#tokenDigest !== null,
      retryTokenBytes: this.#tokenBytes,
      retriesAccepted: this.#retriesAccepted,
      retriesDiscarded: this.#retriesDiscarded,
      discardFloods: this.#discardFloods,
      integrityFailures: this.#integrityFailures,
      serverPackets: this.#serverPackets,
      outgoingInitials: this.#outgoingInitials,
      tokenEchoes: this.#tokenEchoes,
      violations: this.#violations,
      guardFailedDenied: this.#guardFailedDenied,
    };
  }
}

export { EpochRetryGuard };
