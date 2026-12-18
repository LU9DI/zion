
/**
 * EpochNewTokenGuard — opt-in, unwired, default off, no
 * timers, no clock.
 *
 * NEW_TOKEN issuance discipline for the epoch plane, in the
 * spirit of RFC 9000 sections 8.1.3 and 19.7. The queued
 * guards own frame-type x encryption-level admission
 * (night60: NEW_TOKEN is application-only), session-ticket
 * lifecycle (night39), return routability / address
 * validation challenges, anti-amplification budgets and
 * pending-handshake accounting — but none owns the tokens a
 * peer hands us for future address validation: who may issue
 * one, how large it may be, how many distinct tokens one
 * connection may stockpile, how often the same token may be
 * re-sent, or whether a token already consumed/discarded may
 * be issued again. Without that owner a buggy/hostile peer
 * can act as a token issuer from the client side, stockpile
 * unbounded bearer-like blobs in receiver memory, spray
 * duplicate token frames to burn receiver work, or resurrect
 * a retired token so a later connection presents a credential
 * the receiver already spent or threw away.
 *
 * Semantics:
 * - Only a server peer may issue NEW_TOKEN (peerRole option,
 *   default 'server'); a client peer issuing one is a
 *   'wrong-direction' violation, checked before any token
 *   property so a client cannot probe the other rules.
 * - A token must be non-empty ('empty-token') and at most
 *   maxTokenBytes long (default 1024, 'token-too-large').
 *   Tokens are opaque: the guard stores only their SHA-256
 *   digest, never the raw bytes, and snapshot() exposes
 *   counts only — no digests, no token material.
 * - A first-seen distinct token is accepted while both
 *   bounds hold: at most maxTokens distinct stored tokens
 *   (default 16, 'token-capacity-exceeded') and at most
 *   maxStoredTokenBytes aggregate stored length (default
 *   8192, 'stored-bytes-exceeded'). Fail closed, never evict:
 *   silently dropping a stored token would lose a future
 *   address-validation credential without telling anyone.
 * - Re-issuing a still-stored token is a tolerated
 *   retransmit, bounded per token by maxDuplicateTokens
 *   (default 16); beyond that it is a
 *   'duplicate-token-flood' violation. Duplicates consume
 *   neither capacity nor stored bytes.
 * - consume() (token spent presenting it on a future
 *   connection) and discard() (expired/unwanted) retire a
 *   stored token into a tombstone set, freeing its capacity
 *   and bytes. Re-issuing a tombstoned token is a
 *   'token-reissued-after-retire' violation, unmutated.
 *   Tombstones are bounded by maxRetiredTombstones (default
 *   1024); retiring beyond that is denied
 *   'tombstone-capacity-exceeded' (not a violation — the peer
 *   did nothing wrong) and the token stays stored. Retiring
 *   an unknown token is denied 'unknown-token', not a
 *   violation.
 * - Violations are checked in this order: 'wrong-direction',
 *   'empty-token', 'token-too-large',
 *   'token-reissued-after-retire', 'duplicate-token-flood',
 *   'token-capacity-exceeded', 'stored-bytes-exceeded'. At
 *   maxViolations (default 8) the guard latches 'failed';
 *   every later call is denied 'guard-failed' until reset().
 * - Disabled (default) holds no state: every call returns
 *   status 'disabled', reset() throws, default behavior and
 *   wire are unchanged. Inputs are exact-keys validated and
 *   token must be a Uint8Array; invalid shape throws
 *   unmutated.
 *
 * This guard parses no frames (the caller extracts the
 * decoded token bytes), validates no address (return
 * routability / anti-amplification keep that), stores no
 * usable credential (digest only — the caller keeps the raw
 * token it accepted), sends nothing, schedules nothing. One
 * instance per connection.
 */

import { createHash } from 'node:crypto';

const DEFAULTS = Object.freeze({
  enabled: false,
  peerRole: 'server',
  maxTokenBytes: 1024,
  maxTokens: 16,
  maxStoredTokenBytes: 8192,
  maxDuplicateTokens: 16,
  maxRetiredTombstones: 1024,
  maxViolations: 8,
});

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function boundedInt(value, min, max, name) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new TypeError(`${name} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function digestOf(token) {
  return createHash('sha256').update(token).digest('hex');
}

class EpochNewTokenGuard {
  #enabled;
  #peerRole;
  #maxTokenBytes;
  #maxTokens;
  #maxStoredTokenBytes;
  #maxDuplicateTokens;
  #maxRetiredTombstones;
  #maxViolations;

  // digest -> {bytes, duplicates}; raw token bytes never kept.
  #stored = new Map();
  #storedBytes = 0;
  #retired = new Set();
  #failed = false;

  #accepted = 0;
  #duplicates = 0;
  #consumed = 0;
  #discarded = 0;
  #retireDenied = 0;
  #violations = 0;
  #guardFailedDenied = 0;
  #byReason = {
    wrongDirection: 0,
    emptyToken: 0,
    tokenTooLarge: 0,
    reissuedAfterRetire: 0,
    duplicateFlood: 0,
    capacityExceeded: 0,
    storedBytesExceeded: 0,
  };

  constructor(options = {}) {
    if (!isPlainObject(options)) throw new TypeError('options must be an object');
    const allowed = Object.keys(DEFAULTS);
    for (const key of Object.keys(options)) {
      if (!allowed.includes(key)) throw new TypeError(`unknown option: ${key}`);
    }
    const opts = { ...DEFAULTS, ...options };
    if (typeof opts.enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    if (opts.peerRole !== 'client' && opts.peerRole !== 'server') {
      throw new TypeError("peerRole must be 'client' or 'server'");
    }
    this.#enabled = opts.enabled;
    this.#peerRole = opts.peerRole;
    this.#maxTokenBytes = boundedInt(opts.maxTokenBytes, 1, 65536, 'maxTokenBytes');
    this.#maxTokens = boundedInt(opts.maxTokens, 1, 1000000, 'maxTokens');
    this.#maxStoredTokenBytes = boundedInt(
      opts.maxStoredTokenBytes, 1, 67108864, 'maxStoredTokenBytes');
    this.#maxDuplicateTokens = boundedInt(
      opts.maxDuplicateTokens, 0, 10000, 'maxDuplicateTokens');
    this.#maxRetiredTombstones = boundedInt(
      opts.maxRetiredTombstones, 0, 1000000, 'maxRetiredTombstones');
    this.#maxViolations = boundedInt(opts.maxViolations, 1, 1000, 'maxViolations');
  }

  #violate(reason, counterKey) {
    this.#violations += 1;
    this.#byReason[counterKey] += 1;
    if (this.#violations >= this.#maxViolations) this.#failed = true;
    return { status: 'denied', reason };
  }

  #parse(input, what) {
    if (!isPlainObject(input)) throw new TypeError(`${what} input must be an object`);
    const keys = Object.keys(input);
    if (keys.length !== 1 || keys[0] !== 'token') {
      throw new TypeError(`${what} input must have exactly the keys: token`);
    }
    if (!(input.token instanceof Uint8Array)) {
      throw new TypeError('token must be a Uint8Array');
    }
    return input.token;
  }

  // Returns a denial object, or null when the call may proceed.
  #gate(input, what) {
    if (!this.#enabled) return { denial: { status: 'disabled' } };
    const token = this.#parse(input, what);
    if (this.#failed) {
      this.#guardFailedDenied += 1;
      return { denial: { status: 'denied', reason: 'guard-failed' } };
    }
    return { token };
  }

  observeNewToken(input) {
    const { denial, token } = this.#gate(input, 'observeNewToken');
    if (denial) return denial;
    if (this.#peerRole !== 'server') {
      return this.#violate('wrong-direction', 'wrongDirection');
    }
    if (token.length === 0) return this.#violate('empty-token', 'emptyToken');
    if (token.length > this.#maxTokenBytes) {
      return this.#violate('token-too-large', 'tokenTooLarge');
    }
    const digest = digestOf(token);
    if (this.#retired.has(digest)) {
      return this.#violate('token-reissued-after-retire', 'reissuedAfterRetire');
    }
    const entry = this.#stored.get(digest);
    if (entry !== undefined) {
      if (entry.duplicates >= this.#maxDuplicateTokens) {
        return this.#violate('duplicate-token-flood', 'duplicateFlood');
      }
      entry.duplicates += 1;
      this.#duplicates += 1;
      return { status: 'accepted', duplicate: true };
    }
    if (this.#stored.size >= this.#maxTokens) {
      return this.#violate('token-capacity-exceeded', 'capacityExceeded');
    }
    if (this.#storedBytes + token.length > this.#maxStoredTokenBytes) {
      return this.#violate('stored-bytes-exceeded', 'storedBytesExceeded');
    }
    this.#stored.set(digest, { bytes: token.length, duplicates: 0 });
    this.#storedBytes += token.length;
    this.#accepted += 1;
    return { status: 'accepted', duplicate: false };
  }

  #retire(input, what, isConsume) {
    const { denial, token } = this.#gate(input, what);
    if (denial) return denial;
    const digest = digestOf(token);
    const entry = this.#stored.get(digest);
    if (entry === undefined) {
      this.#retireDenied += 1;
      return { status: 'denied', reason: 'unknown-token' };
    }
    if (this.#retired.size >= this.#maxRetiredTombstones) {
      this.#retireDenied += 1;
      return { status: 'denied', reason: 'tombstone-capacity-exceeded' };
    }
    this.#stored.delete(digest);
    this.#storedBytes -= entry.bytes;
    this.#retired.add(digest);
    if (isConsume) this.#consumed += 1; else this.#discarded += 1;
    return { status: isConsume ? 'consumed' : 'discarded' };
  }

  consume(input) {
    return this.#retire(input, 'consume', true);
  }

  discard(input) {
    return this.#retire(input, 'discard', false);
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled EpochNewTokenGuard');
    this.#stored.clear();
    this.#storedBytes = 0;
    this.#retired.clear();
    this.#failed = false;
    this.#accepted = 0;
    this.#duplicates = 0;
    this.#consumed = 0;
    this.#discarded = 0;
    this.#retireDenied = 0;
    this.#violations = 0;
    this.#guardFailedDenied = 0;
    for (const key of Object.keys(this.#byReason)) this.#byReason[key] = 0;
  }

  snapshot() {
    return {
      enabled: this.#enabled,
      failed: this.#failed,
      storedTokens: this.#stored.size,
      storedTokenBytes: this.#storedBytes,
      retiredTombstones: this.#retired.size,
      accepted: this.#accepted,
      duplicates: this.#duplicates,
      consumed: this.#consumed,
      discarded: this.#discarded,
      retireDenied: this.#retireDenied,
      violations: this.#violations,
      guardFailedDenied: this.#guardFailedDenied,
      wrongDirection: this.#byReason.wrongDirection,
      emptyToken: this.#byReason.emptyToken,
      tokenTooLarge: this.#byReason.tokenTooLarge,
      reissuedAfterRetire: this.#byReason.reissuedAfterRetire,
      duplicateFlood: this.#byReason.duplicateFlood,
      capacityExceeded: this.#byReason.capacityExceeded,
      storedBytesExceeded: this.#byReason.storedBytesExceeded,
    };
  }
}

export { EpochNewTokenGuard };
