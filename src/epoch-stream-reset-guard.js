
/**
 * EpochStreamResetGuard — opt-in, unwired, default off, no
 * timers, no clock.
 *
 * RESET_STREAM / STOP_SENDING signalling discipline for the
 * epoch plane, in the spirit of RFC 9000 sections 3.5, 19.4
 * and 19.5. The queued guards bound the stream-ID space itself
 * (night62: initiator/directionality bits, implicit opening, no
 * reuse), concurrent streams (MAX_STREAMS, night49), per-stream
 * bytes (MAX_STREAM_DATA night55, flow credit night18) and the
 * final size a FIN/reset declares (night53) — but none owns the
 * terminal-signalling rules: which side of which stream a peer
 * may reset or ask to stop, whether a second signal may change
 * the error code of the first, whether a reset may follow a
 * FIN, or how many duplicate terminal signals (each normally
 * just a retransmit) one stream may absorb before it is a
 * flood. Without that owner a buggy/hostile peer can reset the
 * receiving side of a locally initiated unidirectional stream
 * it does not send on, mutate a reset's error code after the
 * receiver already acted on the first one, reset a stream that
 * already ended cleanly with FIN (rewriting history), or spray
 * duplicate terminal frames to burn receiver work.
 *
 * Semantics, per stream half-close independence included:
 * - RESET_STREAM and FIN are the peer's sending side: legal
 *   only where the peer sends (peer-initiated streams, and
 *   bidirectional streams either side initiated). STOP_SENDING
 *   is the peer's receiving side: legal only where the peer
 *   receives (locally initiated streams, and bidirectional
 *   streams). The two sides are independent on bidirectional
 *   streams: STOP_SENDING after a received RESET_STREAM or FIN
 *   is legal, and vice versa.
 * - First signal of a kind is accepted. A duplicate with the
 *   same error code is a tolerated retransmit, bounded per
 *   stream by maxDuplicateSignals (default 16, shared across
 *   reset/stop/fin duplicates); beyond that it is a
 *   'duplicate-signal-flood' violation. A duplicate with a
 *   different error code is a violation ('reset-code-changed'
 *   / 'stop-code-changed') and never mutates the recorded code:
 *   the first terminal signal is the one that counts.
 * - FIN and RESET_STREAM exclude each other on the sending
 *   side: 'reset-after-fin' and 'fin-after-reset' are
 *   violations, unmutated.
 * - A signal for a never-seen stream creates its entry (a
 *   RESET_STREAM may be the first frame of a stream), bounded
 *   by maxTrackedStreams (default 65536): beyond that,
 *   'tracked-capacity-exceeded', fail closed, never evict.
 *   forget() removes an entry only once the peer's sending
 *   side is terminal (FIN or reset seen); forgetting a live or
 *   unknown stream is denied, not a violation. Callers compose
 *   forget() with the stream-ID guard's tombstone so a
 *   forgotten ID is still never reused.
 * - Violations are checked in this order:
 *   'stream-id-out-of-range' (> 2^62-1), 'error-code-out-of-range'
 *   (> 2^62-1), 'wrong-direction', 'reset-after-fin' /
 *   'fin-after-reset', 'reset-code-changed' /
 *   'stop-code-changed', 'duplicate-signal-flood',
 *   'tracked-capacity-exceeded'. At maxViolations (default 8)
 *   the guard latches 'failed'; every later call is denied
 *   'guard-failed' until reset().
 * - Disabled (default) holds no state: every call returns
 *   status 'disabled', reset() throws, default behavior and
 *   wire are unchanged. Inputs are exact-keys validated;
 *   streamId/errorCode are non-negative safe integers or
 *   BigInts; invalid shape throws unmutated.
 * - snapshot() exposes counts and flags only: no stream IDs,
 *   no error codes, no peer identity.
 *
 * This guard parses no frames (the caller extracts decoded
 * stream ID + error code), owns no final size (night53 keeps
 * it — compose both at wiring), sends nothing, schedules
 * nothing. One instance per connection.
 */

const MAX_VARINT = (1n << 62n) - 1n;

const DEFAULTS = Object.freeze({
  enabled: false,
  peerRole: 'server',
  maxDuplicateSignals: 16,
  maxTrackedStreams: 65536,
  maxViolations: 8,
});

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function exactKeys(obj, keys, what) {
  const actual = Object.keys(obj);
  if (actual.length !== keys.length || !keys.every((k) => Object.hasOwn(obj, k))) {
    throw new TypeError(`${what} must have exactly the keys: ${keys.join(', ')}`);
  }
}

function boundedInt(value, min, max, name) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new TypeError(`${name} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function normaliseVarint(value, name) {
  if (typeof value === 'bigint') {
    if (value < 0n) throw new TypeError(`${name} must be non-negative`);
    return value;
  }
  if (Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  throw new TypeError(`${name} must be a non-negative safe integer or BigInt`);
}

class EpochStreamResetGuard {
  #enabled;
  #peerInitiatorBit;
  #maxDuplicateSignals;
  #maxTrackedStreams;
  #maxViolations;

  // BigInt streamId -> {resetCode, stopCode, fin, duplicates}
  #streams = new Map();
  #failed = false;

  #acceptedReset = 0;
  #acceptedStop = 0;
  #acceptedFin = 0;
  #duplicateReset = 0;
  #duplicateStop = 0;
  #duplicateFin = 0;
  #forgotten = 0;
  #forgetDenied = 0;
  #violations = 0;
  #guardFailedDenied = 0;
  #byReason = {
    streamIdOutOfRange: 0,
    errorCodeOutOfRange: 0,
    wrongDirection: 0,
    resetAfterFin: 0,
    finAfterReset: 0,
    resetCodeChanged: 0,
    stopCodeChanged: 0,
    duplicateSignalFlood: 0,
    capacityExceeded: 0,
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
    this.#peerInitiatorBit = opts.peerRole === 'server' ? 1n : 0n;
    this.#maxDuplicateSignals = boundedInt(
      opts.maxDuplicateSignals, 0, 10000, 'maxDuplicateSignals');
    this.#maxTrackedStreams = boundedInt(
      opts.maxTrackedStreams, 1, 10000000, 'maxTrackedStreams');
    this.#maxViolations = boundedInt(opts.maxViolations, 1, 1000, 'maxViolations');
  }

  #violate(reason, counterKey) {
    this.#violations += 1;
    this.#byReason[counterKey] += 1;
    if (this.#violations >= this.#maxViolations) this.#failed = true;
    return { status: 'denied', reason };
  }

  #parse(input, what, withCode) {
    if (!isPlainObject(input)) throw new TypeError(`${what} input must be an object`);
    exactKeys(input, withCode ? ['streamId', 'errorCode'] : ['streamId'], `${what} input`);
    return {
      streamId: normaliseVarint(input.streamId, 'streamId'),
      errorCode: withCode ? normaliseVarint(input.errorCode, 'errorCode') : null,
    };
  }

  // side: 'send' (reset/fin, peer sends) or 'receive' (stop).
  #signal(input, what, side, apply) {
    if (!this.#enabled) return { status: 'disabled' };
    const { streamId, errorCode } = this.#parse(input, what, side !== 'fin');
    if (this.#failed) {
      this.#guardFailedDenied += 1;
      return { status: 'denied', reason: 'guard-failed' };
    }
    if (streamId > MAX_VARINT) {
      return this.#violate('stream-id-out-of-range', 'streamIdOutOfRange');
    }
    if (errorCode !== null && errorCode > MAX_VARINT) {
      return this.#violate('error-code-out-of-range', 'errorCodeOutOfRange');
    }
    const peerInitiated = (streamId & 1n) === this.#peerInitiatorBit;
    const unidirectional = (streamId & 2n) !== 0n;
    // Peer sends on peer-initiated and on bidi streams; peer
    // receives on locally initiated and on bidi streams. Only
    // a unidirectional stream has a side the peer does not own.
    const peerSends = peerInitiated || !unidirectional;
    const peerReceives = !peerInitiated || !unidirectional;
    if ((side === 'receive' && !peerReceives) || (side !== 'receive' && !peerSends)) {
      return this.#violate('wrong-direction', 'wrongDirection');
    }
    let entry = this.#streams.get(streamId);
    if (entry === undefined) {
      if (this.#streams.size >= this.#maxTrackedStreams) {
        return this.#violate('tracked-capacity-exceeded', 'capacityExceeded');
      }
      entry = { resetCode: null, stopCode: null, fin: false, duplicates: 0 };
      this.#streams.set(streamId, entry);
    }
    return apply(entry, errorCode);
  }

  // Returns a flood denial, or null after counting the duplicate
  // against the per-stream budget (caller bumps its own counter).
  #duplicate(entry) {
    if (entry.duplicates >= this.#maxDuplicateSignals) {
      return this.#violate('duplicate-signal-flood', 'duplicateSignalFlood');
    }
    entry.duplicates += 1;
    return null;
  }

  observeReset(input) {
    return this.#signal(input, 'observeReset', 'send', (entry, errorCode) => {
      if (entry.fin) return this.#violate('reset-after-fin', 'resetAfterFin');
      if (entry.resetCode !== null) {
        if (entry.resetCode !== errorCode) {
          return this.#violate('reset-code-changed', 'resetCodeChanged');
        }
        const flood = this.#duplicate(entry);
        if (flood) return flood;
        this.#duplicateReset += 1;
        return { status: 'accepted', signal: 'reset', duplicate: true };
      }
      entry.resetCode = errorCode;
      this.#acceptedReset += 1;
      return { status: 'accepted', signal: 'reset', duplicate: false };
    });
  }

  observeStopSending(input) {
    return this.#signal(input, 'observeStopSending', 'receive', (entry, errorCode) => {
      if (entry.stopCode !== null) {
        if (entry.stopCode !== errorCode) {
          return this.#violate('stop-code-changed', 'stopCodeChanged');
        }
        const flood = this.#duplicate(entry);
        if (flood) return flood;
        this.#duplicateStop += 1;
        return { status: 'accepted', signal: 'stop-sending', duplicate: true };
      }
      entry.stopCode = errorCode;
      this.#acceptedStop += 1;
      return { status: 'accepted', signal: 'stop-sending', duplicate: false };
    });
  }

  observeFin(input) {
    return this.#signal(input, 'observeFin', 'fin', (entry) => {
      if (entry.resetCode !== null) return this.#violate('fin-after-reset', 'finAfterReset');
      if (entry.fin) {
        const flood = this.#duplicate(entry);
        if (flood) return flood;
        this.#duplicateFin += 1;
        return { status: 'accepted', signal: 'fin', duplicate: true };
      }
      entry.fin = true;
      this.#acceptedFin += 1;
      return { status: 'accepted', signal: 'fin', duplicate: false };
    });
  }

  forget(input) {
    if (!this.#enabled) return { status: 'disabled' };
    const { streamId } = this.#parse(input, 'forget', false);
    if (this.#failed) {
      this.#guardFailedDenied += 1;
      return { status: 'denied', reason: 'guard-failed' };
    }
    if (streamId > MAX_VARINT) {
      return this.#violate('stream-id-out-of-range', 'streamIdOutOfRange');
    }
    const entry = this.#streams.get(streamId);
    if (entry === undefined || (entry.resetCode === null && !entry.fin)) {
      this.#forgetDenied += 1;
      return {
        status: 'denied',
        reason: entry === undefined ? 'unknown-stream' : 'not-terminal',
      };
    }
    this.#streams.delete(streamId);
    this.#forgotten += 1;
    return { status: 'forgotten' };
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled EpochStreamResetGuard');
    this.#streams.clear();
    this.#failed = false;
    this.#acceptedReset = 0;
    this.#acceptedStop = 0;
    this.#acceptedFin = 0;
    this.#duplicateReset = 0;
    this.#duplicateStop = 0;
    this.#duplicateFin = 0;
    this.#forgotten = 0;
    this.#forgetDenied = 0;
    this.#violations = 0;
    this.#guardFailedDenied = 0;
    for (const key of Object.keys(this.#byReason)) this.#byReason[key] = 0;
  }

  snapshot() {
    let resetStreams = 0;
    let stopStreams = 0;
    let finStreams = 0;
    let terminalStreams = 0;
    for (const entry of this.#streams.values()) {
      if (entry.resetCode !== null) resetStreams += 1;
      if (entry.stopCode !== null) stopStreams += 1;
      if (entry.fin) finStreams += 1;
      if (entry.resetCode !== null || entry.fin) terminalStreams += 1;
    }
    return {
      enabled: this.#enabled,
      failed: this.#failed,
      trackedStreams: this.#streams.size,
      resetStreams,
      stopStreams,
      finStreams,
      terminalStreams,
      acceptedReset: this.#acceptedReset,
      acceptedStop: this.#acceptedStop,
      acceptedFin: this.#acceptedFin,
      duplicateReset: this.#duplicateReset,
      duplicateStop: this.#duplicateStop,
      duplicateFin: this.#duplicateFin,
      forgotten: this.#forgotten,
      forgetDenied: this.#forgetDenied,
      violations: this.#violations,
      guardFailedDenied: this.#guardFailedDenied,
      streamIdOutOfRange: this.#byReason.streamIdOutOfRange,
      errorCodeOutOfRange: this.#byReason.errorCodeOutOfRange,
      wrongDirection: this.#byReason.wrongDirection,
      resetAfterFin: this.#byReason.resetAfterFin,
      finAfterReset: this.#byReason.finAfterReset,
      resetCodeChanged: this.#byReason.resetCodeChanged,
      stopCodeChanged: this.#byReason.stopCodeChanged,
      duplicateSignalFlood: this.#byReason.duplicateSignalFlood,
      capacityExceeded: this.#byReason.capacityExceeded,
    };
  }
}

export { EpochStreamResetGuard, MAX_VARINT };
