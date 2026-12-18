
/**
 * EpochStreamFinalSizeGuard — opt-in, unwired, default off,
 * no timers.
 *
 * Inbound stream final-size consistency for the epoch plane,
 * in the spirit of QUIC stream final size (RFC 9000 sections
 * 4.5, 19.4, 19.5): a stream's final size is fixed exactly
 * once, by a FIN (end of stream data) or by a reset carrying
 * the final size; it can never change afterwards, no data
 * may end beyond it, and a final size smaller than data
 * already received is a protocol violation. The queued
 * guards do not own this: max streams (night49) counts how
 * many streams exist, flow credit (night18) bounds receiver
 * credit, reassembly (night38) bounds multi-cell message
 * assembly, duplicate suppression (night21) drops repeated
 * cells — none remembers a per-stream final size, so a peer
 * could announce one final size, then quietly move it, or
 * deliver data past the end it declared, and every budget
 * above would still pass. Unchecked, that corrupts any
 * consumer that sized buffers, hashes or completeness checks
 * from the first announcement.
 *
 * This guard is that accounting decision and nothing else:
 * it stores no payload (only per-stream max end offset, final
 * size and terminal kind), parses no wire and schedules
 * nothing — no timers; the caller reports frame facts.
 *
 * Semantics (one instance per peer/connection; stream keys
 * are caller-chosen opaque strings, never echoed in
 * snapshot()):
 * - Disabled (default) holds no state: every method returns
 *   status 'disabled' and accounts nothing, so default
 *   behavior and wire are unchanged. reset() throws.
 * - observeData(key, endOffset): endOffset is the exclusive
 *   end (offset + length) of a received data chunk. Accepted
 *   and the stream's max end offset advances (reordered or
 *   repeated chunks at/below the known max are fine; gap
 *   filling after a FIN is fine while endOffset <= final
 *   size). Data ending beyond a known final size latches
 *   'failed' ('data-beyond-final-size'). Data for a reset
 *   stream is denied unmutated ('stream-reset'): chunks sent
 *   before the reset can legitimately arrive after it, so
 *   this is a drop, not a violation latch.
 * - observeFin(key, finalSize) / observeReset(key,
 *   finalSize): the first terminal announcement fixes the
 *   final size. Repeating the same terminal kind with the
 *   same size is idempotent (counted as a duplicate). The
 *   opposite terminal kind with the same size is denied
 *   unmutated ('terminal-conflict', reorder-tolerant). Any
 *   announcement whose final size differs from the fixed one
 *   latches 'failed' ('final-size-changed'), and a first
 *   announcement smaller than data already received latches
 *   'failed' ('final-size-below-data'). A FIN stream is
 *   complete once max end offset equals the final size
 *   (zero-length streams complete immediately).
 * - The stream table is bounded by maxStreams (default
 *   1024). A frame for a new stream past the bound is denied
 *   unmutated ('stream-table-limit', fail-closed): entries
 *   are never evicted silently, because forgetting a final
 *   size is exactly the hole this guard closes.
 * - forget(key): caller-driven removal, accepted only for
 *   terminal streams (reset, or FIN-complete). Open or
 *   FIN-incomplete streams are denied unmutated
 *   ('stream-not-terminal'); unknown keys likewise
 *   ('unknown-stream'). Forgetting frees a table slot.
 * - While failed, every mutating method returns status
 *   'failed' with the latched reason and accounts only
 *   rejectedAfterFailure; later good frames never clear the
 *   latch. Only reset() clears it (and all stream state).
 * - Invalid input (types, ranges, unknown option fields)
 *   throws, mutating nothing — including while failed.
 *   snapshot() is counts/flags only: no stream keys, no
 *   offsets, no content.
 *
 * Non-claims: decides only — stores no payload, parses no
 * wire, enforces no flow-control credit, delivers nothing,
 * no timers, and no WAN/NAT/public-network claim. It cannot
 * tell a buggy peer from a hostile one (same safe latch).
 * Whether final sizes fit real streams is a canary question;
 * the external 72h canary remains Lucas's gate
 * (hosts/cost/CA/genesis/TTL). Unwired and off by default,
 * this changes no default behavior.
 */

const MAX_STREAMS_CAP = 2 ** 20;
const MAX_KEY_LENGTH = 128;

const KNOWN_OPTIONS = new Set(['enabled', 'maxStreams']);

function requireKey(key) {
  if (typeof key !== 'string' || key.length === 0 || key.length > MAX_KEY_LENGTH) {
    throw new TypeError(`stream key must be a string of 1..${MAX_KEY_LENGTH} characters`);
  }
  return key;
}

function requireOffset(name, value) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${name} must be a non-negative safe integer`);
  }
  return value;
}

class EpochStreamFinalSizeGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    for (const field of Object.keys(options)) {
      if (!KNOWN_OPTIONS.has(field)) {
        throw new TypeError(`unknown option: ${field}`);
      }
    }
    const { enabled = false, maxStreams = 1024 } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    if (!Number.isSafeInteger(maxStreams) || maxStreams < 1 || maxStreams > MAX_STREAMS_CAP) {
      throw new RangeError(`maxStreams must be an integer in [1, ${MAX_STREAMS_CAP}]`);
    }
    this._enabled = enabled;
    this._maxStreams = maxStreams;
    this._clear();
  }

  _clear() {
    this._streams = new Map(); // key -> { maxEnd, finalSize, terminal }
    this._failed = null; // latched reason string or null
    this._counters = {
      dataAccepted: 0,
      finAccepted: 0,
      finDuplicates: 0,
      resetAccepted: 0,
      resetDuplicates: 0,
      dataAfterResetDenied: 0,
      terminalConflictDenied: 0,
      tableLimitDenied: 0,
      forgetAccepted: 0,
      forgetDenied: 0,
      rejectedAfterFailure: 0,
      violations: {
        dataBeyondFinalSize: 0,
        finalSizeChanged: 0,
        finalSizeBelowData: 0,
      },
    };
  }

  _latch(reason, violationField) {
    this._failed = reason;
    this._counters.violations[violationField] += 1;
    return { status: 'failed', reason };
  }

  // Returns a result object if the call must stop, else null.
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

  // Fetch or create the stream entry; null (counted) if the
  // bounded table has no slot for a new stream.
  _entry(key) {
    let entry = this._streams.get(key);
    if (entry === undefined) {
      if (this._streams.size >= this._maxStreams) {
        this._counters.tableLimitDenied += 1;
        return null;
      }
      entry = { maxEnd: 0, finalSize: null, terminal: null };
      this._streams.set(key, entry);
    }
    return entry;
  }

  observeData(key, endOffset) {
    const gate = this._gate();
    if (gate) return gate;
    requireKey(key);
    requireOffset('endOffset', endOffset);
    const failed = this._failedGate();
    if (failed) return failed;
    const entry = this._entry(key);
    if (entry === null) return { status: 'denied', reason: 'stream-table-limit' };
    if (entry.terminal === 'reset') {
      this._counters.dataAfterResetDenied += 1;
      return { status: 'denied', reason: 'stream-reset' };
    }
    if (entry.finalSize !== null && endOffset > entry.finalSize) {
      return this._latch('data-beyond-final-size', 'dataBeyondFinalSize');
    }
    if (endOffset > entry.maxEnd) entry.maxEnd = endOffset;
    this._counters.dataAccepted += 1;
    return { status: 'accepted' };
  }

  _observeTerminal(key, finalSize, kind) {
    const gate = this._gate();
    if (gate) return gate;
    requireKey(key);
    requireOffset('finalSize', finalSize);
    const failed = this._failedGate();
    if (failed) return failed;
    const entry = this._entry(key);
    if (entry === null) return { status: 'denied', reason: 'stream-table-limit' };
    if (entry.finalSize !== null) {
      if (finalSize !== entry.finalSize) {
        return this._latch('final-size-changed', 'finalSizeChanged');
      }
      if (entry.terminal === kind) {
        this._counters[kind === 'fin' ? 'finDuplicates' : 'resetDuplicates'] += 1;
        return { status: 'accepted', duplicate: true };
      }
      this._counters.terminalConflictDenied += 1;
      return { status: 'denied', reason: 'terminal-conflict' };
    }
    if (finalSize < entry.maxEnd) {
      return this._latch('final-size-below-data', 'finalSizeBelowData');
    }
    entry.finalSize = finalSize;
    entry.terminal = kind;
    this._counters[kind === 'fin' ? 'finAccepted' : 'resetAccepted'] += 1;
    return { status: 'accepted' };
  }

  observeFin(key, finalSize) {
    return this._observeTerminal(key, finalSize, 'fin');
  }

  observeReset(key, finalSize) {
    return this._observeTerminal(key, finalSize, 'reset');
  }

  forget(key) {
    const gate = this._gate();
    if (gate) return gate;
    requireKey(key);
    const failed = this._failedGate();
    if (failed) return failed;
    const entry = this._streams.get(key);
    if (entry === undefined) {
      this._counters.forgetDenied += 1;
      return { status: 'denied', reason: 'unknown-stream' };
    }
    const terminal = entry.terminal === 'reset'
      || (entry.terminal === 'fin' && entry.maxEnd === entry.finalSize);
    if (!terminal) {
      this._counters.forgetDenied += 1;
      return { status: 'denied', reason: 'stream-not-terminal' };
    }
    this._streams.delete(key);
    this._counters.forgetAccepted += 1;
    return { status: 'accepted' };
  }

  reset() {
    if (!this._enabled) {
      throw new Error('reset() on a disabled EpochStreamFinalSizeGuard');
    }
    this._clear();
    return { status: 'accepted' };
  }

  snapshot() {
    if (!this._enabled) return { status: 'disabled' };
    let open = 0;
    let fin = 0;
    let reset = 0;
    let complete = 0;
    for (const entry of this._streams.values()) {
      if (entry.terminal === null) open += 1;
      else if (entry.terminal === 'reset') reset += 1;
      else {
        fin += 1;
        if (entry.maxEnd === entry.finalSize) complete += 1;
      }
    }
    return {
      status: this._failed === null ? 'active' : 'failed',
      failureReason: this._failed,
      streams: this._streams.size,
      openStreams: open,
      finStreams: fin,
      resetStreams: reset,
      completeStreams: complete,
      maxStreams: this._maxStreams,
      counters: {
        ...this._counters,
        violations: { ...this._counters.violations },
      },
    };
  }
}

export { EpochStreamFinalSizeGuard };
