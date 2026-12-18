
/**
 * EpochMaxStreamDataGuard — opt-in, unwired, default off, no timers.
 *
 * Sender-side per-stream flow-control limit for the epoch plane,
 * in the spirit of QUIC MAX_STREAM_DATA / STREAM_DATA_BLOCKED
 * (RFC 9000 sections 4.1 and 19.10/19.13): for each stream the
 * peer advertises a cumulative byte limit (starting from the
 * initial per-stream limit agreed at handshake); that limit only
 * ever increases, and the sender must never send new data on
 * that stream past it. The queued guards do not own this:
 * connection MAX_DATA (night54) bounds the aggregate across all
 * streams and explicitly enforces no per-stream limit, max
 * streams (night49) counts streams, final size (night53) fixes
 * inbound per-stream ends, receiver flow credit (night18)
 * bounds what we grant — so a sender could overrun one stream's
 * receive buffer while staying inside the connection limit, or
 * accept a regressed per-stream limit and wedge/double-spend
 * that stream's credit, while passing every queued budget.
 *
 * This guard is that accounting decision and nothing else: it
 * stores no payload (only per-stream limit/sent counts), parses
 * no wire and schedules nothing — no timers; the caller reports
 * limit advertisements and asks before sending new data.
 * Retransmissions do not consume flow-control credit and must
 * NOT be reported to trySend(); only first transmission of new
 * stream-data bytes counts, matching QUIC accounting. Stream
 * keys are caller-chosen opaque strings, never exposed in
 * snapshot(); a key must never be reused for a different stream
 * after forget() (stream IDs are never reused in QUIC either).
 *
 * Semantics (one instance per peer/connection):
 * - Disabled (default) holds no state: every method returns
 *   status 'disabled' and accounts nothing, so default behavior
 *   and wire are unchanged. reset() throws.
 * - observeLimit(key, limit): a peer MAX_STREAM_DATA
 *   advertisement. A higher limit is accepted and clears that
 *   stream's pending blocked state. An equal limit is an
 *   idempotent duplicate. A lower limit — including below
 *   initialLimitPerStream for a stream never seen — latches
 *   'failed' ('stream-limit-regressed'): the limit is cumulative
 *   and monotonic, so regression is a protocol violation, never
 *   applied. A limit above hardCeilingPerStream (default 2^40)
 *   is denied unmutated ('limit-above-ceiling', no table slot
 *   consumed): we never grant ourselves more than the ceiling,
 *   keeping the previous limit — fail-closed without killing
 *   the connection over a peer value we can safely ignore.
 * - trySend(key, bytes): admitted iff bytes fit in that
 *   stream's remaining credit (limit - sent); on admission sent
 *   advances. Otherwise denied unmutated
 *   ('stream-flow-control-blocked') and the stream's
 *   pending-blocked flag is set. No partial admission: the
 *   caller splits chunks itself. A stream first seen here
 *   starts at initialLimitPerStream.
 * - admitBlockedSignal(key): admits one STREAM_DATA_BLOCKED-
 *   style signal per distinct limit value per stream, only
 *   after a trySend() denial at that stream's current limit.
 *   Denied unmutated otherwise: 'unknown-stream',
 *   'not-blocked', or 'blocked-already-signaled'. A limit
 *   increase re-arms signaling for the new value.
 * - closeStream(key): caller asserts the stream is finished
 *   (terminal state reached and acknowledged). Afterwards
 *   observeLimit/trySend/admitBlockedSignal for that key are
 *   denied unmutated ('stream-closed') — late frames for a
 *   closed stream neither spend credit nor latch failure.
 *   Re-closing is an idempotent duplicate. Unknown keys are
 *   denied ('unknown-stream') and create nothing.
 * - forget(key): removes a closed stream, freeing its table
 *   slot. Open streams are denied unmutated
 *   ('stream-not-closed'): forgetting live credit accounting is
 *   exactly the hole this guard closes. Unknown keys likewise
 *   ('unknown-stream').
 * - The stream table is bounded by maxStreams (default 1024,
 *   cap 2^20). A frame/send for a new stream past the bound is
 *   denied unmutated ('stream-table-limit', fail-closed);
 *   entries are never evicted silently.
 * - While failed, every mutating method returns status
 *   'failed' with the latched reason and accounts only
 *   rejectedAfterFailure; later good advertisements never clear
 *   the latch. Only reset() clears it (and all stream state).
 * - Invalid input (types, ranges, unknown option fields) throws,
 *   mutating nothing — including while failed. snapshot() is
 *   counts/flags only: no stream keys, no per-stream limits or
 *   offsets, no content.
 *
 * Non-claims: decides only — stores no payload, parses no wire,
 * enforces no connection-level limit (night54's job), delivers
 * nothing, no timers, and no WAN/NAT/public-network claim. It
 * cannot tell a buggy peer from a hostile one (same safe
 * latch/denial). Whether the initial limit/ceiling fit real
 * peers is a canary question; the external 72h canary remains
 * Lucas's gate (hosts/cost/CA/genesis/TTL). Unwired and off by
 * default, this changes no default behavior.
 */

const DEFAULT_HARD_CEILING = 2 ** 40;
const MAX_STREAMS_CAP = 2 ** 20;
const MAX_KEY_LENGTH = 128;
const KNOWN_OPTIONS = new Set([
  'enabled',
  'initialLimitPerStream',
  'hardCeilingPerStream',
  'maxStreams',
]);

function requireKey(key) {
  if (typeof key !== 'string' || key.length === 0 || key.length > MAX_KEY_LENGTH) {
    throw new TypeError(`stream key must be a string of 1..${MAX_KEY_LENGTH} characters`);
  }
  return key;
}

function requireCount(name, value, min) {
  if (!Number.isSafeInteger(value) || value < min) {
    throw new TypeError(`${name} must be a safe integer >= ${min}`);
  }
  return value;
}

class EpochMaxStreamDataGuard {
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
      initialLimitPerStream = 0,
      hardCeilingPerStream = DEFAULT_HARD_CEILING,
      maxStreams = 1024,
    } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    requireCount('initialLimitPerStream', initialLimitPerStream, 0);
    requireCount('hardCeilingPerStream', hardCeilingPerStream, 0);
    if (initialLimitPerStream > hardCeilingPerStream) {
      throw new RangeError('initialLimitPerStream must not exceed hardCeilingPerStream');
    }
    if (!Number.isSafeInteger(maxStreams) || maxStreams < 1 || maxStreams > MAX_STREAMS_CAP) {
      throw new RangeError(`maxStreams must be an integer in [1, ${MAX_STREAMS_CAP}]`);
    }
    this._enabled = enabled;
    this._initialLimit = initialLimitPerStream;
    this._hardCeiling = hardCeilingPerStream;
    this._maxStreams = maxStreams;
    this._clear();
  }

  _clear() {
    // key -> { limit, sent, blockedPending, lastSignaledLimit, closed }
    this._streams = new Map();
    this._failed = null;
    this._counters = {
      limitIncreases: 0,
      limitDuplicates: 0,
      limitAboveCeilingDenied: 0,
      sendsAccepted: 0,
      blockedAttempts: 0,
      blockedSignals: 0,
      blockedSignalDenied: 0,
      streamsClosed: 0,
      closeDuplicates: 0,
      closeDenied: 0,
      forgetAccepted: 0,
      forgetDenied: 0,
      streamClosedDenied: 0,
      tableLimitDenied: 0,
      rejectedAfterFailure: 0,
      violations: { streamLimitRegressed: 0 },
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

  // Fetch or create the stream entry; null (counted) if the
  // bounded table has no slot for a new stream.
  _entry(key) {
    let entry = this._streams.get(key);
    if (entry === undefined) {
      if (this._streams.size >= this._maxStreams) {
        this._counters.tableLimitDenied += 1;
        return null;
      }
      entry = {
        limit: this._initialLimit,
        sent: 0,
        blockedPending: false,
        lastSignaledLimit: null,
        closed: false,
      };
      this._streams.set(key, entry);
    }
    return entry;
  }

  _closedDenied() {
    this._counters.streamClosedDenied += 1;
    return { status: 'denied', reason: 'stream-closed' };
  }

  observeLimit(key, limit) {
    const gate = this._gate();
    if (gate) return gate;
    requireKey(key);
    requireCount('limit', limit, 0);
    const failed = this._failedGate();
    if (failed) return failed;
    const existing = this._streams.get(key);
    if (existing !== undefined && existing.closed) return this._closedDenied();
    const current = existing === undefined ? this._initialLimit : existing.limit;
    if (limit < current) {
      this._failed = 'stream-limit-regressed';
      this._counters.violations.streamLimitRegressed += 1;
      return { status: 'failed', reason: this._failed };
    }
    if (limit > this._hardCeiling) {
      this._counters.limitAboveCeilingDenied += 1;
      return { status: 'denied', reason: 'limit-above-ceiling' };
    }
    const entry = existing === undefined ? this._entry(key) : existing;
    if (entry === null) return { status: 'denied', reason: 'stream-table-limit' };
    if (limit === entry.limit) {
      this._counters.limitDuplicates += 1;
      return { status: 'accepted', duplicate: true };
    }
    entry.limit = limit;
    entry.blockedPending = false;
    this._counters.limitIncreases += 1;
    return { status: 'accepted' };
  }

  trySend(key, bytes) {
    const gate = this._gate();
    if (gate) return gate;
    requireKey(key);
    requireCount('bytes', bytes, 1);
    const failed = this._failedGate();
    if (failed) return failed;
    const existing = this._streams.get(key);
    if (existing !== undefined && existing.closed) return this._closedDenied();
    const entry = existing === undefined ? this._entry(key) : existing;
    if (entry === null) return { status: 'denied', reason: 'stream-table-limit' };
    if (bytes > entry.limit - entry.sent) {
      entry.blockedPending = true;
      this._counters.blockedAttempts += 1;
      return { status: 'denied', reason: 'stream-flow-control-blocked' };
    }
    entry.sent += bytes;
    this._counters.sendsAccepted += 1;
    return { status: 'accepted' };
  }

  admitBlockedSignal(key) {
    const gate = this._gate();
    if (gate) return gate;
    requireKey(key);
    const failed = this._failedGate();
    if (failed) return failed;
    const entry = this._streams.get(key);
    if (entry === undefined) {
      this._counters.blockedSignalDenied += 1;
      return { status: 'denied', reason: 'unknown-stream' };
    }
    if (entry.closed) return this._closedDenied();
    if (!entry.blockedPending) {
      this._counters.blockedSignalDenied += 1;
      return { status: 'denied', reason: 'not-blocked' };
    }
    if (entry.lastSignaledLimit === entry.limit) {
      this._counters.blockedSignalDenied += 1;
      return { status: 'denied', reason: 'blocked-already-signaled' };
    }
    entry.lastSignaledLimit = entry.limit;
    entry.blockedPending = false;
    this._counters.blockedSignals += 1;
    return { status: 'accepted' };
  }

  closeStream(key) {
    const gate = this._gate();
    if (gate) return gate;
    requireKey(key);
    const failed = this._failedGate();
    if (failed) return failed;
    const entry = this._streams.get(key);
    if (entry === undefined) {
      this._counters.closeDenied += 1;
      return { status: 'denied', reason: 'unknown-stream' };
    }
    if (entry.closed) {
      this._counters.closeDuplicates += 1;
      return { status: 'accepted', duplicate: true };
    }
    entry.closed = true;
    entry.blockedPending = false;
    this._counters.streamsClosed += 1;
    return { status: 'accepted' };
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
    if (!entry.closed) {
      this._counters.forgetDenied += 1;
      return { status: 'denied', reason: 'stream-not-closed' };
    }
    this._streams.delete(key);
    this._counters.forgetAccepted += 1;
    return { status: 'accepted' };
  }

  reset() {
    if (!this._enabled) {
      throw new Error('reset() on a disabled EpochMaxStreamDataGuard');
    }
    this._clear();
    return { status: 'accepted' };
  }

  snapshot() {
    if (!this._enabled) return { status: 'disabled' };
    let closedStreams = 0;
    let blockedPendingStreams = 0;
    for (const entry of this._streams.values()) {
      if (entry.closed) closedStreams += 1;
      if (entry.blockedPending) blockedPendingStreams += 1;
    }
    return {
      status: this._failed === null ? 'active' : 'failed',
      failureReason: this._failed,
      streams: this._streams.size,
      closedStreams,
      blockedPendingStreams,
      maxStreams: this._maxStreams,
      initialLimitPerStream: this._initialLimit,
      hardCeilingPerStream: this._hardCeiling,
      counters: {
        ...this._counters,
        violations: { ...this._counters.violations },
      },
    };
  }
}

export { EpochMaxStreamDataGuard };
