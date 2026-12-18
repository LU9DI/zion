
/**
 * EpochDatagramGuard — opt-in, unwired, default off, no timers.
 *
 * Unreliable-datagram admission for the epoch plane, in the
 * spirit of QUIC DATAGRAM frames (RFC 9221): each endpoint
 * advertises max_datagram_frame_size (0/absent = unsupported),
 * a sender must never emit a datagram larger than the peer's
 * advertised maximum, and a receiver must treat a datagram
 * larger than its own advertised maximum — or any datagram
 * when it advertised none — as a protocol violation.
 * Datagrams are ack-eliciting but never retransmitted and
 * carry no flow-control credit, so they need their own bound:
 * the queued guards do not own it. Flow credit (night18) is
 * receiver credit for reliable cells, max streams (night49)
 * counts reliable streams, MTU (night34) bounds the path
 * datagram size, egress/pacing/cwnd bound whether and when
 * reliable cells may leave — none owns the negotiated
 * per-direction datagram cap, an outbound datagram queue, or
 * the inbound violation latch. Unchecked, this fails three
 * ways:
 * (a) a peer sends datagrams we never advertised support for,
 *     or larger than advertised, forcing unbounded receive
 *     work outside every reliable-plane budget;
 * (b) a local producer enqueues datagrams faster than the
 *     path drains them, growing memory without bound for
 *     data whose whole point is to be droppable;
 * (c) stale datagrams sit queued past their usefulness and
 *     are sent anyway, wasting the path on expired data
 *     instead of being dropped, as unreliable data may be.
 * This guard is that accounting decision and nothing else:
 * it stores no payload (only queued sizes and enqueue times
 * the caller supplies), parses no wire, negotiates nothing
 * itself and schedules nothing — no timers; expiry is only
 * evaluated when the caller calls in with a timestamp.
 *
 * Semantics (one instance per peer/connection; only byte
 * counts and caller timestamps cross the API, never IDs or
 * content):
 * - Disabled (default) holds no state: every method returns
 *   status 'disabled' and accounts nothing, so default
 *   behavior and wire are unchanged. reset() throws.
 * - localMaxDatagramBytes is what we advertise (default 0 =
 *   unsupported). setPeerLimit(bytes) records the peer's
 *   advertised maximum exactly once (transport parameters do
 *   not change mid-connection): repeating the same value is
 *   idempotent, a different value is denied unmutated.
 * - enqueue(bytes, nowMs): outbound admission. Denied
 *   unmutated (fail-closed, drop-newest, never a latch —
 *   draining or expiry can admit a later datagram) when the
 *   peer limit is unknown ('peer-limit-unknown'), the peer
 *   advertised 0 ('unsupported-by-peer'), the datagram
 *   exceeds the peer limit ('exceeds-peer-max'), or the
 *   queue caps maxQueuedDatagrams / maxQueuedBytes would be
 *   exceeded ('queue-count-limit' / 'queue-byte-limit').
 *   Zero-length datagrams are legal and counted. Expired
 *   head entries are purged first, so a full-but-stale queue
 *   does not block fresh data.
 * - dequeue(nowMs): purges expired head entries, then removes
 *   and returns the oldest queued size for sending. A
 *   dequeued datagram is gone: there is deliberately no
 *   requeue/retransmit path, matching unreliable semantics.
 *   Empty queue returns status 'empty'.
 * - purgeExpired(nowMs): drops queued datagrams older than
 *   maxQueueAgeMs (age strictly greater), from the head.
 *   Timestamps must be non-decreasing across calls; a
 *   regression throws, mutating nothing.
 * - receive(bytes): inbound check. Any datagram while
 *   localMaxDatagramBytes is 0 ('datagram-not-advertised'),
 *   or larger than it ('exceeds-advertised-max'), is a peer
 *   protocol violation: state latches 'failed', mutating
 *   only violation counters, cleared only via reset() —
 *   later good datagrams never clear it. Otherwise accepted
 *   and counted; nothing is queued inbound (delivery/drop
 *   is the application's, datagrams are not flow-controlled).
 * - While failed, every mutating method returns status
 *   'failed' and accounts only rejectedAfterFailure.
 * - Invalid input (types, ranges, unknown option fields)
 *   throws, mutating nothing. snapshot() is counts only:
 *   no peer IDs, no content, no timestamps.
 *
 * Non-claims: decides only — stores no payload, parses no
 * wire, does no negotiation, no timers, and no WAN/NAT/
 * public-network claim. It cannot tell a buggy peer from a
 * hostile one (same safe latch). Whether datagram sizes/ages
 * fit real paths is a canary question; the external 72h
 * canary remains Lucas's gate (hosts/cost/CA/genesis/TTL).
 * Unwired and off by default, this changes no default
 * behavior.
 */

const MAX_COUNT = 2 ** 31 - 1;
const MAX_CAP = 2 ** 26; // 64 MiB ceiling for any single cap

const KNOWN_OPTIONS = new Set([
  'enabled',
  'localMaxDatagramBytes',
  'maxQueuedDatagrams',
  'maxQueuedBytes',
  'maxQueueAgeMs',
]);

function isCount(value) {
  return Number.isSafeInteger(value) && value >= 0 && value <= MAX_COUNT;
}

function requireCount(name, value) {
  if (!isCount(value)) {
    throw new TypeError(`${name} must be an integer in [0, ${MAX_COUNT}]`);
  }
  return value;
}

function requireCap(name, value, min) {
  requireCount(name, value);
  if (value < min || value > MAX_CAP) {
    throw new RangeError(`${name} must be in [${min}, ${MAX_CAP}]`);
  }
  return value;
}

class EpochDatagramGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be a plain object');
    }
    for (const key of Object.keys(options)) {
      if (!KNOWN_OPTIONS.has(key)) {
        throw new TypeError(`unknown option: ${key}`);
      }
    }
    const {
      enabled = false,
      localMaxDatagramBytes = 0,
      maxQueuedDatagrams = 64,
      maxQueuedBytes = 65536,
      maxQueueAgeMs = 1000,
    } = options;

    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    requireCap('localMaxDatagramBytes', localMaxDatagramBytes, 0);
    requireCap('maxQueuedDatagrams', maxQueuedDatagrams, 1);
    requireCap('maxQueuedBytes', maxQueuedBytes, 1);
    requireCap('maxQueueAgeMs', maxQueueAgeMs, 0);

    this._enabled = enabled;
    this._localMaxDatagramBytes = localMaxDatagramBytes;
    this._maxQueuedDatagrams = maxQueuedDatagrams;
    this._maxQueuedBytes = maxQueuedBytes;
    this._maxQueueAgeMs = maxQueueAgeMs;
    this._resetState();
  }

  _resetState() {
    this._state = 'active'; // 'active' | 'failed'
    this._peerLimit = null; // null = not yet learned
    this._queue = []; // FIFO of {bytes, enqueuedAtMs}; sizes only
    this._queuedBytes = 0;
    this._lastNowMs = null;
    this._enqueued = 0;
    this._enqueuedBytes = 0;
    this._dequeued = 0;
    this._dequeuedBytes = 0;
    this._expired = 0;
    this._expiredBytes = 0;
    this._deniedPeerLimitUnknown = 0;
    this._deniedUnsupportedByPeer = 0;
    this._deniedExceedsPeerMax = 0;
    this._deniedQueueCountLimit = 0;
    this._deniedQueueByteLimit = 0;
    this._deniedPeerLimitChange = 0;
    this._received = 0;
    this._receivedBytes = 0;
    this._violations = 0;
    this._rejectedAfterFailure = 0;
  }

  _requireMonotonic(nowMs) {
    requireCount('nowMs', nowMs);
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('nowMs must be non-decreasing across calls');
    }
  }

  // Drop expired entries from the head. Queue timestamps are
  // non-decreasing (monotonic clock enforced), so expiry is a
  // prefix property. Returns how many were dropped.
  _purgeExpired(nowMs) {
    let dropped = 0;
    while (
      this._queue.length > 0 &&
      nowMs - this._queue[0].enqueuedAtMs > this._maxQueueAgeMs
    ) {
      const entry = this._queue.shift();
      this._queuedBytes -= entry.bytes;
      this._expired += 1;
      this._expiredBytes += entry.bytes;
      dropped += 1;
    }
    return dropped;
  }

  _latch(reason) {
    this._violations += 1;
    this._state = 'failed';
    return { status: 'failed', reason };
  }

  setPeerLimit(bytes) {
    if (!this._enabled) return { status: 'disabled' };
    requireCap('bytes', bytes, 0);
    if (this._state === 'failed') {
      this._rejectedAfterFailure += 1;
      return { status: 'failed' };
    }
    if (this._peerLimit !== null) {
      if (bytes === this._peerLimit) return { status: 'already-set' };
      this._deniedPeerLimitChange += 1;
      return { status: 'denied', reason: 'peer-limit-already-set' };
    }
    this._peerLimit = bytes;
    return { status: 'set', peerMaxDatagramBytes: bytes };
  }

  enqueue(bytes, nowMs) {
    if (!this._enabled) return { status: 'disabled' };
    requireCount('bytes', bytes);
    this._requireMonotonic(nowMs);
    if (this._state === 'failed') {
      this._rejectedAfterFailure += 1;
      return { status: 'failed' };
    }
    this._lastNowMs = nowMs;
    const expired = this._purgeExpired(nowMs);
    const deny = (reason, counter) => {
      this[counter] += 1;
      return { status: 'denied', reason, expired };
    };
    if (this._peerLimit === null) {
      return deny('peer-limit-unknown', '_deniedPeerLimitUnknown');
    }
    if (this._peerLimit === 0) {
      return deny('unsupported-by-peer', '_deniedUnsupportedByPeer');
    }
    if (bytes > this._peerLimit) {
      return deny('exceeds-peer-max', '_deniedExceedsPeerMax');
    }
    if (this._queue.length + 1 > this._maxQueuedDatagrams) {
      return deny('queue-count-limit', '_deniedQueueCountLimit');
    }
    if (this._queuedBytes + bytes > this._maxQueuedBytes) {
      return deny('queue-byte-limit', '_deniedQueueByteLimit');
    }
    this._queue.push({ bytes, enqueuedAtMs: nowMs });
    this._queuedBytes += bytes;
    this._enqueued += 1;
    this._enqueuedBytes += bytes;
    return {
      status: 'queued',
      queuedDatagrams: this._queue.length,
      queuedBytes: this._queuedBytes,
      expired,
    };
  }

  dequeue(nowMs) {
    if (!this._enabled) return { status: 'disabled' };
    this._requireMonotonic(nowMs);
    if (this._state === 'failed') {
      this._rejectedAfterFailure += 1;
      return { status: 'failed' };
    }
    this._lastNowMs = nowMs;
    const expired = this._purgeExpired(nowMs);
    if (this._queue.length === 0) return { status: 'empty', expired };
    const entry = this._queue.shift();
    this._queuedBytes -= entry.bytes;
    this._dequeued += 1;
    this._dequeuedBytes += entry.bytes;
    return {
      status: 'dequeued',
      bytes: entry.bytes,
      queuedDatagrams: this._queue.length,
      queuedBytes: this._queuedBytes,
      expired,
    };
  }

  purgeExpired(nowMs) {
    if (!this._enabled) return { status: 'disabled' };
    this._requireMonotonic(nowMs);
    if (this._state === 'failed') {
      this._rejectedAfterFailure += 1;
      return { status: 'failed' };
    }
    this._lastNowMs = nowMs;
    const expired = this._purgeExpired(nowMs);
    return {
      status: 'purged',
      expired,
      queuedDatagrams: this._queue.length,
      queuedBytes: this._queuedBytes,
    };
  }

  receive(bytes) {
    if (!this._enabled) return { status: 'disabled' };
    requireCount('bytes', bytes);
    if (this._state === 'failed') {
      this._rejectedAfterFailure += 1;
      return { status: 'failed' };
    }
    if (this._localMaxDatagramBytes === 0) {
      return this._latch('datagram-not-advertised');
    }
    if (bytes > this._localMaxDatagramBytes) {
      return this._latch('exceeds-advertised-max');
    }
    this._received += 1;
    this._receivedBytes += bytes;
    return { status: 'accepted', received: this._received };
  }

  reset() {
    if (!this._enabled) {
      throw new Error('reset() on a disabled EpochDatagramGuard');
    }
    this._resetState();
    return { status: 'reset' };
  }

  snapshot() {
    if (!this._enabled) return { status: 'disabled' };
    return {
      status: this._state,
      localMaxDatagramBytes: this._localMaxDatagramBytes,
      peerLimitKnown: this._peerLimit !== null,
      peerMaxDatagramBytes: this._peerLimit === null ? 0 : this._peerLimit,
      queuedDatagrams: this._queue.length,
      queuedBytes: this._queuedBytes,
      enqueued: this._enqueued,
      enqueuedBytes: this._enqueuedBytes,
      dequeued: this._dequeued,
      dequeuedBytes: this._dequeuedBytes,
      expired: this._expired,
      expiredBytes: this._expiredBytes,
      deniedPeerLimitUnknown: this._deniedPeerLimitUnknown,
      deniedUnsupportedByPeer: this._deniedUnsupportedByPeer,
      deniedExceedsPeerMax: this._deniedExceedsPeerMax,
      deniedQueueCountLimit: this._deniedQueueCountLimit,
      deniedQueueByteLimit: this._deniedQueueByteLimit,
      deniedPeerLimitChange: this._deniedPeerLimitChange,
      received: this._received,
      receivedBytes: this._receivedBytes,
      violations: this._violations,
      rejectedAfterFailure: this._rejectedAfterFailure,
    };
  }
}

export { EpochDatagramGuard };
