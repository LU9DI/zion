
/**
 * EpochCryptoBufferGuard — opt-in, unwired, default off, no timers.
 *
 * Bounded buffering for handshake (CRYPTO-style) byte streams on
 * the epoch plane, in the spirit of QUIC CRYPTO frames
 * (RFC 9000 §19.6) and its CRYPTO_BUFFER_EXCEEDED error: each
 * encryption level carries one ordered byte stream, fragments
 * may arrive out of order and overlapping, and the receiver
 * must buffer the gaps until the stream is contiguous. That
 * buffering is a classic memory-exhaustion surface, and the
 * queued guards do not own it: pending-handshake (night40)
 * bounds how many handshakes exist, message reassembly
 * (night38) joins multi-cell application messages, duplicate
 * suppression (night21) drops repeated cells — none bounds
 * the bytes/fragments/gaps held for one handshake stream.
 * Unchecked, a peer fails it three ways:
 * (a) fragments at ever-larger offsets force unbounded sparse
 *     state (or a huge allocation if stored densely);
 * (b) many tiny non-adjacent fragments fragment the buffer
 *     bookkeeping itself, even at modest byte totals;
 * (c) CRYPTO data for a level whose keys were already
 *     discarded, or beyond any plausible handshake size, is a
 *     protocol violation that must not be silently buffered.
 * This guard is that accounting decision and nothing else: it
 * stores no bytes (only sparse [start,end) intervals), parses
 * no wire, runs no TLS and schedules nothing — the caller owns
 * the actual buffers and must only retain bytes this guard
 * accepted as new.
 *
 * Semantics (one instance per peer/connection; only level
 * names and byte counts cross the API, never IDs or content):
 * - Disabled (default) holds no state: every method returns
 *   status 'disabled' and accounts nothing, so default
 *   behavior and wire are unchanged. reset() throws.
 * - Levels are fixed: 'initial', 'handshake', 'application'.
 *   Each tracks deliveredThrough (contiguous bytes the caller
 *   consumed), sparse buffered intervals beyond it, and a
 *   closed flag once its keys are discarded.
 * - offer(level, offset, length): zero-length is an accepted
 *   no-op (counted). An end beyond maxStreamBytesPerLevel, or
 *   any data for a closed level, is a peer protocol violation:
 *   state latches 'failed', mutating only violation counters,
 *   cleared only via reset() — later good offers never clear
 *   it. Otherwise the fragment is merged sparsely: bytes
 *   already delivered or buffered count as duplicateBytes,
 *   the rest as newBytes. If accepting the new bytes would
 *   exceed maxBufferedBytesPerLevel, maxBufferedBytesTotal,
 *   maxFragmentsPerLevel (merged interval count), or leave a
 *   gap before the fragment larger than maxGapBytes, the
 *   offer is denied unmutated (reason 'buffer-limit' /
 *   'total-buffer-limit' / 'fragment-limit' / 'gap-limit'):
 *   fail-closed for memory, but not a latch, because the
 *   caller consuming contiguous bytes (or the peer filling
 *   the gap) can make a later offer admissible.
 * - consume(level, bytes): advances deliveredThrough over
 *   contiguous buffered bytes, freeing their intervals.
 *   Consuming more than is contiguous, or from a closed
 *   level, is denied unmutated ('exceeds-contiguous' /
 *   'level-closed') — a caller bug, not a peer violation.
 * - closeLevel(level): discards the level's buffered bytes
 *   (keys discarded); idempotent. Later offers latch failed
 *   as above.
 * - While failed, every mutating method returns status
 *   'failed' and accounts only rejectedAfterFailure.
 * - Invalid input (types, ranges, unknown level/option
 *   fields) throws, mutating nothing. snapshot() is counts
 *   per level only: no peer IDs, no content, no timestamps.
 *
 * Non-claims: decides only — stores no handshake bytes, parses
 * no wire, does no crypto/TLS, no timers, and no
 * WAN/NAT/public-network claim. It cannot tell a buggy peer
 * from a hostile one (same safe outcome), and identical-offset
 * retransmissions with different content are the caller's
 * authenticated-envelope problem, not detectable from counts.
 * Whether real handshakes fit these caps on real paths is a
 * canary question; the external 72h canary remains Lucas's
 * gate (hosts/cost/CA/genesis/TTL). Unwired and off by
 * default, this changes no default behavior.
 */

const LEVELS = Object.freeze(['initial', 'handshake', 'application']);
const MAX_COUNT = 2 ** 31 - 1;
const MAX_CAP = 2 ** 26; // 64 MiB ceiling for any single cap

const KNOWN_OPTIONS = new Set([
  'enabled',
  'maxStreamBytesPerLevel',
  'maxBufferedBytesPerLevel',
  'maxBufferedBytesTotal',
  'maxFragmentsPerLevel',
  'maxGapBytes',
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

function requireLevel(level) {
  if (!LEVELS.includes(level)) {
    throw new TypeError(`level must be one of: ${LEVELS.join(', ')}`);
  }
  return level;
}

class EpochCryptoBufferGuard {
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
      maxStreamBytesPerLevel = 262144,
      maxBufferedBytesPerLevel = 65536,
      maxBufferedBytesTotal = 131072,
      maxFragmentsPerLevel = 64,
      maxGapBytes = 65536,
    } = options;

    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    requireCap('maxStreamBytesPerLevel', maxStreamBytesPerLevel, 1);
    requireCap('maxBufferedBytesPerLevel', maxBufferedBytesPerLevel, 1);
    requireCap('maxBufferedBytesTotal', maxBufferedBytesTotal, 1);
    requireCap('maxFragmentsPerLevel', maxFragmentsPerLevel, 1);
    requireCap('maxGapBytes', maxGapBytes, 0);
    if (maxBufferedBytesPerLevel > maxStreamBytesPerLevel) {
      throw new RangeError(
        'maxBufferedBytesPerLevel must be <= maxStreamBytesPerLevel',
      );
    }
    if (maxBufferedBytesTotal < maxBufferedBytesPerLevel) {
      throw new RangeError(
        'maxBufferedBytesTotal must be >= maxBufferedBytesPerLevel',
      );
    }

    this._enabled = enabled;
    this._maxStreamBytesPerLevel = maxStreamBytesPerLevel;
    this._maxBufferedBytesPerLevel = maxBufferedBytesPerLevel;
    this._maxBufferedBytesTotal = maxBufferedBytesTotal;
    this._maxFragmentsPerLevel = maxFragmentsPerLevel;
    this._maxGapBytes = maxGapBytes;
    this._resetState();
  }

  _resetState() {
    this._state = 'active'; // 'active' | 'failed'
    this._levels = {};
    for (const level of LEVELS) {
      this._levels[level] = {
        deliveredThrough: 0,
        intervals: [], // sorted, disjoint, non-adjacent [start, end)
        bufferedBytes: 0,
        closed: false,
      };
    }
    this._offered = 0;
    this._accepted = 0;
    this._emptyOffers = 0;
    this._deniedBufferLimit = 0;
    this._deniedTotalBufferLimit = 0;
    this._deniedFragmentLimit = 0;
    this._deniedGapLimit = 0;
    this._consumedCalls = 0;
    this._deniedConsume = 0;
    this._closedLevels = 0;
    this._discardedBytes = 0;
    this._violations = 0;
    this._rejectedAfterFailure = 0;
    this._totalNewBytes = 0;
    this._totalDuplicateBytes = 0;
    this._totalConsumedBytes = 0;
  }

  _totalBuffered() {
    let total = 0;
    for (const level of LEVELS) total += this._levels[level].bufferedBytes;
    return total;
  }

  // Contiguous buffered bytes starting at deliveredThrough.
  _contiguousBytes(entry) {
    const first = entry.intervals[0];
    if (!first || first[0] > entry.deliveredThrough) return 0;
    return first[1] - entry.deliveredThrough;
  }

  _latch(reason) {
    this._violations += 1;
    this._state = 'failed';
    return { status: 'failed', reason };
  }

  offer(level, offset, length) {
    if (!this._enabled) return { status: 'disabled' };
    requireLevel(level);
    requireCount('offset', offset);
    requireCount('length', length);
    if (this._state === 'failed') {
      this._rejectedAfterFailure += 1;
      return { status: 'failed' };
    }
    const entry = this._levels[level];
    if (length === 0) {
      if (entry.closed) return this._latch('level-closed');
      this._offered += 1;
      this._emptyOffers += 1;
      return {
        status: 'accepted',
        newBytes: 0,
        duplicateBytes: 0,
        bufferedBytes: entry.bufferedBytes,
        contiguousBytes: this._contiguousBytes(entry),
      };
    }
    const end = offset + length;
    if (end > this._maxStreamBytesPerLevel) {
      return this._latch('exceeds-max-stream');
    }
    if (entry.closed) return this._latch('level-closed');

    if (end <= entry.deliveredThrough) {
      // Entirely a retransmission of consumed bytes.
      this._offered += 1;
      this._accepted += 1;
      this._totalDuplicateBytes += length;
      return {
        status: 'accepted',
        newBytes: 0,
        duplicateBytes: length,
        bufferedBytes: entry.bufferedBytes,
        contiguousBytes: this._contiguousBytes(entry),
      };
    }
    // Portion already delivered counts as duplicate; the rest is
    // merged against buffered intervals to find truly new bytes.
    const start = Math.max(offset, entry.deliveredThrough);
    let duplicateBytes = start - offset;
    let newBytes = 0;
    let cursor = start;
    for (const [s, e] of entry.intervals) {
      if (e <= start || s >= end) continue;
      if (s > cursor) {
        newBytes += Math.min(s, end) - cursor;
      }
      duplicateBytes += Math.min(e, end) - Math.max(s, start);
      cursor = Math.max(cursor, Math.min(e, end));
    }
    if (cursor < end) newBytes += end - cursor;

    // Gap before this fragment, measured from the contiguous
    // frontier (delivered + contiguous buffered).
    const frontier = entry.deliveredThrough + this._contiguousBytes(entry);
    if (newBytes > 0 && start > frontier && start - frontier > this._maxGapBytes) {
      this._offered += 1;
      this._deniedGapLimit += 1;
      return { status: 'denied', reason: 'gap-limit' };
    }
    if (entry.bufferedBytes + newBytes > this._maxBufferedBytesPerLevel) {
      this._offered += 1;
      this._deniedBufferLimit += 1;
      return { status: 'denied', reason: 'buffer-limit' };
    }
    if (this._totalBuffered() + newBytes > this._maxBufferedBytesTotal) {
      this._offered += 1;
      this._deniedTotalBufferLimit += 1;
      return { status: 'denied', reason: 'total-buffer-limit' };
    }

    // Build the merged interval list (adjacent intervals fuse).
    const next = [];
    let insertStart = start;
    let insertEnd = end;
    let inserted = false;
    for (const [s, e] of entry.intervals) {
      if (e < insertStart) {
        next.push([s, e]);
      } else if (s > insertEnd) {
        if (!inserted) {
          next.push([insertStart, insertEnd]);
          inserted = true;
        }
        next.push([s, e]);
      } else {
        insertStart = Math.min(insertStart, s);
        insertEnd = Math.max(insertEnd, e);
      }
    }
    if (!inserted) next.push([insertStart, insertEnd]);
    // Intervals fully below deliveredThrough cannot occur (start
    // is clamped), but a fused interval may start before it only
    // via a pre-existing interval, which consume() trims.
    if (next.length > this._maxFragmentsPerLevel) {
      this._offered += 1;
      this._deniedFragmentLimit += 1;
      return { status: 'denied', reason: 'fragment-limit' };
    }

    entry.intervals = next;
    entry.bufferedBytes += newBytes;
    this._offered += 1;
    this._accepted += 1;
    this._totalNewBytes += newBytes;
    this._totalDuplicateBytes += duplicateBytes;
    return {
      status: 'accepted',
      newBytes,
      duplicateBytes,
      bufferedBytes: entry.bufferedBytes,
      contiguousBytes: this._contiguousBytes(entry),
    };
  }

  consume(level, bytes) {
    if (!this._enabled) return { status: 'disabled' };
    requireLevel(level);
    requireCount('bytes', bytes);
    if (this._state === 'failed') {
      this._rejectedAfterFailure += 1;
      return { status: 'failed' };
    }
    const entry = this._levels[level];
    if (entry.closed) {
      this._deniedConsume += 1;
      return { status: 'denied', reason: 'level-closed' };
    }
    if (bytes > this._contiguousBytes(entry)) {
      this._deniedConsume += 1;
      return { status: 'denied', reason: 'exceeds-contiguous' };
    }
    entry.deliveredThrough += bytes;
    entry.bufferedBytes -= bytes;
    const first = entry.intervals[0];
    if (first && bytes > 0) {
      if (first[1] <= entry.deliveredThrough) entry.intervals.shift();
      else first[0] = entry.deliveredThrough;
    }
    this._consumedCalls += 1;
    this._totalConsumedBytes += bytes;
    return {
      status: 'consumed',
      deliveredThrough: entry.deliveredThrough,
      bufferedBytes: entry.bufferedBytes,
      contiguousBytes: this._contiguousBytes(entry),
    };
  }

  closeLevel(level) {
    if (!this._enabled) return { status: 'disabled' };
    requireLevel(level);
    if (this._state === 'failed') {
      this._rejectedAfterFailure += 1;
      return { status: 'failed' };
    }
    const entry = this._levels[level];
    if (entry.closed) return { status: 'already-closed' };
    entry.closed = true;
    this._discardedBytes += entry.bufferedBytes;
    entry.bufferedBytes = 0;
    entry.intervals = [];
    this._closedLevels += 1;
    return { status: 'closed' };
  }

  reset() {
    if (!this._enabled) {
      throw new Error('reset() on a disabled EpochCryptoBufferGuard');
    }
    this._resetState();
    return { status: 'reset' };
  }

  snapshot() {
    if (!this._enabled) return { status: 'disabled' };
    const levels = {};
    for (const level of LEVELS) {
      const entry = this._levels[level];
      levels[level] = {
        deliveredThrough: entry.deliveredThrough,
        bufferedBytes: entry.bufferedBytes,
        fragments: entry.intervals.length,
        contiguousBytes: this._contiguousBytes(entry),
        closed: entry.closed,
      };
    }
    return {
      status: this._state,
      levels,
      totalBufferedBytes: this._totalBuffered(),
      offered: this._offered,
      accepted: this._accepted,
      emptyOffers: this._emptyOffers,
      deniedBufferLimit: this._deniedBufferLimit,
      deniedTotalBufferLimit: this._deniedTotalBufferLimit,
      deniedFragmentLimit: this._deniedFragmentLimit,
      deniedGapLimit: this._deniedGapLimit,
      consumedCalls: this._consumedCalls,
      deniedConsume: this._deniedConsume,
      closedLevels: this._closedLevels,
      discardedBytes: this._discardedBytes,
      violations: this._violations,
      rejectedAfterFailure: this._rejectedAfterFailure,
      totalNewBytes: this._totalNewBytes,
      totalDuplicateBytes: this._totalDuplicateBytes,
      totalConsumedBytes: this._totalConsumedBytes,
    };
  }
}

export { EpochCryptoBufferGuard, LEVELS };
