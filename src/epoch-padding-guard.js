
/**
 * EpochPaddingGuard — opt-in, unwired, default off, no timers.
 *
 * Cell-size normalization (padding) for the epoch plane, in the
 * spirit of QUIC PADDING frames (RFC 9000 §19.4) and fixed-size
 * relay cells. Neighbours cover other dimensions — MTU guard
 * (night34) bounds the largest datagram, pacing gate (night27)
 * shapes timing, egress/fair-share gates (nights 14/13) bound
 * volume — but nothing owns cell *size*, and unchecked that
 * fails three ways on a relay-first plane:
 * (a) a cell whose wire size tracks its payload length leaks
 *     that length to every relay and passive observer, even
 *     when contents are encrypted; sizes must be quantized to
 *     a small set of buckets so only the bucket is visible;
 * (b) padding is not free: a sender padding tiny payloads to
 *     the largest bucket forever is a bandwidth-amplification
 *     and covert-channel vector, so padding spend needs a
 *     budget that real payload earns back;
 * (c) inbound, a peer sending non-bucket sizes (no padding, or
 *     a downgrade) or a non-canonical bucket (larger than the
 *     smallest bucket that fits — over-padding) breaks the
 *     size-hiding invariant for the whole epoch; silently
 *     accepting it re-opens (a), so it latches 'failed'.
 * This guard is that accounting decision and nothing else: it
 * pads no buffer, parses no wire, sends no cell and schedules
 * nothing — the caller owns buffers, encryption (padding must
 * be inside the authenticated envelope to be indistinguishable)
 * and any policy for choosing bucket sets per epoch.
 *
 * Semantics (one instance per peer/connection; only byte counts
 * cross the API):
 * - Disabled (default) holds no state: every method returns
 *   status 'disabled' and accounts nothing, so default behavior
 *   and wire are unchanged. reset() throws.
 * - Buckets: strictly increasing cell sizes (default
 *   256/512/1024/2048/4096), each within maxCellBytes. The
 *   canonical bucket for a payload is the smallest bucket that
 *   fits it; an empty payload (0) maps to the smallest bucket
 *   (cover/keepalive cell). A payload larger than the largest
 *   bucket is denied unmutated (reason 'exceeds-max-bucket') —
 *   fragmenting it is the caller's/reassembly layer's job.
 * - planOutbound(payloadBytes): returns the canonical
 *   bucketBytes and paddingBytes. Padding spend is charged
 *   against an allowance that starts at
 *   initialPaddingAllowanceBytes, is capped at
 *   paddingAllowanceCapBytes, and earns back
 *   floor(payloadBytes * earnPercent / 100) per planned cell.
 *   If padding exceeds allowance + earn, the plan is denied
 *   unmutated (reason 'padding-budget'): no spend, no earn.
 *   Denials mutate only their denial counter.
 * - verifyInbound(cellBytes, payloadBytes): the cell must be
 *   exactly the canonical bucket for its payload. A non-bucket
 *   cell size, a payload larger than its cell, or a
 *   non-canonical (over-padded) bucket is a peer protocol
 *   violation: state latches 'failed', mutating only violation
 *   counters, cleared only via reset() — later good cells
 *   never clear it. While failed, every mutating method
 *   returns status 'failed' and accounts only
 *   rejectedAfterFailure.
 * - Invalid input (types, ranges, unknown option fields)
 *   throws, mutating nothing. snapshot() is counts, buckets
 *   and allowance only: no peer IDs, no cell IDs, no timestamps.
 *
 * Non-claims: decides only — no buffer padding, no wire
 * parsing, no crypto, no timers, and no WAN/NAT/public-network
 * claim. Bucket quantization hides exact length only within a
 * bucket; it does not hide timing, count or bucket itself, and
 * is worthless if padding sits outside the authenticated
 * envelope. It cannot tell a buggy peer from a hostile one
 * (same safe outcome: latch failed). Whether padded cells
 * interoperate on real paths is a canary question; the
 * external 72h canary remains Lucas's gate
 * (hosts/cost/CA/genesis/TTL). Unwired and off by default,
 * this changes no default behavior.
 */

const DEFAULT_BUCKETS = [256, 512, 1024, 2048, 4096];
const MAX_BUCKETS = 32;
const MIN_BUCKET_BYTES = 16;
const MAX_CELL_BYTES_CAP = 65535;
const MAX_COUNT = 2 ** 31 - 1;

const KNOWN_OPTIONS = new Set([
  'enabled',
  'buckets',
  'maxCellBytes',
  'initialPaddingAllowanceBytes',
  'paddingAllowanceCapBytes',
  'earnPercent',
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

class EpochPaddingGuard {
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
      buckets = DEFAULT_BUCKETS,
      maxCellBytes = 4096,
      initialPaddingAllowanceBytes = 65536,
      paddingAllowanceCapBytes = 262144,
      earnPercent = 25,
    } = options;

    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    if (!Array.isArray(buckets) || buckets.length === 0 || buckets.length > MAX_BUCKETS) {
      throw new TypeError(`buckets must be an array of 1..${MAX_BUCKETS} sizes`);
    }
    requireCount('maxCellBytes', maxCellBytes);
    if (maxCellBytes < MIN_BUCKET_BYTES || maxCellBytes > MAX_CELL_BYTES_CAP) {
      throw new RangeError(
        `maxCellBytes must be in [${MIN_BUCKET_BYTES}, ${MAX_CELL_BYTES_CAP}]`,
      );
    }
    let previous = 0;
    for (const bucket of buckets) {
      requireCount('buckets[]', bucket);
      if (bucket < MIN_BUCKET_BYTES || bucket > maxCellBytes) {
        throw new RangeError(
          `each bucket must be in [${MIN_BUCKET_BYTES}, maxCellBytes]`,
        );
      }
      if (bucket <= previous) {
        throw new RangeError('buckets must be strictly increasing');
      }
      previous = bucket;
    }
    requireCount('initialPaddingAllowanceBytes', initialPaddingAllowanceBytes);
    requireCount('paddingAllowanceCapBytes', paddingAllowanceCapBytes);
    if (paddingAllowanceCapBytes < initialPaddingAllowanceBytes) {
      throw new RangeError(
        'paddingAllowanceCapBytes must be >= initialPaddingAllowanceBytes',
      );
    }
    requireCount('earnPercent', earnPercent);
    if (earnPercent > 100) {
      throw new RangeError('earnPercent must be in [0, 100]');
    }

    this._enabled = enabled;
    this._buckets = Object.freeze(buckets.slice());
    this._maxCellBytes = maxCellBytes;
    this._initialAllowance = initialPaddingAllowanceBytes;
    this._allowanceCap = paddingAllowanceCapBytes;
    this._earnPercent = earnPercent;
    this._resetState();
  }

  _resetState() {
    this._state = 'active'; // 'active' | 'failed'
    this._allowance = this._initialAllowance;
    this._planned = 0;
    this._deniedExceedsMaxBucket = 0;
    this._deniedPaddingBudget = 0;
    this._verifiedInbound = 0;
    this._violations = 0;
    this._rejectedAfterFailure = 0;
    this._totalPayloadBytes = 0;
    this._totalPaddingBytes = 0;
    this._totalCellBytes = 0;
  }

  _canonicalBucket(payloadBytes) {
    for (const bucket of this._buckets) {
      if (payloadBytes <= bucket) return bucket;
    }
    return null;
  }

  planOutbound(payloadBytes) {
    if (!this._enabled) return { status: 'disabled' };
    requireCount('payloadBytes', payloadBytes);
    if (this._state === 'failed') {
      this._rejectedAfterFailure += 1;
      return { status: 'failed' };
    }
    const bucketBytes = this._canonicalBucket(payloadBytes);
    if (bucketBytes === null) {
      this._deniedExceedsMaxBucket += 1;
      return { status: 'denied', reason: 'exceeds-max-bucket' };
    }
    const paddingBytes = bucketBytes - payloadBytes;
    const earn = Math.floor((payloadBytes * this._earnPercent) / 100);
    if (paddingBytes > this._allowance + earn) {
      this._deniedPaddingBudget += 1;
      return { status: 'denied', reason: 'padding-budget' };
    }
    this._allowance = Math.min(
      this._allowanceCap,
      this._allowance + earn - paddingBytes,
    );
    this._planned += 1;
    this._totalPayloadBytes += payloadBytes;
    this._totalPaddingBytes += paddingBytes;
    this._totalCellBytes += bucketBytes;
    return { status: 'planned', bucketBytes, paddingBytes };
  }

  verifyInbound(cellBytes, payloadBytes) {
    if (!this._enabled) return { status: 'disabled' };
    requireCount('cellBytes', cellBytes);
    requireCount('payloadBytes', payloadBytes);
    if (this._state === 'failed') {
      this._rejectedAfterFailure += 1;
      return { status: 'failed' };
    }
    const canonical = this._canonicalBucket(payloadBytes);
    const violation =
      payloadBytes > cellBytes
        ? 'payload-exceeds-cell'
        : !this._buckets.includes(cellBytes)
          ? 'non-bucket-cell'
          : canonical === null || cellBytes !== canonical
            ? 'non-canonical-bucket'
            : null;
    if (violation !== null) {
      this._violations += 1;
      this._state = 'failed';
      return { status: 'failed', reason: violation };
    }
    this._verifiedInbound += 1;
    return {
      status: 'verified',
      bucketBytes: cellBytes,
      paddingBytes: cellBytes - payloadBytes,
    };
  }

  reset() {
    if (!this._enabled) {
      throw new Error('reset() on a disabled EpochPaddingGuard');
    }
    this._resetState();
    return { status: 'reset' };
  }

  snapshot() {
    if (!this._enabled) return { status: 'disabled' };
    return {
      status: this._state,
      buckets: this._buckets.slice(),
      maxCellBytes: this._maxCellBytes,
      allowanceBytes: this._allowance,
      planned: this._planned,
      deniedExceedsMaxBucket: this._deniedExceedsMaxBucket,
      deniedPaddingBudget: this._deniedPaddingBudget,
      verifiedInbound: this._verifiedInbound,
      violations: this._violations,
      rejectedAfterFailure: this._rejectedAfterFailure,
      totalPayloadBytes: this._totalPayloadBytes,
      totalPaddingBytes: this._totalPaddingBytes,
      totalCellBytes: this._totalCellBytes,
    };
  }
}

export { EpochPaddingGuard, DEFAULT_BUCKETS };
