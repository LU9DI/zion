
/**
 * EpochStreamIdGuard — opt-in, unwired, default off, no timers,
 * no clock.
 *
 * Stream-ID space admission for the epoch plane, in the spirit of
 * RFC 9000 section 2.1: the two low bits of a stream ID encode
 * who initiated the stream (bit 0: 0 client, 1 server) and its
 * directionality (bit 1: 0 bidirectional, 1 unidirectional), IDs
 * of one type step by 4, opening a higher ID implicitly opens
 * every lower ID of that type, and an ID is never reused within
 * a connection. The queued guards bound how many streams may be
 * open (MAX_STREAMS), how much data each may carry
 * (MAX_STREAM_DATA / flow credit) and the final size a reset may
 * declare, but none owns the ID space itself — so a buggy/hostile
 * peer could open streams in the local endpoint's initiator
 * space (colliding with locally initiated streams), reopen a
 * retired ID (resurrecting state the receiver already freed),
 * use unidirectional IDs where the application never offered
 * them, or jump to a huge ID and force the receiver to account
 * for an unbounded run of implicitly opened streams.
 *
 * This guard is that ID-space accounting and nothing else: it
 * parses no frames (the caller extracts the decoded stream ID),
 * carries no stream data, enforces no concurrency limit (that
 * stays with MAX_STREAMS), sends nothing and schedules nothing.
 * One instance per connection. IDs are accepted as safe-integer
 * numbers or BigInts (the space runs to 2^62-1, past
 * Number.MAX_SAFE_INTEGER) and normalised to BigInt internally.
 *
 * Semantics:
 * - Disabled (default) holds no state: observe()/retire() return
 *   status 'disabled' and account nothing, so default behavior
 *   and wire are unchanged. reset() throws.
 * - observe({streamId}) / retire({streamId}): exact keys;
 *   streamId a non-negative safe-integer number or BigInt.
 *   Invalid input shape throws unmutated.
 * - observe() of a first-seen legal ID returns 'opened'. If it
 *   skips ahead of the highest ID seen for its type, the skipped
 *   IDs of that type are implicitly opened too (counted
 *   separately), bounded by maxImplicitGap (default 1024): a
 *   larger jump is denied 'stream-id-gap-too-large', unmutated,
 *   so implicit opening cannot be used as an allocation flood.
 * - observe() of an already-open ID (explicit or implicit)
 *   returns 'already-open', not a violation: frames on an open
 *   stream are normal.
 * - retire() moves an open ID to a retired tombstone and
 *   returns 'retired'. Retiring an already-retired ID is denied
 *   'already-retired' and retiring a never-opened ID is denied
 *   'unknown-stream'; neither is a violation (both are caller
 *   bookkeeping, counted separately). observe() of a retired ID
 *   is denied 'stream-id-reuse' and IS a violation: IDs are
 *   never reused within a connection.
 * - Violations are denied with a reason and counted, checked in
 *   this order: 'stream-id-out-of-range' (above 2^62-1),
 *   'wrong-initiator' (initiator bit is the local endpoint's,
 *   not the peer's; peerRole option, default 'server'),
 *   'unidirectional-not-allowed' (allowUnidirectional option,
 *   default true), 'stream-id-reuse', 'stream-id-gap-too-large',
 *   'tracked-capacity-exceeded' (open + retired tombstones would
 *   exceed maxTrackedStreams, default 65536; fail closed, never
 *   evict a tombstone to make room, or reuse becomes possible).
 * - Violation budget: when violations reach maxViolations
 *   (default 8) the guard latches 'failed'; every later
 *   observe()/retire() is denied 'guard-failed' — even a legal
 *   ID — until reset(). reset() clears all state for reuse on a
 *   new connection.
 * - snapshot() exposes counts and flags only: no stream IDs, no
 *   peer identity.
 */

const MAX_STREAM_ID = (1n << 62n) - 1n;

const DEFAULTS = Object.freeze({
  enabled: false,
  peerRole: 'server',
  allowUnidirectional: true,
  maxImplicitGap: 1024,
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

function normaliseStreamId(value) {
  if (typeof value === 'bigint') {
    if (value < 0n) throw new TypeError('streamId must be non-negative');
    return value;
  }
  if (Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  throw new TypeError('streamId must be a non-negative safe integer or BigInt');
}

class EpochStreamIdGuard {
  #enabled;
  #peerInitiatorBit;
  #allowUnidirectional;
  #maxImplicitGap;
  #maxTrackedStreams;
  #maxViolations;

  #open = new Set(); // BigInt IDs, explicit + implicit
  #retired = new Set(); // BigInt tombstones, never evicted
  #highestByType = new Map(); // type bits (0..3) -> highest BigInt seen
  #failed = false;

  #openedExplicit = 0;
  #openedImplicit = 0;
  #alreadyOpen = 0;
  #retiredCount = 0;
  #alreadyRetired = 0;
  #unknownRetire = 0;
  #violations = 0;
  #guardFailedDenied = 0;
  #byReason = {
    outOfRange: 0,
    wrongInitiator: 0,
    unidirectionalNotAllowed: 0,
    reuse: 0,
    gapTooLarge: 0,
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
    if (typeof opts.allowUnidirectional !== 'boolean') {
      throw new TypeError('allowUnidirectional must be a boolean');
    }
    this.#enabled = opts.enabled;
    this.#peerInitiatorBit = opts.peerRole === 'server' ? 1n : 0n;
    this.#allowUnidirectional = opts.allowUnidirectional;
    this.#maxImplicitGap = boundedInt(opts.maxImplicitGap, 0, 1000000, 'maxImplicitGap');
    this.#maxTrackedStreams = boundedInt(opts.maxTrackedStreams, 1, 10000000, 'maxTrackedStreams');
    this.#maxViolations = boundedInt(opts.maxViolations, 1, 1000, 'maxViolations');
  }

  #violate(reason, counterKey) {
    this.#violations += 1;
    this.#byReason[counterKey] += 1;
    if (this.#violations >= this.#maxViolations) this.#failed = true;
    return { status: 'denied', reason };
  }

  // Shared legality checks for observe()/retire(), in contract
  // order. Returns a denial result or null when the ID is legal.
  #checkLegal(id) {
    if (id > MAX_STREAM_ID) return this.#violate('stream-id-out-of-range', 'outOfRange');
    if ((id & 1n) !== this.#peerInitiatorBit) {
      return this.#violate('wrong-initiator', 'wrongInitiator');
    }
    if (!this.#allowUnidirectional && (id & 2n) !== 0n) {
      return this.#violate('unidirectional-not-allowed', 'unidirectionalNotAllowed');
    }
    return null;
  }

  #parse(input, what) {
    if (!isPlainObject(input)) throw new TypeError(`${what} input must be an object`);
    exactKeys(input, ['streamId'], `${what} input`);
    return normaliseStreamId(input.streamId);
  }

  observe(input) {
    if (!this.#enabled) return { status: 'disabled' };
    const id = this.#parse(input, 'observe');
    if (this.#failed) {
      this.#guardFailedDenied += 1;
      return { status: 'denied', reason: 'guard-failed' };
    }
    const illegal = this.#checkLegal(id);
    if (illegal) return illegal;
    if (this.#retired.has(id)) return this.#violate('stream-id-reuse', 'reuse');
    if (this.#open.has(id)) {
      this.#alreadyOpen += 1;
      return { status: 'already-open' };
    }
    const type = Number(id & 3n);
    const highest = this.#highestByType.get(type);
    const expectedNext = highest === undefined ? BigInt(type) : highest + 4n;
    const implicitCount = id > expectedNext ? Number((id - expectedNext) / 4n) : 0;
    if (implicitCount > this.#maxImplicitGap) {
      return this.#violate('stream-id-gap-too-large', 'gapTooLarge');
    }
    if (this.#open.size + this.#retired.size + implicitCount + 1 > this.#maxTrackedStreams) {
      return this.#violate('tracked-capacity-exceeded', 'capacityExceeded');
    }
    for (let i = 0; i < implicitCount; i += 1) {
      this.#open.add(expectedNext + BigInt(i) * 4n);
    }
    this.#open.add(id);
    this.#highestByType.set(type, id);
    this.#openedExplicit += 1;
    this.#openedImplicit += implicitCount;
    return { status: 'opened', implicitOpened: implicitCount };
  }

  retire(input) {
    if (!this.#enabled) return { status: 'disabled' };
    const id = this.#parse(input, 'retire');
    if (this.#failed) {
      this.#guardFailedDenied += 1;
      return { status: 'denied', reason: 'guard-failed' };
    }
    const illegal = this.#checkLegal(id);
    if (illegal) return illegal;
    if (this.#retired.has(id)) {
      this.#alreadyRetired += 1;
      return { status: 'denied', reason: 'already-retired' };
    }
    if (!this.#open.has(id)) {
      this.#unknownRetire += 1;
      return { status: 'denied', reason: 'unknown-stream' };
    }
    this.#open.delete(id);
    this.#retired.add(id);
    this.#retiredCount += 1;
    return { status: 'retired' };
  }

  reset() {
    if (!this.#enabled) throw new Error('reset() on a disabled EpochStreamIdGuard');
    this.#open.clear();
    this.#retired.clear();
    this.#highestByType.clear();
    this.#failed = false;
    this.#openedExplicit = 0;
    this.#openedImplicit = 0;
    this.#alreadyOpen = 0;
    this.#retiredCount = 0;
    this.#alreadyRetired = 0;
    this.#unknownRetire = 0;
    this.#violations = 0;
    this.#guardFailedDenied = 0;
    for (const key of Object.keys(this.#byReason)) this.#byReason[key] = 0;
  }

  snapshot() {
    let bidiOpen = 0;
    let uniOpen = 0;
    for (const id of this.#open) {
      if ((id & 2n) === 0n) bidiOpen += 1;
      else uniOpen += 1;
    }
    return {
      enabled: this.#enabled,
      failed: this.#failed,
      openCount: this.#open.size,
      bidiOpen,
      uniOpen,
      retiredCount: this.#retired.size,
      openedExplicit: this.#openedExplicit,
      openedImplicit: this.#openedImplicit,
      alreadyOpen: this.#alreadyOpen,
      retiredTotal: this.#retiredCount,
      alreadyRetired: this.#alreadyRetired,
      unknownRetire: this.#unknownRetire,
      violations: this.#violations,
      guardFailedDenied: this.#guardFailedDenied,
      outOfRange: this.#byReason.outOfRange,
      wrongInitiator: this.#byReason.wrongInitiator,
      unidirectionalNotAllowed: this.#byReason.unidirectionalNotAllowed,
      reuse: this.#byReason.reuse,
      gapTooLarge: this.#byReason.gapTooLarge,
      capacityExceeded: this.#byReason.capacityExceeded,
    };
  }
}

export { EpochStreamIdGuard, MAX_STREAM_ID };
