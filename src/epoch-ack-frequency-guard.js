
/**
 * EpochAckFrequencyGuard — opt-in, unwired, default off, no timers.
 *
 * Admission control for peer-requested acknowledgement-frequency
 * parameters on one epoch-plane connection (draft-ietf-quic-
 * ack-frequency spirit): a peer may ask this endpoint to ack every
 * N ack-eliciting packets (ackElicitingThreshold), within at most
 * maxAckDelayMs, tolerating reorderingThreshold out-of-order
 * packets before acking. The queued guards do not own admitting
 * that request: the ack coalescer (night29) decides WHEN this
 * endpoint emits a cumulative ACK under parameters it already
 * trusts, the egress gate bounds bytes, and the RTO/loss guards
 * consume ACKs sender-side — none validates a remote peer's
 * requested parameters. Without that owner, a buggy/hostile peer
 * can ask for an ACK per packet with zero delay (ACK flood against
 * the egress budget), or for a huge threshold and delay (ACK
 * starvation: sender window/credit stalls and loss detection goes
 * blind), or flap the parameters rapidly (timer resets and churn),
 * or replay an old request over a newer one.
 *
 * This guard is that admission state and nothing else: it stores
 * no payload and no peer identity, parses no wire framing (the
 * caller extracts the three integers and a sequence number),
 * decides no ACK emission, sends nothing and schedules nothing —
 * no timers, no clock (the caller passes nowMs). One instance per
 * connection. Accepted parameters are exposed via current() for
 * the caller to hand to its coalescer; wiring that hand-off is a
 * separate, later slice.
 *
 * Semantics:
 * - Disabled (default) holds no state: tryApply()/current()
 *   return status 'disabled' and account nothing, so default
 *   behavior and wire are unchanged. reset() throws.
 * - tryApply(request, nowMs): request is exactly {sequence,
 *   ackElicitingThreshold, maxAckDelayMs, reorderingThreshold},
 *   all non-negative safe integers; nowMs likewise. A request is
 *   applied atomically (all three parameters or none — never
 *   clamped, never partially applied) or denied unmutated (only
 *   the denied counters move), in exactly this order:
 *   'sequence-not-monotonic' (sequence <= last accepted sequence,
 *   seeded by initialSequence, default -1: replays and reordered
 *   control requests never override newer parameters),
 *   'ack-eliciting-threshold-out-of-range' (outside
 *   [thresholdFloor, thresholdCeiling], defaults [1, 64]),
 *   'ack-delay-out-of-range' (outside [ackDelayFloorMs,
 *   ackDelayCeilingMs], defaults [1, 250] — the floor stops
 *   zero-delay ACK-per-packet demands, the ceiling bounds ACK
 *   starvation in time), 'reordering-threshold-out-of-range'
 *   (outside [reorderingFloor, reorderingCeiling], defaults
 *   [0, 32]; 0 means ack on the first gap),
 *   'update-budget-exhausted' (maxAcceptedUpdates, default 4096,
 *   changing updates already accepted on this connection), and
 *   'update-too-soon' (less than minUpdateIntervalMs, default
 *   1000, since the last changing update; a regressed nowMs is
 *   therefore also too soon — fail closed). The first changing
 *   update is never too soon. Individual bounds suffice jointly:
 *   the delay ceiling bounds time-to-ACK and the threshold
 *   ceiling bounds packets-to-ACK, whichever fires first.
 * - A request whose parameters equal the current ones is a no-op:
 *   accepted with changed:false, it advances the sequence (so it
 *   cannot be replayed) but consumes neither update budget nor
 *   the anti-flap interval, so a peer repeating itself cannot
 *   lock out its own next real change.
 * - Initial parameters default to ackElicitingThreshold 2,
 *   maxAckDelayMs 25, reorderingThreshold 3 and must lie inside
 *   the configured bounds. reset() restores them plus
 *   initialSequence and clears counters; reuse is for a new
 *   connection/epoch only (documented).
 * - Invalid input (types, missing/extra request fields, unknown
 *   option fields, inverted bounds) throws, mutating nothing.
 *   snapshot() is counts/flags/config only: no parameter values,
 *   no sequence value, no identity.
 *
 * Non-claims: decides only — stores no payload, parses no wire,
 * emits no ACK, sends nothing itself, no timers, and no
 * WAN/NAT/public-network claim. It cannot verify the caller
 * extracted the request honestly or actually honours current()
 * in its coalescer, and an in-bounds request can still be
 * wasteful (threshold/delay at their floors is ACK-per-packet;
 * raising the floors is the operator's call, egress budgeting
 * stays the egress gate's job). Whether the default bounds fit
 * real peers is a canary question; the external 72h canary
 * remains Lucas's gate (hosts/cost/CA/genesis/TTL). Unwired and
 * off by default, this changes no default behavior.
 */

const HARD_CAP = 2147483647; // 2^31 - 1
const KNOWN_OPTIONS = new Set([
  'enabled',
  'thresholdFloor',
  'thresholdCeiling',
  'ackDelayFloorMs',
  'ackDelayCeilingMs',
  'reorderingFloor',
  'reorderingCeiling',
  'minUpdateIntervalMs',
  'maxAcceptedUpdates',
  'initialAckElicitingThreshold',
  'initialMaxAckDelayMs',
  'initialReorderingThreshold',
  'initialSequence',
]);
const REQUEST_FIELDS = new Set([
  'sequence',
  'ackElicitingThreshold',
  'maxAckDelayMs',
  'reorderingThreshold',
]);

function requireBoundedInt(name, value, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function requireBounds(floorName, floor, ceilingName, ceiling, min, max) {
  requireBoundedInt(floorName, floor, min, max);
  requireBoundedInt(ceilingName, ceiling, min, max);
  if (floor > ceiling) {
    throw new RangeError(`${floorName} must be <= ${ceilingName}`);
  }
}

class EpochAckFrequencyGuard {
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
      thresholdFloor = 1,
      thresholdCeiling = 64,
      ackDelayFloorMs = 1,
      ackDelayCeilingMs = 250,
      reorderingFloor = 0,
      reorderingCeiling = 32,
      minUpdateIntervalMs = 1000,
      maxAcceptedUpdates = 4096,
      initialAckElicitingThreshold = 2,
      initialMaxAckDelayMs = 25,
      initialReorderingThreshold = 3,
      initialSequence = -1,
    } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    this._enabled = enabled;
    requireBounds('thresholdFloor', thresholdFloor,
      'thresholdCeiling', thresholdCeiling, 1, HARD_CAP);
    requireBounds('ackDelayFloorMs', ackDelayFloorMs,
      'ackDelayCeilingMs', ackDelayCeilingMs, 0, HARD_CAP);
    requireBounds('reorderingFloor', reorderingFloor,
      'reorderingCeiling', reorderingCeiling, 0, HARD_CAP);
    this._thresholdFloor = thresholdFloor;
    this._thresholdCeiling = thresholdCeiling;
    this._ackDelayFloorMs = ackDelayFloorMs;
    this._ackDelayCeilingMs = ackDelayCeilingMs;
    this._reorderingFloor = reorderingFloor;
    this._reorderingCeiling = reorderingCeiling;
    this._minUpdateIntervalMs = requireBoundedInt(
      'minUpdateIntervalMs', minUpdateIntervalMs, 0, HARD_CAP);
    this._maxAcceptedUpdates = requireBoundedInt(
      'maxAcceptedUpdates', maxAcceptedUpdates, 1, HARD_CAP);
    this._initial = {
      ackElicitingThreshold: requireBoundedInt(
        'initialAckElicitingThreshold', initialAckElicitingThreshold,
        thresholdFloor, thresholdCeiling),
      maxAckDelayMs: requireBoundedInt(
        'initialMaxAckDelayMs', initialMaxAckDelayMs,
        ackDelayFloorMs, ackDelayCeilingMs),
      reorderingThreshold: requireBoundedInt(
        'initialReorderingThreshold', initialReorderingThreshold,
        reorderingFloor, reorderingCeiling),
    };
    this._initialSequence = requireBoundedInt(
      'initialSequence', initialSequence, -1, Number.MAX_SAFE_INTEGER);
    this._clear();
  }

  _clear() {
    this._current = { ...this._initial };
    this._lastSequence = this._initialSequence;
    this._lastChangeAtMs = null;
    this._counters = {
      applied: 0,
      noops: 0,
      denied: 0,
      deniedByReason: {
        'sequence-not-monotonic': 0,
        'ack-eliciting-threshold-out-of-range': 0,
        'ack-delay-out-of-range': 0,
        'reordering-threshold-out-of-range': 0,
        'update-budget-exhausted': 0,
        'update-too-soon': 0,
      },
    };
  }

  tryApply(request, nowMs) {
    if (!this._enabled) return { status: 'disabled' };
    if (request === null || typeof request !== 'object'
        || Array.isArray(request)) {
      throw new TypeError('request must be an object');
    }
    for (const field of Object.keys(request)) {
      if (!REQUEST_FIELDS.has(field)) {
        throw new TypeError(`unknown request field: ${field}`);
      }
    }
    for (const field of REQUEST_FIELDS) {
      if (!(field in request)) {
        throw new TypeError(`missing request field: ${field}`);
      }
      requireBoundedInt(field, request[field], 0, Number.MAX_SAFE_INTEGER);
    }
    requireBoundedInt('nowMs', nowMs, 0, Number.MAX_SAFE_INTEGER);
    const deny = (reason) => {
      this._counters.denied += 1;
      this._counters.deniedByReason[reason] += 1;
      return { status: 'denied', reason };
    };
    if (request.sequence <= this._lastSequence) {
      return deny('sequence-not-monotonic');
    }
    if (request.ackElicitingThreshold < this._thresholdFloor
        || request.ackElicitingThreshold > this._thresholdCeiling) {
      return deny('ack-eliciting-threshold-out-of-range');
    }
    if (request.maxAckDelayMs < this._ackDelayFloorMs
        || request.maxAckDelayMs > this._ackDelayCeilingMs) {
      return deny('ack-delay-out-of-range');
    }
    if (request.reorderingThreshold < this._reorderingFloor
        || request.reorderingThreshold > this._reorderingCeiling) {
      return deny('reordering-threshold-out-of-range');
    }
    const changed = request.ackElicitingThreshold
        !== this._current.ackElicitingThreshold
      || request.maxAckDelayMs !== this._current.maxAckDelayMs
      || request.reorderingThreshold !== this._current.reorderingThreshold;
    if (!changed) {
      this._lastSequence = request.sequence;
      this._counters.noops += 1;
      return { status: 'accepted', changed: false };
    }
    if (this._counters.applied >= this._maxAcceptedUpdates) {
      return deny('update-budget-exhausted');
    }
    if (this._lastChangeAtMs !== null
        && nowMs - this._lastChangeAtMs < this._minUpdateIntervalMs) {
      return deny('update-too-soon');
    }
    this._current = {
      ackElicitingThreshold: request.ackElicitingThreshold,
      maxAckDelayMs: request.maxAckDelayMs,
      reorderingThreshold: request.reorderingThreshold,
    };
    this._lastSequence = request.sequence;
    this._lastChangeAtMs = nowMs;
    this._counters.applied += 1;
    return { status: 'accepted', changed: true };
  }

  current() {
    if (!this._enabled) return { status: 'disabled' };
    return { status: 'active', ...this._current };
  }

  reset() {
    if (!this._enabled) {
      throw new Error('reset() on a disabled EpochAckFrequencyGuard');
    }
    this._clear();
    return { status: 'accepted' };
  }

  snapshot() {
    if (!this._enabled) return { status: 'disabled' };
    return {
      status: 'active',
      hasAcceptedUpdate: this._lastSequence > this._initialSequence,
      hasChangedParameters: this._lastChangeAtMs !== null,
      thresholdFloor: this._thresholdFloor,
      thresholdCeiling: this._thresholdCeiling,
      ackDelayFloorMs: this._ackDelayFloorMs,
      ackDelayCeilingMs: this._ackDelayCeilingMs,
      reorderingFloor: this._reorderingFloor,
      reorderingCeiling: this._reorderingCeiling,
      minUpdateIntervalMs: this._minUpdateIntervalMs,
      maxAcceptedUpdates: this._maxAcceptedUpdates,
      counters: {
        applied: this._counters.applied,
        noops: this._counters.noops,
        denied: this._counters.denied,
        deniedByReason: { ...this._counters.deniedByReason },
      },
    };
  }
}

export { EpochAckFrequencyGuard };
