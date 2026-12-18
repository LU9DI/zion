
/**
 * EpochPriorityLanes — opt-in, unwired, default off.
 *
 * Dequeue ordering for the epoch plane. Queued/merged guards bound
 * whether and how much may be sent (egress, fair-share, flow credit,
 * congestion window, admission waitlist) and coalesce NACKs, but
 * nothing decides the ORDER of already-admitted cells waiting to go
 * out. With a single FIFO, bulk data queued first delays control
 * cells (EPOCH_NACK / EPOCH_END / heartbeat probes) behind it, so
 * tail-loss recovery and graceful drain wait on bulk transfer; with
 * naive strict priority, bulk starves forever under sustained
 * higher-priority load.
 *
 * This slice owns only queue ordering arithmetic; it sends nothing,
 * parses no wire frames, stores no payloads (only an opaque caller
 * ref per queued cell), and starts no timers — the caller enqueues
 * admitted cells and dequeues the next ref to send.
 *
 * Semantics (enabled only; disabled = queues nothing, dequeues
 * nothing, so default behavior / wire are unchanged):
 * - Four fixed lanes, highest first: control, high, normal, low.
 *   enqueue(lane, ref, nowMs) appends to that lane; dequeue(nowMs)
 *   returns the head of the highest non-empty effective lane, FIFO
 *   within an effective lane (global enqueue sequence breaks ties).
 * - Aging prevents starvation: an item waiting at least agingMs is
 *   promoted one lane per agingMs waited, but never into control —
 *   control stays reserved for genuine control cells, so aged bulk
 *   can overtake fresh normal/high traffic yet never delays a
 *   control cell. agingMs = 0 disables aging (pure strict priority;
 *   caller accepts the starvation risk explicitly).
 * - Bounded, fail-closed: per-lane cap (maxPerLane) and total cap
 *   (maxTotal). A full lane/total rejects the enqueue
 *   ({accepted:false, reason:'lane-full'|'queue-full'}) and NEVER
 *   evicts — in particular a low cell can never displace a queued
 *   control cell, and no queued cell is silently dropped.
 * - A ref already queued is rejected ('duplicate-ref') so the same
 *   cell cannot be scheduled twice; the ref frees on dequeue/purge.
 *   (Queue-local scheduling uniqueness only — not cell-level
 *   duplicate suppression on the receive path.)
 * - peek(nowMs) reports the next dequeue candidate without mutating;
 *   purge(lane) drops a whole lane and returns how many were removed
 *   (e.g. bulk lanes at drain time; control is purgeable only by an
 *   explicit caller decision, never implicitly).
 * - Time must be monotonic non-decreasing across calls; a regressed
 *   clock throws and mutates nothing (fail-closed against clock
 *   games manufacturing aging promotions).
 * - snapshot() counts only — per-lane depths and totals, no refs.
 *
 * Caller contract: enqueue only cells already admitted by the
 * egress/fair-share/flow-credit guards; classify control strictly
 * (NACK/END/probe), never bulk; on dequeue, send through the normal
 * path — this slice grants no permission to send.
 *
 * Non-claims: not admission/flow control, not a sender or wire
 * format, not receive-side duplicate suppression, not QoS on any
 * real network; no WAN/NAT/public-network claim. Local evidence
 * only; the external 72h canary remains a separate gate.
 */

const LANES = ['control', 'high', 'normal', 'low'];
const DEFAULT_MAX_PER_LANE = 256;
const DEFAULT_MAX_TOTAL = 1024;
const DEFAULT_AGING_MS = 5000;
const MAX_REF_LENGTH = 128;

function validateLane(lane) {
  if (!LANES.includes(lane)) {
    throw new TypeError(`lane must be one of ${LANES.join('|')}`);
  }
}

function validateRef(ref) {
  if (typeof ref !== 'string' || ref.length === 0 ||
      ref.length > MAX_REF_LENGTH) {
    throw new TypeError('ref must be a non-empty string <= 128 chars');
  }
}

function validateNow(nowMs) {
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs) || nowMs < 0) {
    throw new RangeError('nowMs must be a finite number >= 0');
  }
}

function intOption(value, fallback, name, min, max) {
  const v = value === undefined ? fallback : value;
  if (!Number.isSafeInteger(v) || v < min || v > max) {
    throw new RangeError(`${name} must be a safe integer in [${min}, ${max}]`);
  }
  return v;
}

class EpochPriorityLanes {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' ||
        Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    this.enabled = options.enabled === true;
    this.maxPerLane = intOption(
      options.maxPerLane, DEFAULT_MAX_PER_LANE, 'maxPerLane', 1, 100000);
    this.maxTotal = intOption(
      options.maxTotal, DEFAULT_MAX_TOTAL, 'maxTotal', 1, 400000);
    this.agingMs = intOption(
      options.agingMs, DEFAULT_AGING_MS, 'agingMs', 0, 3600000);
    this._queues = new Map(LANES.map((lane) => [lane, []]));
    this._refs = new Set();
    this._seq = 0;
    this._lastNowMs = null;
    this._totals = { enqueued: 0, dequeued: 0, rejected: 0, promoted: 0, purged: 0 };
  }

  _advanceClock(nowMs) {
    validateNow(nowMs);
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('nowMs must be monotonic non-decreasing');
    }
    this._lastNowMs = nowMs;
  }

  size() {
    return this._refs.size;
  }

  enqueue(lane, ref, nowMs) {
    validateLane(lane);
    validateRef(ref);
    if (!this.enabled) {
      validateNow(nowMs);
      return { accepted: false, reason: 'disabled' };
    }
    this._advanceClock(nowMs);
    const queue = this._queues.get(lane);
    let reason = null;
    if (this._refs.has(ref)) reason = 'duplicate-ref';
    else if (queue.length >= this.maxPerLane) reason = 'lane-full';
    else if (this._refs.size >= this.maxTotal) reason = 'queue-full';
    if (reason !== null) {
      this._totals.rejected += 1;
      return { accepted: false, reason };
    }
    queue.push({ ref, lane, enqueuedAtMs: nowMs, seq: this._seq });
    this._seq += 1;
    this._refs.add(ref);
    this._totals.enqueued += 1;
    return { accepted: true, lane, depth: queue.length };
  }

  // Effective lane index after aging; control (0) is never promoted into.
  _effectiveIndex(item, nowMs) {
    const base = LANES.indexOf(item.lane);
    if (base === 0 || this.agingMs === 0) return base;
    const steps = Math.floor((nowMs - item.enqueuedAtMs) / this.agingMs);
    return Math.max(1, base - steps);
  }

  _candidate(nowMs) {
    let best = null;
    for (const lane of LANES) {
      const head = this._queues.get(lane)[0];
      if (!head) continue;
      const eff = this._effectiveIndex(head, nowMs);
      if (best === null || eff < best.eff ||
          (eff === best.eff && head.seq < best.item.seq)) {
        best = { item: head, eff };
      }
    }
    return best;
  }

  peek(nowMs) {
    if (!this.enabled) {
      validateNow(nowMs);
      return null;
    }
    this._advanceClock(nowMs);
    const best = this._candidate(nowMs);
    if (!best) return null;
    return {
      ref: best.item.ref,
      lane: best.item.lane,
      effectiveLane: LANES[best.eff],
      waitedMs: nowMs - best.item.enqueuedAtMs,
    };
  }

  dequeue(nowMs) {
    if (!this.enabled) {
      validateNow(nowMs);
      return null;
    }
    this._advanceClock(nowMs);
    const best = this._candidate(nowMs);
    if (!best) return null;
    const queue = this._queues.get(best.item.lane);
    queue.shift(); // candidate is always its lane's head
    this._refs.delete(best.item.ref);
    this._totals.dequeued += 1;
    const promoted = best.eff < LANES.indexOf(best.item.lane);
    if (promoted) this._totals.promoted += 1;
    return {
      ref: best.item.ref,
      lane: best.item.lane,
      effectiveLane: LANES[best.eff],
      waitedMs: nowMs - best.item.enqueuedAtMs,
      promoted,
    };
  }

  purge(lane) {
    validateLane(lane);
    if (!this.enabled) return 0;
    const queue = this._queues.get(lane);
    for (const item of queue) this._refs.delete(item.ref);
    const removed = queue.length;
    queue.length = 0;
    this._totals.purged += removed;
    return removed;
  }

  snapshot() {
    const depths = {};
    for (const lane of LANES) depths[lane] = this._queues.get(lane).length;
    return {
      enabled: this.enabled,
      queued: this._refs.size,
      depths,
      ...this._totals,
    };
  }
}

export { EpochPriorityLanes, LANES };
