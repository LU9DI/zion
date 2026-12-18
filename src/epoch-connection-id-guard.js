
/**
 * EpochConnectionIdGuard — opt-in, unwired, default off, no timers.
 *
 * Peer-issued connection-ID (CID) lifecycle for the epoch plane,
 * RFC 9000 §5.1 / §19.15-19.16 style. Path validation (night33)
 * proves a new path, return-routability (night41) proves an
 * address, and the stateless-reset guard (night45) recognises a
 * reset token — but nothing owns the sequence-number bookkeeping
 * of the CIDs a peer issues for us to send to. That bookkeeping
 * is peer-controlled input and unchecked it fails three ways:
 * (a) privacy: reusing one CID across paths/epochs lets an
 * observer link them, which is the whole point of rotation;
 * (b) correctness: sending to a CID below the peer's
 * retire_prior_to watermark (already retired) black-holes cells;
 * (c) memory: a peer issuing CIDs without bound, or forcing
 * retirements faster than they are announced/acked, grows local
 * state without limit. This guard is that accounting decision
 * and nothing else.
 *
 * Semantics (one instance per peer/connection; the caller owns
 * the actual CID bytes, frame parsing/sending and any timer —
 * sequence numbers only ever cross this API):
 * - Disabled (default) holds no state: every method returns
 *   status 'disabled' and accounts nothing, so default behavior
 *   and wire are unchanged. reset() throws.
 * - noteIssued({seq, retirePriorTo}): one peer NEW_CONNECTION_ID.
 *   retirePriorTo (default 0) retires every active seq below it:
 *   those leave the active set and enter a bounded retirement
 *   queue the caller must announce (drainRetirements) and get
 *   acked (noteRetirementAcked). If the in-use seq is retired,
 *   currentSeq becomes null — the caller must rotate() before
 *   sending, fail-closed, never silently keep using it.
 * - Peer inconsistency latches state 'failed' (reported, not
 *   thrown; clears only via reset(), never by later good frames):
 *     * retirePriorTo > seq, or retirePriorTo regressing below
 *       the highest watermark already seen;
 *     * re-issuing a seq that is active, queued/awaiting
 *       retirement, or already retired (seq < watermark);
 *     * active set would exceed maxActiveCids (the peer's
 *       active_connection_id_limit as configured by the caller)
 *       after applying this frame's retirements;
 *     * retirement queue + awaiting-ack would exceed
 *       maxPendingRetirements (retirement-flood bound).
 *   A latching frame mutates nothing except the latch/counters.
 * - rotate(): pick the lowest never-used active seq (fresh CID,
 *   unlinkable), else the lowest active seq other than current;
 *   'no-cid-available' when the active set is empty or holds
 *   only the current seq. Marks the pick used/current.
 *   useSeq(seq) pins a specific active seq (caller choice,
 *   e.g. per-path); a non-active seq is a caller bug and throws,
 *   mutating nothing. canSend() is true only with a current seq
 *   that is still active.
 * - Invalid input (types, ranges, unknown fields) throws,
 *   mutating nothing. snapshot() is counts only plus state:
 *   no seq values, no peer IDs, no addresses, no timestamps.
 *
 * Non-claims: decides only — generates no CID, parses no wire,
 * sends no frame, proves no path, and makes no WAN/NAT/public-
 * network claim. It cannot tell a buggy peer from a hostile one
 * (same safe outcome: latch failed, stop trusting its CIDs).
 * Whether rotation actually unlinks paths on real networks is a
 * canary question; the external 72h canary remains Lucas's gate
 * (hosts/cost/CA/genesis/TTL). Unwired and off by default, this
 * changes no default behavior.
 */

const DEFAULT_MAX_ACTIVE_CIDS = 8;
const DEFAULT_MAX_PENDING_RETIREMENTS = 32;
const MAX_LIMIT = 1024;

function checkOptions(options, allowed) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('options must be an object');
  }
  for (const key of Object.keys(options)) {
    if (!allowed.has(key)) throw new TypeError(`unknown option: ${key}`);
  }
}

function checkLimit(name, value) {
  if (!Number.isSafeInteger(value) || value < 1 || value > MAX_LIMIT) {
    throw new RangeError(`${name} must be an integer in [1, ${MAX_LIMIT}]`);
  }
}

function checkSeq(name, value) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`${name} must be a non-negative safe integer`);
  }
}

class EpochConnectionIdGuard {
  constructor(options = {}) {
    checkOptions(options, new Set(['enabled', 'maxActiveCids', 'maxPendingRetirements']));
    const {
      enabled = false,
      maxActiveCids = DEFAULT_MAX_ACTIVE_CIDS,
      maxPendingRetirements = DEFAULT_MAX_PENDING_RETIREMENTS,
    } = options;
    if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
    checkLimit('maxActiveCids', maxActiveCids);
    checkLimit('maxPendingRetirements', maxPendingRetirements);
    this.enabled = enabled;
    this.maxActiveCids = maxActiveCids;
    this.maxPendingRetirements = maxPendingRetirements;
    this._init();
  }

  _init() {
    this.state = 'active'; // 'active' | 'failed'
    this.active = new Map(); // seq -> used:boolean
    this.currentSeq = null;
    this.watermark = 0; // highest retirePriorTo seen; seq < watermark is retired
    this.retireQueue = []; // seqs to announce, FIFO
    this.awaitingAck = new Set(); // announced, not yet acked
    this.counts = {
      issued: 0, retired: 0, rotations: 0, retirementsAnnounced: 0,
      retirementsAcked: 0, failures: 0, rejectedAfterFailure: 0,
    };
  }

  _fail(reason) {
    this.state = 'failed';
    this.counts.failures += 1;
    return { status: 'cid-failed', reason };
  }

  noteIssued(frame = {}) {
    if (!this.enabled) return { status: 'disabled' };
    checkOptions(frame, new Set(['seq', 'retirePriorTo']));
    const { seq, retirePriorTo = 0 } = frame;
    checkSeq('seq', seq);
    checkSeq('retirePriorTo', retirePriorTo);
    if (this.state === 'failed') {
      this.counts.rejectedAfterFailure += 1;
      return { status: 'cid-failed', reason: 'already-failed' };
    }
    // Peer inconsistency: latch, mutate nothing else.
    if (retirePriorTo > seq) return this._fail('retire-prior-to-beyond-seq');
    if (retirePriorTo < this.watermark) return this._fail('retire-prior-to-regression');
    if (
      seq < this.watermark || this.active.has(seq) ||
      this.retireQueue.includes(seq) || this.awaitingAck.has(seq)
    ) return this._fail('seq-reissued');
    const retiring = [...this.active.keys()].filter((s) => s < retirePriorTo);
    const activeAfter = this.active.size - retiring.length + 1;
    if (activeAfter > this.maxActiveCids) return this._fail('active-limit-exceeded');
    const pendingAfter = this.retireQueue.length + this.awaitingAck.size + retiring.length;
    if (pendingAfter > this.maxPendingRetirements) return this._fail('retirement-queue-overflow');
    // Commit.
    for (const s of retiring) {
      this.active.delete(s);
      this.retireQueue.push(s);
      if (this.currentSeq === s) this.currentSeq = null;
    }
    this.watermark = retirePriorTo;
    this.active.set(seq, false);
    this.counts.issued += 1;
    this.counts.retired += retiring.length;
    return {
      status: 'issued',
      retiredCount: retiring.length,
      activeCount: this.active.size,
      needsRotation: this.currentSeq === null,
    };
  }

  rotate() {
    if (!this.enabled) return { status: 'disabled' };
    if (this.state === 'failed') return { status: 'cid-failed', reason: 'already-failed' };
    const seqs = [...this.active.keys()].sort((a, b) => a - b);
    const fresh = seqs.find((s) => !this.active.get(s) && s !== this.currentSeq);
    const pick = fresh !== undefined ? fresh : seqs.find((s) => s !== this.currentSeq);
    if (pick === undefined) return { status: 'no-cid-available', activeCount: this.active.size };
    this.active.set(pick, true);
    this.currentSeq = pick;
    this.counts.rotations += 1;
    return { status: 'rotated', seq: pick, fresh: fresh !== undefined };
  }

  useSeq(seq) {
    if (!this.enabled) return { status: 'disabled' };
    checkSeq('seq', seq);
    if (this.state === 'failed') return { status: 'cid-failed', reason: 'already-failed' };
    if (!this.active.has(seq)) throw new RangeError('seq is not an active connection id');
    this.active.set(seq, true);
    this.currentSeq = seq;
    return { status: 'in-use', seq };
  }

  canSend() {
    if (!this.enabled) return { status: 'disabled', canSend: true };
    if (this.state === 'failed') return { status: 'cid-failed', canSend: false };
    const ok = this.currentSeq !== null && this.active.has(this.currentSeq);
    return { status: ok ? 'ok' : 'no-current-cid', canSend: ok };
  }

  drainRetirements(max = this.maxPendingRetirements) {
    if (!this.enabled) return { status: 'disabled', seqs: [] };
    if (!Number.isSafeInteger(max) || max < 0) {
      throw new RangeError('max must be a non-negative safe integer');
    }
    const seqs = this.retireQueue.splice(0, max);
    for (const s of seqs) this.awaitingAck.add(s);
    this.counts.retirementsAnnounced += seqs.length;
    return { status: 'ok', seqs };
  }

  noteRetirementAcked(seq) {
    if (!this.enabled) return { status: 'disabled' };
    checkSeq('seq', seq);
    if (!this.awaitingAck.has(seq)) {
      throw new RangeError('seq is not awaiting retirement ack');
    }
    this.awaitingAck.delete(seq);
    this.counts.retirementsAcked += 1;
    return { status: 'acked', seq };
  }

  reset() {
    if (!this.enabled) throw new Error('reset() on a disabled guard');
    this._init();
    return { status: 'reset' };
  }

  snapshot() {
    if (!this.enabled) return { enabled: false, state: 'disabled' };
    return {
      enabled: true,
      state: this.state,
      activeCount: this.active.size,
      usedCount: [...this.active.values()].filter(Boolean).length,
      hasCurrent: this.currentSeq !== null,
      pendingRetirements: this.retireQueue.length,
      awaitingAck: this.awaitingAck.size,
      ...this.counts,
    };
  }
}

export { EpochConnectionIdGuard };
