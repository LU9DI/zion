
/**
 * EpochSequenceAllocator — opt-in, unwired, default off.
 *
 * Sender-side monotonic sequence allocation for epoch cells, keyed
 * by peer. The merged stack and queued local slices all guard the
 * receiving side (reorder, NACK, duplicate suppression, gap
 * watchdog); nothing owns the invariant those layers assume: that
 * a sender never reuses a seq inside one epoch, and never wraps
 * past the seq space back into already-used values. A wrap or a
 * reset-to-zero inside the same epoch would make fresh cells look
 * like duplicates/replays to every receiver-side guard.
 *
 * Semantics (enabled only; disabled = allocates nothing and
 * records nothing, so the caller keeps its legacy path and
 * default behavior / wire format are unchanged):
 * - allocate(peerId, epoch) hands out strictly increasing seqs
 *   starting at `startSeq` (default 0) within the peer's epoch.
 *   Each seq is handed out at most once per (peer, epoch).
 * - A strictly greater epoch is a rollover: seq restarts at
 *   `startSeq` under the new epoch (the (epoch, seq) pair stays
 *   unique even though seq alone repeats across epochs).
 * - A smaller epoch than the peer's current one fails closed
 *   ('epoch-regression'): resurrecting an old epoch would reuse
 *   its seq space. Nothing is allocated, state is untouched.
 * - Exhausting the seq space (next > maxSeq, default 2^32-1)
 *   fails closed ('epoch-exhausted') instead of wrapping; the
 *   caller must roll to a greater epoch. Repeated attempts keep
 *   failing closed until then.
 * - Full peer table fails closed for unknown peers ('table-full'),
 *   never by evicting a tracked peer (eviction would forget its
 *   epoch/next and could reissue seqs).
 * - Invalid peerId/epoch/options throw and mutate nothing.
 * - peek() reads {epoch, next, remaining} without allocating or
 *   creating a peer; snapshot() exposes counts only, no peer IDs.
 *
 * Non-claims: not persistence (a process restart forgets state —
 * callers needing restart safety must persist epoch/next or bump
 * the epoch on boot), not authentication, not ordering on the
 * wire, no WAN/NAT claim. Local evidence only; the external 72h
 * canary remains a separate gate.
 */

const DEFAULT_MAX_PEERS = 256;
const DEFAULT_MAX_SEQ = 0xffffffff; // u32 seq space
const DEFAULT_START_SEQ = 0;
const MAX_PEER_ID_LENGTH = 128;

function validatePeerId(peerId) {
  if (typeof peerId !== 'string' || peerId.length === 0 ||
      peerId.length > MAX_PEER_ID_LENGTH) {
    throw new TypeError('peerId must be a non-empty string <= 128 chars');
  }
}

function validateEpoch(epoch) {
  if (!Number.isSafeInteger(epoch) || epoch < 0) {
    throw new RangeError('epoch must be a safe integer >= 0');
  }
}

class EpochSequenceAllocator {
  constructor(options = {}) {
    const {
      enabled = false,
      maxPeers = DEFAULT_MAX_PEERS,
      maxSeq = DEFAULT_MAX_SEQ,
      startSeq = DEFAULT_START_SEQ,
    } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    if (!Number.isSafeInteger(maxPeers) || maxPeers < 1) {
      throw new RangeError('maxPeers must be a safe integer >= 1');
    }
    if (!Number.isSafeInteger(maxSeq) || maxSeq < 0) {
      throw new RangeError('maxSeq must be a safe integer >= 0');
    }
    if (!Number.isSafeInteger(startSeq) || startSeq < 0 || startSeq > maxSeq) {
      throw new RangeError('startSeq must be a safe integer in [0, maxSeq]');
    }
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.maxSeq = maxSeq;
    this.startSeq = startSeq;
    // peerId -> { epoch: number, next: number }
    this._peers = new Map();
    this._allocated = 0;
    this._rollovers = 0;
    this._exhaustedRejections = 0;
    this._regressionRejections = 0;
    this._tableFullRejections = 0;
  }

  /**
   * Returns { allocated, seq, epoch, reason } where reason is one
   * of 'disabled' | 'allocated' | 'epoch-exhausted' |
   * 'epoch-regression' | 'table-full'. seq is null unless
   * allocated; epoch echoes the peer's current epoch when known,
   * else the requested epoch.
   */
  allocate(peerId, epoch) {
    validatePeerId(peerId);
    validateEpoch(epoch);
    if (!this.enabled) {
      return { allocated: false, seq: null, epoch, reason: 'disabled' };
    }

    let entry = this._peers.get(peerId);
    if (entry === undefined) {
      if (this._peers.size >= this.maxPeers) {
        this._tableFullRejections += 1;
        return { allocated: false, seq: null, epoch, reason: 'table-full' };
      }
      entry = { epoch, next: this.startSeq };
      this._peers.set(peerId, entry);
    } else if (epoch < entry.epoch) {
      this._regressionRejections += 1;
      return {
        allocated: false, seq: null, epoch: entry.epoch,
        reason: 'epoch-regression',
      };
    } else if (epoch > entry.epoch) {
      entry.epoch = epoch;
      entry.next = this.startSeq;
      this._rollovers += 1;
    }

    if (entry.next > this.maxSeq) {
      this._exhaustedRejections += 1;
      return {
        allocated: false, seq: null, epoch: entry.epoch,
        reason: 'epoch-exhausted',
      };
    }
    const seq = entry.next;
    entry.next += 1;
    this._allocated += 1;
    return { allocated: true, seq, epoch: entry.epoch, reason: 'allocated' };
  }

  /** Read-only view for a tracked peer, or null. Never creates. */
  peek(peerId) {
    validatePeerId(peerId);
    const entry = this._peers.get(peerId);
    if (entry === undefined) return null;
    return {
      epoch: entry.epoch,
      next: entry.next,
      remaining: Math.max(0, this.maxSeq - entry.next + 1),
    };
  }

  /** Forget a peer entirely (session teardown). */
  unregister(peerId) {
    validatePeerId(peerId);
    return this._peers.delete(peerId);
  }

  /** Counts only — never peer IDs. */
  snapshot() {
    return {
      enabled: this.enabled,
      peers: this._peers.size,
      allocated: this._allocated,
      rollovers: this._rollovers,
      exhaustedRejections: this._exhaustedRejections,
      regressionRejections: this._regressionRejections,
      tableFullRejections: this._tableFullRejections,
    };
  }
}

export { EpochSequenceAllocator };
