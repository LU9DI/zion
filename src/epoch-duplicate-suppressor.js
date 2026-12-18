
/**
 * EpochDuplicateSuppressor — opt-in, unwired, default off.
 *
 * Bounded duplicate suppression for epoch cells keyed by (peer, seq).
 * The reorder receiver delivers strictly in seq order, but nothing in
 * the merged stack or the queued local slices remembers which seqs a
 * peer already presented once they fall behind the delivery point:
 * a retransmit (or a replayed capture) of an already-delivered cell
 * is indistinguishable from a fresh one at the layers above reorder.
 *
 * Semantics (enabled only; disabled = pass-through, records nothing,
 * so default behavior and wire format are unchanged):
 * - checkAndMark(peerId, seq) records first sightings and reports
 *   repeats as duplicates. Marking is atomic with the check.
 * - Per peer, only a sliding window of `windowSize` seqs ending at
 *   the highest seq seen is retained (bounded memory: maxPeers x
 *   windowSize entries worst case).
 * - A seq below the window floor is reported duplicate/stale
 *   (fail-closed replay protection): it can no longer be proven
 *   fresh, so it is never accepted as new.
 * - A forward jump advances the window and prunes out-of-window
 *   entries; gaps inside the window remain acceptable (out-of-order
 *   arrival is the reorder layer's concern, not this one).
 * - Full peer table fails closed: unknown peers are rejected, never
 *   admitted by evicting a tracked peer (eviction would reopen the
 *   replay window for the evicted peer).
 * - Invalid peerId/seq throws and mutates nothing.
 * - snapshot() exposes counts only, never peer IDs.
 *
 * Non-claims: not authentication (a forged fresh seq passes), not
 * loss detection, not ordering, no WAN/NAT claim. Local evidence
 * only; the external 72h canary remains a separate gate.
 */

const DEFAULT_MAX_PEERS = 256;
const DEFAULT_WINDOW_SIZE = 1024;
const MAX_PEER_ID_LENGTH = 128;

function validatePeerId(peerId) {
  if (typeof peerId !== 'string' || peerId.length === 0 ||
      peerId.length > MAX_PEER_ID_LENGTH) {
    throw new TypeError('peerId must be a non-empty string <= 128 chars');
  }
}

function validateSeq(seq) {
  if (!Number.isSafeInteger(seq) || seq < 0) {
    throw new RangeError('seq must be a safe integer >= 0');
  }
}

function validatePositiveInt(name, value) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new RangeError(`${name} must be a safe integer >= 1`);
  }
}

class EpochDuplicateSuppressor {
  constructor(options = {}) {
    const {
      enabled = false,
      maxPeers = DEFAULT_MAX_PEERS,
      windowSize = DEFAULT_WINDOW_SIZE,
    } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    validatePositiveInt('maxPeers', maxPeers);
    validatePositiveInt('windowSize', windowSize);
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.windowSize = windowSize;
    // peerId -> { highest: number, seen: Set<number> }
    this._peers = new Map();
    this._accepted = 0;
    this._duplicates = 0;
    this._stale = 0;
    this._tableFullRejections = 0;
  }

  /**
   * Returns { accepted, duplicate, reason } where reason is one of
   * 'disabled' | 'fresh' | 'duplicate' | 'stale-below-window' |
   * 'table-full'. accepted === !duplicate, except 'table-full'
   * which is neither accepted nor a proven duplicate (fail closed).
   */
  checkAndMark(peerId, seq) {
    validatePeerId(peerId);
    validateSeq(seq);
    if (!this.enabled) {
      return { accepted: true, duplicate: false, reason: 'disabled' };
    }

    let entry = this._peers.get(peerId);
    if (entry === undefined) {
      if (this._peers.size >= this.maxPeers) {
        this._tableFullRejections += 1;
        return { accepted: false, duplicate: false, reason: 'table-full' };
      }
      entry = { highest: seq, seen: new Set([seq]) };
      this._peers.set(peerId, entry);
      this._accepted += 1;
      return { accepted: true, duplicate: false, reason: 'fresh' };
    }

    const floor = entry.highest - this.windowSize + 1;
    if (seq < floor) {
      this._stale += 1;
      return { accepted: false, duplicate: true, reason: 'stale-below-window' };
    }
    if (entry.seen.has(seq)) {
      this._duplicates += 1;
      return { accepted: false, duplicate: true, reason: 'duplicate' };
    }

    entry.seen.add(seq);
    if (seq > entry.highest) {
      entry.highest = seq;
      const newFloor = entry.highest - this.windowSize + 1;
      for (const tracked of entry.seen) {
        if (tracked < newFloor) entry.seen.delete(tracked);
      }
    }
    this._accepted += 1;
    return { accepted: true, duplicate: false, reason: 'fresh' };
  }

  /** Forget a peer entirely (session teardown / resync). */
  unregister(peerId) {
    validatePeerId(peerId);
    return this._peers.delete(peerId);
  }

  /** Counts only — never peer IDs. */
  snapshot() {
    let trackedSeqs = 0;
    for (const entry of this._peers.values()) trackedSeqs += entry.seen.size;
    return {
      enabled: this.enabled,
      peers: this._peers.size,
      trackedSeqs,
      accepted: this._accepted,
      duplicatesSuppressed: this._duplicates,
      staleRejected: this._stale,
      tableFullRejections: this._tableFullRejections,
    };
  }
}

export { EpochDuplicateSuppressor };
