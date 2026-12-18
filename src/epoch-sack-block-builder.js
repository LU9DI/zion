
/**
 * EpochSackBlockBuilder — opt-in, unwired, default off.
 *
 * Receiver-side selective-ACK (SACK) block construction for the
 * epoch plane. The queued retransmit ledger (night28) can already
 * consume cumulative + selective ACKs sender-side, and the queued
 * ACK coalescer (night29) decides WHEN a cumulative ACK is due,
 * but nothing on the receiver turns the out-of-order cells sitting
 * in the reorder buffer into bounded, coalesced SACK ranges.
 * Without it a cumulative-only ACK tells the sender nothing about
 * which later cells already arrived, so it retransmits cells the
 * receiver is already holding (spending NACK/egress budgets) or
 * the caller hand-rolls an unbounded seq list. This slice owns
 * only that range construction. It sends nothing, parses no wire
 * frames, decides no ACK timing, and starts no timers.
 *
 * Semantics:
 * - Disabled (default) never fabricates selective information:
 *   noteBuffered()/noteBufferedBatch() are no-ops returning
 *   buffered:false reason 'disabled', and build() returns
 *   sack:false with zero blocks, so the caller falls back to
 *   cumulative-only ACKs and default behavior/wire are unchanged.
 *   register/unregister/abandon throw while disabled, so no
 *   state can accumulate behind the flag.
 * - Enabled: register(peerId, initialCumulativeSeq = -1), then
 *   noteBuffered(peerId, seq) for each authenticated out-of-order
 *   cell the reorder buffer actually holds. A seq at or below the
 *   cumulative point is already covered ('already-cumulative',
 *   no state); a repeat of a buffered seq is idempotent
 *   ('duplicate', counted once). noteBufferedBatch() is atomic:
 *   every seq is validated first and either all new seqs land or
 *   none do.
 * - Bounds, all fail-closed with nothing evicted and nothing
 *   mutated on rejection: peer table maxPeers (default 256);
 *   buffered cells per peer maxBufferedPerPeer (default 64,
 *   mirroring the reorder buffer); a seq further than
 *   maxWindowCells (default 1024) above the cumulative point is
 *   rejected, so a forged/far-future seq cannot pin SACK state;
 *   batch length maxBatchCells (default 256); seq space is
 *   0..2^32-1. Duplicates and already-cumulative seqs are still
 *   accepted as no-ops when the buffer is full.
 * - noteCumulative(peerId, cumulativeSeq) advances the cumulative
 *   point (regression throws unmutated; a jump over
 *   maxAdvanceCells, default 4096, throws unmutated as a forged
 *   delivery report) and prunes every buffered seq it now covers.
 * - build(peerId) is read-only and idempotent: adjacent buffered
 *   seqs coalesce into inclusive {start, end} blocks, sorted by
 *   start, capped at maxBlocks (default 8). When the cap bites,
 *   the lowest ranges (nearest the cumulative point) are reported
 *   and truncated:true plus omittedBlocks/omittedCells say exactly
 *   what was left out — truncation is never silent. Building does
 *   not clear state: SACK repeats until noteCumulative() covers
 *   the ranges, exactly like a real selective ACK.
 * - unregister() throws while cells are still buffered (the peer
 *   must not vanish owing the sender its SACK state); advance the
 *   cumulative point past them or abandon() — the explicit,
 *   counted discard.
 * - snapshot() counts only — no peer IDs, no seqs.
 *
 * Caller contract: register only authenticated peers; report only
 * cells the reorder buffer genuinely holds (never seqs merely
 * seen on the wire and dropped); attach build() output to the
 * cumulative ACK the coalescer/wire already decided to send, and
 * treat truncated output as partial information, not as proof the
 * omitted cells are missing. This slice grants no permission to
 * send — egress/pacing guards still apply to the ACK itself.
 *
 * Non-claims: not a sender, timer, ACK-timing, NACK, congestion
 * or flow control, or wire format (block encoding is the wire's
 * job at wiring time); not persistence (restart forgets buffered
 * ranges, so SACK degrades to cumulative-only, never to false
 * claims); no WAN/NAT/public-network claim. Local evidence only;
 * the external 72h canary remains a separate gate.
 */

const DEFAULT_MAX_PEERS = 256;
const DEFAULT_MAX_BUFFERED_PER_PEER = 64;
const DEFAULT_MAX_WINDOW_CELLS = 1024;
const DEFAULT_MAX_BLOCKS = 8;
const DEFAULT_MAX_BATCH_CELLS = 256;
const DEFAULT_MAX_ADVANCE_CELLS = 4096;
const MAX_SEQ = 4294967295; // 2^32 - 1, the epoch seq space
const MAX_PEER_ID_LENGTH = 128;

function validatePeerId(peerId) {
  if (typeof peerId !== 'string' || peerId.length === 0 ||
      peerId.length > MAX_PEER_ID_LENGTH) {
    throw new TypeError('peerId must be a non-empty string <= 128 chars');
  }
}

function validatePositiveInt(name, value, max) {
  if (!Number.isSafeInteger(value) || value < 1 || value > max) {
    throw new TypeError(name + ' must be a safe integer in [1, ' + max + ']');
  }
}

function validateSeq(name, value) {
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_SEQ) {
    throw new TypeError(name + ' must be a safe integer in [0, ' + MAX_SEQ + ']');
  }
}

class EpochSackBlockBuilder {
  constructor(options) {
    const opts = options || {};
    if (typeof opts !== 'object' || Array.isArray(opts)) {
      throw new TypeError('options must be an object');
    }
    this.enabled = opts.enabled === undefined ? false : opts.enabled;
    if (typeof this.enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    this.maxPeers = opts.maxPeers === undefined
      ? DEFAULT_MAX_PEERS : opts.maxPeers;
    this.maxBufferedPerPeer = opts.maxBufferedPerPeer === undefined
      ? DEFAULT_MAX_BUFFERED_PER_PEER : opts.maxBufferedPerPeer;
    this.maxWindowCells = opts.maxWindowCells === undefined
      ? DEFAULT_MAX_WINDOW_CELLS : opts.maxWindowCells;
    this.maxBlocks = opts.maxBlocks === undefined
      ? DEFAULT_MAX_BLOCKS : opts.maxBlocks;
    this.maxBatchCells = opts.maxBatchCells === undefined
      ? DEFAULT_MAX_BATCH_CELLS : opts.maxBatchCells;
    this.maxAdvanceCells = opts.maxAdvanceCells === undefined
      ? DEFAULT_MAX_ADVANCE_CELLS : opts.maxAdvanceCells;
    validatePositiveInt('maxPeers', this.maxPeers, 65536);
    validatePositiveInt('maxBufferedPerPeer', this.maxBufferedPerPeer, 1048576);
    validatePositiveInt('maxWindowCells', this.maxWindowCells, 1048576);
    validatePositiveInt('maxBlocks', this.maxBlocks, 1024);
    validatePositiveInt('maxBatchCells', this.maxBatchCells, 1048576);
    validatePositiveInt('maxAdvanceCells', this.maxAdvanceCells, 1048576);
    if (this.maxBufferedPerPeer > this.maxWindowCells) {
      throw new TypeError('maxBufferedPerPeer must be <= maxWindowCells');
    }
    this.peers = new Map();
    this.counters = {
      notedCells: 0, duplicateNotes: 0, alreadyCumulativeNotes: 0,
      prunedCells: 0, builds: 0, truncatedBuilds: 0,
      abandonedPeers: 0, abandonedBufferedCells: 0,
    };
  }

  requireEnabled(op) {
    if (!this.enabled) {
      throw new Error(op + ': EpochSackBlockBuilder disabled');
    }
  }

  requirePeer(peerId) {
    validatePeerId(peerId);
    const peer = this.peers.get(peerId);
    if (!peer) throw new Error('unknown peer');
    return peer;
  }

  register(peerId, initialCumulativeSeq) {
    this.requireEnabled('register');
    validatePeerId(peerId);
    const initial = initialCumulativeSeq === undefined
      ? -1 : initialCumulativeSeq;
    if (!Number.isSafeInteger(initial) || initial < -1 || initial > MAX_SEQ) {
      throw new TypeError(
        'initialCumulativeSeq must be a safe integer in [-1, ' + MAX_SEQ + ']');
    }
    if (this.peers.has(peerId)) throw new Error('peer already registered');
    if (this.peers.size >= this.maxPeers) throw new Error('peer table full');
    this.peers.set(peerId, { cumulativeSeq: initial, buffered: new Set() });
    return { registered: true, peers: this.peers.size };
  }

  // Classify one seq against a peer without mutating anything.
  // Returns 'new' | 'duplicate' | 'already-cumulative'; throws on
  // a seq beyond the SACK window above the cumulative point.
  classify(peer, seq) {
    if (seq <= peer.cumulativeSeq) return 'already-cumulative';
    if (seq - peer.cumulativeSeq > this.maxWindowCells) {
      throw new Error('seq beyond maxWindowCells above cumulativeSeq');
    }
    return peer.buffered.has(seq) ? 'duplicate' : 'new';
  }

  noteBuffered(peerId, seq) {
    validatePeerId(peerId);
    validateSeq('seq', seq);
    if (!this.enabled) {
      return { buffered: false, reason: 'disabled', bufferedCells: 0 };
    }
    const peer = this.requirePeer(peerId);
    const kind = this.classify(peer, seq);
    if (kind === 'already-cumulative') {
      this.counters.alreadyCumulativeNotes += 1;
      return {
        buffered: false, reason: kind, bufferedCells: peer.buffered.size,
      };
    }
    if (kind === 'duplicate') {
      this.counters.duplicateNotes += 1;
      return {
        buffered: false, reason: kind, bufferedCells: peer.buffered.size,
      };
    }
    if (peer.buffered.size >= this.maxBufferedPerPeer) {
      throw new Error('buffered table full for peer');
    }
    peer.buffered.add(seq);
    this.counters.notedCells += 1;
    return { buffered: true, reason: 'noted', bufferedCells: peer.buffered.size };
  }

  noteBufferedBatch(peerId, seqs) {
    validatePeerId(peerId);
    if (!Array.isArray(seqs) || seqs.length === 0 ||
        seqs.length > this.maxBatchCells) {
      throw new TypeError(
        'seqs must be a non-empty array of <= maxBatchCells entries');
    }
    for (const seq of seqs) validateSeq('seq', seq);
    if (!this.enabled) {
      return { buffered: false, reason: 'disabled', addedCells: 0, bufferedCells: 0 };
    }
    const peer = this.requirePeer(peerId);
    // Validate the whole batch before mutating: atomic admission.
    const fresh = new Set();
    let duplicates = 0;
    let alreadyCumulative = 0;
    for (const seq of seqs) {
      const kind = this.classify(peer, seq);
      if (kind === 'already-cumulative') alreadyCumulative += 1;
      else if (kind === 'duplicate' || fresh.has(seq)) duplicates += 1;
      else fresh.add(seq);
    }
    if (peer.buffered.size + fresh.size > this.maxBufferedPerPeer) {
      throw new Error('buffered table full for peer');
    }
    for (const seq of fresh) peer.buffered.add(seq);
    this.counters.notedCells += fresh.size;
    this.counters.duplicateNotes += duplicates;
    this.counters.alreadyCumulativeNotes += alreadyCumulative;
    return {
      buffered: fresh.size > 0, reason: 'noted', addedCells: fresh.size,
      duplicateCells: duplicates, alreadyCumulativeCells: alreadyCumulative,
      bufferedCells: peer.buffered.size,
    };
  }

  noteCumulative(peerId, cumulativeSeq) {
    validatePeerId(peerId);
    validateSeq('cumulativeSeq', cumulativeSeq);
    if (!this.enabled) {
      return { advanced: false, reason: 'disabled', prunedCells: 0, bufferedCells: 0 };
    }
    const peer = this.requirePeer(peerId);
    if (cumulativeSeq < peer.cumulativeSeq) {
      throw new Error('cumulativeSeq regression');
    }
    if (cumulativeSeq - peer.cumulativeSeq > this.maxAdvanceCells) {
      throw new Error('cumulative advance exceeds maxAdvanceCells');
    }
    let pruned = 0;
    for (const seq of peer.buffered) {
      if (seq <= cumulativeSeq) {
        peer.buffered.delete(seq);
        pruned += 1;
      }
    }
    const advanced = cumulativeSeq > peer.cumulativeSeq;
    peer.cumulativeSeq = cumulativeSeq;
    this.counters.prunedCells += pruned;
    return {
      advanced, reason: advanced ? 'advanced' : 'unchanged',
      cumulativeSeq: peer.cumulativeSeq, prunedCells: pruned,
      bufferedCells: peer.buffered.size,
    };
  }

  build(peerId) {
    validatePeerId(peerId);
    if (!this.enabled) {
      // Fail-closed: claim nothing selectively; cumulative-only.
      return {
        sack: false, reason: 'disabled', cumulativeSeq: null,
        blocks: [], truncated: false, omittedBlocks: 0,
        omittedCells: 0, bufferedCells: 0, reportedCells: 0,
      };
    }
    const peer = this.requirePeer(peerId);
    const sorted = [...peer.buffered].sort((a, b) => a - b);
    const ranges = [];
    for (const seq of sorted) {
      const last = ranges[ranges.length - 1];
      if (last && seq === last.end + 1) last.end = seq;
      else ranges.push({ start: seq, end: seq });
    }
    const blocks = ranges.slice(0, this.maxBlocks);
    const omitted = ranges.slice(this.maxBlocks);
    let reportedCells = 0;
    for (const block of blocks) reportedCells += block.end - block.start + 1;
    let omittedCells = 0;
    for (const block of omitted) omittedCells += block.end - block.start + 1;
    this.counters.builds += 1;
    if (omitted.length > 0) this.counters.truncatedBuilds += 1;
    return {
      sack: blocks.length > 0,
      reason: blocks.length > 0 ? 'blocks' : 'empty',
      cumulativeSeq: peer.cumulativeSeq,
      blocks, truncated: omitted.length > 0,
      omittedBlocks: omitted.length, omittedCells,
      bufferedCells: peer.buffered.size, reportedCells,
    };
  }

  unregister(peerId) {
    this.requireEnabled('unregister');
    const peer = this.requirePeer(peerId);
    if (peer.buffered.size > 0) {
      throw new Error('peer has buffered SACK state; advance or abandon first');
    }
    this.peers.delete(peerId);
    return { unregistered: true, peers: this.peers.size };
  }

  abandon(peerId) {
    this.requireEnabled('abandon');
    const peer = this.requirePeer(peerId);
    const discarded = peer.buffered.size;
    this.counters.abandonedPeers += 1;
    this.counters.abandonedBufferedCells += discarded;
    this.peers.delete(peerId);
    return { abandoned: true, discardedBufferedCells: discarded };
  }

  snapshot() {
    let bufferedPeers = 0;
    let bufferedCells = 0;
    for (const peer of this.peers.values()) {
      if (peer.buffered.size > 0) bufferedPeers += 1;
      bufferedCells += peer.buffered.size;
    }
    return {
      enabled: this.enabled, peers: this.peers.size,
      bufferedPeers, bufferedCells, ...this.counters,
    };
  }
}

export { EpochSackBlockBuilder };
