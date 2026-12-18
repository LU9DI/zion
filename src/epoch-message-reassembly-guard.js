
/**
 * EpochMessageReassemblyGuard — opt-in, unwired, default off, no timers.
 *
 * Bounded reassembly of multi-cell epoch messages. The queued epoch
 * plane orders cells (reorder receiver), suppresses duplicate seqs
 * (night21), bounds datagram size so cells are not IP-fragmented
 * (night34, which explicitly leaves reassembly as a non-claim) and
 * bounds volume/order/timing per peer — but nothing owns assembling
 * a payload that spans several epoch cells. The naive version of
 * that code is a classic memory-amplification surface: a peer opens
 * many half-finished messages, sends one fragment of each, and pins
 * unbounded buffered bytes forever; overlapping/conflicting
 * fragments for the same index make the assembled payload depend on
 * arrival order; a fragmentCount that changes mid-message lets a
 * sender move the completion goalposts; and a sliding expiry lets a
 * slow drip keep an assembly alive indefinitely (slow-loris). This
 * slice owns only the reassembly decision and its bounds. It parses
 * no wire frames, authenticates nobody, sends nothing and starts no
 * timers; the caller feeds authenticated fragments to offer() and
 * polls prune() to reclaim expired assemblies.
 *
 * Semantics:
 * - Disabled (default) never withholds: offer() returns the fragment
 *   payload (a copy) with status 'disabled' and holds no state, so
 *   default behavior and wire are unchanged. State calls (forget,
 *   prune) throw while disabled, so nothing accumulates behind the
 *   flag.
 * - Enabled: offer(peerId, messageId, fragmentIndex, fragmentCount,
 *   payload, nowMs) buffers a copy of the fragment. All non-final
 *   fragments of a message must have one identical length; the final
 *   fragment may be shorter, never longer. A fragment whose
 *   fragmentCount disagrees with the open assembly, whose length
 *   breaks that rule, or whose index is already held with different
 *   bytes is rejected whole ('fragment-count-conflict',
 *   'fragment-size-mismatch', 'fragment-conflict') and mutates
 *   nothing — the first authenticated copy of an index wins, so the
 *   assembled payload never depends on which copy arrived last. An
 *   exact repeat reports 'duplicate' and is not double-counted.
 * - Bounds fail closed, never evict: at most maxPeers peers with
 *   open assemblies, maxMessagesPerPeer assemblies per peer,
 *   maxFragmentsPerMessage fragments and maxMessageBytes per
 *   message, maxBufferedBytesPerPeer per peer and
 *   maxBufferedBytesGlobal overall. A fragment that would cross any
 *   bound is denied whole ('table-full', 'peer-message-limit',
 *   'message-too-large', 'byte-budget-full') mutating nothing;
 *   evicting a live assembly to make room would let one peer flush
 *   another's (or its own) nearly-complete messages at will.
 * - Expiry is absolute, not sliding: an assembly dies
 *   assemblyTtlMs after its FIRST fragment however many fragments
 *   arrive later, so a drip cannot extend it. offer() to an expired
 *   assembly drops it (counted) and starts a fresh one from that
 *   fragment; prune(nowMs) drops every expired assembly and returns
 *   how many. forget() is the explicit counted discard.
 * - Completion is exact and once per assembly: when every index is
 *   present, offer() returns status 'complete' with the payload
 *   assembled in index order and frees all its buffered bytes.
 *   Re-offering the same fragments afterwards starts a new assembly;
 *   replay suppression of the underlying cells is the duplicate
 *   suppressor's job upstream, not this guard's.
 * - Clock regression and invalid inputs throw, mutating nothing.
 *   snapshot() is counts only: no peer or message IDs, no payloads.
 */

const DEFAULTS = {
  enabled: false,
  maxPeers: 64,
  maxMessagesPerPeer: 8,
  maxFragmentsPerMessage: 64,
  maxFragmentBytes: 4096,
  maxMessageBytes: 65536,
  maxBufferedBytesPerPeer: 131072,
  maxBufferedBytesGlobal: 1048576,
  assemblyTtlMs: 30000,
};

function isInt(v) { return Number.isInteger(v); }

function validateOptions(o) {
  if (typeof o.enabled !== 'boolean') throw new TypeError('enabled must be boolean');
  const posInt = (name, min, max) => {
    if (!isInt(o[name]) || o[name] < min || o[name] > max) {
      throw new RangeError(`${name} must be an integer in [${min}, ${max}]`);
    }
  };
  posInt('maxPeers', 1, 65536);
  posInt('maxMessagesPerPeer', 1, 1024);
  posInt('maxFragmentsPerMessage', 1, 4096);
  posInt('maxFragmentBytes', 1, 1048576);
  posInt('maxMessageBytes', 1, 67108864);
  posInt('maxBufferedBytesPerPeer', 1, 268435456);
  posInt('maxBufferedBytesGlobal', 1, 1073741824);
  posInt('assemblyTtlMs', 1, 86400000);
  if (o.maxFragmentBytes > o.maxMessageBytes) {
    throw new RangeError('maxFragmentBytes must be <= maxMessageBytes');
  }
  if (o.maxMessageBytes > o.maxBufferedBytesPerPeer) {
    throw new RangeError('maxMessageBytes must be <= maxBufferedBytesPerPeer');
  }
  // maxBufferedBytesGlobal may legitimately be tighter than the
  // per-peer ceiling; whichever bound is hit first denies.
}

class EpochMessageReassemblyGuard {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    for (const k of Object.keys(options)) {
      if (!(k in DEFAULTS)) throw new TypeError(`unknown option: ${k}`);
    }
    this._o = { ...DEFAULTS, ...options };
    validateOptions(this._o);
    // peerId -> { bufferedBytes, messages: Map(messageId -> assembly) }
    // assembly: { fragmentCount, fragments: Map(index -> Buffer),
    //             bufferedBytes, nonFinalBytes|null, finalBytes|null,
    //             startedAtMs }
    this._peers = new Map();
    this._bufferedBytesGlobal = 0;
    this._lastNowMs = null;
    this._c = {
      assembliesStarted: 0, fragmentsAccepted: 0, duplicates: 0,
      conflicts: 0, completed: 0, expired: 0, forgotten: 0,
      deniedFull: 0, deniedTooLarge: 0,
    };
  }

  get enabled() { return this._o.enabled; }

  _checkClock(nowMs) {
    if (!isInt(nowMs) || nowMs < 0) throw new RangeError('nowMs must be a non-negative integer');
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('clock regression');
    }
  }

  _checkId(name, v) {
    if (typeof v !== 'string' || v.length === 0 || v.length > 256) {
      throw new TypeError(`${name} must be a non-empty string <= 256 chars`);
    }
  }

  _dropAssembly(peerId, peer, messageId, counter) {
    const asm = peer.messages.get(messageId);
    if (!asm) return false;
    peer.messages.delete(messageId);
    peer.bufferedBytes -= asm.bufferedBytes;
    this._bufferedBytesGlobal -= asm.bufferedBytes;
    this._c[counter] += 1;
    if (peer.messages.size === 0) this._peers.delete(peerId);
    return true;
  }

  _isExpired(asm, nowMs) {
    return nowMs - asm.startedAtMs >= this._o.assemblyTtlMs;
  }

  offer(peerId, messageId, fragmentIndex, fragmentCount, payload, nowMs) {
    this._checkId('peerId', peerId);
    this._checkId('messageId', messageId);
    if (!isInt(fragmentCount) || fragmentCount < 1
        || fragmentCount > this._o.maxFragmentsPerMessage) {
      throw new RangeError(
        `fragmentCount must be an integer in [1, ${this._o.maxFragmentsPerMessage}]`);
    }
    if (!isInt(fragmentIndex) || fragmentIndex < 0 || fragmentIndex >= fragmentCount) {
      throw new RangeError('fragmentIndex must be an integer in [0, fragmentCount)');
    }
    if (!(payload instanceof Uint8Array)) {
      throw new TypeError('payload must be a Buffer or Uint8Array');
    }
    if (payload.length < 1 || payload.length > this._o.maxFragmentBytes) {
      throw new RangeError(
        `payload length must be in [1, ${this._o.maxFragmentBytes}]`);
    }
    this._checkClock(nowMs);
    if (!this._o.enabled) {
      return { status: 'disabled', complete: false, payload: Buffer.from(payload) };
    }
    this._lastNowMs = nowMs;
    const isFinal = fragmentIndex === fragmentCount - 1;

    let peer = this._peers.get(peerId);
    let asm = peer ? peer.messages.get(messageId) : undefined;
    if (asm && this._isExpired(asm, nowMs)) {
      this._dropAssembly(peerId, peer, messageId, 'expired');
      peer = this._peers.get(peerId);
      asm = undefined;
    }

    if (asm) {
      if (fragmentCount !== asm.fragmentCount) {
        this._c.conflicts += 1;
        return { status: 'fragment-count-conflict', complete: false, payload: null };
      }
      const held = asm.fragments.get(fragmentIndex);
      if (held) {
        if (held.equals(Buffer.from(payload))) {
          this._c.duplicates += 1;
          return { status: 'duplicate', complete: false, payload: null };
        }
        this._c.conflicts += 1;
        return { status: 'fragment-conflict', complete: false, payload: null };
      }
      // Length discipline: non-final fragments share one length; the
      // final fragment may be shorter, never longer.
      const sizeBad = isFinal
        ? (asm.nonFinalBytes !== null && payload.length > asm.nonFinalBytes)
        : (asm.nonFinalBytes !== null && payload.length !== asm.nonFinalBytes)
          || (asm.finalBytes !== null && payload.length < asm.finalBytes);
      if (sizeBad) {
        this._c.conflicts += 1;
        return { status: 'fragment-size-mismatch', complete: false, payload: null };
      }
    } else {
      // A brand-new assembly: every bound is checked before any
      // state is created, so a denial mutates nothing.
      if (!peer && this._peers.size >= this._o.maxPeers) {
        this._c.deniedFull += 1;
        return { status: 'table-full', complete: false, payload: null };
      }
      if (peer && peer.messages.size >= this._o.maxMessagesPerPeer) {
        this._c.deniedFull += 1;
        return { status: 'peer-message-limit', complete: false, payload: null };
      }
    }

    // Smallest possible completed total given the lengths known so
    // far (non-final fragments share one length, final is no longer):
    // if even that exceeds the message cap, this assembly can never
    // complete, so deny now instead of buffering a doomed message.
    const nonFinal = asm && asm.nonFinalBytes !== null ? asm.nonFinalBytes
      : (!isFinal ? payload.length : null);
    const finalLen = asm && asm.finalBytes !== null ? asm.finalBytes
      : (isFinal ? payload.length : null);
    const minTotal = fragmentCount === 1 ? payload.length
      : nonFinal !== null ? (fragmentCount - 1) * nonFinal + (finalLen ?? 1)
      : fragmentCount * finalLen;
    const peerBytes = peer ? peer.bufferedBytes : 0;
    const asmBytes = asm ? asm.bufferedBytes : 0;
    if (minTotal > this._o.maxMessageBytes
        || asmBytes + payload.length > this._o.maxMessageBytes) {
      this._c.deniedTooLarge += 1;
      return { status: 'message-too-large', complete: false, payload: null };
    }
    if (peerBytes + payload.length > this._o.maxBufferedBytesPerPeer
        || this._bufferedBytesGlobal + payload.length > this._o.maxBufferedBytesGlobal) {
      this._c.deniedFull += 1;
      return { status: 'byte-budget-full', complete: false, payload: null };
    }

    if (!peer) {
      peer = { bufferedBytes: 0, messages: new Map() };
      this._peers.set(peerId, peer);
    }
    if (!asm) {
      asm = {
        fragmentCount, fragments: new Map(), bufferedBytes: 0,
        nonFinalBytes: null, finalBytes: null, startedAtMs: nowMs,
      };
      peer.messages.set(messageId, asm);
      this._c.assembliesStarted += 1;
    }
    asm.fragments.set(fragmentIndex, Buffer.from(payload));
    asm.bufferedBytes += payload.length;
    if (isFinal) asm.finalBytes = payload.length;
    else asm.nonFinalBytes = payload.length;
    peer.bufferedBytes += payload.length;
    this._bufferedBytesGlobal += payload.length;
    this._c.fragmentsAccepted += 1;

    if (asm.fragments.size === asm.fragmentCount) {
      const parts = [];
      for (let i = 0; i < asm.fragmentCount; i += 1) parts.push(asm.fragments.get(i));
      const assembled = Buffer.concat(parts);
      peer.messages.delete(messageId);
      peer.bufferedBytes -= asm.bufferedBytes;
      this._bufferedBytesGlobal -= asm.bufferedBytes;
      if (peer.messages.size === 0) this._peers.delete(peerId);
      this._c.completed += 1;
      return { status: 'complete', complete: true, payload: assembled };
    }
    return {
      status: 'buffered', complete: false, payload: null,
      heldFragments: asm.fragments.size, fragmentCount: asm.fragmentCount,
    };
  }

  forget(peerId, messageId, nowMs) {
    if (!this._o.enabled) throw new Error('forget is unavailable while disabled');
    this._checkId('peerId', peerId);
    this._checkId('messageId', messageId);
    this._checkClock(nowMs);
    this._lastNowMs = nowMs;
    const peer = this._peers.get(peerId);
    if (!peer) return false;
    return this._dropAssembly(peerId, peer, messageId, 'forgotten');
  }

  prune(nowMs) {
    if (!this._o.enabled) throw new Error('prune is unavailable while disabled');
    this._checkClock(nowMs);
    this._lastNowMs = nowMs;
    let dropped = 0;
    for (const [peerId, peer] of [...this._peers]) {
      for (const [messageId, asm] of [...peer.messages]) {
        if (this._isExpired(asm, nowMs)
            && this._dropAssembly(peerId, peer, messageId, 'expired')) {
          dropped += 1;
        }
      }
    }
    return dropped;
  }

  snapshot() {
    let assemblies = 0;
    for (const peer of this._peers.values()) assemblies += peer.messages.size;
    return {
      enabled: this._o.enabled,
      peers: this._peers.size,
      assemblies,
      bufferedBytes: this._bufferedBytesGlobal,
      ...this._c,
    };
  }
}

export { EpochMessageReassemblyGuard, DEFAULTS };
